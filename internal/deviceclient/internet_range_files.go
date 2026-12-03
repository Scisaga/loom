package deviceclient

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"loom/internal/control"
	"loom/protocol"
)

// InternetRangeFiles holds disposable private content, addressed by the exact
// digest in the accepted View. The identity file still owns authorization.
type InternetRangeFiles string

func (files InternetRangeFiles) dir(create bool) (string, error) {
	directory := string(files)
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return "", errors.New("Internet range files require an absolute private directory")
	}
	if create {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return "", err
		}
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("Internet range directory must be private")
	}
	return directory, nil
}

func (files InternetRangeFiles) LoadInternetRange(digest string) (protocol.InternetRangeManifest, error) {
	if control.ValidateDigest(digest) != nil {
		return protocol.InternetRangeManifest{}, errors.New("invalid Internet range content digest")
	}
	directory, err := files.dir(false)
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	defer root.Close()
	file, err := root.Open(strings.TrimPrefix(digest, "sha256:"))
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 || info.Size() > control.InternetRangeMaxBytes {
		return protocol.InternetRangeManifest{}, errors.New("Internet range content is not a bounded private file")
	}
	body, err := io.ReadAll(io.LimitReader(file, control.InternetRangeMaxBytes+1))
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	return control.DecodeInternetRangeContent(body, digest)
}

func (files InternetRangeFiles) SaveInternetRange(digest string, manifest protocol.InternetRangeManifest) error {
	if actual, err := control.InternetRangeDigest(manifest); err != nil || actual != digest {
		return errors.New("refusing Internet range content with an unverified digest")
	}
	directory, err := files.dir(true)
	if err != nil {
		return err
	}
	body, err := control.CanonicalEncode(manifest)
	if err != nil || len(body) > control.InternetRangeMaxBytes {
		return errors.New("Internet range content exceeds its accepted file bound")
	}
	file, err := os.CreateTemp(directory, ".range-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(body); err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	destination := filepath.Join(directory, strings.TrimPrefix(digest, "sha256:"))
	if err := replaceProtectedFile(file.Name(), destination); err != nil {
		return err
	}
	return syncProtectedDirectory(directory)
}

func (files InternetRangeFiles) Content(view control.DeviceView) (map[string]protocol.InternetRangeManifest, error) {
	if view.InternetRanges == nil {
		return nil, nil
	}
	content := make(map[string]protocol.InternetRangeManifest)
	for _, digest := range view.SortedInternetRangeDigests() {
		manifest, err := files.LoadInternetRange(digest)
		if err != nil {
			return nil, errors.Join(ErrInternetRangeContentUnavailable, err)
		}
		content[digest] = manifest
	}
	if _, err := control.AuthenticatedInternetRanges(view, content); err != nil {
		return nil, errors.Join(ErrInternetRangeContentUnavailable, err)
	}
	return content, nil
}

func (store *Store) InternetRangeFiles() InternetRangeFiles {
	return InternetRangeFiles(store.path + ".ranges")
}

func (files InternetRangeFiles) StageDelivery(delivery control.DeviceRangeDelivery) error {
	if err := delivery.Validate(); err != nil {
		return err
	}
	for _, digest := range delivery.Configuration.View.SortedInternetRangeDigests() {
		if _, err := files.LoadInternetRange(digest); err == nil {
			continue
		}
		if err := files.SaveInternetRange(digest, delivery.Manifests[digest]); err != nil {
			return err
		}
	}
	_, err := files.Content(delivery.Configuration.View)
	return err
}

func ReadPolicySelectionReplacement(body []byte) (control.DeviceViewEnvelope, *control.DeviceRangeDelivery, error) {
	var envelope control.DeviceViewEnvelope
	if err := control.DecodeCanonical(body, &envelope, stateLimits); err == nil {
		return envelope, nil, nil
	}
	delivery, err := control.DecodeDeviceRangeDelivery(body)
	if err != nil {
		return control.DeviceViewEnvelope{}, nil, err
	}
	return delivery.Configuration, &delivery, nil
}
