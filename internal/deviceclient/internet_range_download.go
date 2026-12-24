package deviceclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"

	"loom/internal/control"
	"loom/protocol"
)

type internetRangeFileStore interface {
	InternetRangeFiles() InternetRangeFiles
}

var ErrInternetRangeContentUnavailable = errors.New("authenticated Internet range content is unavailable")

// stageInternetRangeContent stages exact content for an already authenticated
// envelope before the caller commits it. A failure here does not undo an
// authenticated withdrawal.
func stageInternetRangeContent(ctx context.Context, store IdentityStore, previous *control.DeviceViewEnvelope, envelope control.DeviceViewEnvelope) error {
	if envelope.View.InternetRanges == nil || len(*envelope.View.InternetRanges) == 0 {
		return nil
	}
	storage, ok := store.(internetRangeFileStore)
	if !ok {
		return errors.New("device store cannot persist authenticated Internet range content")
	}
	files := storage.InternetRangeFiles()
	content := make(map[string]control.VerifiedInternetRange, len(*envelope.View.InternetRanges))
	for _, ref := range *envelope.View.InternetRanges {
		if _, found := content[ref.Digest]; found {
			continue
		}
		if verified, err := files.loadVerifiedRange(ref.Digest); err == nil {
			content[ref.Digest] = verified
			continue
		}
		request := control.DeviceInternetRangeRequest{Schema: 3, ServiceID: ref.ServiceID, Digest: ref.Digest}
		var base protocol.InternetRangeManifest
		if previous != nil {
			if old, exists := previous.View.InternetRangeFor(ref.ServiceID); exists {
				if manifest, err := files.LoadInternetRange(old.Digest); err == nil {
					base, request.BaseDigest = manifest, old.Digest
				}
			}
		}
		body, err := control.CanonicalEncode(request)
		if err != nil {
			return err
		}
		manifest, err := requestDevice(ctx, store, &envelope, 2, deviceRequestTimeout, func(call context.Context, connection net.Conn) (protocol.InternetRangeManifest, error) {
			return downloadInternetRange(call, connection, body, base, ref.Digest)
		})
		if err != nil {
			return err
		}
		if err := files.SaveInternetRange(ref.Digest, manifest); err != nil {
			return err
		}
		stored, err := files.loadVerifiedRange(ref.Digest)
		if err != nil {
			return errors.Join(ErrInternetRangeContentUnavailable, err)
		}
		content[ref.Digest] = stored
	}
	if err := control.CheckInternetRangePolicies(envelope.View, content); err != nil {
		return errors.Join(ErrInternetRangeContentUnavailable, err)
	}
	return nil
}

func downloadInternetRange(ctx context.Context, connection net.Conn, request []byte, base protocol.InternetRangeManifest, digest string) (protocol.InternetRangeManifest, error) {
	message, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://loom.private/device/internet-range", bytes.NewReader(request))
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	message.Header.Set("Content-Type", "application/json")
	response, err := tunnelHTTPClient(connection).Do(message)
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return protocol.InternetRangeManifest{}, errors.New("private service did not supply the authenticated Internet range")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, control.InternetRangeMaxBytes+1))
	if err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	values := response.Header.Values(control.InternetRangeDeltaHeader)
	if len(values) == 0 {
		return control.DecodeInternetRangeContent(body, digest)
	}
	if len(values) != 1 || values[0] != "1" || base.Schema != 3 {
		return protocol.InternetRangeManifest{}, errors.New("unexpected Internet range delta response")
	}
	var delta control.InternetRangeDelta
	if err := control.DecodeCanonical(body, &delta, control.ContractDecodeLimits{MaxBytes: control.InternetRangeMaxBytes, MaxDepth: 16, MaxItems: 1 << 20}); err != nil {
		return protocol.InternetRangeManifest{}, err
	}
	return control.ApplyInternetRangeDelta(base, delta, digest)
}
