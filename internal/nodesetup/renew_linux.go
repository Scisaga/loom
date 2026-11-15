package nodesetup

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/internal/linuxclient"
)

func renewalKey(state string, store *deviceclient.Store, csr control.NodeCertificateCSR) (crypto.Signer, error) {
	if csr.Purpose == "member" {
		return store.PrivateKey(), nil
	}
	body, err := readPrivate(filepath.Join(certificateDirectory(state, csr.Purpose), "key.pem"))
	if err != nil {
		return nil, err
	}
	defer clear(body)
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("original purpose key is unavailable")
	}
	defer clear(block.Bytes)
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(crypto.Signer)
	if !ok {
		return nil, errors.New("unsupported original purpose key")
	}
	parsed, err := csr.CSR()
	if err != nil {
		return nil, err
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(public, parsed.RawSubjectPublicKeyInfo) {
		return nil, errors.New("original purpose key differs from its CSR")
	}
	return key, nil
}

// Renew prepares fresh public CSRs explicitly. A missing returned certificate
// means this purpose is already waiting and must retain its original request.
// No grant, endpoint generation or private key is inferred from a timer.
func Renew(ctx context.Context, state, resourcePath string, purposes []string) error {
	store, err := deviceclient.Load(state)
	if err != nil {
		return err
	}
	if _, err = deviceclient.Sync(ctx, store); err != nil {
		return err
	}
	invite := store.Invite().Material.Payload.(control.Invite)
	if invite.NodeSetup == nil {
		return errors.New("node has no managed installation intent")
	}
	setup := *invite.NodeSetup
	if err = setup.ValidateRoles(store.LKG().View.Responsibilities); err != nil {
		return err
	}
	selected := map[string]bool{}
	for _, purpose := range purposes {
		if purpose != "member" && purpose != "hysteria2" && purpose != "website" {
			return errors.New("unknown certificate purpose")
		}
		selected[purpose] = true
	}
	lock, err := os.OpenFile(filepath.Join(Root(state), ".lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("node certificate preparation is already running")
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	request, err := prepareRequest(ctx, state, store, setup)
	if err != nil {
		return err
	}
	if request == nil {
		return errors.New("node has no TLS certificate purpose")
	}
	filter := len(purposes) != 0
	for purpose := range selected {
		found := false
		for _, csr := range request.Requests {
			found = found || csr.Purpose == purpose
		}
		if !found {
			return errors.New("selected certificate purpose is absent from this node")
		}
	}
	for _, csr := range request.Requests {
		if filter && !selected[csr.Purpose] {
			continue
		}
		delete(selected, csr.Purpose)
		var certificate control.NodeCertificate
		directory := filepath.Join(certificateDirectory(state, csr.Purpose), "certificates", control.NodeCSRHash(csr)[7:])
		if err = readValue(filepath.Join(directory, "result.json"), &certificate); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		der, _ := base64.RawURLEncoding.DecodeString(certificate.CertificateDER)
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		// An expired leaf may be renewed, but its original identity and usages
		// must still validate at a time inside that original certificate.
		at := leaf.NotBefore.Add(time.Second)
		if err = control.VerifyNodeCertificate(certificate, *request, csr, at); err != nil {
			return err
		}
		owned, err := ownedCertificateAt(state, csr.Purpose, filepath.Join(directory, "certificate.pem"))
		if err != nil || owned.NodeID != store.LKG().View.DeviceID {
			return errors.New("current TLS material was changed outside this installation")
		}
		var next control.NodeCertificateCSR
		if csr.Purpose == "hysteria2" {
			var inputs linuxclient.ResourceInputs
			if err = readValue(InputPath(state, resourcePath), &inputs); err != nil {
				return err
			}
			found := false
			for _, input := range inputs.Listeners {
				found = found || input.ResourceID == csr.ObjectID && input.CertificateFile == filepath.Join(directory, "certificate.pem") && input.KeyFile == filepath.Join(certificateDirectory(state, csr.Purpose), "key.pem")
			}
			if !found {
				return errors.New("current Hy2 certificate application is not confirmed")
			}
			resource := false
			for _, value := range store.LKG().View.Resources {
				resource = resource || value.ID == csr.ObjectID && value.Kind == "hysteria2" && value.OwnerNodeID == owned.NodeID
			}
			if !resource {
				return errors.New("Hy2 resource is no longer authorized")
			}
		} else {
			authority, err := control.OpenAuthority(ControlRoot(state))
			if err != nil {
				return err
			}
			projection := authority.Snapshot()
			purpose := "control"
			if csr.Purpose == "website" {
				purpose = "website"
			}
			id := control.SetupObjectID(owned.NodeID, purpose)
			if target, ok := projection.CurrentTarget("endpoint", id); !ok || target.Deleted || target.Conflicted {
				return errors.New("control entry is no longer authorized")
			}
			var current control.EndpointGeneration
			for _, endpoint := range projection.EndpointGenerations {
				if endpoint.ID == id {
					current = endpoint
				}
			}
			if current.State != "serving" || current.CertificateDigest != control.ReleaseDigest(der) {
				return errors.New("current control certificate application is not confirmed")
			}
			inputs, err := control.ReadEndpointInputs(ControlRoot(state), current)
			if err != nil || inputs.CertificateFile != filepath.Join(directory, "certificate.pem") {
				return errors.New("control TLS inputs were changed outside this installation")
			}
			if csr.Purpose == "website" {
				if current.Generation == control.U64(^uint64(0)) {
					return errors.New("website generation exhausted")
				}
				original, err := control.PrepareWebsiteRequest(ControlRoot(state), id, current.Generation+1)
				if err != nil {
					return err
				}
				next = control.NodeCertificateCSR{Purpose: "website", ObjectID: id, Generation: original.Generation, ServerName: "control.loom", CSRDER: original.CSRDER}
			}
		}
		if csr.Purpose != "website" {
			key, err := renewalKey(state, store, csr)
			if err != nil {
				return err
			}
			next, err = createCSR(store.LKG().View.DeviceID, csr.Purpose, csr.ServerName, key)
			if err != nil {
				return err
			}
		}
		if err = writeValue(filepath.Join(certificateDirectory(state, csr.Purpose), "requests", control.NodeCSRHash(csr)[7:]+".json"), csr, true); err != nil {
			return err
		}
		if err = writeValue(filepath.Join(certificateDirectory(state, csr.Purpose), "request.json"), next, false); err != nil {
			return err
		}
	}
	if len(selected) != 0 {
		return errors.New("selected certificate purpose is absent from this node")
	}
	return nil
}
