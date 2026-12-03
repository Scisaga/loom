// Package nodesetup applies the original server installation intent through
// existing device, resource and control entry points. It owns no job state.
package nodesetup

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/internal/linuxclient"
	"loom/internal/localconfig"
)

func InputPath(state, requested string) string {
	if requested != "" {
		return requested
	}
	return filepath.Join(filepath.Dir(state), "resource-inputs.json")
}
func Root(state string) string        { return filepath.Join(filepath.Dir(state), "node-setup") }
func ControlRoot(state string) string { return filepath.Join(Root(state), "control") }

func Inspect(state, resourcePath string) (control.NodeSetupLocalInputs, error) {
	var result control.NodeSetupLocalInputs
	store, err := deviceclient.Load(state)
	if err != nil {
		return result, err
	}
	view := store.LKG()
	if view == nil {
		return result, errors.New("node has not joined")
	}
	var inputs linuxclient.ResourceInputs
	if err = readValue(InputPath(state, resourcePath), &inputs); err != nil {
		return result, err
	}
	if inputs.Ingress == nil {
		inputs.Ingress = []localconfig.IngressMapping{}
	}
	result = control.NodeSetupLocalInputs{Schema: 3, NetworkID: view.NetworkID, NodeID: view.View.DeviceID, DevicePublicKey: view.View.DevicePublicKey, Ingress: inputs.Ingress}
	return result, result.Validate()
}

func protectedDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("invalid node setup directory")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("node setup directory is not owner-only")
	}
	return nil
}
func readPrivate(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Size() > 8<<20 {
		return nil, errors.New("node setup material is not a protected regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) {
		return nil, errors.New("node material changed while opening")
	}
	body, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil || len(body) > 8<<20 {
		return nil, errors.New("node material exceeds its bound")
	}
	after, err = f.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != int64(len(body)) {
		return nil, errors.New("node material changed while reading")
	}
	return body, nil
}
func writePrivate(path string, body []byte, immutable bool) error {
	if err := protectedDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if old, err := readPrivate(path); err == nil {
		if bytes.Equal(old, body) {
			return nil
		}
		if immutable {
			return errors.New("existing node material differs; original identity is retained")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".material-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(body)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if immutable {
		err = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
		if err != nil {
			return err
		}
	} else {
		err = os.Rename(f.Name(), path)
		if err != nil {
			return err
		}
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func writeValue(path string, value any, immutable bool) error {
	body, err := control.CanonicalEncode(value)
	if err != nil {
		return err
	}
	return writePrivate(path, body, immutable)
}
func readValue(path string, value any) error {
	body, err := readPrivate(path)
	if err != nil {
		return err
	}
	return control.DecodeCanonical(body, value, control.ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 128, MaxItems: 1 << 20})
}

func prepareCSR(state, node, purpose, name string, key crypto.Signer) (control.NodeCertificateCSR, error) {
	var result control.NodeCertificateCSR
	directory := filepath.Join(Root(state), purpose)
	if _, err := os.Lstat(directory); err == nil {
		if err = readValue(filepath.Join(directory, "request.json"), &result); err != nil {
			return result, err
		}
		if result.Purpose != purpose || result.ServerName != name || result.ObjectID != control.SetupObjectID(node, purpose) {
			return result, errors.New("existing CSR differs from current node setup")
		}
		csr, _ := result.CSR()
		if purpose != "member" {
			body, err := readPrivate(filepath.Join(directory, "key.pem"))
			if err != nil {
				return result, err
			}
			defer clear(body)
			block, rest := pem.Decode(body)
			if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
				return result, errors.New("invalid original CSR key")
			}
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return result, err
			}
			var ok bool
			key, ok = parsed.(crypto.Signer)
			if !ok {
				return result, errors.New("unsupported original CSR key")
			}
		}
		public, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil || !bytes.Equal(public, csr.RawSubjectPublicKeyInfo) {
			return result, errors.New("original CSR private key is missing or differs")
		}
		return result, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	if err := protectedDirectory(Root(state)); err != nil {
		return result, err
	}
	if purpose != "member" {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return result, err
		}
	}
	var err error
	result, err = createCSR(node, purpose, name, key)
	if err != nil {
		return result, err
	}
	temporary, err := os.MkdirTemp(Root(state), ".csr-*")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(temporary)
	if err = writeValue(filepath.Join(temporary, "request.json"), result, true); err != nil {
		return result, err
	}
	if purpose != "member" {
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return result, err
		}
		defer clear(private)
		encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
		defer clear(encoded)
		if err = writePrivate(filepath.Join(temporary, "key.pem"), encoded, true); err != nil {
			return result, err
		}
	}
	if err = unix.Renameat2(unix.AT_FDCWD, temporary, unix.AT_FDCWD, directory, unix.RENAME_NOREPLACE); err != nil {
		return result, err
	}
	parent, err := os.Open(Root(state))
	if err != nil {
		return result, err
	}
	defer parent.Close()
	if err = parent.Sync(); err != nil {
		return result, err
	}
	return result, nil
}

func prepareControl(ctx context.Context, state string, store *deviceclient.Store) (control.NodeConfig, error) {
	root := ControlRoot(state)
	view := store.LKG()
	current, err := control.VerifyControlProof(view.ControlProof, view.NetworkID, view.GenesisDigest)
	if err != nil {
		return control.NodeConfig{}, err
	}
	qualified := false
	for _, member := range current.Members {
		qualified = qualified || member.NodeID == view.View.DeviceID && member.ControlID == view.View.DeviceID && member.PublicKey == store.PublicKey()
	}
	if !qualified {
		return control.NodeConfig{}, errors.New("node is no longer a qualified control member")
	}
	if _, err := os.Lstat(filepath.Join(root, "node.json")); err == nil {
		config, err := control.LoadNodeConfig(root)
		if err != nil {
			return config, err
		}
		member, err := config.Member()
		if err != nil || member.PublicKey != store.PublicKey() || config.NodeID != store.LKG().View.DeviceID {
			return config, errors.New("existing control authority differs from the joined identity")
		}
		_, err = control.PrepareEnrollmentSSHKey(root)
		return config, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return control.NodeConfig{}, err
	}
	config := control.NodeConfig{Schema: 3, NetworkID: view.NetworkID, GenesisID: view.GenesisDigest, ControlID: view.View.DeviceID, NodeID: view.View.DeviceID, SigningKeyFile: filepath.Join(Root(state), "member.key")}
	if err := protectedDirectory(Root(state)); err != nil {
		return config, err
	}
	if err := control.InstallMemberSigningKey(config, store.PrivateKey()); err != nil {
		return config, err
	}
	originals, err := deviceclient.FetchMemberAuthority(ctx, store)
	if err != nil {
		return config, err
	}
	_, err = control.InitializeMemberAuthority(root, config, originals.Proof, originals.Materials, originals.Ranges...)
	if err == nil {
		_, err = control.PrepareEnrollmentSSHKey(root)
	}
	return config, err
}

func prepareRequest(ctx context.Context, state string, store *deviceclient.Store, setup control.NodeSetup) (*control.NodeCertificateRequest, error) {
	view := store.LKG()
	request := control.NodeCertificateRequest{Schema: 3, NetworkID: view.NetworkID, GenesisDigest: view.GenesisDigest, NodeID: view.View.DeviceID, Requests: []control.NodeCertificateCSR{}}
	if len(setup.Mappings("hysteria2")) != 0 {
		csr, err := prepareCSR(state, request.NodeID, "hysteria2", setup.Hysteria2ServerName, nil)
		if err != nil {
			return nil, err
		}
		request.Requests = append(request.Requests, csr)
	}
	if len(setup.Mappings("control")) != 0 {
		if _, err := prepareControl(ctx, state, store); err != nil {
			return nil, err
		}
		csr, err := prepareCSR(state, request.NodeID, "member", setup.ControlServerName, store.PrivateKey())
		if err != nil {
			return nil, err
		}
		request.Requests = append(request.Requests, csr)
		if setup.Website {
			var csr control.NodeCertificateCSR
			path := filepath.Join(certificateDirectory(state, "website"), "request.json")
			if err = readValue(path, &csr); errors.Is(err, os.ErrNotExist) {
				original, e := control.PrepareWebsiteRequest(ControlRoot(state), control.SetupObjectID(request.NodeID, "website"), 1)
				if e != nil {
					return nil, e
				}
				csr = control.NodeCertificateCSR{Purpose: "website", ObjectID: original.EndpointID, Generation: original.Generation, ServerName: "control.loom", CSRDER: original.CSRDER}
				if err = writeValue(path, csr, true); err != nil {
					return nil, err
				}
			} else if err != nil {
				return nil, err
			}
			if _, err = control.WebsiteKeyReference(ControlRoot(state), csr.ObjectID, csr.Generation); err != nil {
				return nil, err
			}
			request.Requests = append(request.Requests, csr)
		}
	}
	if len(request.Requests) == 0 {
		return nil, nil
	}
	signed, err := control.SignNodeCertificateRequest(request, store.PrivateKey())
	if err == nil {
		body, e := control.CanonicalEncode(signed)
		if e != nil {
			return nil, e
		}
		err = writePrivate(filepath.Join(Root(state), "certificate-requests", control.ReleaseDigest(body)[7:]+".json"), body, true)
	}
	return &signed, err
}

func createCSR(node, purpose, name string, key crypto.Signer) (control.NodeCertificateCSR, error) {
	var result control.NodeCertificateCSR
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return result, err
	}
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: node, SerialNumber: hex.EncodeToString(nonce)}}
	if ip, err := netip.ParseAddr(name); err == nil {
		template.IPAddresses = []net.IP{net.IP(ip.AsSlice())}
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return result, err
	}
	result = control.NodeCertificateCSR{Purpose: purpose, ObjectID: control.SetupObjectID(node, purpose), ServerName: name, CSRDER: base64.RawURLEncoding.EncodeToString(der)}
	return result, result.Validate()
}

func udpOccupancy() ([]int, error) {
	seen := map[int]bool{}
	for _, name := range []string{"udp", "udp6"} {
		body, err := os.ReadFile("/proc/net/" + name)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(body), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) < 2 {
				return nil, errors.New("invalid kernel UDP readback")
			}
			var port int
			if _, err := fmt.Sscanf(strings.Split(fields[1], ":")[1], "%x", &port); err != nil {
				return nil, err
			}
			if port > 0 {
				seen[port] = true
			}
		}
	}
	result := []int{}
	for port := range seen {
		result = append(result, port)
	}
	sort.Ints(result)
	return result, nil
}

// Empty ingress has one canonical local encoding: the optional field is absent.
// The caller retains its explicit empty domain value for initial setup/retries.
func writeResourceInputs(path string, inputs linuxclient.ResourceInputs) error {
	if len(inputs.Ingress) == 0 {
		inputs.Ingress = nil
	}
	return writeValue(path, inputs, false)
}

func prepareInputs(state, path string, setup control.NodeSetup) (linuxclient.ResourceInputs, int, error) {
	inputs := linuxclient.ResourceInputs{Schema: 3, Listeners: []linuxclient.ResourceListenerInput{}, Ingress: setup.Ingress}
	if err := readValue(path, &inputs); err == nil {
		if inputs.Ingress == nil {
			// An omitted optional ingress is the canonical empty local mapping.
			// Never restore the original invitation over current protected input.
			inputs.Ingress = []localconfig.IngressMapping{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return inputs, 0, err
	}
	// The signed invitation supplies initial values only. A later protected
	// mapping is the execution input for both installation retries and recovery.
	setup.Ingress = inputs.Ingress
	if err := setup.Validate(); err != nil {
		return inputs, 0, err
	}
	store, err := deviceclient.Load(state)
	if err != nil {
		return inputs, 0, err
	}
	view := store.LKG().View
	node := view.DeviceID
	id := control.SetupObjectID(node, "wireguard")
	mappings := setup.Mappings("wireguard")
	publicPort, listenPort, listenerIndex := 0, 0, -1
	for i, input := range inputs.Listeners {
		if input.ResourceID == id {
			listenerIndex = i
			listenPort = input.ListenPort
			break
		}
	}
	for _, resource := range view.Resources {
		if resource.ID != id || resource.OwnerNodeID != node || resource.Kind != "wireguard" {
			continue
		}
		mapped, err := localconfig.ResolveIngress(mappings, "udp", resource.DialHost, resource.DialPort)
		if err != nil {
			return inputs, 0, err
		}
		publicPort, listenPort = resource.DialPort, int(mapped.Port())
		break
	}
	if publicPort == 0 && listenerIndex >= 0 {
		// The first installation can stop between persisting the chosen listener
		// and registering the resource. Resume its first matching public port.
		for _, mapping := range mappings {
			for port := mapping.PublicPorts.First; port <= mapping.PublicPorts.Last; port++ {
				if local, _ := mapping.LocalPort(port); local == listenPort && publicPort == 0 {
					publicPort = port
					break
				}
			}
		}
		if publicPort == 0 {
			return inputs, 0, errors.New("prepared WG listener has no supplied mapping")
		}
	}
	if len(mappings) != 0 && publicPort == 0 {
		occupied, err := udpOccupancy()
		if err != nil {
			return inputs, 0, err
		}
		mapping, selected, err := control.SelectSetupWireGuardPort(setup, occupied)
		if err != nil {
			return inputs, 0, err
		}
		publicPort = selected
		listenPort, _ = mapping.LocalPort(selected)
	}
	if publicPort != 0 {
		if listenerIndex < 0 {
			inputs.Listeners = append(inputs.Listeners, linuxclient.ResourceListenerInput{ResourceID: id, ListenPort: listenPort})
		} else {
			inputs.Listeners[listenerIndex].ListenPort = listenPort
		}
	}
	sort.Slice(inputs.Listeners, func(i, j int) bool { return inputs.Listeners[i].ResourceID < inputs.Listeners[j].ResourceID })
	return inputs, publicPort, writeResourceInputs(path, inputs)
}

func certificateDirectory(state, purpose string) string { return filepath.Join(Root(state), purpose) }
func certificateMaterialDirectory(state string, value control.NodeCertificate) string {
	return filepath.Join(certificateDirectory(state, value.Purpose), "certificates", value.RequestDigest[7:])
}
func ownedCertificateAt(state, purpose, path string) (control.NodeCertificate, error) {
	var value control.NodeCertificate
	if filepath.Base(path) != "certificate.pem" {
		return value, errors.New("TLS input is not owned by node setup")
	}
	if err := readValue(filepath.Join(filepath.Dir(path), "result.json"), &value); err != nil {
		return value, err
	}
	if value.Purpose != purpose || certificateMaterialDirectory(state, value) != filepath.Dir(path) {
		return value, errors.New("TLS input belongs to another CSR")
	}
	der, _ := base64.RawURLEncoding.DecodeString(value.CertificateDER)
	body, err := readPrivate(path)
	if err != nil || !bytes.Equal(body, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		return value, errors.New("owned certificate file differs from its original result")
	}
	return value, nil
}
func installedCertificates(state string, request *control.NodeCertificateRequest) ([]control.NodeCertificate, error) {
	result := []control.NodeCertificate{}
	if request == nil {
		return result, nil
	}
	for _, csr := range request.Requests {
		var value control.NodeCertificate
		path := filepath.Join(certificateDirectory(state, csr.Purpose), "certificates", control.NodeCSRHash(csr)[7:], "result.json")
		if err := readValue(path, &value); err == nil {
			if err = control.VerifyNodeCertificate(value, *request, csr, time.Now()); err != nil {
				return nil, err
			}
			result = append(result, value)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return result, nil
}

func installCertificates(state string, request *control.NodeCertificateRequest, values []control.NodeCertificate) error {
	if request == nil && len(values) != 0 {
		return errors.New("no original CSR for returned TLS material")
	}
	for _, value := range values {
		found := false
		for _, csr := range request.Requests {
			if csr.Purpose == value.Purpose {
				found = true
				if err := control.VerifyNodeCertificate(value, *request, csr, time.Now()); err != nil {
					return err
				}
			}
		}
		if !found {
			return errors.New("unexpected certificate purpose")
		}
		directory := certificateMaterialDirectory(state, value)
		if err := writeValue(filepath.Join(directory, "result.json"), value, true); err != nil {
			return err
		}
		for _, part := range []struct{ name, value string }{{"certificate.pem", value.CertificateDER}, {"issuer.pem", value.IssuerDER}} {
			der, _ := base64.RawURLEncoding.DecodeString(part.value)
			if err := writePrivate(filepath.Join(directory, part.name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), true); err != nil {
				return err
			}
		}
		if err := writeValue(filepath.Join(certificateDirectory(state, value.Purpose), "certificate.json"), value, false); err != nil {
			return err
		}
	}
	return nil
}

// Reconcile is repeatable from original identity, CSR/key files and current
// signed facts. Waiting for an offline signature is a successful partial input
// preparation, not a completed installation or an enduring worker.
func Reconcile(ctx context.Context, state, resourcePath, binary string) (changed bool, resultErr error) {
	store, err := deviceclient.Load(state)
	if err != nil {
		return false, err
	}
	if store.LKG() == nil {
		return false, nil
	}
	invite := store.Invite().Material.Payload.(control.Invite)
	if invite.NodeSetup == nil {
		return false, nil
	}
	if err = protectedDirectory(Root(state)); err != nil {
		return false, err
	}
	lock, err := os.OpenFile(filepath.Join(Root(state), ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return false, err
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	setup := *invite.NodeSetup
	if err = setup.ValidateRoles(store.LKG().View.Responsibilities); err != nil {
		return false, err
	}
	path := InputPath(state, resourcePath)
	previousInput, _ := readPrivate(path)
	previousView := store.LKG().ViewDigest
	defer func() {
		currentInput, err := readPrivate(path)
		changed = changed || err == nil && !bytes.Equal(previousInput, currentInput) || previousView != store.LKG().ViewDigest
	}()
	inputs, port, err := prepareInputs(state, path, setup)
	if err != nil {
		return false, err
	}
	setup.Ingress = inputs.Ingress
	request, err := prepareRequest(ctx, state, store, setup)
	if err != nil {
		return false, err
	}
	installed, err := installedCertificates(state, request)
	if err != nil {
		return false, err
	}
	var known []string
	var publicReleases control.PublicReleaseMaterials
	if readValue(filepath.Join(Root(state), "public-releases.json"), &publicReleases) == nil {
		for _, catalog := range publicReleases.Catalogs {
			known = append(known, control.ReleaseDigest([]byte(catalog.CatalogBody)))
		}
		sort.Strings(known)
	}
	response, err := deviceclient.ExchangeNodeSetup(ctx, store, control.NodeSetupExchange{Schema: 3, WireGuardPort: port, Request: request, Installed: installed, ReleaseCatalogs: known})
	if err != nil {
		return false, fmt.Errorf("node certificate exchange: %w", err)
	}
	if response.ReleaseMaterials != nil {
		if err = writeValue(filepath.Join(Root(state), "public-releases.json"), response.ReleaseMaterials, false); err != nil {
			return false, err
		}
		known = nil
		for _, catalog := range response.ReleaseMaterials.Catalogs {
			known = append(known, control.ReleaseDigest([]byte(catalog.CatalogBody)))
		}
		sort.Strings(known)
	}
	if _, err = deviceclient.Sync(ctx, store); err != nil {
		return false, fmt.Errorf("node configuration synchronization: %w", err)
	}
	if err = installCertificates(state, request, response.Certificates); err != nil {
		return false, err
	}
	installed, err = installedCertificates(state, request)
	if err != nil {
		return false, err
	}
	for _, value := range installed {
		if value.Purpose == "hysteria2" {
			mapping := setup.Mappings("hysteria2")[0]
			id := control.SetupObjectID(invite.DeviceID, "hysteria2")
			present := false
			for i, input := range inputs.Listeners {
				if input.ResourceID != id {
					continue
				}
				present = true
				if _, e := ownedCertificateAt(state, "hysteria2", input.CertificateFile); e == nil && input.KeyFile == filepath.Join(certificateDirectory(state, "hysteria2"), "key.pem") {
					inputs.Listeners[i].CertificateFile = filepath.Join(certificateMaterialDirectory(state, value), "certificate.pem")
				}
			}
			if !present {
				inputs.Listeners = append(inputs.Listeners, linuxclient.ResourceListenerInput{ResourceID: id, Listen: net.JoinHostPort(mapping.HostAddress, fmt.Sprint(mapping.HostPorts.First)), CertificateFile: filepath.Join(certificateMaterialDirectory(state, value), "certificate.pem"), KeyFile: filepath.Join(certificateDirectory(state, "hysteria2"), "key.pem")})
			}
		}
	}
	if response.WireGuardPort != 0 {
		for i, input := range inputs.Listeners {
			if input.ResourceID == control.SetupObjectID(invite.DeviceID, "wireguard") {
				mappings := setup.Mappings("wireguard")
				if len(mappings) == 0 {
					return false, errors.New("registered WG port has no local ingress mapping")
				}
				mapped, err := localconfig.ResolveIngress(mappings, "udp", mappings[0].PublicHost, response.WireGuardPort)
				if err != nil {
					return false, err
				}
				inputs.Listeners[i].ListenPort = int(mapped.Port())
			}
		}
	}
	sort.Slice(inputs.Listeners, func(i, j int) bool { return inputs.Listeners[i].ResourceID < inputs.Listeners[j].ResourceID })
	if err = writeResourceInputs(path, inputs); err != nil {
		return false, err
	}
	if len(installed) != 0 {
		if _, err = deviceclient.ExchangeNodeSetup(ctx, store, control.NodeSetupExchange{Schema: 3, WireGuardPort: response.WireGuardPort, Request: request, Installed: installed, ReleaseCatalogs: known}); err != nil {
			return false, err
		}
		if _, err = deviceclient.Sync(ctx, store); err != nil {
			return false, err
		}
	}
	if binary != "" && len(setup.Mappings("control")) != 0 {
		if err = activateControl(ctx, state, store, setup, installed, response.AdminTrust, binary); err != nil {
			return false, err
		}
	}
	currentInput, err := readPrivate(path)
	if err != nil {
		return false, err
	}
	return !bytes.Equal(previousInput, currentInput) || previousView != store.LKG().ViewDigest, nil
}
