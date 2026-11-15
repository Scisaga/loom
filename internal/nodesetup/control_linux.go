package nodesetup

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

func localControl(ctx context.Context, root, path string, value any, out any) error {
	method := http.MethodGet
	var body []byte
	var err error
	if value != nil {
		method = http.MethodPost
		body, err = control.CanonicalEncode(value)
		if err != nil {
			return err
		}
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(root, "admin.sock"))
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: transport, Timeout: 20 * time.Second}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return fmt.Errorf("local control operation returned %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(out)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 8<<20))
	return err
}

func freshLoopbackPort(exclude string) (string, error) {
	for i := 0; i < 4; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		address := listener.Addr().String()
		err = listener.Close()
		if err != nil {
			return "", err
		}
		if address != exclude {
			return address, nil
		}
	}
	return "", errors.New("could not allocate distinct local control sockets")
}

func privateInputs(state string, store *deviceclient.Store) (control.PrivateChannelConfig, string, error) {
	path := filepath.Join(Root(state), "private-inputs.json")
	var config control.PrivateChannelConfig
	if err := readValue(path, &config); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return config, "", err
		}
		listen, err := freshLoopbackPort("")
		if err != nil {
			return config, "", err
		}
		config = control.PrivateChannelConfig{Schema: 3, Node: store.LKG().View.DeviceID, Listen: []string{listen}, Peers: []control.PrivatePeer{}}
		proof, err := control.VerifyControlProof(store.LKG().ControlProof, store.LKG().NetworkID, store.LKG().GenesisDigest)
		if err != nil {
			return config, "", err
		}
		for _, member := range proof.Members {
			if member.NodeID == config.Node {
				continue
			}
			addresses := []string{}
			for _, endpoint := range store.LKG().View.Endpoints {
				if endpoint.OwnerControlID == member.ControlID && endpoint.State == "serving" {
					addresses = append(addresses, net.JoinHostPort(endpoint.Host, fmt.Sprint(endpoint.Port)))
				}
			}
			sort.Strings(addresses)
			unique := addresses[:0]
			for _, value := range addresses {
				if len(unique) == 0 || unique[len(unique)-1] != value {
					unique = append(unique, value)
				}
			}
			if len(unique) != 0 {
				config.Peers = append(config.Peers, control.PrivatePeer{Node: member.NodeID, Addresses: unique})
			}
		}
		sort.Slice(config.Peers, func(i, j int) bool { return config.Peers[i].Node < config.Peers[j].Node })
		if len(config.Peers) == 0 {
			return config, "", errors.New("new control has no authenticated member dialing coordinates")
		}
		if err = writeValue(path, config, true); err != nil {
			return config, "", err
		}
	}
	return config, path, nil
}

func verifyUnit(ctx context.Context, name, body string) error {
	path := filepath.Join("/etc/systemd/system", name)
	if info, err := os.Lstat(path); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Size() > 16<<10 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
			return errors.New("node service is not an owned regular unit")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	old, err := os.ReadFile(path)
	if err == nil && !bytes.Equal(old, []byte(body)) {
		return errors.New("existing service differs from this node installation")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fragment, e := exec.CommandContext(ctx, "systemctl", "show", name, "--property=FragmentPath", "--value").Output()
	if e != nil || strings.TrimSpace(string(fragment)) != "" && strings.TrimSpace(string(fragment)) != path {
		return errors.New("node service has another loaded owner")
	}
	dropins, e := exec.CommandContext(ctx, "systemctl", "show", name, "--property=DropInPaths", "--value").Output()
	if e != nil || strings.TrimSpace(string(dropins)) != "" {
		return errors.New("node service has independent overrides")
	}
	return nil
}

func ensureUnit(ctx context.Context, name, body string) error {
	if err := verifyUnit(ctx, name, body); err != nil {
		return err
	}
	path := filepath.Join("/etc/systemd/system", name)
	if _, err := os.Lstat(path); err != nil {
		return errors.New("node service must be prepared by the verified installer")
	}
	status, err := exec.CommandContext(ctx, "systemctl", "show", name, "--property=ActiveState", "--value").Output()
	if err != nil {
		return errors.New("node service status could not be read")
	}
	if strings.TrimSpace(string(status)) != "active" {
		if err = exec.CommandContext(ctx, "systemctl", "enable", "--now", name).Run(); err != nil {
			return errors.New("new node service did not start")
		}
	}
	return nil
}

func prepareUnit(ctx context.Context, name, body string) error {
	if err := verifyUnit(ctx, name, body); err != nil {
		return err
	}
	path := filepath.Join("/etc/systemd/system", name)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		if err = file.Chmod(0o644); err == nil {
			_, err = file.WriteString(body)
		}
		if err == nil {
			err = file.Sync()
		}
		if e := file.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		if err = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run(); err != nil {
			return errors.New("new node service could not be loaded")
		}
	} else if err != nil {
		return err
	}
	return nil
}
func unitArgument(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(value) + `"`
}

const installedProgram = "/usr/local/lib/loom-client/current/loom"

func controlUnit(state, root, privatePath string) string {
	return "[Unit]\nDescription=Loom private control\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=" + unitArgument(installedProgram) + " control serve -state-dir " + unitArgument(root) + " -private-inputs " + unitArgument(privatePath) + " -device-state " + unitArgument(state) + " -release-pubkey /etc/loom/trust/platform.pub\nRestart=no\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n"
}

func controlSockets(state string, store *deviceclient.Store) (control.PrivateChannelConfig, string, string, error) {
	private, privatePath, err := privateInputs(state, store)
	if err != nil {
		return private, "", "", err
	}
	listenFile := filepath.Join(Root(state), "endpoint-listen.json")
	var endpoint struct {
		Listen string `json:"listen"`
	}
	if err = readValue(listenFile, &endpoint); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return private, "", "", err
		}
		endpoint.Listen, err = freshLoopbackPort(private.Listen[0])
		if err != nil {
			return private, "", "", err
		}
		if err = writeValue(listenFile, endpoint, true); err != nil {
			return private, "", "", err
		}
	}
	return private, privatePath, endpoint.Listen, nil
}

func entryUnit(setup control.NodeSetup, endpoint, member string) string {
	mapping := setup.Mappings("control")[0]
	return "[Unit]\nDescription=Loom private control TCP entry\nAfter=loom-control.service\nRequires=loom-control.service\n\n[Service]\nType=simple\nExecStart=" + unitArgument(installedProgram) + " control edge -listen " + unitArgument(net.JoinHostPort(mapping.HostAddress, fmt.Sprint(mapping.HostPorts.First))) + " -target " + unitArgument(endpoint) + " -website-target " + unitArgument(endpoint) + " -member-target " + unitArgument(member) + "\nRestart=no\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n"
}

// PrepareServiceUnits creates only deterministic local execution projections.
// It neither starts a TLS service nor advertises an endpoint before signing.
// Runtime reconciliation stays inside the existing read-only system sandbox.
func PrepareServiceUnits(ctx context.Context, state, resourcePath string) error {
	store, err := deviceclient.Load(state)
	if err != nil {
		return err
	}
	invite := store.Invite().Material.Payload.(control.Invite)
	if invite.NodeSetup == nil || len(invite.NodeSetup.Mappings("control")) == 0 {
		return nil
	}
	if err = invite.NodeSetup.ValidateRoles(store.LKG().View.Responsibilities); err != nil {
		return err
	}
	setup := *invite.NodeSetup
	// Inspect verifies the protected current mapping and original node identity.
	local, err := Inspect(state, resourcePath)
	if err != nil {
		return err
	}
	setup.Ingress = local.Ingress
	private, privatePath, endpoint, err := controlSockets(state, store)
	if err != nil {
		return err
	}
	if err = prepareUnit(ctx, "loom-control.service", controlUnit(state, ControlRoot(state), privatePath)); err != nil {
		return err
	}
	return prepareUnit(ctx, "loom-control-entry.service", entryUnit(setup, endpoint, private.Listen[0]))
}

// ApplyServiceProgram follows a successfully advanced Linux package. Only the
// exact units prepared for this joined node may be restarted; pending inactive
// services still wait for their original certificate return.
func ApplyServiceProgram(ctx context.Context, state, resourcePath string) error {
	store, err := deviceclient.Load(state)
	if err != nil {
		return err
	}
	invite := store.Invite().Material.Payload.(control.Invite)
	if invite.NodeSetup == nil || len(invite.NodeSetup.Mappings("control")) == 0 {
		return nil
	}
	local, err := Inspect(state, resourcePath)
	if err != nil {
		return err
	}
	setup := *invite.NodeSetup
	setup.Ingress = local.Ingress
	private, privatePath, endpoint, err := controlSockets(state, store)
	if err != nil {
		return err
	}
	bodies := []struct{ name, body string }{{"loom-control.service", controlUnit(state, ControlRoot(state), privatePath)}, {"loom-control-entry.service", entryUnit(setup, endpoint, private.Listen[0])}}
	active := map[string]bool{}
	for _, unit := range bodies {
		if err = verifyUnit(ctx, unit.name, unit.body); err != nil {
			return err
		}
		status, e := exec.CommandContext(ctx, "systemctl", "show", unit.name, "--property=ActiveState", "--value").Output()
		if e != nil {
			return e
		}
		active[unit.name] = strings.TrimSpace(string(status)) == "active"
	}
	expected, err := filepath.EvalSymlinks(installedProgram)
	if err != nil {
		return err
	}
	for _, unit := range bodies {
		if !active[unit.name] {
			continue
		}
		pid, e := exec.CommandContext(ctx, "systemctl", "show", unit.name, "--property=MainPID", "--value").Output()
		if e != nil {
			return e
		}
		actual, e := os.Readlink("/proc/" + strings.TrimSpace(string(pid)) + "/exe")
		if e != nil { // A dependency restart may have stopped the entry.
			if unit.name == "loom-control-entry.service" {
				return ensureUnit(ctx, unit.name, unit.body)
			}
			return e
		}
		if actual == expected {
			continue
		}
		if filepath.Base(actual) != "loom" || filepath.Dir(filepath.Dir(actual)) != "/usr/local/lib/loom-client/releases" || control.ValidateDigest("sha256:"+filepath.Base(filepath.Dir(actual))) != nil {
			return errors.New("control service program has another owner")
		}
		if e = exec.CommandContext(ctx, "systemctl", "restart", unit.name).Run(); e != nil {
			return errors.New("node service package was not applied")
		}
	}
	return nil
}

func activateControl(ctx context.Context, state string, store *deviceclient.Store, setup control.NodeSetup, installed []control.NodeCertificate, adminTrust []string, binary string) error {
	var member, website *control.NodeCertificate
	for i := range installed {
		if installed[i].Purpose == "member" {
			member = &installed[i]
		}
		if installed[i].Purpose == "website" {
			website = &installed[i]
		}
	}
	if member == nil {
		return nil
	}
	root := ControlRoot(state)
	// The installer invokes preparation without activation. The service itself
	// may activate server units only through its verified installed current link,
	// so future package updates do not strand units on a retired content path.
	actualBinary, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	current := installedProgram
	activeBinary, err := filepath.EvalSymlinks(current)
	if err != nil || activeBinary != actualBinary {
		return errors.New("node services require the active installed Linux program")
	}
	// Once an endpoint has been activated, its current signed generation and
	// protected TLS inputs own its lifecycle. An installation retry must not
	// reinstall the initial certificate or rewrite a legal successor.
	authority, err := control.OpenAuthority(root)
	if err != nil {
		return err
	}
	projection := authority.Snapshot()
	pending := map[string]bool{}
	generations := map[string]control.U64{}
	for _, value := range installed {
		purpose := "control"
		if value.Purpose == "website" {
			purpose = "website"
		} else if value.Purpose != "member" {
			continue
		}
		id := control.SetupObjectID(store.LKG().View.DeviceID, purpose)
		if target, ok := projection.CurrentTarget("endpoint", id); ok && (target.Deleted || target.Conflicted) {
			return errors.New("installation cannot revive a removed or conflicted control entry")
		}
		pending[purpose] = true
		generations[purpose] = 1
		der, _ := base64.RawURLEncoding.DecodeString(value.CertificateDER)
		for _, endpoint := range projection.EndpointGenerations {
			if endpoint.ID != id {
				continue
			}
			generations[purpose] = endpoint.Generation
			if endpoint.CertificateDigest == control.ReleaseDigest(der) {
				pending[purpose] = endpoint.State == "prepared"
				continue
			}
			inputs, e := control.ReadEndpointInputs(root, endpoint)
			if e != nil {
				return e
			}
			old, e := ownedCertificateAt(state, value.Purpose, inputs.CertificateFile)
			oldDER, _ := base64.RawURLEncoding.DecodeString(old.CertificateDER)
			if e != nil || old.NodeID != value.NodeID || control.ReleaseDigest(oldDER) != endpoint.CertificateDigest {
				pending[purpose] = false // A legal operator-owned successor stays intact.
				continue
			}
			if endpoint.State != "serving" || endpoint.Generation == control.U64(^uint64(0)) {
				return errors.New("current control entry cannot prepare another certificate generation")
			}
			generations[purpose] = endpoint.Generation + 1
		}
	}
	if !pending["control"] && !pending["website"] {
		private, privatePath, endpoint, err := controlSockets(state, store)
		if err != nil {
			return err
		}
		if err = ensureUnit(ctx, "loom-control.service", controlUnit(state, root, privatePath)); err != nil {
			return err
		}
		return ensureUnit(ctx, "loom-control-entry.service", entryUnit(setup, endpoint, private.Listen[0]))
	}
	config, err := control.LoadNodeConfig(root)
	if err != nil {
		return err
	}
	if pending["control"] {
		peer := control.TLSFiles{CertificateFile: filepath.Join(certificateMaterialDirectory(state, *member), "certificate.pem"), KeyFile: config.SigningKeyFile, TrustFile: filepath.Join(certificateMaterialDirectory(state, *member), "issuer.pem")}
		if config.PeerTLS != nil && *config.PeerTLS != peer {
			old, e := ownedCertificateAt(state, "member", config.PeerTLS.CertificateFile)
			if e != nil || old.NodeID != config.NodeID || config.PeerTLS.KeyFile != config.SigningKeyFile || config.PeerTLS.TrustFile != filepath.Join(certificateMaterialDirectory(state, old), "issuer.pem") {
				return errors.New("control TLS inputs were changed after installation")
			}
		}
		config.PeerTLS = &peer
	}
	if website != nil && pending["website"] {
		if len(adminTrust) == 0 {
			return errors.New("control website needs its existing authorized admin trust inputs")
		}
		body := []byte{}
		for _, value := range adminTrust {
			der, err := base64.RawURLEncoding.DecodeString(value)
			if err != nil {
				return err
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil || !certificate.IsCA {
				return errors.New("invalid public admin trust")
			}
			body = append(body, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		adminPath := filepath.Join(Root(state), "admin-trust.pem")
		if err = writePrivate(adminPath, body, false); err != nil {
			return err
		}
		key, err := control.WebsiteKeyReference(root, control.SetupObjectID(config.NodeID, "website"), generations["website"])
		if err != nil {
			return err
		}
		browser := control.TLSFiles{CertificateFile: filepath.Join(certificateMaterialDirectory(state, *website), "certificate.pem"), KeyFile: key, TrustFile: adminPath}
		if config.BrowserTLS != nil && *config.BrowserTLS != browser {
			old, e := ownedCertificateAt(state, "website", config.BrowserTLS.CertificateFile)
			if e != nil || old.NodeID != config.NodeID || config.BrowserTLS.TrustFile != adminPath {
				return errors.New("website TLS inputs were changed after installation")
			}
		}
		config.BrowserTLS = &browser
	}
	private, privatePath, endpointAddress, err := controlSockets(state, store)
	if err != nil {
		return err
	}
	unit := controlUnit(state, root, privatePath)
	if err = verifyUnit(ctx, "loom-control.service", unit); err != nil {
		return err
	}
	previous, err := readPrivate(filepath.Join(root, "node.json"))
	if err != nil {
		return err
	}
	body, err := control.CanonicalEncode(config)
	if err != nil {
		return err
	}
	changed := !bytes.Equal(previous, body)
	if err = writePrivate(filepath.Join(root, "node.json"), body, false); err != nil {
		return err
	}
	if changed {
		status, _ := exec.CommandContext(ctx, "systemctl", "show", "loom-control.service", "--property=ActiveState", "--value").Output()
		if strings.TrimSpace(string(status)) == "active" {
			if err = exec.CommandContext(ctx, "systemctl", "stop", "loom-control.service").Run(); err != nil {
				return errors.New("control TLS application could not stop its prior process")
			}
		}
	}
	if err = ensureUnit(ctx, "loom-control.service", unit); err != nil {
		return err
	}
	var snapshot control.WebSnapshot
	if err = localControl(ctx, root, "/api/control/ui/snapshot", nil, &snapshot); err != nil {
		return err
	}
	// Material synchronization through the real member channel must precede
	// advertising a website. The device's newer View is not copied into authority.
	if website != nil {
		found := false
		for _, trust := range snapshot.PublicTrust {
			found = found || trust.CertificateDER == website.IssuerDER
		}
		if !found {
			return errors.New("website root awaits authenticated member synchronization")
		}
	}
	mapping := setup.Mappings("control")[0]
	edgeUnit := entryUnit(setup, endpointAddress, private.Listen[0])
	if err = ensureUnit(ctx, "loom-control-entry.service", edgeUnit); err != nil {
		return err
	}
	for _, value := range installed {
		if value.Purpose != "member" && value.Purpose != "website" {
			continue
		}
		name := setup.ControlServerName
		purpose := "control"
		modes := []string{"bootstrap", "device"}
		key := config.SigningKeyFile
		trustID := ""
		if value.Purpose == "website" {
			purpose = "website"
			name = "control.loom"
			modes = []string{"web"}
			key = config.BrowserTLS.KeyFile
			der, _ := base64.RawURLEncoding.DecodeString(value.IssuerDER)
			trustID = control.WebsiteTrustID(der)
		}
		if !pending[purpose] {
			continue
		}
		der, _ := base64.RawURLEncoding.DecodeString(value.CertificateDER)
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		endpoint := control.EndpointGeneration{ID: control.SetupObjectID(config.NodeID, purpose), Generation: generations[purpose], OwnerControlID: config.ControlID, Host: mapping.PublicHost, Port: mapping.PublicPorts.First, ServerName: name, SPKISHA256: control.ReleaseDigest(leaf.RawSubjectPublicKeyInfo), CertificateDigest: control.ReleaseDigest(der), WebsiteTrustID: trustID, Modes: modes, State: "prepared"}
		if err = control.InstallEndpointInputs(root, endpoint, control.EndpointLocalInputs{Listen: endpointAddress, CertificateFile: filepath.Join(certificateMaterialDirectory(state, value), "certificate.pem"), KeyFile: key}); err != nil {
			return err
		}
		if err = advanceEndpoint(ctx, root, endpoint); err != nil {
			return err
		}
	}
	return nil
}

func advanceEndpoint(ctx context.Context, root string, endpoint control.EndpointGeneration) error {
	var snapshot control.WebSnapshot
	if err := localControl(ctx, root, "/api/control/ui/snapshot", nil, &snapshot); err != nil {
		return err
	}
	for _, target := range snapshot.Targets {
		if target.TargetKind == "endpoint" && target.TargetID == endpoint.ID && (target.Deleted || target.Conflicted) {
			return errors.New("installation cannot revive a removed or conflicted control entry")
		}
	}
	authority, err := control.OpenAuthority(root)
	if err != nil {
		return err
	}
	p := authority.Snapshot()
	for _, current := range p.EndpointGenerations {
		if current.ID == endpoint.ID {
			if current.State == "serving" && current.Generation == endpoint.Generation && current.CertificateDigest == endpoint.CertificateDigest {
				return nil
			}
			if current.State == "serving" && current.Generation+1 == endpoint.Generation {
				continue
			}
			if current.Generation != endpoint.Generation || current.CertificateDigest != endpoint.CertificateDigest || current.State != "prepared" {
				return errors.New("existing control entry differs from initial setup")
			}
			endpoint.State = "serving"
		}
	}
	dependencies := []string{}
	if target, ok := p.CurrentTarget("endpoint", endpoint.ID); ok {
		dependencies = target.MaterialIDs
	}
	if endpoint.WebsiteTrustID != "" {
		trust, ok := p.CurrentTarget("public_trust", endpoint.WebsiteTrustID)
		if !ok || trust.Deleted || trust.Conflicted {
			return errors.New("website trust is not current")
		}
		dependencies = append(dependencies, trust.MaterialIDs...)
		sort.Strings(dependencies)
	}
	op := control.Operation{Schema: 3, RequestID: control.SetupObjectID(endpoint.ID, fmt.Sprintf("endpoint-%d-%s", endpoint.Generation, endpoint.State)), Operation: "endpoint.put", TargetKind: "endpoint", TargetID: endpoint.ID, Dependencies: dependencies, Payload: endpoint}
	if err = localControl(ctx, root, "/api/control/operations", op, nil); err != nil {
		return err
	}
	if endpoint.State == "prepared" {
		endpoint.State = "serving"
		return advanceEndpoint(ctx, root, endpoint)
	}
	return nil
}
