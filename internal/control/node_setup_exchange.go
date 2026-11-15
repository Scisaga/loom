package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
)

// NodeSetupExchange uses the existing authenticated device channel. It carries
// public installation inputs, never a command or a new permission grant.
type NodeSetupExchange struct {
	Schema          int                     `json:"schema"`
	WireGuardPort   int                     `json:"wireguard_port"`
	Request         *NodeCertificateRequest `json:"request,omitempty"`
	Installed       []NodeCertificate       `json:"installed"`
	ReleaseCatalogs []string                `json:"release_catalogs,omitempty"`
}

func (v NodeSetupExchange) Validate() error {
	for i, id := range v.ReleaseCatalogs {
		if ValidateDigest(id) != nil || i > 0 && v.ReleaseCatalogs[i-1] >= id {
			return errors.New("invalid public catalog inventory")
		}
	}
	if len(v.ReleaseCatalogs) > 256 {
		return errors.New("public catalog inventory exceeds boundary")
	}
	if v.Schema != 3 || v.WireGuardPort < 0 || v.WireGuardPort > 65535 || v.Installed == nil || len(v.Installed) > 3 || v.Request != nil && v.Request.Validate() != nil {
		return errors.New("invalid node setup exchange")
	}
	for i, value := range v.Installed {
		if value.Validate() != nil || i > 0 && v.Installed[i-1].Purpose >= value.Purpose {
			return errors.New("installed certificate readback is ambiguous")
		}
	}
	return nil
}

type NodeSetupResponse struct {
	Schema           int                     `json:"schema"`
	WireGuardPort    int                     `json:"wireguard_port"`
	Certificates     []NodeCertificate       `json:"certificates"`
	AdminTrust       []string                `json:"admin_trust,omitempty"`
	ReleaseMaterials *PublicReleaseMaterials `json:"release_materials,omitempty"`
}

func (v NodeSetupResponse) Validate() error {
	if v.ReleaseMaterials != nil && v.ReleaseMaterials.Validate() != nil {
		return errors.New("invalid public release originals")
	}
	for i, value := range v.AdminTrust {
		der, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || base64.RawURLEncoding.EncodeToString(der) != value || i > 0 && v.AdminTrust[i-1] >= value {
			return errors.New("invalid admin trust delivery")
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil || !certificate.IsCA {
			return errors.New("admin trust delivery requires public CA certificates")
		}
	}
	if v.Schema != 3 || v.WireGuardPort < 0 || v.WireGuardPort > 65535 || v.Certificates == nil || len(v.Certificates) > 3 {
		return errors.New("invalid node setup response")
	}
	for i, value := range v.Certificates {
		if value.Validate() != nil || i > 0 && v.Certificates[i-1].Purpose >= value.Purpose {
			return errors.New("ambiguous returned node certificates")
		}
	}
	return nil
}

func nodeMaterialDirectory(root, node string) (string, error) {
	if ValidateID(node) != nil {
		return "", errors.New("invalid material owner")
	}
	directory := filepath.Join(root, "node-certificate-materials", ReleaseDigest([]byte(node))[7:])
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	if err := validateControlRoot(filepath.Dir(directory)); err != nil {
		return "", err
	}
	if err := validateControlRoot(directory); err != nil {
		return "", err
	}
	return directory, nil
}
func readNodeMaterial(root, node, name string, out any) error {
	if ValidateID(node) != nil || filepath.Base(name) != name {
		return errors.New("invalid public material coordinates")
	}
	path := filepath.Join(root, "node-certificate-materials", ReleaseDigest([]byte(node))[7:], name)
	body, err := readProtectedControlFile(path)
	if err != nil {
		return err
	}
	return DecodeCanonical(body, out, ContractDecodeLimits{MaxBytes: 512 << 10, MaxDepth: 64, MaxItems: 1 << 16})
}
func writeNodeMaterial(root, node, name string, value any, immutable bool) error {
	directory, err := nodeMaterialDirectory(root, node)
	if err != nil {
		return err
	}
	body, err := CanonicalEncode(value)
	if err != nil {
		return err
	}
	path := filepath.Join(directory, name)
	if previous, err := readProtectedControlFile(path); err == nil {
		if bytes.Equal(previous, body) {
			return nil
		}
		if immutable {
			return errors.New("different certificate material already exists for this exact CSR")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if immutable {
		return putControlBytes(path, body)
	}
	return atomicWrite(path, body)
}

func (server *Server) setupOwner(node string) (Invite, projectedDeviceIdentity, []string, error) {
	p := server.Runtime.Authority.Snapshot()
	identity, ok := identityFor(p, node)
	if !ok {
		return Invite{}, identity, nil, errors.New("device is no longer authorized")
	}
	bootstrap, err := server.bootstrapInvite(identity.TransactionID)
	if err != nil {
		return Invite{}, identity, nil, err
	}
	invite := bootstrap.Material.Payload.(Invite)
	if invite.NodeSetup == nil {
		return invite, identity, nil, errors.New("device has no signed node installation intent")
	}
	view, err := ProjectDeviceView(p, node, server.expectedReleaseSets(p)...)
	if err != nil {
		return invite, identity, nil, err
	}
	return invite, identity, view.Responsibilities, nil
}

func (server *Server) validateSetupRequest(node string, request NodeCertificateRequest) error {
	invite, identity, roles, err := server.setupOwner(node)
	if err != nil {
		return err
	}
	if request.Validate() != nil || request.NetworkID != server.Config.NetworkID || request.GenesisDigest != server.Config.GenesisID || request.NodeID != node || request.PublicKey != identity.DevicePublicKey {
		return errors.New("CSR handoff differs from the authenticated device identity")
	}
	for _, csr := range request.Requests {
		switch csr.Purpose {
		case "hysteria2":
			if len(invite.NodeSetup.Mappings("hysteria2")) == 0 || csr.ServerName != invite.NodeSetup.Hysteria2ServerName || !containsString(roles, "forward") && !containsString(roles, "internet_egress") {
				return errors.New("Hy2 CSR is outside current installation permission")
			}
		case "member", "website":
			current, ok := proofMember(server.Runtime.Authority.Snapshot().Config, node)
			if !ok || current.NodeID != node || current.PublicKey != identity.DevicePublicKey {
				return errors.New("control CSR owner is no longer a qualified member")
			}
			name := invite.NodeSetup.ControlServerName
			if csr.Purpose == "website" {
				name = "control.loom"
			}
			if !containsString(roles, "control") || csr.ServerName != name || len(invite.NodeSetup.Mappings("control")) == 0 || csr.Purpose == "website" && !invite.NodeSetup.Website {
				return errors.New("control CSR is outside current installation permission")
			}
		}
	}
	return nil
}

func (server *Server) nodeSetupExchange(w http.ResponseWriter, r *http.Request) {
	identity, ok := tunnelAuth(r)
	if !ok || identity.Mode != "device" {
		http.Error(w, "authenticated device required", http.StatusForbidden)
		return
	}
	var input NodeSetupExchange
	if !readDeviceJSON(w, r, &input) {
		return
	}
	result, err := server.exchangeNodeSetup(r.Context(), identity.DeviceID, input)
	if err != nil {
		log.Printf("node installation rejected for authenticated device %s: %v", identity.DeviceID, err)
		http.Error(w, "node setup could not be verified; original identity retained", http.StatusConflict)
		return
	}
	writeCanonical(w, http.StatusOK, result)
}

func (server *Server) exchangeNodeSetup(ctx context.Context, node string, input NodeSetupExchange) (NodeSetupResponse, error) {
	response := NodeSetupResponse{Schema: 3, Certificates: []NodeCertificate{}}
	if err := input.Validate(); err != nil {
		return response, err
	}
	invite, _, roles, err := server.setupOwner(node)
	if err != nil {
		return response, err
	}
	// Initial installation follows its one signed issuer. Ordinary subsequent
	// resource management remains available through every valid control.
	if invite.IssuerControlID != server.Config.ControlID {
		return response, errors.New("continue initial node installation on its issuing control")
	}
	if containsString(roles, "control") {
		response.ReleaseMaterials, err = server.setupReleaseMaterials(input.ReleaseCatalogs)
		if err != nil {
			return response, err
		}
	}
	if containsString(roles, "control") && server.Config.BrowserTLS != nil {
		body, e := readControlPublicFile(server.Config.BrowserTLS.TrustFile)
		if e != nil {
			return response, e
		}
		for len(bytes.TrimSpace(body)) != 0 {
			block, rest := pem.Decode(body)
			if block == nil || block.Type != "CERTIFICATE" {
				return response, errors.New("invalid existing admin trust")
			}
			response.AdminTrust = append(response.AdminTrust, base64.RawURLEncoding.EncodeToString(block.Bytes))
			body = rest
		}
		sort.Strings(response.AdminTrust)
	}
	if input.Request != nil {
		if err = server.validateSetupRequest(node, *input.Request); err != nil {
			return response, err
		}
		if err = writeNodeMaterial(server.Runtime.Authority.root, node, "request.json", *input.Request, false); err != nil {
			return response, err
		}
		for _, csr := range input.Request.Requests {
			var value NodeCertificate
			if e := readNodeMaterial(server.Runtime.Authority.root, node, NodeCSRHash(csr)[7:]+".json", &value); e == nil {
				if err = VerifyNodeCertificate(value, *input.Request, csr, server.now()); err != nil {
					return response, err
				}
				response.Certificates = append(response.Certificates, value)
			} else if !errors.Is(e, os.ErrNotExist) {
				return response, e
			}
		}
	}
	if input.WireGuardPort != 0 && len(invite.NodeSetup.Mappings("wireguard")) != 0 && (containsString(roles, "forward") || containsString(roles, "internet_egress")) {
		response.WireGuardPort, err = server.installSetupWireGuard(ctx, invite, input.WireGuardPort)
		if err != nil {
			return response, err
		}
	}
	for _, value := range input.Installed {
		if input.Request == nil || value.NodeID != node {
			return response, errors.New("certificate installation has no original request")
		}
		found := false
		for _, csr := range input.Request.Requests {
			if csr.Purpose == value.Purpose {
				found = true
				if err = VerifyNodeCertificate(value, *input.Request, csr, server.now()); err != nil {
					return response, err
				}
			}
		}
		if !found {
			return response, errors.New("unexpected installed certificate purpose")
		}
		var approved NodeCertificate
		if err = readNodeMaterial(server.Runtime.Authority.root, node, value.RequestDigest[7:]+".json", &approved); err != nil {
			return response, err
		}
		left, _ := CanonicalEncode(value)
		right, _ := CanonicalEncode(approved)
		if !bytes.Equal(left, right) {
			return response, errors.New("node certificate differs from the operator's imported result")
		}
		if value.Purpose == "hysteria2" {
			if err = server.installSetupHy2(ctx, invite, value); err != nil {
				return response, err
			}
		}
	}
	return response, nil
}

func setupMappingAt(setup NodeSetup, purpose string, port int) (localconfigMapping, bool) {
	for _, v := range setup.Mappings(purpose) {
		if port >= v.PublicPorts.First && port <= v.PublicPorts.Last {
			return localconfigMapping{Host: v.PublicHost, Port: port}, true
		}
	}
	return localconfigMapping{}, false
}

type localconfigMapping struct {
	Host string
	Port int
}

func (server *Server) putSetupResource(ctx context.Context, resource TransportResource) error {
	p := server.Runtime.Authority.Snapshot()
	for _, current := range p.NetworkIntent.Resources {
		if current.ID == resource.ID {
			if current.OwnerNodeID != resource.OwnerNodeID || current.Kind != resource.Kind {
				return errors.New("existing node resource has another identity")
			}
			return nil
		}
	}
	if target, found := p.CurrentTarget("resource", resource.ID); found && (target.Deleted || target.Conflicted) {
		return errors.New("node setup cannot revive a removed or conflicted resource")
	}
	dependencies := []string{}
	if target, ok := p.CurrentTarget("device", resource.OwnerNodeID); ok {
		dependencies = append(dependencies, target.MaterialIDs...)
	}
	_, _, err := server.HandleOperation(ctx, Operation{Schema: 3, RequestID: SetupObjectID(resource.OwnerNodeID, resource.Kind+"-create"), Operation: "resource.put", TargetKind: "resource", TargetID: resource.ID, Dependencies: sortedUniqueDependencies(dependencies), Payload: resource})
	return err
}

func (server *Server) installSetupWireGuard(ctx context.Context, invite Invite, port int) (int, error) {
	p := server.Runtime.Authority.Snapshot()
	for _, resource := range p.NetworkIntent.Resources {
		if resource.ID == SetupObjectID(invite.DeviceID, "wireguard") {
			if resource.OwnerNodeID != invite.DeviceID || resource.Kind != "wireguard" {
				return 0, errors.New("wrong existing WG resource")
			}
			return resource.DialPort, nil
		}
	}
	mapping, ok := setupMappingAt(*invite.NodeSetup, "wireguard", port)
	if !ok {
		return 0, errors.New("WG port is outside supplied mapping")
	}
	view, err := ProjectDeviceView(p, invite.DeviceID, server.expectedReleaseSets(p)...)
	if err != nil {
		return 0, err
	}
	if validateWireGuardPublicKey(view.WireGuardPublicKey) != nil {
		return 0, errors.New("node WG identity is not registered")
	}
	sum := sha256.Sum256([]byte("loom-node-setup-wg-address-v3\x00" + p.NetworkID + "\x00" + invite.DeviceID))
	var address [16]byte
	copy(address[:], sum[:16])
	address[0] = 0xfd
	addresses := []string{netip.PrefixFrom(netip.AddrFrom16(address), 128).String()}
	public := view.WireGuardPublicKey
	id := SetupObjectID(invite.DeviceID, "wireguard")
	resource := TransportResource{ID: id, Kind: "wireguard", OwnerNodeID: invite.DeviceID, ListenerID: id, DialHost: mapping.Host, DialPort: port, Authentication: ResourceAuthentication{PublicKey: &public, LocalAddresses: &addresses}, AccessEnabled: true}
	return port, server.putSetupResource(ctx, resource)
}

func (server *Server) installSetupHy2(ctx context.Context, invite Invite, certificate NodeCertificate) error {
	mappings := invite.NodeSetup.Mappings("hysteria2")
	if len(mappings) != 1 {
		return errors.New("Hy2 mapping is absent")
	}
	name := invite.NodeSetup.Hysteria2ServerName
	roots := []string{certificate.IssuerDER}
	id := SetupObjectID(invite.DeviceID, "hysteria2")
	return server.putSetupResource(ctx, TransportResource{ID: id, Kind: "hysteria2", OwnerNodeID: invite.DeviceID, ListenerID: id, DialHost: mappings[0].PublicHost, DialPort: mappings[0].PublicPorts.First, Authentication: ResourceAuthentication{ServerName: &name, CACertificates: &roots}})
}

func publicCAReference(path string) (string, error) {
	body, err := readControlPublicFile(path)
	if err != nil {
		return "", err
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return "", errors.New("select one explicit public issuer for batch signing")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA {
		return "", errors.New("batch issuer reference is not a CA")
	}
	return base64.RawURLEncoding.EncodeToString(block.Bytes), nil
}

func (server *Server) approveSetupRequest(request NodeCertificateRequest) (ApprovedNodeCertificateRequest, error) {
	var result ApprovedNodeCertificateRequest
	if err := server.validateSetupRequest(request.NodeID, request); err != nil {
		return result, err
	}
	_, _, roles, err := server.setupOwner(request.NodeID)
	if err != nil {
		return result, err
	}
	proof, err := server.Runtime.Authority.ControlProof()
	if err != nil {
		return result, err
	}
	result = ApprovedNodeCertificateRequest{Schema: 3, IssuerControlID: server.Config.ControlID, ControlProof: proof, Responsibilities: roles, Request: request}
	if server.Config.PeerTLS != nil {
		result.MemberCA, err = publicCAReference(server.Config.PeerTLS.TrustFile)
		if err != nil {
			return result, err
		}
	}
	p := server.Runtime.Authority.Snapshot()
	cas := map[string]bool{}
	for _, resource := range p.NetworkIntent.Resources {
		if resource.Kind == "hysteria2" && resource.Authentication.CACertificates != nil {
			for _, ca := range *resource.Authentication.CACertificates {
				cas[ca] = true
			}
		}
	}
	if len(cas) == 1 {
		for ca := range cas {
			result.Hysteria2CA = ca
		}
	}
	if len(p.NetworkIntent.PublicTrust) == 1 {
		result.WebsiteCA = p.NetworkIntent.PublicTrust[0].CertificateDER
	}
	key, err := server.Config.PrivateKey()
	if err != nil {
		return result, err
	}
	return SignApprovedNodeCertificateRequest(result, key)
}

func (server *Server) nodeCertificateRequests(w http.ResponseWriter, r *http.Request) {
	if !server.websiteAdmin(w, r) {
		return
	}
	bootstrap, err := server.bootstrapInvite(r.PathValue("transaction"))
	if err != nil {
		http.Error(w, "invitation unavailable", http.StatusNotFound)
		return
	}
	invite := bootstrap.Material.Payload.(Invite)
	var request NodeCertificateRequest
	if err = readNodeMaterial(server.Runtime.Authority.root, invite.DeviceID, "request.json", &request); err != nil {
		http.Error(w, "node certificate requests are not yet available", http.StatusConflict)
		return
	}
	approval, err := server.approveSetupRequest(request)
	if err != nil {
		http.Error(w, "node certificate requests could not be approved", http.StatusConflict)
		return
	}
	value := NodeCertificateBatch{Schema: 3, NetworkID: server.Config.NetworkID, GenesisDigest: server.Config.GenesisID, Requests: []ApprovedNodeCertificateRequest{approval}}
	w.Header().Set("Content-Disposition", "attachment; filename=\"node-certificate-requests.json\"")
	writeCanonical(w, http.StatusOK, value)
}

func (server *Server) importNodeCertificates(ctx context.Context, result NodeCertificateResult) error {
	if result.Validate() != nil || result.NetworkID != server.Config.NetworkID || result.GenesisDigest != server.Config.GenesisID {
		return errors.New("certificate result differs from this network")
	}
	// Validate every item before persisting any returned material or grant.
	for _, value := range result.Certificates {
		var request NodeCertificateRequest
		if err := readNodeMaterial(server.Runtime.Authority.root, value.NodeID, "request.json", &request); err != nil {
			return err
		}
		approval, err := server.approveSetupRequest(request)
		if err != nil {
			return err
		}
		found := false
		for _, csr := range request.Requests {
			if csr.Purpose == value.Purpose && NodeCSRHash(csr) == value.RequestDigest {
				found = true
				if err = VerifyNodeCertificate(value, request, csr, server.now()); err != nil {
					return err
				}
				expected := approval.Hysteria2CA
				if csr.Purpose == "member" {
					expected = approval.MemberCA
				}
				if csr.Purpose == "website" {
					expected = approval.WebsiteCA
				}
				if expected != "" && expected != value.IssuerDER {
					return errors.New("returned certificate changed its approved trust root")
				}
			}
		}
		if !found {
			return errors.New("returned certificate has no current original CSR")
		}
		var previous NodeCertificate
		if err = readNodeMaterial(server.Runtime.Authority.root, value.NodeID, value.RequestDigest[7:]+".json", &previous); err == nil {
			a, _ := CanonicalEncode(previous)
			b, _ := CanonicalEncode(value)
			if !bytes.Equal(a, b) {
				return errors.New("different certificate already exists for the original CSR")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, value := range result.Certificates {
		if value.Purpose == "website" {
			der, _ := base64.RawURLEncoding.DecodeString(value.IssuerDER)
			grant := PublicTrust{ID: WebsiteTrustID(der), Purpose: "website", CertificateDER: value.IssuerDER}
			p := server.Runtime.Authority.Snapshot()
			present := false
			for _, current := range p.NetworkIntent.PublicTrust {
				present = present || current.ID == grant.ID
			}
			if !present {
				sum := sha256.Sum256(der)
				_, _, err := server.HandleOperation(ctx, Operation{Schema: 3, RequestID: "setup-website-root-" + hex.EncodeToString(sum[:12]), Operation: "public_trust.put", TargetKind: "public_trust", TargetID: grant.ID, Dependencies: []string{}, Payload: grant})
				if err != nil {
					return err
				}
			}
		}
		if err := writeNodeMaterial(server.Runtime.Authority.root, value.NodeID, value.RequestDigest[7:]+".json", value, true); err != nil {
			return err
		}
	}
	return nil
}

func (server *Server) nodeCertificateImport(w http.ResponseWriter, r *http.Request) {
	if !server.websiteAdmin(w, r) {
		return
	}
	var result NodeCertificateResult
	if !readDeviceJSON(w, r, &result) {
		return
	}
	if err := server.importNodeCertificates(r.Context(), result); err != nil {
		http.Error(w, "certificate bundle rejected; original node identity retained", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schema": 3, "imported": len(result.Certificates)})
}

// Stable sorting is shared by the form and public cache readbacks.
func SortSetupMappings(setup *NodeSetup) {
	sort.Slice(setup.Ingress, func(i, j int) bool { return SetupMappingOrder(setup.Ingress[i]) < SetupMappingOrder(setup.Ingress[j]) })
}
