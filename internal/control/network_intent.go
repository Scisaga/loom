package control

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"loom/internal/netx"
)

type Service struct {
	ID                     string        `json:"id"`
	Name                   string        `json:"name"`
	Kind                   string        `json:"kind"`
	RestrictToProbeTargets *bool         `json:"restrict_to_probe_targets,omitempty"`
	ProbeURLs              []string      `json:"probe_urls,omitempty"`
	LocalNetwork           *LocalNetwork `json:"local_network,omitempty"`
	NodeService            *NodeService  `json:"node_service,omitempty"`
	// These two fields preserve exact schema-3 signed originals for historical
	// signature and causal validation. Writers and runtime reject their shape.
	AccessScope string           `json:"access_scope,omitempty"`
	Matchers    []ServiceMatcher `json:"matchers,omitempty"`
}

// NetworkIntent is reconstructed from signed facts. Empty unsupported
// collections mean unconfigured; every non-empty unsupported input is rejected.
type NetworkIntent struct {
	Schema               int                   `json:"schema"`
	Services             []Service             `json:"services"`
	Policies             []NetworkPolicy       `json:"policies"`
	Resources            []TransportResource   `json:"resources"`
	Links                []NetworkLink         `json:"links"`
	BusinessProbeTargets []BusinessProbeTarget `json:"business_probe_targets"`
	DNSRecords           []DNSRecord           `json:"dns_records"`
	PublicTrust          []PublicTrust         `json:"public_trust"`
	ExpectedComponents   []ExpectedComponent   `json:"expected_components"`
}

type TransportResource struct {
	ID                  string                 `json:"id"`
	Kind                string                 `json:"kind"`
	OwnerNodeID         string                 `json:"owner_node_id"`
	ListenerID          string                 `json:"listener_id"`
	DialHost            string                 `json:"dial_host"`
	DialPort            int                    `json:"dial_port"`
	Authentication      ResourceAuthentication `json:"authentication"`
	LinkOnly            bool                   `json:"link_only,omitempty"`
	AccessEnabled       bool                   `json:"access_enabled,omitempty"`
	AccessHY2ResourceID string                 `json:"access_hy2_resource_id,omitempty"`
	WireGuardPeerPorts  *[]TransportPeerPort   `json:"wireguard_peer_ports,omitempty"`
	Hysteria2PeerPorts  *[]TransportPeerPort   `json:"hysteria2_peer_ports,omitempty"`
}

type TransportPeerPort struct {
	SourceNodeID string `json:"source_node_id"`
	Port         int    `json:"port"`
}

// PeerPorts are source-specific selections on this resource's transport.
func (resource TransportResource) PeerPorts() []TransportPeerPort {
	if resource.WireGuardPeerPorts != nil {
		return *resource.WireGuardPeerPorts
	}
	if resource.Hysteria2PeerPorts != nil {
		return *resource.Hysteria2PeerPorts
	}
	return nil
}

func (resource TransportResource) PeerDialPort(source string) int {
	for _, peer := range resource.PeerPorts() {
		if peer.SourceNodeID == source {
			return peer.Port
		}
	}
	return resource.DialPort
}

func (resource *TransportResource) setPeerPorts(ports []TransportPeerPort) {
	resource.WireGuardPeerPorts = nil
	resource.Hysteria2PeerPorts = nil
	if len(ports) == 0 {
		return
	}
	switch resource.Kind {
	case "wireguard":
		resource.WireGuardPeerPorts = &ports
	case "hysteria2":
		resource.Hysteria2PeerPorts = &ports
	}
}

// The containing resource kind selects one complete authentication shape.
type ResourceAuthentication struct {
	PublicKey      *string   `json:"public_key,omitempty"`
	LocalAddresses *[]string `json:"local_addresses,omitempty"`
	SPKISHA256     *string   `json:"spki_sha256,omitempty"`
	ALPN           *string   `json:"alpn,omitempty"`
	ServerName     *string   `json:"server_name,omitempty"`
	CACertificates *[]string `json:"ca_certificates,omitempty"`
}

type NetworkLink struct {
	ID              string          `json:"id"`
	FromNodeID      string          `json:"from_node_id"`
	ToNodeID        string          `json:"to_node_id"`
	ResourceID      string          `json:"resource_id"`
	FromResourceID  string          `json:"from_resource_id,omitempty"`
	InitiatorNodeID string          `json:"initiator_node_id"`
	Purpose         string          `json:"purpose"`
	ProbeTarget     LinkProbeTarget `json:"probe_target"`
}

type LinkProbeTarget struct {
	ResourceID string `json:"resource_id"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Action     string `json:"action"`
}

func (resource TransportResource) Validate() error {
	for _, id := range []string{resource.ID, resource.OwnerNodeID, resource.ListenerID} {
		if ValidateID(id) != nil {
			return errors.New("transport resource identity is invalid")
		}
	}
	if resource.OwnerNodeID == "direct" || !contractHost(resource.DialHost) || resource.DialPort < 1 || resource.DialPort > 65535 {
		return errors.New("transport resource destination is invalid")
	}
	auth := resource.Authentication
	if resource.WireGuardPeerPorts != nil && (resource.Kind != "wireguard" || len(*resource.WireGuardPeerPorts) == 0) ||
		resource.Hysteria2PeerPorts != nil && (resource.Kind != "hysteria2" || len(*resource.Hysteria2PeerPorts) == 0) {
		return errors.New("alternate UDP ports require a nonempty list for the resource's transport")
	}
	ports := resource.PeerPorts()
	for i, value := range ports {
		if ValidateID(value.SourceNodeID) != nil || value.SourceNodeID == "direct" || value.SourceNodeID == resource.OwnerNodeID ||
			value.Port < 1 || value.Port > 65535 || value.Port == resource.DialPort ||
			i > 0 && ports[i-1].SourceNodeID >= value.SourceNodeID {
			return errors.New("alternate UDP ports must have unique, sorted sources")
		}
	}
	if resource.LinkOnly && resource.Kind != "hysteria2" {
		return errors.New("link_only is only defined for Hy2 listeners")
	}
	if resource.AccessEnabled && (resource.Kind != "wireguard" || resource.AccessHY2ResourceID != "") {
		return errors.New("native access is only defined for an independent WireGuard resource")
	}
	if resource.AccessHY2ResourceID != "" && (resource.Kind != "wireguard" || ValidateID(resource.AccessHY2ResourceID) != nil || resource.AccessHY2ResourceID == resource.ID) {
		return errors.New("ordinary WireGuard access requires a distinct Hy2 resource")
	}
	switch resource.Kind {
	case "wireguard":
		if auth.PublicKey == nil || auth.LocalAddresses == nil || *auth.LocalAddresses == nil || ValidatePublicKey(*auth.PublicKey) != nil ||
			auth.SPKISHA256 != nil || auth.ALPN != nil || auth.ServerName != nil || auth.CACertificates != nil {
			return errors.New("WireGuard authentication shape is invalid")
		}
		var previous netip.Prefix
		for index, text := range *auth.LocalAddresses {
			prefix, err := netip.ParsePrefix(text)
			if err != nil || prefix.String() != text || index > 0 && (previous.Addr().Compare(prefix.Addr()) > 0 || previous.Addr() == prefix.Addr() && previous.Bits() >= prefix.Bits()) {
				return errors.New("WireGuard interface addresses are not canonical or uniquely sorted")
			}
			previous = prefix
		}
		if (resource.AccessEnabled || resource.AccessHY2ResourceID != "") && (len(*auth.LocalAddresses) != 1 || previous.Bits() != previous.Addr().BitLen() || !previous.Addr().IsGlobalUnicast() || validateWireGuardPublicKey(*auth.PublicKey) != nil) {
			return errors.New("WireGuard access requires a usable public key and exact interface address")
		}
	case "tls_tunnel":
		if auth.PublicKey != nil || auth.LocalAddresses != nil || auth.CACertificates != nil || auth.SPKISHA256 == nil || auth.ALPN == nil ||
			ValidateDigest(*auth.SPKISHA256) != nil || ValidateID(*auth.ALPN) != nil || auth.ServerName != nil && !contractHost(*auth.ServerName) {
			return errors.New("TLS resource authentication shape is invalid")
		}
	case "hysteria2":
		if auth.PublicKey != nil || auth.LocalAddresses != nil || auth.SPKISHA256 != nil || auth.ALPN != nil || auth.ServerName == nil || !contractHost(*auth.ServerName) || auth.CACertificates == nil || len(*auth.CACertificates) == 0 {
			return errors.New("Hy2 authentication shape is invalid")
		}
		for index, encoded := range *auth.CACertificates {
			der, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil || base64.RawURLEncoding.EncodeToString(der) != encoded || index > 0 && (*auth.CACertificates)[index-1] >= encoded {
				return errors.New("Hy2 CA certificates are not canonical or uniquely sorted")
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
				return errors.New("Hy2 trust requires CA certificates with signing usage")
			}
		}
	default:
		return errors.New("transport resource kind is unsupported")
	}
	return nil
}

func (link NetworkLink) Validate() error {
	for _, id := range []string{link.ID, link.FromNodeID, link.ToNodeID, link.ResourceID, link.InitiatorNodeID} {
		if ValidateID(id) != nil || id == "direct" {
			return errors.New("Link identity is invalid")
		}
	}
	if link.FromResourceID != "" && ValidateID(link.FromResourceID) != nil {
		return errors.New("invalid source resource")
	}
	if link.FromNodeID == link.ToNodeID || link.ResourceID == link.FromResourceID ||
		link.InitiatorNodeID != link.FromNodeID && link.InitiatorNodeID != link.ToNodeID || link.Purpose != "relay" {
		return errors.New("Link endpoints, initiator or purpose are invalid")
	}
	address, err := netip.ParseAddr(link.ProbeTarget.Host)
	if !contractHost(link.ProbeTarget.Host) || ValidateID(link.ProbeTarget.ResourceID) != nil || link.ProbeTarget.Port < 1 || link.ProbeTarget.Port > 65535 {
		return errors.New("Link probe target is invalid")
	}
	switch link.ProbeTarget.Action {
	case "wireguard_echo", "wireguard_dns":
		if err != nil || link.ProbeTarget.ResourceID != link.ResourceID || link.ProbeTarget.Port != 53 || !address.Is6() || address.Is4In6() || !address.IsPrivate() {
			return errors.New("native Link probe must use its receiver's exact execution DNS")
		}
	case "hysteria2_echo":
		if link.ProbeTarget.ResourceID != link.ResourceID {
			return errors.New("Hy2 link probe has another receiver")
		}
	case "hysteria2_tls": // Original signed facts remain verifiable; new writes reject this action.
	default:
		return errors.New("Link probe action is unsupported")
	}
	if (link.ProbeTarget.Action == "wireguard_dns" || link.ProbeTarget.Action == "hysteria2_tls") && link.FromResourceID == "" {
		return errors.New("historical link lacks its original source resource")
	}
	return nil
}

func contractHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == "" && address.String() == host
	}
	return contractDNSName(host)
}

func validateOptionalDNS(servers []string) error {
	if servers != nil && len(servers) == 0 {
		return errors.New("unconfigured device DNS must be omitted")
	}
	return validateDeviceDNS(servers)
}

func validateDeviceDNS(servers []string) error {
	if err := netx.ValidateDNSResolvers(servers); err != nil {
		return err
	}
	for i := 1; i < len(servers); i++ {
		if servers[i-1] >= servers[i] {
			return errors.New("device DNS resolvers must be uniquely sorted")
		}
	}
	return nil
}

type NetworkPolicy struct {
	ID                 string       `json:"id"`
	Name               string       `json:"name"`
	ServiceID          string       `json:"service_id"`
	Action             string       `json:"action"`
	EntryScope         PolicyScope  `json:"entry_scope"`
	RelayScope         PolicyScope  `json:"relay_scope"`
	ExitScope          *PolicyScope `json:"exit_scope,omitempty"`
	AllowDirect        *bool        `json:"allow_direct,omitempty"`
	LocalEgressDevices *[]string    `json:"local_egress_devices,omitempty"`
	MaxHops            int          `json:"max_hops,omitempty"`
}

type BusinessProbeTarget struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

func (service Service) Validate() error {
	if service.Kind == "node" {
		return service.ValidateCurrent()
	}
	if service.NodeService != nil {
		return errors.New("node target requires a node Service")
	}
	if service.RestrictToProbeTargets == nil && !service.HasInternetScope() {
		return validateHistoricalService(service)
	}
	return service.ValidateCurrent()
}

func (service Service) ValidateCurrent() error {
	if service.Kind == "node" {
		if ValidateID(service.ID) != nil || ValidateText(service.Name) != nil ||
			service.NodeService == nil || service.LocalNetwork != nil || service.RestrictToProbeTargets != nil ||
			service.ProbeURLs != nil || service.AccessScope != "" || service.Matchers != nil {
			return errors.New("node Service requires only its complete local endpoint")
		}
		return service.NodeService.Validate()
	}
	if service.NodeService != nil {
		return errors.New("node target requires a node Service")
	}
	if service.HasInternetScope() {
		if ValidateID(service.ID) != nil {
			return errors.New("Service identity is invalid")
		}
		return (InternetServiceMetadata{Name: service.Name, ProbeURLs: service.ProbeURLs}).Validate()
	}
	if ValidateID(service.ID) != nil || ValidateText(service.Name) != nil {
		return errors.New("Service identity is invalid")
	}
	if service.RestrictToProbeTargets == nil || service.AccessScope != "" || service.Matchers != nil {
		return errors.New("current Service requires probe URLs and an explicit restriction flag; legacy destinations are not executable")
	}
	if service.Kind == "local_network" {
		if service.LocalNetwork == nil {
			return errors.New("local network Service requires only its complete mapping")
		}
		if err := service.LocalNetwork.Validate(); err != nil {
			return err
		}
	} else {
		if service.Kind != "internet" || service.LocalNetwork != nil {
			return errors.New("internet Service cannot contain a LAN mapping")
		}
	}
	if service.ProbeURLs != nil && len(service.ProbeURLs) == 0 || *service.RestrictToProbeTargets && len(service.ProbeURLs) == 0 {
		return errors.New("unconfigured Service probe URLs must be omitted")
	}
	for index, target := range service.ProbeURLs {
		if ValidateHTTPSURL(target) != nil || index > 0 && service.ProbeURLs[index-1] >= target {
			return errors.New("Service probe URLs must be permitted, canonical and uniquely sorted")
		}
		parsed, _ := url.Parse(target)
		host := parsed.Hostname()
		if service.Kind == "internet" && !(ServiceMatcher{Kind: "public_internet"}).Matches(host) {
			return errors.New("internet probe URL cannot grant LAN, overlay or local access")
		}
		if service.LocalNetwork != nil {
			if address, err := netip.ParseAddr(host); err == nil {
				prefix, _ := netip.ParsePrefix(service.LocalNetwork.VirtualPrefix)
				if !prefix.Contains(address) {
					return errors.New("LAN probe URL is outside the authorized virtual prefix")
				}
			} else if !strings.HasSuffix(host, ".loom") || host == "control.loom" {
				return errors.New("named LAN probe URL requires an authorized overlay record")
			}
		}
	}
	return nil
}

func (service Service) IsPublicInternet() bool {
	return service.Kind == "internet" && (service.RestrictToProbeTargets != nil || service.HasInternetScope())
}

// HasInternetScope identifies the metadata-only Internet Service shape.
// A DeviceView must bind its explicit scope before the Service can execute.
func (service Service) HasInternetScope() bool {
	return service.Kind == "internet" && service.LocalNetwork == nil && service.RestrictToProbeTargets == nil &&
		service.AccessScope == "" && service.Matchers == nil
}

// executionService excludes measurement configuration. Changing a URL cannot
// rotate path specifications, receiver ACLs or credentials.
func executionService(service Service) Service {
	service.Name = service.ID
	if service.RestrictToProbeTargets == nil || !*service.RestrictToProbeTargets {
		service.ProbeURLs = nil
	} else {
		origins := map[string]bool{}
		for _, target := range service.ProbeURLs {
			parsed, _ := url.Parse(target)
			origins["https://"+parsed.Host+"/"] = true
		}
		service.ProbeURLs = make([]string, 0, len(origins))
		for origin := range origins {
			service.ProbeURLs = append(service.ProbeURLs, origin)
		}
		sort.Strings(service.ProbeURLs)
	}
	return service
}

func (service Service) ProbeURLsOrEmpty() []string { return append([]string{}, service.ProbeURLs...) }

func serviceMatcherLess(left, right ServiceMatcher) bool {
	return left.Kind < right.Kind || left.Kind == right.Kind && (left.Value < right.Value || left.Value == right.Value && left.Port < right.Port)
}

func (policy NetworkPolicy) Validate() error {
	if ValidateID(policy.ID) != nil || ValidateText(policy.Name) != nil || ValidateID(policy.ServiceID) != nil ||
		policy.Action != "allow" && policy.Action != "deny" || policy.EntryScope.Validate() != nil ||
		policy.RelayScope.Validate() != nil || policy.MaxHops < 0 {
		return errors.New("Policy is invalid")
	}
	if policy.ExitScope == nil && policy.AllowDirect == nil && policy.LocalEgressDevices == nil {
		return nil
	}
	if policy.ExitScope == nil || policy.AllowDirect == nil || policy.LocalEgressDevices == nil || policy.ExitScope.Validate() != nil {
		return errors.New("internet Policy requires all three internet fields")
	}
	return validateContractIDs(*policy.LocalEgressDevices, true)
}

func (policy NetworkPolicy) ValidateForService(service Service) error {
	if policy.Validate() != nil || service.Validate() != nil || service.ID != policy.ServiceID ||
		(service.Kind == "local_network" || service.Kind == "node") != (policy.ExitScope == nil) {
		return errors.New("Policy shape does not match its Service")
	}
	return nil
}

func (policy NetworkPolicy) permitsDirect() bool {
	return policy.AllowDirect != nil && *policy.AllowDirect
}

func (policy NetworkPolicy) permitsLocalEgress(node string) bool {
	return policy.LocalEgressDevices != nil && containsString(*policy.LocalEgressDevices, node) && policy.ExitScope != nil && policy.ExitScope.Allows(node)
}

func (policy NetworkPolicy) permitsEndpoint(service Service, node string) bool {
	if service.Kind == "local_network" {
		return service.LocalNetwork != nil && service.LocalNetwork.Enabled && service.LocalNetwork.GatewayNodeID == node
	}
	return policy.ExitScope != nil && policy.ExitScope.Allows(node)
}

func validateContractIDs(ids []string, nodes bool) error {
	if ids == nil {
		return errors.New("ID collection must be explicit")
	}
	for index, id := range ids {
		if ValidateID(id) != nil || nodes && id == "direct" || index > 0 && ids[index-1] >= id {
			return errors.New("IDs are invalid or not uniquely sorted")
		}
	}
	return nil
}

func (target BusinessProbeTarget) Validate() error {
	if ValidateID(target.ID) != nil {
		return errors.New("business probe target ID is invalid")
	}
	return ValidateHTTPSURL(target.URL)
}

// A connection is identified before encrypted HTTP paths are available.
func ValidateConnectionTarget(value string) error {
	host, port, err := net.SplitHostPort(value)
	number, numberErr := strconv.Atoi(port)
	if err != nil || numberErr != nil || !contractHost(host) || number < 1 || number > 65535 || net.JoinHostPort(host, strconv.Itoa(number)) != value {
		return errors.New("connection target must be canonical host/IP and port")
	}
	return nil
}

func ProbeConnectionTarget(target string) (string, error) {
	if err := ValidateHTTPSURL(target); err != nil {
		return "", err
	}
	parsed, _ := url.Parse(target)
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(parsed.Hostname(), port), nil
}

// ValidateHTTPSURL verifies original authority bytes, without normalization.
func ValidateHTTPSURL(value string) error {
	for index := range len(value) {
		if value[index] < 0x21 || value[index] > 0x7e || value[index] == '\\' {
			return errors.New("HTTPS target must be an ASCII URL")
		}
		if value[index] == '%' && (index+2 >= len(value) || !contractUpperHex(value[index+1]) || !contractUpperHex(value[index+2])) {
			return errors.New("HTTPS target escapes are not canonical")
		}
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil ||
		parsed.Fragment != "" || strings.Contains(value, "#") || parsed.Host == "" || parsed.Path == "" || parsed.String() != value {
		return errors.New("HTTPS target is not canonical")
	}
	host := parsed.Hostname()
	address, addressErr := netip.ParseAddr(host)
	if addressErr == nil {
		if address.Zone() != "" || address.String() != host {
			return errors.New("HTTPS target IP is not canonical")
		}
	} else if !contractDNSName(host) {
		return errors.New("HTTPS target DNS name is not canonical")
	}
	port := parsed.Port()
	wantHost := host
	if addressErr == nil && address.Is6() {
		wantHost = "[" + host + "]"
	}
	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 || number == 443 || strconv.FormatUint(number, 10) != port {
			return errors.New("HTTPS target port is not canonical")
		}
		wantHost = net.JoinHostPort(host, port)
	}
	if parsed.Host != wantHost {
		return errors.New("HTTPS target authority is not canonical")
	}
	return nil
}

func contractUpperHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'A' && value <= 'F'
}

func EmptyNetworkIntent() NetworkIntent {
	return NetworkIntent{Schema: 3, Services: []Service{}, Policies: []NetworkPolicy{}, Resources: []TransportResource{}, Links: []NetworkLink{},
		BusinessProbeTargets: []BusinessProbeTarget{}, DNSRecords: []DNSRecord{}, PublicTrust: []PublicTrust{}, ExpectedComponents: []ExpectedComponent{}}
}

func (intent NetworkIntent) Validate() error {
	if intent.Schema != 3 || intent.Services == nil || intent.Policies == nil || intent.Resources == nil || intent.Links == nil ||
		intent.BusinessProbeTargets == nil || intent.DNSRecords == nil || intent.PublicTrust == nil || intent.ExpectedComponents == nil {
		return errors.New("NetworkIntent schema or explicit collections are invalid")
	}
	if len(intent.Resources)+len(intent.Links)+len(intent.ExpectedComponents) != 0 {
		return errors.New("non-empty resources, links or component expectations require their complete contracts")
	}
	if err := validatePublicTrust(intent.PublicTrust); err != nil {
		return err
	}
	if err := validateDNSRecords(intent.DNSRecords); err != nil {
		return err
	}
	services := map[string]Service{}
	for index, service := range intent.Services {
		if service.Validate() != nil || service.Kind != "internet" || index > 0 && intent.Services[index-1].ID >= service.ID {
			return errors.New("initial Services are invalid or not uniquely sorted")
		}
		services[service.ID] = service
	}
	for index, policy := range intent.Policies {
		service, found := services[policy.ServiceID]
		if !found || policy.ValidateForService(service) != nil || index > 0 && intent.Policies[index-1].ID >= policy.ID {
			return errors.New("initial Policies are invalid, unsorted or have no Service")
		}
		if policy.EntryScope.Mode == "only" || policy.RelayScope.Mode == "only" || policy.ExitScope.Mode == "only" || len(*policy.LocalEgressDevices) != 0 {
			return errors.New("initial Policy references a node without ordinary responsibilities")
		}
	}
	for index, target := range intent.BusinessProbeTargets {
		if target.Validate() != nil || index > 0 && intent.BusinessProbeTargets[index-1].ID >= target.ID {
			return errors.New("initial business targets are invalid or not uniquely sorted")
		}
	}
	return nil
}
