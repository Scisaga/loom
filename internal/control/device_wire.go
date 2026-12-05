package control

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"loom/protocol"
)

const (
	claimDomain  = "loom-claim-v3\x00"
	resumeDomain = "loom-resume-v3\x00"
	reportDomain = "loom-report-v3\x00"
)

type EnrollmentClaimRequest struct {
	Schema           int    `json:"schema"`
	NetworkID        string `json:"network_id"`
	GenesisDigest    string `json:"genesis_digest"`
	TransactionID    string `json:"transaction_id"`
	InviteMaterialID string `json:"invite_material_id"`
	RequestID        string `json:"request_id"`
	DevicePublicKey  string `json:"device_public_key"`
	Platform         string `json:"platform"`
	Signature        string `json:"signature"`
}

type EnrollmentResumeRequest EnrollmentClaimRequest

func (request EnrollmentClaimRequest) unsigned() map[string]any {
	return map[string]any{"schema": request.Schema, "network_id": request.NetworkID, "genesis_digest": request.GenesisDigest,
		"transaction_id": request.TransactionID, "invite_material_id": request.InviteMaterialID, "request_id": request.RequestID,
		"device_public_key": request.DevicePublicKey, "platform": request.Platform}
}

func (request EnrollmentClaimRequest) validateFields() error {
	if request.Schema != 3 || ValidateID(request.NetworkID) != nil || ValidateDigest(request.GenesisDigest) != nil ||
		ValidateID(request.TransactionID) != nil || ValidateDigest(request.InviteMaterialID) != nil || ValidateID(request.RequestID) != nil ||
		ValidatePublicKey(request.DevicePublicKey) != nil || !validatePlatform(request.Platform) {
		return errors.New("enrollment request is invalid")
	}
	return nil
}

func signedContractBytes(domain string, value any) ([]byte, error) {
	body, err := CanonicalEncode(value)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), body...), nil
}

func verifyContractSignature(domain string, value any, encodedSignature, encodedKey string) error {
	key, err := base64.RawURLEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != encodedKey {
		return errors.New("signature public key is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != encodedSignature {
		return errors.New("signature is not canonical")
	}
	message, err := signedContractBytes(domain, value)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(key), message, signature) {
		return errors.New("signature does not verify")
	}
	return nil
}

func (request EnrollmentClaimRequest) Validate() error {
	if err := request.validateFields(); err != nil {
		return err
	}
	return verifyContractSignature(claimDomain, request.unsigned(), request.Signature, request.DevicePublicKey)
}
func (request EnrollmentResumeRequest) Validate() error {
	value := EnrollmentClaimRequest(request)
	if err := value.validateFields(); err != nil {
		return err
	}
	return verifyContractSignature(resumeDomain, value.unsigned(), value.Signature, value.DevicePublicKey)
}

func SignEnrollmentClaim(request EnrollmentClaimRequest, private ed25519.PrivateKey) (EnrollmentClaimRequest, error) {
	if len(private) != ed25519.PrivateKeySize {
		return EnrollmentClaimRequest{}, errors.New("claim signing key is invalid")
	}
	if err := request.validateFields(); err != nil {
		return EnrollmentClaimRequest{}, err
	}
	message, err := signedContractBytes(claimDomain, request.unsigned())
	if err != nil {
		return EnrollmentClaimRequest{}, err
	}
	request.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	if err := request.Validate(); err != nil {
		return EnrollmentClaimRequest{}, err
	}
	return request, nil
}
func SignEnrollmentResume(request EnrollmentResumeRequest, private ed25519.PrivateKey) (EnrollmentResumeRequest, error) {
	if len(private) != ed25519.PrivateKeySize {
		return EnrollmentResumeRequest{}, errors.New("resume signing key is invalid")
	}
	value := EnrollmentClaimRequest(request)
	if err := value.validateFields(); err != nil {
		return EnrollmentResumeRequest{}, err
	}
	message, err := signedContractBytes(resumeDomain, value.unsigned())
	if err != nil {
		return EnrollmentResumeRequest{}, err
	}
	request.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	if err := request.Validate(); err != nil {
		return EnrollmentResumeRequest{}, err
	}
	return request, nil
}

type EnrollmentResponse struct {
	Schema          int                 `json:"schema"`
	TransactionID   string              `json:"transaction_id"`
	State           string              `json:"state"`
	DeviceView      *DeviceViewEnvelope `json:"device_view,omitempty"`
	EnrollmentProof *BootstrapInvite    `json:"enrollment_proof,omitempty"`
}

func (response EnrollmentResponse) Validate() error {
	if response.Schema != 3 || ValidateID(response.TransactionID) != nil {
		return errors.New("enrollment response is invalid")
	}
	switch response.State {
	case "open", "bound", "completed", "cancelled", "expired":
	default:
		return errors.New("enrollment response state is invalid")
	}
	if (response.State == "completed") != (response.DeviceView != nil) {
		return errors.New("enrollment response view does not match completion")
	}
	if response.EnrollmentProof != nil {
		if response.State != "bound" && response.State != "completed" || response.EnrollmentProof.Validate() != nil || response.EnrollmentProof.Material.TargetID != response.TransactionID {
			return errors.New("enrollment proof requires bound identity")
		}
	}
	if response.DeviceView != nil {
		return response.DeviceView.Validate()
	}
	return nil
}

type ReportSelection struct {
	Target      string `json:"target,omitempty"`
	ServiceID   string `json:"service_id"`
	PolicyID    string `json:"policy_id,omitempty"`
	CandidateID string `json:"candidate_id"`
}

func validReportSelectionTarget(value string) bool {
	if value == "" {
		return true
	}
	if _, _, _, err := protocol.ParseConnectionTargetKey(value); err == nil {
		return true
	}
	// Historical signed targets retain their generic network scope and bytes.
	return ValidateConnectionTarget(value) == nil
}

// ReportPreference is a signed, read-only sample of the device's local setting.
// It neither authorizes the named exit nor asserts that a selector applied it.
type ReportPreference struct {
	Mode string `json:"mode"`
	Exit string `json:"exit,omitempty"`
}

func (value ReportPreference) Validate() error {
	switch value.Mode {
	case "auto", "direct":
		if value.Exit == "" {
			return nil
		}
	case "fixed_exit":
		if ValidateID(value.Exit) == nil && value.Exit != "auto" && value.Exit != "direct" {
			return nil
		}
	}
	return errors.New("reported routing preference is invalid")
}

type RuntimeReadback struct {
	State                string                         `json:"state"`
	AppliedViewDigest    string                         `json:"applied_view_digest"`
	PermissionViewDigest string                         `json:"permission_view_digest,omitempty"`
	ErrorCode            string                         `json:"error_code"`
	Resources            *[]ResourceReadback            `json:"resources,omitempty"`
	NodeServiceChannels  *[]protocol.NodeServiceChannel `json:"node_service_channels,omitempty"`
}

type ResourceReadback struct {
	ResourceID        string `json:"resource_id"`
	ListenerID        string `json:"listener_id"`
	Listen            string `json:"listen"`
	CertificateDigest string `json:"certificate_digest"`
	ACLDigest         string `json:"acl_digest"`
	PublicKey         string `json:"public_key,omitempty"`
	WireGuardUDPPorts []int  `json:"wireguard_udp_ports,omitempty"`
	Hysteria2UDPPorts []int  `json:"hysteria2_udp_ports,omitempty"`
}

func (value ResourceReadback) Validate() error {
	host, port, err := net.SplitHostPort(value.Listen)
	ip, ipErr := netip.ParseAddr(host)
	number, numberErr := strconv.Atoi(port)
	identityOK := value.PublicKey == "" && ValidateDigest(value.CertificateDigest) == nil || value.CertificateDigest == "" && ValidatePublicKey(value.PublicKey) == nil
	if ValidateID(value.ResourceID) != nil || ValidateID(value.ListenerID) != nil || !identityOK || ValidateDigest(value.ACLDigest) != nil ||
		err != nil || ipErr != nil || ip.Zone() != "" || ip.String() != host || numberErr != nil || number < 1 || number > 65535 || net.JoinHostPort(host, strconv.Itoa(number)) != value.Listen {
		return errors.New("resource execution readback is invalid")
	}
	if value.WireGuardUDPPorts != nil && (value.PublicKey == "" || len(value.WireGuardUDPPorts) == 0) ||
		value.Hysteria2UDPPorts != nil && (value.CertificateDigest == "" || len(value.Hysteria2UDPPorts) == 0) {
		return errors.New("alternate UDP port readback must match the listener's identity")
	}
	ports := value.AlternateUDPPorts()
	for i, port := range ports {
		if port < 1 || port > 65535 || i > 0 && ports[i-1] >= port {
			return errors.New("alternate UDP ports are not uniquely sorted")
		}
	}
	return nil
}

func (value ResourceReadback) AlternateUDPPorts() []int {
	if value.PublicKey != "" {
		return value.WireGuardUDPPorts
	}
	return value.Hysteria2UDPPorts
}

type ComponentReadback struct {
	ComponentID    string `json:"component_id"`
	Platform       string `json:"platform"`
	Version        string `json:"version"`
	ArtifactDigest string `json:"artifact_digest"`
}

func (component ComponentReadback) Validate() error {
	if ValidateID(component.ComponentID) != nil || ValidateText(component.Platform) != nil || ValidateText(component.Version) != nil || ValidateDigest(component.ArtifactDigest) != nil {
		return errors.New("component readback is invalid")
	}
	return nil
}

func (runtime RuntimeReadback) Validate() error {
	switch runtime.State {
	case "running", "error", "stopped", "unknown":
	default:
		return errors.New("runtime readback state is invalid")
	}
	if runtime.AppliedViewDigest != "" && ValidateDigest(runtime.AppliedViewDigest) != nil || runtime.ErrorCode != "" && ValidateID(runtime.ErrorCode) != nil {
		return errors.New("runtime readback value is invalid")
	}
	if runtime.State == "running" && (runtime.AppliedViewDigest == "" || runtime.ErrorCode != "") {
		return errors.New("running readback requires an applied digest and no error")
	}
	if runtime.PermissionViewDigest != "" && (ValidateDigest(runtime.PermissionViewDigest) != nil ||
		runtime.State != "running" && runtime.State != "unknown" || runtime.State == "running" && runtime.PermissionViewDigest != runtime.AppliedViewDigest) {
		return errors.New("permission readback requires the current running or partially applied instance")
	}
	if runtime.Resources != nil {
		if runtime.State != "running" || len(*runtime.Resources) == 0 {
			return errors.New("resource readback requires actual running resources")
		}
		for index, value := range *runtime.Resources {
			if value.Validate() != nil || index > 0 && (*runtime.Resources)[index-1].ResourceID >= value.ResourceID {
				return errors.New("resource readbacks are invalid or not uniquely sorted")
			}
		}
	}
	if runtime.NodeServiceChannels != nil {
		if runtime.State != "running" || *runtime.NodeServiceChannels == nil {
			return errors.New("node Service channels require a running instance and explicit readback")
		}
		for i, channel := range *runtime.NodeServiceChannels {
			if channel.Validate() != nil || i > 0 && (*runtime.NodeServiceChannels)[i-1].NodeID >= channel.NodeID {
				return errors.New("node Service channels must be valid and uniquely sorted")
			}
		}
	}
	return nil
}

// HasCurrentPermissions confirms only complete native permission application.
// It cannot prove a resource set, chosen path or successful business request.
func (runtime RuntimeReadback) HasCurrentPermissions(viewDigest string) bool {
	return ValidateDigest(viewDigest) == nil && (runtime.State == "running" && runtime.AppliedViewDigest == viewDigest ||
		runtime.State == "unknown" && runtime.PermissionViewDigest == viewDigest)
}

type Observation struct {
	Level             string       `json:"level"`
	ServiceID         string       `json:"service_id"`
	CandidateID       string       `json:"candidate_id"`
	ResourceID        string       `json:"resource_id"`
	LinkID            string       `json:"link_id"`
	Target            string       `json:"target"`
	Action            string       `json:"action"`
	SpecDigest        string       `json:"spec_digest"`
	NetworkGeneration string       `json:"network_generation"`
	Result            string       `json:"result"`
	ObservedAt        int64        `json:"observed_at"`
	ValidUntil        int64        `json:"valid_until"`
	DurationMS        *int64       `json:"duration_ms,omitempty"`
	RoundTripMS       *int64       `json:"round_trip_ms,omitempty"`
	HY2Transfer       *HY2Transfer `json:"hy2_transfer,omitempty"`
}

// HY2Transfer is the actual UDP payload exchange of one authenticated segment
// probe. Direction is relative to the reporting device; it is not capacity.
type HY2Transfer struct {
	DurationNS int64 `json:"duration_ns"`
	RXBytes    U64   `json:"rx_bytes"`
	TXBytes    U64   `json:"tx_bytes"`
}

func (observation Observation) Validate() error {
	if ValidateID(observation.NetworkGeneration) != nil || !validateTime(observation.ObservedAt) || !validateTime(observation.ValidUntil) || observation.ObservedAt >= observation.ValidUntil || observation.DurationMS != nil && *observation.DurationMS < 0 {
		return errors.New("observation identity or time is invalid")
	}
	if value := observation.RoundTripMS; value != nil && (*value < 0 || observation.Level != "link" && observation.Level != "resource" ||
		observation.Action != "wireguard_dns" && observation.Action != "wireguard_echo" && observation.Action != "hysteria2_echo" && (observation.Level != "resource" || observation.Action != "hysteria2_tls") ||
		observation.Result != "available" || observation.DurationMS == nil || *value > *observation.DurationMS) {
		return errors.New("round trip requires a successful authenticated segment measurement within its complete duration")
	}
	if value := observation.HY2Transfer; value != nil && (value.DurationNS <= 0 || value.RXBytes == 0 || value.TXBytes == 0 ||
		observation.Level != "resource" && observation.Level != "link" || (observation.Action != "hysteria2_echo" && (observation.Level != "resource" || observation.Action != "hysteria2_tls")) || observation.Result != "available" ||
		observation.DurationMS == nil || value.DurationNS/1_000_000 > *observation.DurationMS) {
		return errors.New("Hy2 transfer requires actual bytes and time within a successful segment authentication")
	}
	switch observation.Result {
	case "available", "unavailable", "unknown":
	default:
		return errors.New("observation result is invalid")
	}
	return validateObservationSpec(observation)
}

// Specifications can be queried without manufacturing a result or sample time.
func validateObservationSpec(observation Observation) error {
	if ValidateDigest(observation.SpecDigest) != nil {
		return errors.New("observation specification digest is invalid")
	}
	switch observation.Level {
	case "egress":
		if observation.ServiceID != "" || observation.CandidateID != "" || observation.ResourceID != "" || observation.LinkID != "" || observation.Action != "https_request" || ValidateHTTPSURL(observation.Target) != nil {
			return errors.New("egress observation must contain only its shared request specification")
		}
	case "service":
		if ValidateID(observation.ServiceID) != nil || ValidateDigest(observation.CandidateID) != nil || observation.ResourceID != "" || observation.LinkID != "" || observation.Action != "https_request" || ValidateHTTPSURL(observation.Target) != nil {
			return errors.New("service observation is invalid")
		}
	case "link":
		if observation.Action == "hysteria2_echo" {
			host, port, err := net.SplitHostPort(observation.Target)
			number, portErr := strconv.Atoi(port)
			if ValidateID(observation.LinkID) != nil || ValidateID(observation.ResourceID) != nil || observation.ServiceID != "" || observation.CandidateID != "" || err != nil || !contractHost(host) || portErr != nil || number < 1 || number > 65535 || net.JoinHostPort(host, strconv.Itoa(number)) != observation.Target {
				return errors.New("Hy2 link observation is invalid")
			}
			return nil
		}
		target, err := netip.ParseAddrPort(observation.Target)
		if ValidateID(observation.LinkID) != nil || ValidateID(observation.ResourceID) != nil || observation.ServiceID != "" || observation.CandidateID != "" ||
			(observation.Action != "hysteria2_tls" && observation.Action != "hysteria2_echo" && observation.Action != "wireguard_dns" && observation.Action != "wireguard_echo") || err != nil || target.Port() == 0 || target.String() != observation.Target || !target.Addr().IsGlobalUnicast() || target.Addr().Zone() != "" {
			return errors.New("Link observation is invalid")
		}
		if (observation.Action == "wireguard_dns" || observation.Action == "wireguard_echo") && (target.Port() != 53 || !target.Addr().Is6() || !target.Addr().IsPrivate()) {
			return errors.New("native Link observation has no exact execution DNS target")
		}
	case "resource":
		host, port, err := net.SplitHostPort(observation.Target)
		number, portErr := strconv.Atoi(port)
		if ValidateID(observation.ResourceID) != nil || observation.ServiceID != "" || observation.CandidateID != "" || observation.LinkID != "" ||
			(observation.Action != "hysteria2_tls" && observation.Action != "hysteria2_echo" && observation.Action != "wireguard_dns" && observation.Action != "wireguard_echo") || err != nil || !contractHost(host) || portErr != nil || number < 1 || number > 65535 ||
			net.JoinHostPort(host, strconv.Itoa(number)) != observation.Target {
			return errors.New("resource observation is invalid")
		}
	default:
		return errors.New("observation level is invalid")
	}
	return nil
}

// Valid observations contain no NUL in these fields, so tuple order is exactly
// the signed report's existing NUL-delimited order without joining two strings
// for every adjacent comparison.
func compareObservationOrder(left, right Observation) int {
	a := [...]string{left.NetworkGeneration, left.Level, left.ServiceID, left.CandidateID, left.ResourceID, left.LinkID, left.Target, left.Action, left.SpecDigest}
	b := [...]string{right.NetworkGeneration, right.Level, right.ServiceID, right.CandidateID, right.ResourceID, right.LinkID, right.Target, right.Action, right.SpecDigest}
	for index := range a {
		if order := strings.Compare(a[index], b[index]); order != 0 {
			return order
		}
	}
	return 0
}

// ValidateReportObservations checks the complete collection before a producer
// projects its sample window. Expiry never weakens canonical report validation.
func ValidateReportObservations(observations []Observation, networkGeneration string) error {
	if observations == nil || ValidateID(networkGeneration) != nil {
		return errors.New("report observations or network generation are invalid")
	}
	for index, observation := range observations {
		if observation.Validate() != nil || observation.NetworkGeneration != networkGeneration || index > 0 && compareObservationOrder(observations[index-1], observation) >= 0 {
			return errors.New("report observations are invalid or not uniquely sorted")
		}
	}
	return nil
}

type DeviceReport struct {
	ServicePolicyIDs          *map[string]string          `json:"service_policy_ids,omitempty"`
	EnabledInternetServiceIDs *[]string                   `json:"enabled_internet_service_ids,omitempty"`
	LANPolicyIDs              map[string]string           `json:"lan_policy_ids,omitempty"`
	PolicyID                  string                      `json:"policy_id,omitempty"`
	WireGuardCounters         *WireGuardCounters          `json:"wireguard_counters,omitempty"`
	Multipath                 *protocol.MultipathReadback `json:"multipath,omitempty"`
	Schema                    int                         `json:"schema"`
	NetworkID                 string                      `json:"network_id"`
	DeviceID                  string                      `json:"device_id"`
	ReportSequence            U64                         `json:"report_sequence"`
	ViewDigest                string                      `json:"view_digest"`
	NetworkGeneration         string                      `json:"network_generation"`
	ReportedAt                int64                       `json:"reported_at"`
	Selections                []ReportSelection           `json:"selections"`
	Preference                *ReportPreference           `json:"preference,omitempty"`
	PolicyChoices             *[]PolicyChoice             `json:"policy_choices,omitempty"`
	LocalNetworks             *[]LocalNetworkPrefix       `json:"local_networks,omitempty"`
	Observations              []Observation               `json:"observations"`
	Runtime                   RuntimeReadback             `json:"runtime"`
	Components                []ComponentReadback         `json:"components"`
	Signature                 string                      `json:"signature"`
}

func (report DeviceReport) unsigned() map[string]any {
	value := map[string]any{"schema": report.Schema, "network_id": report.NetworkID, "device_id": report.DeviceID, "report_sequence": report.ReportSequence, "view_digest": report.ViewDigest, "network_generation": report.NetworkGeneration, "reported_at": report.ReportedAt, "selections": report.Selections, "observations": report.Observations, "runtime": report.Runtime, "components": report.Components}
	if report.PolicyID != "" {
		value["policy_id"] = report.PolicyID
	}
	if report.LANPolicyIDs != nil {
		value["lan_policy_ids"] = report.LANPolicyIDs
	}
	if report.ServicePolicyIDs != nil && report.EnabledInternetServiceIDs != nil {
		value["service_policy_ids"] = *report.ServicePolicyIDs
		value["enabled_internet_service_ids"] = *report.EnabledInternetServiceIDs
	}
	if report.WireGuardCounters != nil {
		value["wireguard_counters"] = *report.WireGuardCounters
	}
	if report.Multipath != nil {
		value["multipath"] = *report.Multipath
	}
	if report.Preference != nil {
		value["preference"] = *report.Preference
	}
	if report.PolicyChoices != nil {
		value["policy_choices"] = *report.PolicyChoices
	}
	if report.LocalNetworks != nil {
		value["local_networks"] = *report.LocalNetworks
	}
	return value
}

func (report DeviceReport) validateFields() error {
	if report.Schema != 3 || ValidateID(report.NetworkID) != nil || ValidateID(report.DeviceID) != nil || report.DeviceID == "direct" || report.ReportSequence == 0 || ValidateDigest(report.ViewDigest) != nil || ValidateID(report.NetworkGeneration) != nil || !validateTime(report.ReportedAt) || report.Selections == nil || report.Observations == nil || report.Components == nil || report.Runtime.Validate() != nil {
		return errors.New("device report is invalid")
	}
	if report.Runtime.PermissionViewDigest != "" && report.Runtime.PermissionViewDigest != report.ViewDigest {
		return errors.New("permission readback belongs to another reported View")
	}
	if report.WireGuardCounters != nil && (report.WireGuardCounters.Validate() != nil || report.Runtime.State != "running" || report.Runtime.AppliedViewDigest != report.ViewDigest) {
		return errors.New("WG counters require the actual applied running instance")
	}
	if report.Multipath != nil {
		if report.Multipath.Validate() != nil || report.Multipath.ObservedAt > report.ReportedAt ||
			report.Runtime.State != "running" || report.Runtime.AppliedViewDigest != report.ViewDigest {
			return errors.New("multipath observation requires the actual running View")
		}
		for _, path := range report.Multipath.Paths {
			if report.SelectedPolicy(path.ServiceID) != path.PolicyID {
				return errors.New("multipath path is outside the reported Service choice")
			}
		}
	}
	if report.Preference != nil && report.Preference.Validate() != nil {
		return errors.New("device report preference is invalid")
	}
	if report.LANPolicyIDs != nil {
		if len(report.LANPolicyIDs) == 0 || report.PolicyChoices != nil || report.Preference != nil {
			return errors.New("invalid independent LAN choices")
		}
		for service, policy := range report.LANPolicyIDs {
			if ValidateID(service) != nil || ValidateID(policy) != nil {
				return errors.New("invalid LAN choice identity")
			}
		}
	}
	if report.PolicyID != "" && (ValidateID(report.PolicyID) != nil || report.PolicyChoices != nil || report.Preference != nil) {
		return errors.New("current Policy cannot be combined with historical preferences")
	}
	if report.PolicyChoices != nil && (ValidatePolicyChoices(*report.PolicyChoices) != nil || report.Preference != nil) {
		return errors.New("invalid or ambiguous current policy choices")
	}
	if report.ServicePolicyIDs != nil || report.EnabledInternetServiceIDs != nil {
		if report.ServicePolicyIDs == nil || *report.ServicePolicyIDs == nil || report.EnabledInternetServiceIDs == nil || validateIDSet(*report.EnabledInternetServiceIDs) != nil ||
			report.PolicyID != "" || report.LANPolicyIDs != nil || report.PolicyChoices != nil || report.Preference != nil {
			return errors.New("invalid per-Service report preference")
		}
		for service, policy := range *report.ServicePolicyIDs {
			if ValidateID(service) != nil || ValidateID(policy) != nil {
				return errors.New("invalid reported Service or Policy identity")
			}
		}
		for _, service := range *report.EnabledInternetServiceIDs {
			if (*report.ServicePolicyIDs)[service] == "" {
				return errors.New("enabled Internet Service lacks a saved choice")
			}
		}
	}

	if report.LocalNetworks != nil {
		if *report.LocalNetworks == nil {
			return errors.New("local network report must be an explicit prefix collection")
		}
		for i, text := range *report.LocalNetworks {
			if _, err := localNetworkPrefix(text.Prefix); err != nil || i > 0 && (*report.LocalNetworks)[i-1].Prefix >= text.Prefix {
				return errors.New("local network report prefixes are invalid or not uniquely sorted")
			}
		}
	}
	for index, selection := range report.Selections {
		if ValidateID(selection.ServiceID) != nil || ValidateDigest(selection.CandidateID) != nil || selection.PolicyID != "" && ValidateID(selection.PolicyID) != nil || report.PolicyChoices != nil && selection.PolicyID == "" || !validReportSelectionTarget(selection.Target) || (report.PolicyID != "" || report.LANPolicyIDs != nil || report.ServicePolicyIDs != nil) && (selection.PolicyID == "" || selection.PolicyID != report.SelectedPolicy(selection.ServiceID)) || index > 0 && report.Selections[index-1].ServiceID+"\x00"+report.Selections[index-1].Target >= selection.ServiceID+"\x00"+selection.Target {
			return errors.New("report selections are invalid or not uniquely sorted")
		}
	}
	if err := ValidateReportObservations(report.Observations, report.NetworkGeneration); err != nil {
		return err
	}
	for index, component := range report.Components {
		if component.Validate() != nil {
			return errors.New("report component is invalid")
		}
		if index > 0 {
			previous := report.Components[index-1]
			if previous.ComponentID > component.ComponentID || previous.ComponentID == component.ComponentID && previous.Platform >= component.Platform {
				return errors.New("report components are not uniquely sorted")
			}
		}
	}
	return nil
}

func (report DeviceReport) Validate() error {
	if err := report.validateFields(); err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(report.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != report.Signature {
		return errors.New("report signature is not canonical")
	}
	return nil
}
func (report DeviceReport) Verify(publicKey string) error {
	if err := report.Validate(); err != nil {
		return err
	}
	return verifyContractSignature(reportDomain, report.unsigned(), report.Signature, publicKey)
}
func SignDeviceReport(report DeviceReport, private ed25519.PrivateKey) (DeviceReport, error) {
	if report.Preference != nil || report.PolicyChoices != nil {
		return DeviceReport{}, errors.New("new reports cannot contain historical routing preferences")
	}
	for _, selection := range report.Selections {
		if selection.PolicyID == "" || selection.PolicyID != report.SelectedPolicy(selection.ServiceID) {
			return DeviceReport{}, errors.New("new report selections require their current Policy")
		}
		if selection.Target != "" {
			if _, _, _, err := protocol.ParseConnectionTargetKey(selection.Target); err != nil {
				return DeviceReport{}, errors.New("new reports require network-qualified target selections")
			}
		}
	}
	if len(private) != ed25519.PrivateKeySize {
		return DeviceReport{}, errors.New("report signing key is invalid")
	}
	if err := report.validateFields(); err != nil {
		return DeviceReport{}, err
	}
	message, err := signedContractBytes(reportDomain, report.unsigned())
	if err != nil {
		return DeviceReport{}, err
	}
	report.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	return report, nil
}

type DeviceReportResponse struct {
	Schema         int    `json:"schema"`
	ReportSequence U64    `json:"report_sequence"`
	Status         string `json:"status"`
}

func (response DeviceReportResponse) Validate() error {
	if response.Schema != 3 || response.ReportSequence == 0 || response.Status != "accepted" {
		return errors.New("report response is invalid")
	}
	return nil
}

// SelectedPolicy samples current local intent; it never grants that intent.
func (report DeviceReport) SelectedPolicy(serviceID string) string {
	if report.ServicePolicyIDs != nil {
		return (*report.ServicePolicyIDs)[serviceID]
	}
	if policy := report.LANPolicyIDs[serviceID]; policy != "" {
		return policy
	}
	return report.PolicyID
}
