package control

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// WebSnapshot is a redacted projection for the existing control UI. It is never
// accepted as an operation or used to restore authority.
type WebSnapshot struct {
	InternetRangeFrontier  *InternetRangeFrontier        `json:"range_frontier,omitempty"`
	ScopedInternet         bool                          `json:"scoped_internet,omitempty"`
	InternetRangeSummaries []InternetRangeSummary        `json:"internet_range_summaries,omitempty"`
	Members                []WebControlMember            `json:"members"`
	LocalNodeID            string                        `json:"local_node_id"`
	EndpointCertificates   []EndpointCertificateReadback `json:"endpoint_certificates"`
	WebEndpoints           []EndpointGeneration          `json:"web_endpoints"`
	WebsiteGenerations     []EndpointGeneration          `json:"website_generations"`
	WebsiteRequests        []WebsiteRequestSummary       `json:"website_requests"`
	WebsiteConnection      *EndpointGeneration           `json:"website_connection,omitempty"`
	PublicTrust            []PublicTrust                 `json:"public_trust"`
	DNSRecords             []DNSRecord                   `json:"dns_records"`
	Schema                 int                           `json:"schema"`
	NetworkID              string                        `json:"network_id"`
	ControlConfigID        string                        `json:"control_config_id"`
	FactFrontier           []FactFrontier                `json:"fact_frontier"`
	Targets                []TargetState                 `json:"targets"`
	Capabilities           WebCapabilities               `json:"capabilities"`
	UIState                WebUIState                    `json:"ui_state"`
	Devices                []Device                      `json:"devices"`
	Links                  []Link                        `json:"links"`
	Paths                  []Path                        `json:"paths"`
	Policies               []NetworkPolicy               `json:"policies"`
	PolicyInvites          []WebPolicyInvite             `json:"policy_invites"`
	Services               []Service                     `json:"services"`
	NodeServiceRoutes      []WebNodeServiceRoute         `json:"node_service_routes,omitempty"`
	LocalNetworkConflicts  []string                      `json:"local_network_conflicts"`
	Releases               []Release                     `json:"releases"`
	Publisher              *PublisherStatus              `json:"publisher,omitempty"`
	Deployments            []Deployment                  `json:"deployments"`
	Administrators         []WebAdministrator            `json:"administrators"`
}

type WebNodeServiceRoute struct {
	NodeServiceRoute
	Channel   string `json:"channel"`
	Transport string `json:"transport,omitempty"`
}

type WebControlMember struct {
	ControlID string `json:"control_id"`
	NodeID    string `json:"node_id"`
	KeyID     string `json:"key_id"`
}

type WebAdministrator struct {
	ID          string `json:"id"`
	Subject     string `json:"subject"`
	Fingerprint string `json:"fingerprint"`
	NotBefore   string `json:"not_before"`
	NotAfter    string `json:"not_after"`
}

type WebCapabilities struct {
	Credential    string   `json:"credential"`
	Admin         bool     `json:"admin"`
	Operations    []string `json:"operations"`
	MemberChanges bool     `json:"member_changes"`
}

type WebWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type WebUIState struct {
	LocalWritable bool         `json:"local_writable"`
	Warnings      []WebWarning `json:"warnings"`
}

func warningCode(message string) string {
	known := []struct{ text, code string }{
		{"deployment readback", "publisher_observation_unavailable"},
		{"release catalog", "release_catalog_unavailable"},
		{"event history", "event_history_unavailable"},
		{"conflicts with", "reserved_identity_conflict"},
	}
	lower := strings.ToLower(message)
	for _, value := range known {
		if strings.Contains(lower, value.text) {
			return value.code
		}
	}
	sum := sha256.Sum256([]byte(message))
	return "warning_" + hex.EncodeToString(sum[:6])
}

func snapshotWarnings(messages []string) []WebWarning {
	byCode := map[string]string{}
	for _, message := range messages {
		if strings.TrimSpace(message) != "" {
			byCode[warningCode(message)] = message
		}
	}
	codes := make([]string, 0, len(byCode))
	for code := range byCode {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	result := make([]WebWarning, 0, len(codes))
	for _, code := range codes {
		result = append(result, WebWarning{Code: code, Message: byCode[code]})
	}
	return result
}

func buildWebSnapshot(projection Projection, admin, local, writable bool, releases ...ReleaseSet) WebSnapshot {
	return buildWebSnapshotUsing(projection, admin, local, writable, func(id string) (DeviceView, error) {
		return ProjectDeviceView(projection, id, releases...)
	}, releases...)
}

func buildWebSnapshotUsing(projection Projection, admin, local, writable bool, viewFor func(string) (DeviceView, error), releases ...ReleaseSet) WebSnapshot {
	members := []WebControlMember{}
	for _, member := range projection.Config.Members {
		key, _ := KeyID(member.PublicKey)
		members = append(members, WebControlMember{member.ControlID, member.NodeID, key})
	}
	capabilities := WebCapabilities{Credential: "none", Admin: admin, Operations: []string{}}
	if admin {
		capabilities.Credential = "admin"
	}
	if local {
		capabilities.Credential = "local_admin"
	}
	if admin && writable {
		capabilities.Operations = []string{"admin_certificate.delete", "admin_certificate.put", "conflict.resolve", "device.delete", "device.put", "device.revoke", "dns_record.delete", "dns_record.put", "endpoint.put", "expected_component.delete", "expected_component.put", "invite.cancel", "invite.issue", "policy.delete", "policy.put", "public_trust.delete", "public_trust.put", "service.delete", "service.put"}
		if projection.scopeOwnership == nil {
			capabilities.Operations = append(capabilities.Operations, "scope_ownership.initialize")
		} else {
			capabilities.Operations = append(capabilities.Operations, "node_name.put")
		}
		sort.Strings(capabilities.Operations)
	}
	devices := projectWebDevices(projection, releases...)
	warnings := []WebWarning{}
	webEndpoints, websiteErr := WebsiteEndpoints(projection)
	if websiteErr != nil {
		warnings = append(warnings, WebWarning{Code: "website_endpoint_conflict", Message: "Website entry ports conflict; control.loom has no address projection."})
	}
	for _, device := range devices {
		if device.ComponentError != "" {
			warnings = append(warnings, WebWarning{Code: "expected_component_unavailable", Message: device.ID + ": " + device.ComponentError})
		}
	}
	for _, target := range projection.Targets {
		if target.Conflicted {
			warnings = append(warnings, WebWarning{Code: "conflicting_facts", Message: target.TargetKind + " " + target.TargetID + " has conflicting changes."})
		}
	}
	for _, item := range projection.InvalidMaterials {
		warnings = append(warnings, WebWarning{Code: "invalid_fact", Message: item.MaterialID + ": " + item.Reason})
	}
	lanConflicts := []string{}
	for id := range LocalNetworkConflicts(projection.NetworkIntent) {
		lanConflicts = append(lanConflicts, id)
	}
	sort.Strings(lanConflicts)
	if len(projection.PendingMaterialIDs) > 0 {
		warnings = append(warnings, WebWarning{Code: "missing_dependencies", Message: "Some authenticated facts await their dependencies; affected targets are unavailable."})
	}
	return WebSnapshot{Schema: 3, NetworkID: projection.NetworkID, ControlConfigID: projection.ControlConfigID, Members: members,
		InternetRangeFrontier: projection.InternetRangeFrontier, InternetRangeSummaries: projection.InternetRangeSummaries, ScopedInternet: projection.InternetRanges != nil,
		EndpointCertificates: []EndpointCertificateReadback{},
		FactFrontier:         append([]FactFrontier{}, projection.Frontier...), Targets: append([]TargetState{}, projection.Targets...),
		Capabilities: capabilities, UIState: WebUIState{LocalWritable: writable, Warnings: warnings},
		Devices: devices, Links: projectWebLinks(projection), Paths: projectWebPathsUsing(projection, viewFor), Policies: append([]NetworkPolicy{}, projection.NetworkIntent.Policies...),
		PolicyInvites: []WebPolicyInvite{},
		DNSRecords:    append([]DNSRecord{}, projection.NetworkIntent.DNSRecords...),
		PublicTrust:   append([]PublicTrust{}, projection.NetworkIntent.PublicTrust...),
		WebEndpoints:  append([]EndpointGeneration{}, webEndpoints...),
		Services:      append([]Service{}, projection.NetworkIntent.Services...), NodeServiceRoutes: projectWebNodeServiceRoutes(projection), LocalNetworkConflicts: lanConflicts, Releases: []Release{}, Deployments: []Deployment{},
		Administrators: projectWebAdministrators(projection)}
}
