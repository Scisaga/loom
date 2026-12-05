// Package control implements the single signed-fact authority. These values
// are public UI projections and never persistence or authority inputs.
package control

import "loom/protocol"

type Device struct {
	WireGuardPublicKey string              `json:"wireguard_public_key,omitempty"`
	ExpectedComponents []ComponentReadback `json:"expected_components"`
	ExpectedReferences []ExpectedComponent `json:"expected_component_references"`
	ComponentError     string              `json:"component_error,omitempty"`

	PolicyIDs           []string        `json:"policy_ids"`
	DistributionURLs    []string        `json:"distribution_urls"`
	DNSServers          []string        `json:"dns_servers"`
	Dependencies        []string        `json:"dependencies"`
	Conflicted          bool            `json:"conflicted"`
	Deleted             bool            `json:"deleted"`
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	DomainName          string          `json:"domain_name,omitempty"`
	Platform            string          `json:"platform,omitempty"`
	Roles               []string        `json:"roles"`
	Endpoint            string          `json:"endpoint,omitempty"`
	Authorized          bool            `json:"authorized"`
	Availability        string          `json:"availability"`
	EnrollmentID        string          `json:"enrollment_id,omitempty"`
	Enrollment          string          `json:"enrollment,omitempty"`
	EnrollmentReadiness string          `json:"enrollment_readiness,omitempty"`
	WaitingFor          []string        `json:"waiting_for,omitempty"`
	ViewDigest          string          `json:"view_digest,omitempty"`
	Presence            string          `json:"presence,omitempty"`
	RuntimeState        string          `json:"runtime_state,omitempty"`
	Components          string          `json:"components,omitempty"`
	Deployment          string          `json:"deployment,omitempty"`
	LastReportAt        string          `json:"last_report_at,omitempty"`
	Direction           string          `json:"direction,omitempty"`
	EgressCapable       bool            `json:"egress_capable,omitempty"`
	Location            string          `json:"location,omitempty"`
	Evidence            *DeviceEvidence `json:"evidence,omitempty"`
}

type DeviceEvidence struct {
	Multipath                 *protocol.MultipathReadback `json:"multipath,omitempty"`
	ServicePolicyIDs          *map[string]string          `json:"service_policy_ids,omitempty"`
	EnabledInternetServiceIDs *[]string                   `json:"enabled_internet_service_ids,omitempty"`
	Freshness                 string                      `json:"freshness"`
	CurrentUntil              int64                       `json:"current_until,omitempty"`
	LocalNetworks             *[]LocalNetworkPrefix       `json:"local_networks,omitempty"`
	PolicyID                  string                      `json:"policy_id,omitempty"`
	LANPolicyIDs              map[string]string           `json:"lan_policy_ids,omitempty"`
	ReportedAt                string                      `json:"reported_at"`
	ReportSequence            U64                         `json:"report_sequence"`
	ViewDigest                string                      `json:"view_digest"`
	NetworkGeneration         string                      `json:"network_generation"`
	Selections                []ReportSelection           `json:"selections,omitempty"`
	Runtime                   *RuntimeReadback            `json:"runtime,omitempty"`
	Components                []ComponentReadback         `json:"components,omitempty"`
	Measurements              []WebObservation            `json:"measurements,omitempty"`
}

// WebObservation preserves the reported sample and adds only its display bound.
// It is never signed, persisted, or accepted as a device report.
type WebObservation struct {
	Observation
	CurrentUntil int64 `json:"current_until,omitempty"`
}

type Link struct {
	ID             string `json:"id,omitempty"`
	FromResourceID string `json:"from_resource_id"`
	ResourceID     string `json:"resource_id"`
	SpecDigest     string `json:"spec_digest"`
	From           string `json:"from"`
	To             string `json:"to"`
	Transport      string `json:"transport"`
	DialPort       int    `json:"dial_port,omitempty"`
	Authorized     bool   `json:"authorized"`
	Availability   string `json:"availability"`
	CurrentUntil   int64  `json:"current_until,omitempty"`
	RoundTripMS    *int64 `json:"round_trip_ms,omitempty"`
	ObservedAt     int64  `json:"observed_at,omitempty"`
}

type Path struct {
	PathBasis            string   `json:"path_basis,omitempty"`
	PolicyID             string   `json:"policy_id"`
	CandidateID          string   `json:"candidate_id,omitempty"`
	ServiceID            string   `json:"service_id"`
	SpecDigest           string   `json:"spec_digest"`
	FirstResourceID      string   `json:"first_resource_id"`
	FirstTransport       string   `json:"first_transport"`
	FirstDialPort        int      `json:"first_dial_port,omitempty"`
	FirstProbeSpecDigest string   `json:"first_probe_spec_digest,omitempty"`
	LinkIDs              []string `json:"link_ids"`
	Targets              []string `json:"targets"`
	Device               string   `json:"device"`
	Scope                string   `json:"scope,omitempty"`
	FinalExit            string   `json:"final_exit"`
	Chain                []string `json:"chain"`
	Selected             bool     `json:"selected"`
	Availability         string   `json:"availability"`
	CurrentUntil         int64    `json:"current_until,omitempty"`
}

type Release struct {
	CatalogGeneration U64                 `json:"catalog_generation"`
	Audience          string              `json:"audience"`
	CatalogDigest     string              `json:"catalog_digest"`
	ManifestDigest    string              `json:"manifest_digest"`
	Components        []ComponentReadback `json:"components"`

	Path         string       `json:"path"`
	Name         string       `json:"name"`
	Title        string       `json:"title"`
	Platform     string       `json:"platform"`
	Arch         string       `json:"arch"`
	Variant      string       `json:"variant"`
	Version      string       `json:"version"`
	SourceCommit string       `json:"source_commit"`
	SHA256       string       `json:"sha256"`
	Size         int64        `json:"size"`
	Signing      string       `json:"signing"`
	URL          string       `json:"url"`
	Checksum     *ReleaseFile `json:"checksum,omitempty"`
	Signature    *ReleaseFile `json:"signature,omitempty"`
	Manifest     *ReleaseFile `json:"manifest,omitempty"`
	SBOM         *ReleaseFile `json:"sbom,omitempty"`
}

type ReleaseFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
}

// Deployment is a read-only comparison between the signed publisher target
// and a device's independently signed application readback. It never grants
// authority and it is deliberately absent from Material.
type Deployment struct {
	Device           string `json:"device"`
	Generation       uint64 `json:"generation"`
	TargetSnapshot   string `json:"target_snapshot,omitempty"`
	AppliedSnapshot  string `json:"applied_snapshot,omitempty"`
	PublisherAt      string `json:"publisher_at"`
	DeviceReportedAt string `json:"device_reported_at,omitempty"`
	Stage            string `json:"stage"`
	Status           string `json:"status"`
	Detail           string `json:"detail"`
}

type PublisherStatus struct {
	ObservedAt      string `json:"observed_at"`
	IntervalSeconds int64  `json:"interval_seconds"`
	Generation      uint64 `json:"generation"`
	Snapshot        string `json:"snapshot"`
	Commit          string `json:"commit"`
	Binary          string `json:"binary,omitempty"`
	Status          string `json:"status"`
	Distribution    string `json:"distribution"`
}
