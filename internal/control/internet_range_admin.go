package control

import (
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"loom/protocol"
)

type InternetRangeSummary struct {
	InternetRangeReference
	Mode    string               `json:"mode"`
	Domains int                  `json:"domains"`
	IPv4    int                  `json:"ipv4"`
	IPv6    int                  `json:"ipv6"`
	Added   int                  `json:"added"`
	Removed int                  `json:"removed"`
	Preset  *InternetRangePreset `json:"preset,omitempty"`
}

func rangeRuleFamily(rule protocol.InternetRule) string {
	value := string(rule)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4() {
			return "ipv4"
		}
		return "ipv6"
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		if address, err := netip.ParseAddr(host); err == nil {
			if address.Is4() {
				return "ipv4"
			}
			return "ipv6"
		}
	}
	return "domain"
}

func summarizeInternetRange(ref InternetRangeReference, manifest protocol.InternetRangeManifest, definition InternetRangeDefinition) InternetRangeSummary {
	value := InternetRangeSummary{InternetRangeReference: ref, Mode: "group", Added: len(definition.Additions), Removed: len(definition.Removals), Preset: definition.Preset}
	if ref.IsDefault() {
		value.Mode = "default"
	} else if manifest.AllowsAuto() {
		value.Mode = "endpoint"
	}
	for _, rule := range manifest.Rules {
		switch rangeRuleFamily(rule) {
		case "domain":
			value.Domains++
		case "ipv4":
			value.IPv4++
		case "ipv6":
			value.IPv6++
		}
	}
	return value
}

func projectScopedPolicy(projection Projection, service Service, policy NetworkPolicy) bool {
	if !service.HasInternetScope() {
		return service.Kind != "internet" || projection.InternetRanges == nil
	}
	for _, summary := range projection.InternetRangeSummaries {
		if summary.ServiceID == service.ID {
			return summary.Mode == "endpoint" || policy.ValidateForInternetRange(emptyInternetRangeManifest()) == nil
		}
	}
	return false
}

type internetRangeAdminView struct {
	ref        InternetRangeReference
	service    Service
	target     TargetState
	position   InternetRangePosition
	manifest   protocol.InternetRangeManifest
	definition InternetRangeDefinition
	policies   []NetworkPolicy
	summary    InternetRangeSummary
	confirmed  map[string]protocol.InternetRangeManifest
}

func (view internetRangeAdminView) rangeEdit(definition InternetRangeDefinition, delta InternetRangeDelta) (InternetRangeEdit, bool) {
	edit := InternetRangeEdit{ServiceID: view.ref.ServiceID, Definition: &definition, Delta: delta}
	if delta.BaseDigest != emptyInternetRangeManifestDigest && delta.ResultDigest == emptyInternetRangeManifestDigest {
		edit.Metadata = &InternetServiceMetadata{Name: view.service.Name}
		return edit, len(view.service.ProbeURLs) != 0
	}
	return edit, false
}

func (a *Authority) rangeAdminView(serviceID string) (internetRangeAdminView, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	projection := a.projection
	if a.blocked != nil || projection.InternetRanges == nil || ValidateID(serviceID) != nil {
		return internetRangeAdminView{}, errors.New("Internet Service scope is unavailable")
	}
	for _, ref := range *projection.InternetRanges {
		if ref.ServiceID != serviceID {
			continue
		}
		value := internetRangeAdminView{ref: ref, position: a.rangePositionLocked(), policies: projection.NetworkIntent.Policies, confirmed: a.internetRanges.byService}
		for _, service := range projection.NetworkIntent.Services {
			if service.ID == serviceID {
				value.service = service
				break
			}
		}
		value.target, _ = projection.CurrentTarget("service", serviceID)
		var stored bool
		value.manifest, stored = a.internetRanges.byService[serviceID]
		if !stored {
			value.manifest = emptyInternetRangeManifest()
			value.definition = InternetRangeDefinition{Additions: []protocol.InternetRule{}, Removals: []protocol.InternetRule{}}
		} else {
			value.definition = a.internetRanges.definitions[serviceID]
		}
		for _, summary := range projection.InternetRangeSummaries {
			if summary.ServiceID == serviceID {
				value.summary = summary
				break
			}
		}
		return value, nil
	}
	return internetRangeAdminView{}, errors.New("Internet Service scope is unavailable")
}

type internetRangeRow struct {
	Rule   protocol.InternetRule `json:"rule"`
	Family string                `json:"family"`
	Source string                `json:"source"`
}

type internetRangeCursor struct {
	Filter string                `json:"filter"`
	After  protocol.InternetRule `json:"after"`
}

func (server *Server) serviceRangePage(w http.ResponseWriter, r *http.Request) {
	value, err := server.Runtime.Authority.rangeAdminView(r.PathValue("service"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	query := r.URL.Query()
	for key, items := range query {
		if len(items) != 1 || key != "q" && key != "family" && key != "source" && key != "cursor" {
			http.Error(w, "unknown range filter", http.StatusBadRequest)
			return
		}
	}
	q, family, source := strings.ToLower(strings.TrimSpace(query.Get("q"))), query.Get("family"), query.Get("source")
	if len(q) > 253 || family != "" && family != "domain" && family != "ipv4" && family != "ipv6" || source != "" && source != "manual" && source != "preset" && source != "removed" {
		http.Error(w, "invalid range filter", http.StatusBadRequest)
		return
	}
	filter := endpointByteDigest([]byte(strings.Join([]string{value.ref.ServiceID, value.ref.Digest, q, family, source}, "\x00")))
	var after protocol.InternetRule
	if cursor := query.Get("cursor"); cursor != "" {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		var position internetRangeCursor
		if err != nil || DecodeCanonical(decoded, &position, ContractDecodeLimits{MaxBytes: 1024, MaxDepth: 8, MaxItems: 8}) != nil || position.Filter != filter {
			http.Error(w, "range version or filter changed", http.StatusConflict)
			return
		}
		after = position.After
	}
	rules := value.manifest.Rules
	if source == "removed" {
		rules = value.definition.Removals
	}
	start, found := slices.BinarySearch(rules, after)
	if found {
		start++
	}
	rows := []internetRangeRow{}
	next := ""
	for _, rule := range rules[start:] {
		if !strings.Contains(string(rule), q) {
			continue
		}
		kind := rangeRuleFamily(rule)
		if family != "" && family != kind {
			continue
		}
		origin := "preset"
		if _, manual := slices.BinarySearch(value.definition.Additions, rule); manual {
			origin = "manual"
		}
		if source == "removed" {
			origin = "removed"
		} else if source != "" && origin != source {
			continue
		}
		if len(rows) == 50 {
			body, _ := CanonicalEncode(internetRangeCursor{Filter: filter, After: rows[49].Rule})
			next = base64.RawURLEncoding.EncodeToString(body)
			break
		}
		rows = append(rows, internetRangeRow{Rule: rule, Family: kind, Source: origin})
	}
	writeCanonical(w, http.StatusOK, map[string]any{"digest": value.ref.Digest, "reviewed_material_ids": value.target.MaterialIDs, "rows": rows, "next": next,
		"counts": map[string]any{"mode": value.summary.Mode, "domains": value.summary.Domains, "ipv4": value.summary.IPv4, "ipv6": value.summary.IPv6, "added": value.summary.Added, "removed": value.summary.Removed}})
}

func (server *Server) serviceRangeExport(w http.ResponseWriter, r *http.Request) {
	value, err := server.Runtime.Authority.rangeAdminView(r.PathValue("service"))
	if err != nil || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="internet-range.json"`)
	writeCanonical(w, http.StatusOK, value.manifest)
}

type internetRangeRowEdit struct {
	RequestID string   `json:"request_id"`
	Digest    string   `json:"digest"`
	Reviewed  []string `json:"reviewed_material_ids"`
	Action    string   `json:"action"`
	Rule      string   `json:"rule"`
}

type internetRangeDeleteRequest struct {
	RequestID string   `json:"request_id"`
	Digest    string   `json:"digest"`
	Reviewed  []string `json:"reviewed_material_ids"`
}

func (request internetRangeDeleteRequest) Validate() error {
	if ValidateID(request.RequestID) != nil || ValidateDigest(request.Digest) != nil || validateDigests(request.Reviewed) != nil {
		return errors.New("invalid reviewed Internet Service deletion")
	}
	return nil
}

func (server *Server) serviceRangeDelete(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); !localAdmin(r) && origin != "" && origin != "https://"+r.Host {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	var request internetRangeDeleteRequest
	if !readDeviceJSON(w, r, &request) {
		return
	}
	serviceID := r.PathValue("service")
	if ValidateID(serviceID) != nil || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	authority := server.Runtime.Authority
	if cert, found := authority.rangeCertificateForRequest(request.RequestID); found {
		services := cert.Proposal.Services
		if len(services) != 1 || services[0].ServiceID != serviceID || services[0].BeforeDigest != request.Digest || services[0].AfterDigest != "" || !slices.Equal(services[0].ReviewedMaterialIDs, request.Reviewed) {
			writeRangeError(w, errors.New("request identity already names another reviewed change"))
			return
		}
		writeCanonical(w, http.StatusOK, cert)
		return
	}
	value, err := authority.rangeAdminView(serviceID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if len(value.manifest.Rules) == 0 || value.ref.Digest != request.Digest || !slices.Equal(value.target.MaterialIDs, request.Reviewed) {
		writeRangeError(w, errors.New("reviewed range or Service metadata changed"))
		return
	}
	delta, err := DiffInternetRanges(value.manifest, emptyInternetRangeManifest())
	if err != nil {
		writeRangeError(w, err)
		return
	}
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{{ServiceID: serviceID, Delta: delta}}}
	changes, err := edits.Digest()
	if err != nil {
		writeRangeError(w, err)
		return
	}
	proposal := InternetRangeProposal{Schema: 3, Position: value.position, RequestID: request.RequestID, ChangesDigest: changes,
		Services: []InternetRangeServiceChange{{ServiceID: serviceID, BeforeDigest: request.Digest, ReviewedMaterialIDs: request.Reviewed}}}
	certificate, err := server.Runtime.ChangeInternetRange(r.Context(), InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits}}, server.now())
	if err != nil {
		writeRangeError(w, err)
		return
	}
	writeCanonical(w, http.StatusOK, certificate)
}

func (edit internetRangeRowEdit) Validate() error {
	if ValidateID(edit.RequestID) != nil || ValidateDigest(edit.Digest) != nil || validateDigests(edit.Reviewed) != nil || len(edit.Rule) == 0 || len(edit.Rule) > 2048 ||
		edit.Action != "add" && edit.Action != "remove" && edit.Action != "restore" {
		return errors.New("invalid Internet range row edit")
	}
	return nil
}

func (server *Server) serviceRangeEditPreview(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); !localAdmin(r) && origin != "" && origin != "https://"+r.Host {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	var edit internetRangeRowEdit
	if !readDeviceJSON(w, r, &edit) {
		return
	}
	authority := server.Runtime.Authority
	value, err := authority.rangeAdminView(r.PathValue("service"))
	if err != nil || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if edit.Digest != value.ref.Digest || !slices.Equal(edit.Reviewed, value.target.MaterialIDs) {
		http.Error(w, "reviewed Service metadata or range changed", http.StatusConflict)
		return
	}
	rule, err := protocol.NormalizeInternetRule(edit.Rule)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	definition := value.definition
	definition.Additions, definition.Removals = slices.Clone(definition.Additions), slices.Clone(definition.Removals)
	_, exists := slices.BinarySearch(value.manifest.Rules, rule)
	addedAt, manual := slices.BinarySearch(definition.Additions, rule)
	removedAt, removed := slices.BinarySearch(definition.Removals, rule)
	switch {
	case edit.Action == "remove" && exists && manual:
		definition.Additions = slices.Delete(definition.Additions, addedAt, addedAt+1)
	case edit.Action == "remove" && exists:
		definition.Removals = slices.Insert(definition.Removals, removedAt, rule)
	case (edit.Action == "restore" || edit.Action == "add") && removed:
		definition.Removals = slices.Delete(definition.Removals, removedAt, removedAt+1)
	case edit.Action == "add" && !exists:
		definition.Additions = slices.Insert(definition.Additions, addedAt, rule)
	default:
		http.Error(w, "the rule already has the requested state", http.StatusConflict)
		return
	}
	next, err := compileInternetRange(definition, func(source InternetRangeSource) ([]byte, error) {
		path, err := rangeOriginalPath(authority.root, "sources", source.Digest)
		if err != nil {
			return nil, err
		}
		return readProtectedControlFile(path)
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if edit.Action == "remove" && manual {
		if offset, retainedByPreset := slices.BinarySearch(next.Rules, rule); retainedByPreset {
			definition.Removals = slices.Insert(definition.Removals, removedAt, rule)
			next.Rules = slices.Delete(next.Rules, offset, offset+1)
		}
	}
	incompatible := []string{}
	for _, policy := range value.policies {
		if policy.ServiceID == value.ref.ServiceID && policy.Action == "allow" && policy.ValidateForInternetRange(next) != nil {
			incompatible = append(incompatible, policy.ID)
		}
	}
	delta, err := DiffInternetRanges(value.manifest, next)
	if err != nil || delta.BaseDigest == delta.ResultDigest {
		http.Error(w, "edit does not change the active range", http.StatusConflict)
		return
	}
	rangeEdit, clearsProbes := value.rangeEdit(definition, delta)
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{rangeEdit}}
	changes, err := edits.Digest()
	if err != nil {
		http.Error(w, "range edit is not canonical", http.StatusConflict)
		return
	}
	proposal := InternetRangeProposal{Schema: 3, Position: value.position, RequestID: edit.RequestID, ChangesDigest: changes,
		Services: []InternetRangeServiceChange{{ServiceID: value.ref.ServiceID, BeforeDigest: delta.BaseDigest, AfterDigest: delta.ResultDigest, ReviewedMaterialIDs: edit.Reviewed}}}
	operation := InternetRangeOperation{Schema: 3, Operation: "internet_range.put", Payload: InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits}}}
	writeCanonical(w, http.StatusOK, map[string]any{"operation": operation, "incompatible_policy_ids": incompatible, "clears_probe_urls": clearsProbes})
}

func (server *Server) serviceRangeTarget(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	deviceID := query.Get("device")
	port, portErr := strconv.ParseUint(query.Get("port"), 10, 16)
	host, hostErr := protocol.NormalizeInternetTarget(query.Get("host"))
	if len(query) != 3 || len(query["device"]) != 1 || len(query["port"]) != 1 || len(query["host"]) != 1 ||
		ValidateID(deviceID) != nil || portErr != nil || port == 0 || hostErr != nil {
		http.Error(w, "provide a device, domain or IP address, and port", http.StatusBadRequest)
		return
	}
	if !(ServiceMatcher{Kind: "public_internet"}).Matches(host) {
		writeCanonical(w, http.StatusOK, map[string]string{"status": "outside_internet"})
		return
	}
	request, err := server.newDeviceConfigRequest()
	if err != nil || server.Runtime.Reports == nil {
		http.Error(w, "current device evidence unavailable", http.StatusServiceUnavailable)
		return
	}
	view, digest, err := request.view(r.Context(), deviceID)
	if err != nil || view.InternetRanges == nil {
		http.NotFound(w, r)
		return
	}
	reports, err := server.Runtime.Reports.Latest(r.Context())
	if err != nil {
		http.Error(w, "current device reports unavailable", http.StatusServiceUnavailable)
		return
	}
	var evidence *DeviceReport
	for _, report := range reports {
		if report.DeviceID != deviceID || report.ViewDigest != digest || report.ServicePolicyIDs == nil {
			continue
		}
		if err := verifyCurrentReportUsingDigest(report, request.input.projection, func(id string) (DeviceView, string, error) {
			if id != deviceID {
				return DeviceView{}, "", errors.New("evidence names another device")
			}
			return view, digest, nil
		}); err == nil {
			evidence = &report
			break
		}
	}
	if request.finish() != nil {
		http.Error(w, "current device configuration changed", http.StatusConflict)
		return
	}
	if evidence == nil {
		writeCanonical(w, http.StatusOK, map[string]any{"status": "unreported"})
		return
	}
	result := map[string]any{"reported_at": evidence.ReportedAt, "view_digest": digest, "status": "missing_default"}
	eligible := func(id string) bool { return slices.Contains(*evidence.EnabledInternetServiceIDs, id) }
	var match protocol.InternetRangeMatch
	if index := request.input.ranges.index; index != nil {
		match, _ = index.Match(host, uint16(port), eligible)
	}
	if match.ServiceID == "" {
		for _, id := range *evidence.EnabledInternetServiceIDs {
			if ref, ok := view.InternetRangeFor(id); ok && ref.IsDefault() {
				match.ServiceID = id
				break
			}
		}
	}
	if match.ServiceID != "" {
		result["status"], result["service_id"], result["policy_id"] = "matched", match.ServiceID, evidence.SelectedPolicy(match.ServiceID)
		if match.Rule != "" {
			result["rule"] = string(match.Rule)
		}
		if execution, err := ProjectDeviceCandidates(view, evidence.SelectedPolicyIDs(view)); err == nil {
			for _, selection := range evidence.Selections {
				if selection.ServiceID != match.ServiceID || selection.Target != "" {
					continue
				}
				for _, candidate := range execution.Routes {
					if candidate.ID == selection.CandidateID {
						result["applied_final_exit"] = candidate.FinalExit
						break
					}
				}
			}
		}
	}
	writeCanonical(w, http.StatusOK, result)
}
