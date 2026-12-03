package control

import (
	"net/http"

	"loom/protocol"
)

// The local, owner-only administrative socket is the explicit migration
// delivery boundary. Do not expose device execution secrets through the Web.
func (server *Server) exportDeviceView(w http.ResponseWriter, r *http.Request) {
	includeRanges := r.URL.RawQuery == "include_ranges=1"
	if !localAdmin(r) || r.URL.RawQuery != "" && !includeRanges || ValidateID(r.PathValue("device")) != nil {
		http.NotFound(w, r)
		return
	}
	envelope, err := server.deviceEnvelope(r.PathValue("device"))
	if err != nil {
		http.Error(w, "cannot certify current device configuration", http.StatusConflict)
		return
	}
	var value any = envelope
	if includeRanges && envelope.View.InternetRanges != nil {
		authority := server.Runtime.Authority
		authority.mu.RLock()
		frontier := authority.internetRanges.frontier
		byService := authority.internetRanges.byService
		authority.mu.RUnlock()
		if envelope.RangeFrontier == nil || *envelope.RangeFrontier != frontier {
			http.Error(w, "range configuration changed during export", http.StatusConflict)
			return
		}
		manifests := map[string]protocol.InternetRangeManifest{}
		for _, ref := range *envelope.View.InternetRanges {
			manifest, present := byService[ref.ServiceID]
			if !present && ref.IsDefault() {
				manifest = emptyInternetRangeManifest()
			}
			manifests[ref.Digest] = manifest
		}
		value = DeviceRangeDelivery{Schema: 3, Configuration: envelope, Manifests: manifests}
	}
	body, err := CanonicalEncode(value)
	if err != nil {
		http.Error(w, "cannot encode current configuration", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
}
