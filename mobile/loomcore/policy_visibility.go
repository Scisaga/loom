package loomcore

import (
	"encoding/json"
	"math"
	"time"

	"loom/internal/control"
)

type androidPolicyVisibility struct {
	body        []byte
	from, until int64
}

func (visibility androidPolicyVisibility) covers(at int64) bool {
	return at >= visibility.from && at < visibility.until
}

// Policy visibility depends on the observation times even if a delivery only
// advances its cursor. Reuse is bounded by the next possible change in evidence.
func projectAndroidPolicyVisibility(view control.DeviceView, shared []control.DeviceLinkObservation, now time.Time) (androidPolicyVisibility, error) {
	hidden, err := control.HiddenInternetPolicies(view, "", shared, nil, "", now)
	if err != nil {
		return androidPolicyVisibility{}, err
	}
	from, until := now.UnixMilli(), int64(math.MaxInt64)
	for _, sample := range shared {
		if at := sample.Observation.ObservedAt; sample.Observation.Level == "egress" && at > from {
			until = min(until, at)
		}
	}
	for _, at := range hidden {
		until = min(until, at)
	}
	body, err := json.Marshal(hidden)
	return androidPolicyVisibility{body: body, from: from, until: until}, err
}
