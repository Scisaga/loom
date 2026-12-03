package control

import (
	"sort"
	"time"
)

func wgPortRecoveryHistoricalSample(p Projection, report DeviceReport, link NetworkLink, now time.Time) string {
	identity, exists := identityFor(p, link.FromNodeID)
	if !exists || report.DeviceID != link.FromNodeID || report.NetworkID != p.NetworkID || report.Verify(identity.DevicePublicKey) != nil {
		return ""
	}
	specs, err := projectionLinkSpecs(p)
	if err != nil {
		return ""
	}
	spec := specs[link.ID]
	if spec == "" {
		return ""
	}
	_, until := webReportTime(report, now)
	for _, sample := range report.Observations {
		if sample.Level == "link" && matchesNativeLinkObservation(sample, link, spec) && webObservationUntil(report, sample, until, now) != 0 {
			return sample.Result
		}
	}
	return ""
}

// Fold the same original reports at a single cut. Unrelated probes do not
// erase a still-valid sample or extend either its lifetime or its old context.
func wgPortRecoveryObservedSample(p Projection, reports []DeviceReport, latest DeviceReport, link NetworkLink, now time.Time, after ...time.Time) string {
	identity, exists := identityFor(p, link.FromNodeID)
	if !exists || latest.DeviceID != link.FromNodeID || latest.NetworkID != p.NetworkID || latest.Verify(identity.DevicePublicKey) != nil || latest.Runtime.State != "running" || latest.Runtime.AppliedViewDigest != latest.ViewDigest {
		return ""
	}
	ordered := append([]DeviceReport{}, reports...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ReportSequence < ordered[j].ReportSequence })
	var previous U64
	var observed DeviceReport
	for _, report := range ordered {
		if report.ReportSequence > latest.ReportSequence || report.ReportedAt > latest.ReportedAt {
			continue
		}
		if report.ReportSequence == previous {
			continue // callers reject conflicting original positions
		}
		if previous != 0 && report.ReportSequence != previous+1 {
			observed = DeviceReport{}
		}
		previous = report.ReportSequence
		if report.DeviceID != latest.DeviceID || report.NetworkID != p.NetworkID || report.Verify(identity.DevicePublicKey) != nil || report.ViewDigest != latest.ViewDigest || report.NetworkGeneration != latest.NetworkGeneration || report.Runtime.State != "running" || report.Runtime.AppliedViewDigest != report.ViewDigest {
			observed = DeviceReport{}
			continue
		}
		for _, sample := range report.Observations {
			if sample.Level == "link" && sample.LinkID == link.ID {
				if len(after) == 0 || sample.ObservedAt >= after[0].UnixMilli() {
					observed = report
				} else {
					observed = DeviceReport{}
				}
				break
			}
		}
	}
	if previous != latest.ReportSequence {
		return ""
	}
	return wgPortRecoveryHistoricalSample(p, observed, link, now)
}
