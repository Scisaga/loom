package control

import (
	"bytes"
	"errors"
	"sort"
	"time"
)

const (
	wgPortRecoveryWindow        = 2 * time.Minute
	wgPortRecoveryCooldown      = 3 * time.Minute
	wgPortRecoveryAttemptWindow = time.Hour
	wgPortRecoverySampleGap     = 45 * time.Second
)

// These inputs are disposable projections of existing report originals,
// resource facts and their protected local first-reception annotations. They
// are not another persisted recovery state or a source of authorization.
type WGPortRecoveryReports struct {
	DeviceID string
	Highest  U64
	Reports  []DeviceReport
	// Forked identifies an ambiguous position inside the requested time window;
	// Highest can instead lie after a historical window being reconstructed.
	Forked bool
}

type wgPortRecoveryReport struct {
	report DeviceReport
	valid  bool
}

func wgPortRecoveryReportHistory(projection Projection, history WGPortRecoveryReports, now time.Time, viewFor func(string) (DeviceView, error)) ([]wgPortRecoveryReport, error) {
	positions := map[U64][]DeviceReport{}
	for _, report := range history.Reports {
		if report.ReportSequence == 0 || report.ReportSequence > history.Highest {
			return nil, errors.New("WG port recovery report exceeds its pinned highest position")
		}
		positions[report.ReportSequence] = append(positions[report.ReportSequence], report)
	}
	sequences := make([]U64, 0, len(positions))
	for sequence := range positions {
		sequences = append(sequences, sequence)
	}
	sort.Slice(sequences, func(i, j int) bool { return sequences[i] < sequences[j] })
	result := make([]wgPortRecoveryReport, 0, len(sequences))
	for _, sequence := range sequences {
		values := positions[sequence]
		report := values[0]
		valid := true
		original, err := CanonicalEncode(report)
		if err != nil {
			valid = false
		}
		for _, other := range values[1:] {
			body, err := CanonicalEncode(other)
			if err != nil || !bytes.Equal(body, original) {
				valid = false
			}
		}
		valid = valid && report.DeviceID == history.DeviceID && report.ReportedAt <= now.Add(webClockTolerance).UnixMilli() &&
			verifyCurrentReportUsing(report, projection, viewFor) == nil && report.Runtime.State == "running" && report.Runtime.AppliedViewDigest == report.ViewDigest
		result = append(result, wgPortRecoveryReport{report: report, valid: valid})
	}
	return result, nil
}

func peerPortListener(report DeviceReport, resource TransportResource) *ResourceReadback {
	if report.Runtime.Resources == nil {
		return nil
	}
	for _, listener := range *report.Runtime.Resources {
		if listener.ResourceID != resource.ID || listener.ListenerID != resource.ListenerID || listener.Validate() != nil {
			continue
		}
		switch resource.Kind {
		case "wireguard":
			if resource.Authentication.PublicKey != nil && listener.PublicKey == *resource.Authentication.PublicKey {
				return &listener
			}
		case "hysteria2":
			if listener.CertificateDigest != "" {
				return &listener
			}
		}
	}
	return nil
}

func wgPortRecoveryFailure(history []wgPortRecoveryReport, latest DeviceReport, link NetworkLink, spec string, now time.Time) int64 {
	var previous U64
	var since, last int64
	var count int
	var generation string
	var lastSample Observation
	var lastReport DeviceReport
	for _, value := range history {
		report := value.report
		if previous != 0 && report.ReportSequence != previous+1 {
			since, last, count, generation = 0, 0, 0, ""
		}
		previous = report.ReportSequence
		if !value.valid || generation != "" && generation != report.NetworkGeneration {
			since, last, count, generation = 0, 0, 0, ""
			if !value.valid {
				continue
			}
		}
		var sample *Observation
		for i := range report.Observations {
			if matchesNativeLinkObservation(report.Observations[i], link, spec) {
				sample = &report.Observations[i]
				break
			}
		}
		// Independent probes finish in different reports. Absence adds no
		// measurement and cannot renew the last sample's original validity.
		if sample == nil {
			continue
		}
		_, reportUntil := webReportTime(report, time.UnixMilli(report.ReportedAt))
		if sample.Result != "unavailable" || sample.ObservedAt < now.Add(-wgPortRecoveryWindow).UnixMilli() ||
			webObservationUntil(report, *sample, reportUntil, time.UnixMilli(report.ReportedAt)) == 0 {
			since, last, count, generation = 0, 0, 0, ""
			continue
		}
		if generation != report.NetworkGeneration || last != 0 && (sample.ObservedAt < last || sample.ObservedAt-last > wgPortRecoverySampleGap.Milliseconds()) {
			since, last, count = 0, 0, 0
		}
		generation = report.NetworkGeneration
		if sample.ObservedAt != last {
			if count == 0 {
				since = sample.ObservedAt
			}
			last = sample.ObservedAt
			count++
		}
		lastSample, lastReport = *sample, report
	}
	_, until := webReportTime(lastReport, now)
	if previous == latest.ReportSequence && generation == latest.NetworkGeneration && count >= 3 && last-since >= (30*time.Second).Milliseconds() && webObservationUntil(lastReport, lastSample, until, now) != 0 {
		return since
	}
	return 0
}
