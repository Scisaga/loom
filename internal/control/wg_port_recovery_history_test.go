//go:build linux

package control

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWGPortRecoveryOriginalWindowHighestAndFork(t *testing.T) {
	store, _, _ := admissionReports(t)
	key := testKey(t)
	now := time.Unix(2000000000, 0).UTC()
	makeReport := func(device string, sequence U64, at time.Time, state string) DeviceReport {
		t.Helper()
		value, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: "demo-network", DeviceID: device, ReportSequence: sequence, ReportedAt: at.UnixMilli(), ViewDigest: "sha256:" + strings.Repeat("0", 64), NetworkGeneration: "demo-underlay", Selections: []ReportSelection{}, Observations: []Observation{}, Components: []ComponentReadback{}, Runtime: RuntimeReadback{State: state, AppliedViewDigest: "sha256:" + strings.Repeat("0", 64)}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	originals := []DeviceReport{
		makeReport("demo-active", 1, now.Add(-3*time.Minute), "stopped"),
		makeReport("demo-active", 2, now.Add(-90*time.Second), "stopped"),
		makeReport("demo-active", 3, now.Add(-50*time.Second), "unknown"),
		makeReport("demo-active", 4, now.Add(-10*time.Second), "running"),
		makeReport("demo-stale", 7, now.Add(-4*time.Minute), "stopped"),
		makeReport("demo-unrelated", 9, now, "running"),
	}
	testSetObservationReports(t, store, originals, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	projection := Projection{NetworkID: "demo-network", DeviceAuthorizations: []DeviceAuthorization{{ID: "demo-stale"}, {ID: "demo-active"}}}
	server := &Server{Runtime: &Runtime{Reports: store}}
	read := func(at time.Time) []WGPortRecoveryReports {
		t.Helper()
		value, err := server.wgPortRecoveryReports(context.Background(), projection, at, []string{"demo-active", "demo-stale"})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	values := read(now)
	sequences := func(value WGPortRecoveryReports) []U64 {
		result := []U64{}
		for _, report := range value.Reports {
			result = append(result, report.ReportSequence)
		}
		return result
	}
	if len(values) != 2 || values[0].DeviceID != "demo-active" || values[0].Highest != 4 || !reflect.DeepEqual(sequences(values[0]), []U64{4, 3, 2}) || values[1].Highest != 7 || !reflect.DeepEqual(sequences(values[1]), []U64{7}) {
		t.Fatal("short window omitted a breaking original, included an inactive device, or lost the real stale highest", values)
	}
	fork := makeReport("demo-active", 4, now.Add(-9*time.Second), "error")
	testSetObservationReports(t, store, append(originals, fork), base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	values = read(now)
	if values[0].Highest != 4 || !values[0].Forked || !reflect.DeepEqual(sequences(values[0]), []U64{3, 2}) {
		t.Fatal("highest fork selected an original or changed the persistent highest", values[0])
	}
	baseline := read(now.Add(-time.Minute))
	if baseline[0].Highest != 4 || baseline[0].Forked || !reflect.DeepEqual(sequences(baseline[0]), []U64{2, 1}) {
		t.Fatal("historical baseline admitted later reports or invented an earlier database highest", baseline[0])
	}
	afterWindow := read(now.Add(4 * time.Minute))
	if afterWindow[0].Highest != 4 || afterWindow[0].Forked || len(afterWindow[0].Reports) != 0 {
		t.Fatal("an entirely forked highest fell back to an old original outside the time window", afterWindow[0])
	}
	oldFork := makeReport("demo-active", 2, now.Add(-89*time.Second), "error")
	testSetObservationReports(t, store, append(originals, oldFork), base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	historicalFork := read(now.Add(-time.Minute))
	if historicalFork[0].Highest != 4 || !historicalFork[0].Forked || !reflect.DeepEqual(sequences(historicalFork[0]), []U64{1}) {
		t.Fatal("a selected historical fork was hidden by a newer report outside the baseline window", historicalFork[0])
	}
}
