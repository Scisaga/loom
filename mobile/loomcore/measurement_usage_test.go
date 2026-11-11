package loomcore

import (
	"encoding/json"
	"testing"

	"loom/internal/clientadapter"
)

func TestAndroidMeasurementUsageReadDoesNotStartOrResetWork(t *testing.T) {
	before := clientadapter.ProcessMeasurementUsage()
	body, err := AndroidMeasurementUsage(nil)
	if err != nil {
		t.Fatal(err)
	}
	var value struct {
		Host   clientadapter.MeasurementUsage        `json:"host"`
		Native *clientadapter.NativeMeasurementUsage `json:"native"`
	}
	if json.Unmarshal(body, &value) != nil || value.Host != before || value.Native != nil || clientadapter.ProcessMeasurementUsage() != before {
		t.Fatal("read executed work, reset counters, or fabricated a native zero")
	}
	if _, err := AndroidMeasurementUsage([]byte(`{"measurements":{"epoch":"demo-invalid","dials":{}}}`)); err == nil {
		t.Fatal("incomplete native resource readback accepted")
	}
}
