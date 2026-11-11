package loomcore

import (
	"encoding/json"
	"loom/internal/clientadapter"
)

// AndroidMeasurementUsage reads process-wide host counters and an optional
// existing authenticated native resources GET. It owns no write or I/O call.
func AndroidMeasurementUsage(nativeResources []byte) ([]byte, error) {
	var native *clientadapter.NativeMeasurementUsage
	var err error
	if len(nativeResources) != 0 {
		native, err = clientadapter.DecodeNativeMeasurementUsage(nativeResources)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(struct {
		Host   clientadapter.MeasurementUsage        `json:"host"`
		Native *clientadapter.NativeMeasurementUsage `json:"native"`
	}{clientadapter.ProcessMeasurementUsage(), native})
}
