package clientadapter

import (
	"context"
	"errors"
	"net/http"
)

// ExecutionCounts is one layer's mutually exclusive outcomes. It is disposable
// diagnostic data, not a sample, authorization, or a report sequence.
type ExecutionCounts struct {
	Started   uint64 `json:"started"`
	InFlight  uint64 `json:"in_flight"`
	Succeeded uint64 `json:"succeeded"`
	Failed    uint64 `json:"failed"`
	Canceled  uint64 `json:"canceled"`
	Deadline  uint64 `json:"deadline"`
	Deferred  uint64 `json:"deferred"`
}

func (value ExecutionCounts) Valid() bool {
	// Subtraction also rejects overflowing/corrupt totals.
	remaining := value.Started
	for _, count := range []uint64{value.InFlight, value.Succeeded, value.Failed, value.Canceled, value.Deadline, value.Deferred} {
		if count > remaining {
			return false
		}
		remaining -= count
	}
	return remaining == 0
}

type MeasurementUsage struct {
	Epoch              string          `json:"epoch"`
	Requested          uint64          `json:"requested"`
	Shared             uint64          `json:"shared"`
	AdmissionDeferred  uint64          `json:"admission_deferred"`
	ConsumerCanceled   uint64          `json:"consumer_canceled"`
	ConsumerDeadline   uint64          `json:"consumer_deadline"`
	CancelRequested    uint64          `json:"cancel_requested"`
	CacheReused        uint64          `json:"cache_reused"`
	Flights            ExecutionCounts `json:"flights"`
	HY2Authentications ExecutionCounts `json:"hy2_authentications"`
}

func (budget *MeasurementBudget) Usage() MeasurementUsage {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	return budget.usage
}

// ProcessMeasurementUsage covers all roles and profiles in this process. Reads
// neither reset the budget nor execute a probe.
func ProcessMeasurementUsage() MeasurementUsage { return processMeasurements.Usage() }

type NativeMeasurementUsage struct {
	Epoch string                     `json:"epoch"`
	Dials map[string]ExecutionCounts `json:"dials"`
}

func (value NativeMeasurementUsage) Valid() bool {
	if !validSnapshotRevision(value.Epoch) || value.Dials == nil {
		return false
	}
	for kind, counts := range value.Dials {
		if kind != "probe" && kind != "egress" && kind != "tcp_calibration" || !counts.Valid() {
			return false
		}
	}
	return true
}

// DecodeNativeMeasurementUsage consumes the existing restricted resources
// readback. A native build without this optional diagnostic remains unknown.
func DecodeNativeMeasurementUsage(body []byte) (*NativeMeasurementUsage, error) {
	value, err := decodeResourceReadback(body)
	return value.Measurements, err
}

func (selector *HTTPSelector) ReadMeasurementUsage(ctx context.Context) (*NativeMeasurementUsage, error) {
	body, err := selector.request(ctx, http.MethodGet, "/loom/resources", nil)
	if err != nil {
		return nil, err
	}
	return DecodeNativeMeasurementUsage(body)
}

func finishMeasurementCount(value *ExecutionCounts, result any, err, contextErr error) {
	value.InFlight--
	switch {
	case errors.Is(contextErr, context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		value.Deadline++
	case errors.Is(contextErr, context.Canceled), errors.Is(err, context.Canceled):
		value.Canceled++
	case errors.Is(err, ErrMeasurementDeferred), errors.Is(err, ErrResourcesNotReady), errors.Is(err, ErrSelectionSuperseded):
		value.Deferred++
	case err != nil:
		value.Failed++
	default:
		switch actual := result.(type) {
		case ProbeResult:
			if actual.Deferred {
				value.Deferred++
			} else if actual.Available {
				value.Succeeded++
			} else {
				value.Failed++
			}
		case NativeTCPObservation:
			if actual.Result == "available" {
				value.Succeeded++
			} else {
				value.Failed++
			}
		default:
			value.Succeeded++
		}
	}
}
