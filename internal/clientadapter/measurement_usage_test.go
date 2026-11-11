package clientadapter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestMeasurementUsageCountsActualResultAndConcurrentCompletion(t *testing.T) {
	budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 100, Concurrent: 100, Bytes: 1 << 20, Timeout: time.Second}, time.Now)
	var workers sync.WaitGroup
	for i := range 40 {
		workers.Go(func() {
			key := string(rune('a' + i))
			_, _ = runMeasurementOn(context.Background(), budget, key, 128, func(context.Context) (ProbeResult, error) {
				return ProbeResult{Available: i%2 == 0}, nil
			})
		})
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	for {
		usage := budget.Usage()
		if !usage.Flights.Valid() {
			t.Fatal("inconsistent concurrent snapshot", usage)
		}
		select {
		case <-done:
			usage = budget.Usage()
			if usage.Flights.Started != 40 || usage.Flights.Succeeded != 20 || usage.Flights.Failed != 20 || usage.Flights.InFlight != 0 {
				t.Fatal(usage)
			}
			return
		default:
		}
	}
}

func TestMeasurementUsageSeparatesTimeoutFailureAndExecutionDeferral(t *testing.T) {
	for _, input := range []struct {
		name string
		run  func(context.Context) (int, error)
		want ExecutionCounts
	}{
		{"timeout", func(ctx context.Context) (int, error) { <-ctx.Done(); return 0, ctx.Err() }, ExecutionCounts{Started: 1, Deadline: 1}},
		{"failure", func(context.Context) (int, error) { return 0, errors.New("demo-failure") }, ExecutionCounts{Started: 1, Failed: 1}},
		{"deferred", func(context.Context) (int, error) { return 0, ErrMeasurementDeferred }, ExecutionCounts{Started: 1, Deferred: 1}},
	} {
		t.Run(input.name, func(t *testing.T) {
			budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 1, Concurrent: 1, Bytes: 1024, Timeout: 10 * time.Millisecond}, time.Now)
			_, _ = runMeasurementOn(context.Background(), budget, "demo-attempt", 128, input.run)
			if got := budget.Usage(); got.Flights != input.want || got.ConsumerCanceled != 0 || got.CancelRequested != 0 {
				t.Fatal(got)
			}
		})
	}
}
