package clientadapter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/control"
)

func TestNextMeasurementCheckUsesOriginalOutcomeAndValidity(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000)
	timing := DefaultMeasurementTiming
	sample := control.Observation{
		Level: "resource", ResourceID: "demo-entry", SpecDigest: "sha256:" + strings.Repeat("a", 64),
		Target: "192.0.2.1:443", Action: "wireguard_echo", Result: "available",
		ObservedAt: at.Add(-20 * time.Second).UnixMilli(), ValidUntil: at.Add(timing.SuccessValidity).UnixMilli(),
	}
	for _, tc := range []struct {
		name   string
		active bool
		backup bool
		action func(control.Observation) control.Observation
		want   time.Duration
	}{
		{"idle", false, false, nil, 100 * time.Second},
		{"active", true, false, nil, 10 * time.Second},
		{"active backup", true, true, nil, 10 * time.Second},
		{"expiry", false, false, func(s control.Observation) control.Observation {
			s.ValidUntil = at.Add(time.Second).UnixMilli()
			return s
		}, time.Second},
		{"already due", false, false, func(s control.Observation) control.Observation {
			s.Result = "unavailable"
			return s
		}, timing.RecoveryPeriod()},
		{"backup proof needs recheck", false, true, func(s control.Observation) control.Observation {
			s.Result = "unavailable"
			return s
		}, timing.RecoveryPeriod()},
		{"clock moved back", false, false, func(s control.Observation) control.Observation {
			s.ObservedAt = at.Add(4 * time.Second).UnixMilli()
			return s
		}, 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := sample
			if tc.action != nil {
				current = tc.action(current)
			}
			tasks := []nodeMeasurement{{templates: []control.Observation{sample}, active: tc.active, backup: tc.backup}}
			values := map[string]control.Observation{measurementSampleKey(sample): current}
			if got := nextMeasurementCheck(tasks, values, at, timing).Sub(at); got != tc.want {
				t.Fatalf("next check in %v, want %v", got, tc.want)
			}
		})
	}
}

func TestQuietStandbyHoldsUnneededProbeWithoutRenewingItsSample(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000)
	timing := DefaultMeasurementTiming
	timing.Standby = StandbyPaused
	sample := control.Observation{Level: "resource", ResourceID: "demo-backup", Target: "192.0.2.4:443",
		Action: "wireguard_echo", SpecDigest: "sha256:" + strings.Repeat("a", 64), NetworkGeneration: "demo-network",
		Result: "available", ObservedAt: at.Add(-9 * time.Minute).UnixMilli(), ValidUntil: at.Add(time.Minute).UnixMilli(),
		DurationMS: new(int64(1))}
	runs := 0
	task := nodeMeasurement{template: sample, backup: true,
		run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
			runs++
			return nil, nil, true, nil
		}}
	budget, err := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 4, Concurrent: 1, Bytes: 128, Timeout: time.Second}, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithMeasurementBudget(context.Background(), budget)
	var next time.Time
	ctx = WithMeasurementNextCheck(ctx, func(due time.Time) { next = due })
	now := func() time.Time { return at }
	run := func(previous []control.Observation) []control.Observation {
		t.Helper()
		got, err := observeNodeJobs(ctx, []nodeMeasurement{task}, previous, sample.NetworkGeneration, now, timing, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := run([]control.Observation{sample}); runs != 0 || !reflect.DeepEqual(got, []control.Observation{sample}) ||
		!next.Equal(time.UnixMilli(sample.ValidUntil)) {
		t.Fatalf("quiet observation changed or lost its deadline: %d %v %v", runs, got, next)
	}
	at = at.Add(time.Minute)
	if got := run(nil); runs != 0 || len(got) != 0 || next.Sub(at) != timing.IdlePeriod {
		t.Fatalf("absent backup evidence triggered a probe or a short retry: %d %v %v", runs, got, next)
	}
	task.active = true
	if got := run([]control.Observation{sample}); runs != 1 || len(got) != 1 || got[0].ObservedAt != at.UnixMilli() {
		t.Fatalf("a now-required backup did not resume probing: %d %v", runs, got)
	}
}

func TestNodeMeasurementProgressDoesNotWaitForSlowWorkAndJoinsCancellation(t *testing.T) {
	for _, stop := range []string{"finish", "cancel", "consumer-error"} {
		t.Run(stop, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := time.Now().UTC().Truncate(time.Millisecond)
			budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 8, Concurrent: 2, Bytes: 4096, Timeout: 5 * time.Second}, func() time.Time { return at })
			ctx = WithMeasurementBudget(ctx, budget)
			started, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
			observed, done := make(chan control.Observation, 2), make(chan error, 1)
			failure := errors.New("demo consumer replaced its input")
			var callbacks atomic.Int32
			template := control.Observation{Level: "resource", ResourceID: "demo-fast", Target: "192.0.2.1:443", Action: "hysteria2_echo", SpecDigest: "sha256:" + strings.Repeat("a", 64)}
			fast := nodeMeasurement{template: template, run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
				<-started
				return nil, nil, true, nil
			}}
			template.ResourceID = "demo-slow"
			slow := nodeMeasurement{template: template, run: func(ctx context.Context) (*int64, *control.HY2Transfer, bool, error) {
				defer close(exited)
				close(started)
				select {
				case <-release:
					return nil, nil, true, nil
				case <-ctx.Done():
					return nil, nil, false, ctx.Err()
				}
			}}
			go func() {
				samples, err := observeNodeJobs(ctx, []nodeMeasurement{fast, slow}, nil, "demo-network", func() time.Time { return at }, DefaultMeasurementTiming, func(batch []control.Observation) error {
					callbacks.Add(1)
					for _, sample := range batch {
						observed <- sample
					}
					if stop == "consumer-error" {
						return failure
					}
					return nil
				})
				if err == nil && len(samples) != 2 {
					err = errors.New("completed round lost independent work")
				}
				done <- err
			}()
			select {
			case sample := <-observed:
				if sample.ResourceID != "demo-fast" || sample.Result != "available" || sample.ObservedAt != at.UnixMilli() || sample.ValidUntil != at.Add(DefaultMeasurementTiming.SuccessValidity).UnixMilli() {
					t.Fatal("first completion lost its original successful evidence")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fast result waited for slow work")
			}
			if stop != "consumer-error" {
				select {
				case <-done:
					t.Fatal("background exploration stopped after first usable entry")
				default:
				}
			}
			switch stop {
			case "finish":
				close(release)
			case "cancel":
				cancel()
			}
			select {
			case err := <-done:
				if stop == "finish" && err != nil || stop == "cancel" && !errors.Is(err, context.Canceled) || stop == "consumer-error" && !errors.Is(err, failure) {
					t.Fatal("completion/cancellation outcome changed", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancelled actual work was not joined")
			}
			select {
			case <-exited:
			default:
				t.Fatal("callback or caller returned before actual work exited")
			}
			if stop != "finish" && callbacks.Load() != 1 {
				t.Fatal("cancellation manufactured a failure or delivered a late callback")
			}
		})
	}
}

func TestMeasurementDeltasDeduplicatePreviousCopiesAndDiscardOldNetwork(t *testing.T) {
	at := time.Now().UnixMilli()
	old := control.Observation{Level: "resource", ResourceID: "demo-entry", Target: "192.0.2.1:443", Action: "hysteria2_echo", SpecDigest: "sha256:" + strings.Repeat("a", 64), NetworkGeneration: "demo-old-network", Result: "available", ObservedAt: at, ValidUntil: at + 60000}
	copy := old
	copy.ResourceID = "demo-other"
	values := MergeNodeMeasurements([]control.Observation{old, copy, old}, []control.Observation{old})
	if len(values) != 2 || values[0].ObservedAt != old.ObservedAt || values[0].ValidUntil != old.ValidUntil {
		t.Fatal("reused cache copies duplicated or renewed an original sample")
	}
	fresh := old
	fresh.NetworkGeneration, fresh.ObservedAt, fresh.ValidUntil = "demo-new-network", at+1, at+60001
	values = MergeNodeMeasurements(values, []control.Observation{fresh})
	if len(values) != 1 || values[0] != fresh {
		t.Fatal("old-network cache entries survived a current completion")
	}
	conflict := old
	conflict.Result = "unavailable"
	task := nodeMeasurement{template: old, run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
		t.Fatal("conflicting originals started a new network request")
		return nil, nil, false, nil
	}}
	if _, err := observeNodeJobs(context.Background(), []nodeMeasurement{task}, []control.Observation{old, conflict}, old.NetworkGeneration, time.Now, DefaultMeasurementTiming, nil); err == nil {
		t.Fatal("same-time conflicting originals were silently merged")
	}
}

func TestCoalescedNodeMeasurementsKeepOneOriginalTimeAndDuration(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 8, Concurrent: 2, Bytes: 4096, Timeout: 5 * time.Second}, func() time.Time { return at })
	ctx := WithMeasurementBudget(context.Background(), budget)
	timing := MeasurementTiming{ActivePeriod: time.Second, IdlePeriod: time.Minute, SuccessValidity: time.Minute, FailureValidity: 30 * time.Second, RoundTimeout: 5 * time.Second}
	started, finish := make(chan struct{}, 1), make(chan struct{})
	var clock atomic.Int64
	clock.Store(at.UnixMilli())
	const diagnosticDelay = 100 * time.Millisecond
	ctx = WithEchoDiagnosticLog(ctx, func(string) {
		clock.Store(at.Add(time.Hour).UnixMilli())
		time.Sleep(diagnosticDelay)
	})
	var calls atomic.Int32
	task := nodeMeasurement{template: control.Observation{Level: "egress", Target: "https://demo.example/health", Action: "https_request", SpecDigest: "sha256:" + strings.Repeat("a", 64)}}
	task.run = func(pending context.Context) (*int64, *control.HY2Transfer, bool, error) {
		_, err := runMeasurementOn(pending, budget, "demo-shared", 128, func(pending context.Context) (int, error) {
			calls.Add(1)
			started <- struct{}{}
			select {
			case <-pending.Done():
				return 0, pending.Err()
			case <-finish:
				markMeasurementCompletion(pending)
				emitEchoDiagnostic(pending, strings.Repeat("a", 64), "request-finish", 0, nil)
				markMeasurementCompletion(pending)
				return 1, nil
			}
		})
		return nil, nil, err == nil, err
	}
	type result struct {
		samples []control.Observation
		err     error
	}
	first, second := make(chan result, 1), make(chan result, 1)
	wallStarted := time.Now()
	go func() {
		samples, err := observeNodeJobs(ctx, []nodeMeasurement{task}, nil, "demo-underlay", func() time.Time { return time.UnixMilli(clock.Load()) }, timing, nil)
		first <- result{samples, err}
	}()
	<-started
	go func() {
		// A later consumer's wall time must not re-date the shared operation.
		samples, err := observeNodeJobs(ctx, []nodeMeasurement{task}, nil, "demo-underlay", func() time.Time { return at.Add(20 * time.Second) }, timing, nil)
		second <- result{samples, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		budget.mu.Lock()
		joined := budget.flights["demo-shared"] != nil && budget.flights["demo-shared"].waiters == 2
		budget.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			close(finish)
			t.Fatal("second consumer did not coalesce")
		}
		time.Sleep(time.Millisecond)
	}
	clock.Store(at.Add(time.Second).UnixMilli())
	close(finish)
	a, b := <-first, <-second
	if a.err != nil || b.err != nil || len(a.samples) != 1 || len(b.samples) != 1 || calls.Load() != 1 {
		t.Fatal("shared measurement failed", a.err, b.err, calls.Load())
	}
	left, right := a.samples[0], b.samples[0]
	if left.ObservedAt != at.Add(time.Second).UnixMilli() || left.ValidUntil != at.Add(time.Second+timing.SuccessValidity).UnixMilli() || right.ObservedAt != left.ObservedAt || right.ValidUntil != left.ValidUntil || *right.DurationMS != *left.DurationMS {
		t.Fatal("coalescing renewed a sample or timed only a consumer's remaining wait")
	}
	if time.Since(wallStarted)-time.Duration(*left.DurationMS)*time.Millisecond < diagnosticDelay {
		t.Fatal("diagnostic delivery entered the original shared measurement duration")
	}
}

func TestNodeMeasurementsShareConcurrencyAcrossRolesAndCancelWithoutFailures(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 32, Concurrent: 2, Bytes: 8192, Timeout: 5 * time.Second}, func() time.Time { return at })
	ctx := WithMeasurementBudget(context.Background(), budget)
	timing := MeasurementTiming{ActivePeriod: time.Second, IdlePeriod: time.Minute, SuccessValidity: time.Minute, FailureValidity: 30 * time.Second, RoundTimeout: 5 * time.Second}
	started, permits := make(chan struct{}, 8), make(chan struct{})
	var active, maximum atomic.Int32
	var clock atomic.Int64
	clock.Store(at.UnixMilli())
	tasks := []nodeMeasurement{}
	for index := range 5 {
		template := control.Observation{Level: "link", ResourceID: fmt.Sprintf("demo-resource-%d", index), LinkID: fmt.Sprintf("demo-link-%d", index), Target: net.JoinHostPort(netip.MustParsePrefix("fc00::/7").Addr().Next().String(), "53"), Action: "wireguard_echo", SpecDigest: "sha256:" + strings.Repeat("a", 64)}
		if index == 0 {
			template.Level, template.LinkID, template.Target = "resource", "", "192.0.2.1:443"
		} else if index == 4 {
			template.Level, template.ResourceID, template.LinkID, template.Target, template.Action = "egress", "", "", "https://demo.example/health", "https_request"
		}
		task := nodeMeasurement{template: template}
		task.run = func(pending context.Context) (*int64, *control.HY2Transfer, bool, error) {
			_, err := runMeasurementOn(pending, budget, fmt.Sprintf("demo-operation-%d", index), 128, func(pending context.Context) (int, error) {
				n := active.Add(1)
				defer active.Add(-1)
				for old := maximum.Load(); n > old && !maximum.CompareAndSwap(old, n); old = maximum.Load() {
				}
				started <- struct{}{}
				select {
				case <-pending.Done():
					return 0, pending.Err()
				case <-permits:
				}
				if index == 0 {
					return 0, errors.New("demo authentication failure")
				}
				return 1, nil
			})
			var rtt *int64
			if err == nil && template.Level != "egress" {
				rtt = new(int64(0))
			}
			return rtt, nil, err == nil, err
		}
		tasks = append(tasks, task)
	}
	type result struct {
		samples []control.Observation
		err     error
	}
	done := make(chan result, 1)
	go func() {
		samples, err := observeNodeJobs(ctx, tasks, nil, "demo-underlay", func() time.Time { return time.UnixMilli(clock.Load()) }, timing, nil)
		done <- result{samples, err}
	}()
	for range 2 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			close(permits)
			t.Fatal("role measurements did not start concurrently")
		}
	}
	select {
	case <-started:
		close(permits)
		t.Fatal("roles bypassed their shared concurrency limit")
	default:
	}
	clock.Store(at.Add(time.Second).UnixMilli())
	close(permits)
	completed := <-done
	if completed.err != nil || len(completed.samples) != len(tasks) || maximum.Load() != 2 || active.Load() != 0 {
		t.Fatal("node measurements lost independent work", completed.err, len(completed.samples), maximum.Load())
	}
	for _, sample := range completed.samples {
		if sample.ObservedAt != clock.Load() || sample.ValidUntil <= sample.ObservedAt || sample.Validate() != nil {
			t.Fatal("sample did not preserve its actual completion", sample)
		}
		if sample.ResourceID == "demo-resource-0" && (sample.Result != "unavailable" || sample.RoundTripMS != nil) {
			t.Fatal("failed role borrowed another operation's RTT")
		}
	}
	// Cancellation interrupts actual in-flight role work and does not turn the
	// old complete cache into a new collection of failures.
	for len(started) != 0 {
		<-started
	}
	permits = make(chan struct{})
	cancelled, cancel := context.WithCancel(ctx)
	go func() {
		samples, err := observeNodeJobs(cancelled, tasks, completed.samples, "demo-underlay", func() time.Time { return at.Add(time.Hour) }, timing, nil)
		done <- result{samples, err}
	}()
	for range 2 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("cancellation fixture did not start")
		}
	}
	cancel()
	stopped := <-done
	if !errors.Is(stopped.err, context.Canceled) || len(stopped.samples) != 0 {
		t.Fatal("cancelled round manufactured failures", stopped.err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if active.Load() != 0 {
		t.Fatal("last cancelled consumers left actual work running")
	}
}

func TestNodeMeasurementsRepeatBeforeExpiryAndDoNotRenewDeferredSamples(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	timing := MeasurementTiming{ActivePeriod: 10 * time.Second, IdlePeriod: time.Minute, SuccessValidity: 10 * time.Minute, FailureValidity: 30 * time.Second, RoundTimeout: time.Second}
	calls := 0
	deferRequest := false
	task := nodeMeasurement{active: true, template: control.Observation{Level: "egress", Target: "https://demo.example/health", Action: "https_request", SpecDigest: "sha256:" + strings.Repeat("a", 64)}, run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
		calls++
		if deferRequest {
			return nil, nil, false, ErrMeasurementDeferred
		}
		return nil, nil, true, nil
	}}
	now := func() time.Time { return at }
	first, err := observeNodeJobs(context.Background(), []nodeMeasurement{task}, nil, "demo-network", now, timing, nil)
	if err != nil || calls != 1 || len(first) != 1 {
		t.Fatal("initial measurement", err, calls)
	}
	at = at.Add(11 * time.Second)
	second, err := observeNodeJobs(context.Background(), []nodeMeasurement{task}, first, "demo-network", now, timing, nil)
	if err != nil || calls != 2 || second[0].ObservedAt == first[0].ObservedAt {
		t.Fatal("validity stopped continuous measurement", err, calls)
	}
	at = at.Add(11 * time.Second)
	deferRequest = true
	third, err := observeNodeJobs(context.Background(), []nodeMeasurement{task}, second, "demo-network", now, timing, nil)
	if err != nil || len(third) != 1 || third[0].ObservedAt != second[0].ObservedAt || third[0].ValidUntil != second[0].ValidUntil || third[0].Result != "available" {
		t.Fatal("budget delay became failure or renewed a sample", err)
	}
}

func TestNodeMeasurementOldestIdleWorkEventuallyWinsUnderAnActiveLoad(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	budget, _ := NewMeasurementBudget(MeasurementLimits{Window: 10 * time.Second, Requests: 1, Concurrent: 1, Bytes: 64, Timeout: time.Second}, func() time.Time { return at })
	ctx := WithMeasurementBudget(context.Background(), budget)
	timing := MeasurementTiming{ActivePeriod: time.Second, IdlePeriod: 10 * time.Second, SuccessValidity: time.Minute, FailureValidity: 10 * time.Second, RoundTimeout: time.Second}
	calls := []string{}
	tasks := []nodeMeasurement{}
	for _, name := range []string{"demo-active", "demo-pending", "demo-idle-one", "demo-idle-two"} {
		task := nodeMeasurement{active: name == "demo-active" || name == "demo-pending", template: control.Observation{Level: "egress", Target: "https://" + name + ".example/", Action: "https_request", SpecDigest: "sha256:" + strings.Repeat("a", 64)}}
		task.run = func(pending context.Context) (*int64, *control.HY2Transfer, bool, error) {
			_, err := runMeasurementOn(pending, budget, name, 16, func(context.Context) (int, error) { calls = append(calls, name); return 1, nil })
			return nil, nil, err == nil, err
		}
		tasks = append(tasks, task)
	}
	var samples []control.Observation
	for round := 0; round < 8; round++ {
		var err error
		samples, err = observeNodeJobs(ctx, tasks, samples, "demo-network", func() time.Time { return at }, timing, nil)
		if err != nil {
			t.Fatal(err)
		}
		at = at.Add(10 * time.Second)
	}
	if len(calls) != 8 || len(samples) != 4 {
		t.Fatal("active work starved idle measurements or exceeded the node budget", calls, len(samples))
	}
}

func TestNodeMeasurementCadenceDoesNotDependOnSampleValidity(t *testing.T) {
	for _, result := range []string{"available", "unavailable"} {
		for _, active := range []bool{false, true} {
			for _, validity := range []time.Duration{time.Second, time.Minute} {
				t.Run(fmt.Sprintf("%s-active-%v-validity-%s", result, active, validity), func(t *testing.T) {
					observed := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
					at := observed.Add(3 * time.Second)
					timing := MeasurementTiming{ActivePeriod: 10 * time.Second, IdlePeriod: time.Minute, SuccessValidity: validity, FailureValidity: validity, RoundTimeout: time.Second}
					sample := control.Observation{Level: "egress", Target: "https://demo.example/", Action: "https_request", SpecDigest: "sha256:" + strings.Repeat("a", 64), NetworkGeneration: "demo-network", Result: result, ObservedAt: observed.UnixMilli(), ValidUntil: observed.Add(validity).UnixMilli()}
					calls := 0
					budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 4, Concurrent: 1, Bytes: 128, Timeout: time.Second}, func() time.Time { return at })
					ctx := WithMeasurementBudget(context.Background(), budget)
					task := nodeMeasurement{active: active, template: sample, run: func(pending context.Context) (*int64, *control.HY2Transfer, bool, error) {
						_, err := runMeasurementOn(pending, budget, "demo-cadence", 16, func(context.Context) (int, error) { calls++; return 1, nil })
						return nil, nil, true, err
					}}
					samples, err := observeNodeJobs(ctx, []nodeMeasurement{task}, []control.Observation{sample}, sample.NetworkGeneration, func() time.Time { return at }, timing, nil)
					if err != nil || calls != 0 || len(samples) != 1 || !reflect.DeepEqual(samples[0], sample) {
						t.Fatal("expiry triggered an early probe or renewed the original sample", calls, err)
					}
					period := timing.IdlePeriod
					if active {
						period = timing.ActivePeriod
					}
					if result == "unavailable" {
						period = timing.RecoveryPeriod()
					}
					at = observed.Add(period - time.Millisecond)
					samples, err = observeNodeJobs(ctx, []nodeMeasurement{task}, samples, sample.NetworkGeneration, func() time.Time { return at }, timing, nil)
					if err != nil || calls != 0 || !reflect.DeepEqual(samples[0], sample) {
						t.Fatal("cadence adopted a validity deadline", calls, err)
					}
					at = observed.Add(period)
					samples, err = observeNodeJobs(ctx, []nodeMeasurement{task}, samples, sample.NetworkGeneration, func() time.Time { return at }, timing, nil)
					if err != nil || calls != 1 || len(samples) != 1 || samples[0].ObservedAt != at.UnixMilli() || samples[0].ValidUntil != at.Add(validity).UnixMilli() {
						t.Fatal("period or original completed validity was changed", calls, err)
					}
				})
			}
		}
	}
}

func TestFailedFirstHopBackupWaitsWithoutRenewingEvidence(t *testing.T) {
	for _, action := range []string{"wireguard_echo", "hysteria2_echo"} {
		t.Run(action, func(t *testing.T) {
			timing := DefaultMeasurementTiming
			observed := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			at := observed.Add(timing.IdlePeriod - time.Millisecond)
			sample := control.Observation{Level: "resource", ResourceID: "demo-resource", Target: "192.0.2.4:443",
				Action: action, SpecDigest: "sha256:" + strings.Repeat("a", 64), NetworkGeneration: "demo-network",
				Result: "unavailable", ObservedAt: observed.UnixMilli(), ValidUntil: observed.Add(timing.FailureValidity).UnixMilli(), DurationMS: new(int64(1))}
			runs := 0
			task := nodeMeasurement{template: sample, backup: true,
				run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
					runs++
					return nil, nil, false, nil
				}}
			budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 4, Concurrent: 1, Bytes: 128, Timeout: time.Second}, func() time.Time { return at })
			ctx := WithMeasurementBudget(context.Background(), budget)
			now := func() time.Time { return at }
			got, err := observeNodeJobs(ctx, []nodeMeasurement{task}, []control.Observation{sample}, sample.NetworkGeneration, now, timing, nil)
			if err != nil || runs != 0 || !reflect.DeepEqual(got, []control.Observation{sample}) {
				t.Fatal("delaying a failed backup changed its sample", runs, err)
			}
			at = observed.Add(timing.IdlePeriod)
			got, err = observeNodeJobs(ctx, []nodeMeasurement{task}, []control.Observation{sample}, sample.NetworkGeneration, now, timing, nil)
			if err != nil || runs != 1 || len(got) != 1 || got[0].ObservedAt != at.UnixMilli() {
				t.Fatal("idle retry was not attempted on time", runs, err)
			}
			task.active = true
			at = at.Add(timing.RecoveryPeriod())
			if _, err = observeNodeJobs(ctx, []nodeMeasurement{task}, got, sample.NetworkGeneration, now, timing, nil); err != nil || runs != 2 {
				t.Fatal("an active first hop was held behind its backup deadline", runs, err)
			}
		})
	}
}

func TestBackupFailureRunUsesDistinctOriginalsAndStopsAtEightMinutes(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	timing := DefaultMeasurementTiming
	now := func() time.Time { return at }
	budget, _ := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 12, Concurrent: 1, Bytes: 128, Timeout: time.Second}, now)
	ctx := WithMeasurementBudget(context.Background(), budget)
	sample := control.Observation{Level: "resource", ResourceID: "demo-backup", Target: "192.0.2.4:443", Action: "wireguard_echo", SpecDigest: "sha256:" + strings.Repeat("a", 64), NetworkGeneration: "demo-wifi", Result: "unavailable", ObservedAt: at.UnixMilli(), ValidUntil: at.Add(timing.FailureValidity).UnixMilli(), DurationMS: new(int64(1))}
	count := 0
	job := nodeMeasurement{template: sample, backup: true, run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
		count++
		return nil, nil, false, nil
	}}
	previous := []control.Observation{sample}
	run := func(want int) {
		t.Helper()
		got, err := observeNodeJobs(ctx, []nodeMeasurement{job}, previous, sample.NetworkGeneration, now, timing, nil)
		if err != nil || len(got) != 1 || count != want {
			t.Fatalf("expected %d probes, received %d, err=%v", want, count, err)
		}
		if got[0].ValidUntil != got[0].ObservedAt+timing.FailureValidity.Milliseconds() {
			t.Fatal("backoff extended validity")
		}
		previous = got
	}
	for i, period := range []time.Duration{120, 240, 480, 480} {
		at = at.Add(period*time.Second - time.Millisecond)
		run(i)
		run(i)
		at = at.Add(time.Millisecond)
		run(i + 1)
	}
	job.backup = false
	at = at.Add(timing.RecoveryPeriod())
	run(5)
	job.backup = true
	sample.NetworkGeneration = "demo-cell"
	run(6)
	at = at.Add(timing.IdlePeriod)
	run(7)
}

func TestFailureStreakClearedBySuccessAndMissingInput(t *testing.T) {
	var b MeasurementBudget
	at := time.Unix(1_700_000_000, 0)
	sample := control.Observation{Level: "resource", NetworkGeneration: "demo-net", Result: "unavailable", ObservedAt: 10}
	record := func() uint8 { return b.noteFailures(map[string]control.Observation{"demo": sample}, at)["demo"].shift }
	if record() != 0 {
		t.Fatal("initial backoff")
	}
	sample.ObservedAt++
	if record() != 1 {
		t.Fatal("no backoff")
	}
	sample.Result = "available"
	record()
	sample.Result = "unavailable"
	sample.ObservedAt++
	if record() != 0 {
		t.Fatal("retained after success")
	}
	b.noteFailures(nil, at)
	sample.ObservedAt++
	if record() != 0 {
		t.Fatal("retained after removal")
	}
}

// A busy connection is not a request to race every idle transport.
func TestStandbySharesARequiredCheck(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000)
	timing := DefaultMeasurementTiming
	timing.Standby = StandbyWithActive
	budget, err := NewMeasurementBudget(MeasurementLimits{Window: time.Minute, Requests: 20, Concurrent: 1, Bytes: 4096, Timeout: time.Second}, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	var next time.Time
	ctx := WithMeasurementNextCheck(WithMeasurementBudget(context.Background(), budget), func(deadline time.Time) { next = deadline })
	var calls []string
	var samples []control.Observation
	job := func(id string, age time.Duration, active bool) nodeMeasurement {
		s := control.Observation{Level: "resource", ResourceID: "demo-" + id, Target: "192.0.2.4:443", Action: "wireguard_echo", SpecDigest: "sha256:" + strings.Repeat(id, 64), NetworkGeneration: "demo-network", Result: "available", ObservedAt: at.Add(-age).UnixMilli(), ValidUntil: at.Add(time.Minute * 5).UnixMilli(), DurationMS: new(int64(1))}
		samples = append(samples, s)
		return nodeMeasurement{template: s, active: active, backup: !active, run: func(context.Context) (*int64, *control.HY2Transfer, bool, error) {
			calls = append(calls, id)
			return nil, nil, true, nil
		}}
	}
	tasks := []nodeMeasurement{job("b", 3*time.Minute, false), job("c", 4*time.Minute, false), job("a", time.Second, true), job("d", 3*time.Minute, false)}
	run := func(want ...string) {
		t.Helper()
		calls = nil
		var err error
		samples, err = observeNodeJobs(ctx, tasks, samples, "demo-network", func() time.Time { return at }, timing, nil)
		if err != nil || !reflect.DeepEqual(calls, want) || len(samples) != len(tasks) {
			t.Fatalf("calls %v, want %v, retained %d, err %v", calls, want, len(samples), err)
		}
	}
	run()
	if next.Sub(at) != 29*time.Second {
		t.Fatalf("unused routes added a wakeup at %v", next.Sub(at))
	}
	for _, id := range []string{"c", "b", "d"} {
		at = next
		run("a", id)
		run()
		if next.Sub(at) != timing.ActivePeriod {
			t.Fatalf("next check %v", next.Sub(at))
		}
	}
	// Loss of evidence must restore all required attempts without a slot.
	at = at.Add(3 * time.Minute)
	for i := range tasks {
		tasks[i].backup = false
	}
	calls = nil
	_, err = observeNodeJobs(ctx, tasks, samples, "demo-network", func() time.Time { return at }, timing, nil)
	if err != nil || len(calls) != 4 {
		t.Fatalf("recovery was constrained: %v %v", calls, err)
	}
}
