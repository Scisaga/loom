package loomcore

import (
	"bytes"
	"reflect"
	"sync"
	"testing"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestAndroidStateReadsReuseOnlyValidatedBytesAndReturnOwnedValues(t *testing.T) {
	original, body := androidFixture(t, 10, false)
	var cache androidStateReadCache
	checks := 0
	validate := func(body []byte) (deviceclient.State, error) {
		checks++
		return decodeAndroidIdentity(body)
	}
	first, err := cache.decode(body, validate)
	if err != nil {
		t.Fatal(err)
	}
	first.HighWater[0].Sequence++
	first.LKG.View.Name = "Demo changed caller"
	for range 3 {
		next, err := cache.decode(body, validate)
		if err != nil || !reflect.DeepEqual(next, original) {
			t.Fatal("cached read returned a shared or different identity", err)
		}
	}
	if checks != 1 {
		t.Fatal("unchanged authenticated input was revalidated", checks)
	}
	for _, invalid := range [][]byte{append(bytes.Clone(body), ' '), bytes.Replace(body, []byte("Demo Android"), []byte("Demo forged"), 1), nil} {
		for range 2 {
			if _, err := cache.decode(invalid, validate); err == nil {
				t.Fatal("changed or missing input bypassed canonical authentication")
			}
		}
	}
	if checks != 7 {
		t.Fatal("failed input was cached", checks)
	}
	for sequence := 1; sequence <= 4; sequence++ {
		next := original
		next.ReportSequence = control.U64(sequence)
		encoded, err := deviceclient.EncodeIdentityState(next)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := cache.decode(encoded, validate)
		if err != nil || decoded.ReportSequence != next.ReportSequence {
			t.Fatal("changed report sequence reused stale state", err)
		}
	}
	if _, err := cache.decode(body, validate); err != nil || checks != 12 {
		t.Fatal("evicted validation did not return to the canonical decoder", checks, err)
	}
}

func TestAndroidStateReadCacheCannotAuthorizeRollback(t *testing.T) {
	_, older := androidFixture(t, 10, false)
	_, newer := androidFixture(t, 11, true)
	for _, body := range [][]byte{older, newer, older} {
		if err := ValidateAndroidDeviceState(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckAndroidDeviceStateAdvance(older, newer); err == nil {
		t.Fatal("a cached historical input authorized rollback")
	}
}

func TestAndroidStateReadsKeepConcurrentCallersIndependent(t *testing.T) {
	_, body := androidFixture(t, 10, false)
	var cache androidStateReadCache
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			for range 3 {
				state, err := cache.decode(body, decodeAndroidIdentity)
				if err != nil || state.HighWater[0].Sequence != 10 {
					t.Error("concurrent read changed authenticated state", err)
					return
				}
				state.HighWater[0].Sequence++
			}
		})
	}
	callers.Wait()
}

func TestReservedReportReadUsesOnlyExactCanonicalOutput(t *testing.T) {
	state, body := androidFixture(t, 10, false)
	var cache androidStateReadCache
	for range 3 {
		before := bytes.Clone(body)
		next, err := cache.reserveReportSequence(body)
		if err != nil || !bytes.Equal(body, before) {
			t.Fatal("reservation changed input or failed", err)
		}
		state.ReportSequence++
		fresh, err := decodeAndroidIdentity(next)
		if err != nil || !reflect.DeepEqual(fresh, state) {
			t.Fatal("restart disagreed with reservation", err)
		}
		for range 2 {
			got, err := cache.decode(bytes.Clone(next), func([]byte) (deviceclient.State, error) {
				t.Fatal("repeated full decode for strictly encoded reservation")
				return deviceclient.State{}, nil
			})
			if err != nil || !reflect.DeepEqual(got, fresh) {
				t.Fatal("returned stale or shared state", err)
			}
			got.HighWater[0].Sequence++
			got.LKG.View.Name = "Demo changed caller"
		}
		body = bytes.Clone(next)
		clear(next)
	}
	invalid := bytes.Replace(body, []byte("Demo Android"), []byte("Demo forged"), 1)
	if bytes.Equal(body, invalid) {
		t.Fatal("fixture missing signed name")
	}
	for range 2 {
		if _, err := cache.reserveReportSequence(invalid); err == nil {
			t.Fatal("a forged input inherited a cached reservation")
		}
	}
	old := state
	old.ReportSequence--
	prior, err := deviceclient.EncodeIdentityState(old)
	if err != nil || CheckAndroidDeviceStateAdvance(prior, body) == nil {
		t.Fatal("a prior reservation allowed rollback", err)
	}
}

func TestAndroidRoutingUsesOnlyTheAuthenticatedViewAndPreference(t *testing.T) {
	state, body := androidFixture(t, 10, false)
	var cache androidStateReadCache
	read, route, err := cache.routing(body)
	if err != nil {
		t.Fatal(err)
	}
	read.LKG.View.Policies[0].Action = "deny"
	read.Preference.PolicyID = ""
	reserved, err := cache.reserveReportSequence(body)
	if err != nil {
		t.Fatal(err)
	}
	advanced, same, err := cache.routing(reserved)
	if err != nil || same != route || advanced.ReportSequence != state.ReportSequence+1 {
		t.Fatal("a reservation changed topology or was lost", err)
	}
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			_, current, err := cache.routing(bytes.Clone(reserved))
			if err != nil || current != route {
				t.Error("concurrent read did not reuse the same graph", err)
				return
			}
			inputs, err := current.inputs()
			if err != nil || len(inputs.routes) == 0 || !inputs.preference.Equal(*state.Preference) {
				t.Error("a caller changed the private routing graph", err)
				return
			}
			if _, err := inputs.Evaluate("", nil, nil, "demo-network", 1000, nil, nil, nil, 1000, nil, nil); err != nil {
				t.Error(err)
			}
			if _, err := current.firstHops(); err != nil {
				t.Error(err)
			}
		})
	}
	callers.Wait()
	if _, _, err := cache.routing(append(bytes.Clone(reserved), ' ')); err == nil {
		t.Fatal("a prior route accepted a noncanonical input")
	}
	advanced.Preference.PolicyID = ""
	disabled, err := deviceclient.EncodeIdentityState(advanced)
	if err != nil {
		t.Fatal(err)
	}
	_, inactive, err := cache.routing(disabled)
	if err != nil || inactive == route {
		t.Fatal("changed preference kept the old projection", err)
	}
	if _, err := route.report(advanced, nil, nil, []byte("[]"), []byte("[]"), []byte(`{"state":"stopped","applied_view_digest":"","error_code":""}`), []byte("[]"), nil, "demo-network", "2030-01-01T00:00:00.000Z"); err == nil {
		t.Fatal("old projection signed a report after the saved choice changed")
	}
	if result, err := inactive.execution(); err != nil || len(result.Routes) != 0 {
		t.Fatal("an unselected policy retained routes", err)
	}
	_, revoked := androidFixture(t, 11, true)
	_, after, err := cache.routing(revoked)
	if err != nil || after == inactive || after == route {
		t.Fatal("replacement View retained a previous projection", err)
	}
	if result, err := after.execution(); err != nil || len(result.Routes) != 0 {
		t.Fatal("a revoked policy retained routes", err)
	}
}

// Fixtures that exercise report validation directly start with a cold graph.
func androidReport(state deviceclient.State, preferenceBody, resourceBody, observationsBody, selectionsBody, runtimeBody, componentsBody, interfaceAddresses []byte, generation, reportedAt string, multipath ...[]byte) (control.DeviceReport, error) {
	return newAndroidRouteProjection(state).report(state, preferenceBody, resourceBody, observationsBody, selectionsBody, runtimeBody, componentsBody, interfaceAddresses, generation, reportedAt, multipath...)
}
