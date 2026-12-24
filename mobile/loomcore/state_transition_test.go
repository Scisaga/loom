package loomcore

import (
	"bytes"
	"math"
	"reflect"
	"testing"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestAndroidStateTransitionsAuthenticateBothRawInputs(t *testing.T) {
	_, body := androidFixture(t, 10, false)
	// Warm the validation cache first. None of these changed raw inputs may
	// inherit authentication from the valid value or the other argument.
	if err := ValidateAndroidDeviceState(body); err != nil {
		t.Fatal(err)
	}
	invalid := [][]byte{
		nil, append(bytes.Clone(body), ' '),
		append([]byte(`{"demo_unknown":true,`), body[1:]...),
		bytes.ReplaceAll(body, []byte(`"schema":3`), []byte(`"schema":2`)),
		bytes.Replace(body, []byte("Demo Android"), []byte("Demo forged"), 1),
	}
	for i, raw := range invalid {
		if bytes.Equal(raw, body) {
			t.Fatal("invalid fixture did not change bytes", i)
		}
		if _, err := ReserveAndroidReportSequence(raw); err == nil {
			t.Fatal("reservation accepted unauthenticated bytes", i)
		}
		for _, pair := range [][2][]byte{{raw, body}, {body, raw}} {
			if err := CheckAndroidDeviceStateAdvance(pair[0], pair[1]); err == nil {
				t.Fatal("advance accepted unauthenticated bytes", i)
			}
			if _, err := AndroidMemberReview(pair[0], pair[1]); err == nil {
				t.Fatal("review accepted unauthenticated bytes", i)
			}
		}
	}
}

func TestAndroidReportReservationChangesOnlyOwnedSequenceAndRejectsOverflow(t *testing.T) {
	state, body := androidFixture(t, 10, false)
	original := bytes.Clone(body)
	reserved, err := ReserveAndroidReportSequence(body)
	if err != nil {
		t.Fatal(err)
	}
	next, err := deviceclient.DecodeIdentityState(reserved)
	if err != nil || next.ReportSequence != state.ReportSequence+1 {
		t.Fatal("reservation did not round trip", err)
	}
	next.ReportSequence = state.ReportSequence
	if !reflect.DeepEqual(next, state) || !bytes.Equal(body, original) {
		t.Fatal("reservation changed identity, authority, preference or input")
	}
	decoded, err := decodeState(body)
	if err != nil || !reflect.DeepEqual(decoded, state) {
		t.Fatal("reservation mutated a cached authority", err)
	}
	for _, unreservable := range []deviceclient.State{
		func() deviceclient.State { state.ReportSequence = control.U64(math.MaxUint64); return state }(),
		func() deviceclient.State {
			state.ReportSequence = 0
			state.HighWater = []control.FactFrontier{}
			state.LKG = nil
			return state
		}(),
	} {
		raw, err := deviceclient.EncodeIdentityState(unreservable)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReserveAndroidReportSequence(raw); err == nil {
			t.Fatal("reservation accepted pending identity or overflow")
		}
	}
}

func TestAndroidReportSequenceMatchesFullEncodingAcrossCarries(t *testing.T) {
	state, _ := androidFixture(t, 10, false)
	var cache androidStateReadCache
	for _, seq := range []control.U64{0, 9, 99, 9999999999999999999, math.MaxUint64 - 1} {
		state.ReportSequence = seq
		raw, err := deviceclient.EncodeIdentityState(state)
		if err != nil {
			t.Fatal(err)
		}
		state.ReportSequence++
		want, err := deviceclient.EncodeIdentityState(state)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got, err := cache.reserveReportSequence(raw)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("sequence %d differs from full encoding: %v", seq, err)
			}
			clear(got)
		}
		fresh, err := decodeAndroidIdentity(want)
		if err != nil || !reflect.DeepEqual(fresh, state) {
			t.Fatal("restart lost the reserved state", err)
		}
	}
}
