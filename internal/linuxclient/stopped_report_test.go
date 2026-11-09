package linuxclient

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestLinuxStopAfterRepairAttemptsFinalReportWithoutInventingACK(t *testing.T) {
	store, path, makeView := linuxAcceptanceFixture(t)
	view := makeView(7, true)
	if err := store.SaveLKG(view); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPreference(clientmodel.Preference{Schema: 3, PolicyID: "demo-policy"}); err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = control.WithEndpointDialer(ctx, func(attempt context.Context, _, _ string) (net.Conn, error) {
		if err := attempt.Err(); err != nil {
			t.Error("report inherited canceled runtime context", err)
		}
		deadline, ok := attempt.Deadline()
		if !ok || time.Until(deadline) > 5*time.Second {
			t.Error("private report lost its existing bounded request deadline")
		}
		attempts.Add(1)
		return nil, errors.New("demo private endpoint offline")
	})
	root := t.TempDir()
	var log bytes.Buffer
	options := Options{DeviceState: path, LocalState: filepath.Join(root, "local.json"),
		Status: filepath.Join(root, "status.json"), Config: filepath.Join(root, "config.json"),
		SingBox: filepath.Join(root, "absent-native"), Capture: "mixed", RefreshPoll: time.Hour,
		Log: &log, Generation: func() (string, error) { return "demo-network", nil }}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, options) }()
	readState := func() (deviceclient.State, error) {
		body, err := os.ReadFile(path)
		if err != nil {
			return deviceclient.State{}, err
		}
		return deviceclient.DecodeIdentityState(body)
	}
	var before *deviceclient.State
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		current, loadErr := readState()
		status, statusErr := ReadStatus(options.Status)
		if loadErr == nil && statusErr == nil && status.Runtime == "error" && current.ReportSequence > 0 && attempts.Load() > 0 {
			before = &current
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if before == nil {
		cancel()
		<-done
		t.Fatal("repair did not attempt its initial signed error report")
	}
	count := attempts.Load()
	cancel()
	if err := <-done; err != nil {
		t.Fatal("offline final report prevented normal local stop", err)
	}
	status, statusErr := ReadStatus(options.Status)
	after, loadErr := readState()
	if statusErr != nil || loadErr != nil || status.Runtime != "stopped" || status.Reported ||
		len(status.Selections) != 0 || len(status.Observations) != 0 || len(status.Resources) != 0 {
		t.Fatalf("stop invented an ACK or retained running proof: %+v %v %v", status, statusErr, loadErr)
	}
	if attempts.Load() <= count || after.ReportSequence <= before.ReportSequence {
		t.Fatal("normal stop did not attempt a new signed final report after runtime cancellation")
	}
	if after.PublicKey != before.PublicKey || after.LKG.ViewDigest != view.ViewDigest || !reflect.DeepEqual(after.Preference, before.Preference) {
		t.Fatal("stopping changed the protected identity, accepted view or preference")
	}
}
