//go:build windows

package main

import (
	"testing"
	"time"

	"loom/internal/clientmodel"
	"loom/internal/clientsecret"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestWindowsStoppedReportReloadsCurrentProtectedIntentAndHasNoRunningProof(t *testing.T) {
	path := windowsProfileStatePath(t.TempDir())
	invite, makeView := windowsFixture(t)
	store, err := deviceclient.OpenProtected(path, invite, clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	view := func(sequence uint64) control.DeviceViewEnvelope {
		return makeView(store.PublicKey(), sequence, func(view *control.DeviceView) {
			other := view.Policies[0]
			other.ID = "demo-policy-other"
			view.Policies = append(view.Policies, other)
			view.PolicyIDs = append(view.PolicyIDs, other.ID)
		})
	}
	previous := view(7)
	if err := store.SaveLKG(previous); err != nil {
		t.Fatal(err)
	}
	preference, err := clientmodel.ChoosePolicy(store.Preference(), previous.View, "demo-policy")
	if err != nil || store.SetPreference(preference) != nil {
		t.Fatal("initial choice unavailable", err)
	}
	// The normal UI and configuration consumer have a separate protected handle.
	// The exiting producer still holds the earlier View and preference.
	writer, err := deviceclient.LoadProtected(path, clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	current := view(8)
	if err := writer.SaveLKG(current); err != nil {
		t.Fatal(err)
	}
	next, err := clientmodel.ChoosePolicy(writer.Preference(), current.View, "demo-policy-other")
	if err != nil || writer.SetPreference(next) != nil {
		t.Fatal("current choice unavailable", err)
	}
	report, err := captureWindowsStoppedReport(store, time.Date(2030, 1, 1, 0, 1, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if report.ViewDigest != current.ViewDigest || report.PolicyID != next.PolicyID || report.NetworkGeneration == "" ||
		report.Runtime.State != "stopped" || report.Runtime.AppliedViewDigest != "" || report.Runtime.PermissionViewDigest != "" ||
		len(report.Selections) != 0 || len(report.Observations) != 0 || report.Runtime.Resources != nil {
		t.Fatal("stopped report retained stale intent, application or selection proof", report.Runtime)
	}
	sequence, err := store.ReserveReportSequence()
	if err != nil {
		t.Fatal(err)
	}
	report.Schema, report.NetworkID, report.DeviceID, report.ReportSequence = 3, current.NetworkID, current.View.DeviceID, sequence
	report, err = control.SignDeviceReport(report, store.PrivateKey())
	if err != nil || report.Verify(writer.PublicKey()) != nil {
		t.Fatal("stopped report did not retain the original authenticated identity", err)
	}
	reopened, err := deviceclient.LoadProtected(path, clientsecret.UserProtector{})
	if err != nil || reopened.PublicKey() != writer.PublicKey() || reopened.LKG().ViewDigest != current.ViewDigest || !reopened.Preference().Equal(next) {
		t.Fatal("final capture changed protected identity, progress or intent", err)
	}
}

func TestWindowsStoppedReportRequiresAnAuthenticatedProfile(t *testing.T) {
	invite, _ := windowsFixture(t)
	store, err := deviceclient.OpenProtected(windowsProfileStatePath(t.TempDir()), invite, clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := captureWindowsStoppedReport(store, time.Now()); err == nil {
		t.Fatal("an unjoined profile acquired a stopped report")
	}
}
