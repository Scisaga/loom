//go:build windows

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/clientsecret"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestWindowsPolicyApplyFailureStopsRuntimeWhenRejectionCannotBeVerified(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := &portableGUI{edition: editionPortableMixed, root: t.TempDir(), ctx: ctx, state: guiConnected, joined: true, runCancel: cancel}
	invite, makeView := windowsFixture(t)
	path := windowsProfileStatePath(app.root)
	store, err := deviceclient.OpenProtected(path, invite, clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	view := makeView(store.PublicKey(), 7, func(view *control.DeviceView) {
		other := view.Policies[0]
		other.ID = "demo-policy-other"
		view.Policies = append(view.Policies, other)
		view.PolicyIDs = append(view.PolicyIDs, other.ID)
	})
	if err := store.SaveLKG(view); err != nil {
		t.Fatal(err)
	}
	preference, err := clientmodel.ChoosePolicy(store.Preference(), view.View, "demo-policy")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.setRoutePreference(preference); err == nil || ctx.Err() == nil {
		t.Fatal("unverified selector rejection left the runtime serving")
	}
	reopened, err := deviceclient.LoadProtected(path, clientsecret.UserProtector{})
	if err != nil || !reopened.Preference().Equal(preference) || reopened.PublicKey() != store.PublicKey() {
		t.Fatal("failed application lost the saved choice or identity", err)
	}
}

func TestWindowsReportedPreferenceComesFromReopenedDPAPISettings(t *testing.T) {
	for _, edition := range []clientEdition{editionPortableMixed, editionPortableTUN, editionInstalled} {
		t.Run(string(edition), func(t *testing.T) {
			app := &portableGUI{edition: edition, root: t.TempDir(), ctx: context.Background(), state: guiStopped, joined: true, routeSelected: -1}
			var protector clientsecret.Protector = clientsecret.UserProtector{}
			if edition == editionInstalled {
				protector = clientsecret.MachineProtector{}
			}
			invite, makeView := windowsFixture(t)
			path := windowsProfileStatePath(app.root)
			store, err := deviceclient.OpenProtected(path, invite, protector)
			if err != nil {
				t.Fatal(err)
			}
			view := makeView(store.PublicKey(), 7, func(view *control.DeviceView) {
				view.Responsibilities = []string{"access", "internet_egress"}
				view.Policies[0].LocalEgressDevices = new([]string{view.DeviceID})
				second := view.Policies[0]
				second.ID = "demo-policy-other"
				view.Policies = append(view.Policies, second)
				view.PolicyIDs = append(view.PolicyIDs, second.ID)
			})
			if err := store.SaveLKG(view); err != nil {
				t.Fatal(err)
			}
			for _, policy := range view.View.Policies {
				preference, err := clientmodel.ChoosePolicy(clientmodel.EmptyPreference(), view.View, policy.ID)
				if err != nil {
					t.Fatal(err)
				}
				// This is the same write operation used by the native GUI/broker.
				// No transport is launched: this test covers saved settings/readback.
				if err := app.setRoutePreference(preference); err != nil {
					t.Fatal(err)
				}
				reopened, err := deviceclient.LoadProtected(path, protector)
				if err != nil || reopened.PublicKey() != store.PublicKey() || !reopened.Preference().Equal(preference) {
					t.Fatal("native preference write lost its original DPAPI identity", err)
				}
				execution, err := control.ProjectDeviceCandidates(reopened.LKG().View, clientmodel.MeasurementPolicies(reopened.Preference()))
				if err != nil {
					t.Fatal(err)
				}
				var actual control.RouteCandidate
				for _, route := range execution.Routes {
					if route.PolicyID == policy.ID && route.FinalExit == "direct" {
						actual = route
					}
				}
				if actual.ID == "" {
					t.Fatal("current saved Policy has no demo Direct readback", policy.ID)
				}
				activation := clientadapter.Activation{State: clientadapter.State{Preference: reopened.Preference(), NetworkGeneration: "demo-underlay"}, Selections: []clientadapter.SelectionStatus{{Scope: control.AccessSelectorScope, CandidateID: actual.ID}}}
				for _, readback := range []control.RuntimeReadback{
					windowsResourceReadback(view.ViewDigest, true, true),
					windowsResourceReadback(view.ViewDigest, true, false),
				} {
					report, err := windowsDeviceReport(reopened.LKG(), activation, nil, time.Now(), readback)
					if err != nil || report.PolicyID != policy.ID || report.PolicyChoices != nil || report.Preference != nil || len(report.Selections) != 1 || report.Selections[0].CandidateID != actual.ID || report.Runtime != readback {
						t.Fatal("native report lost the setting, confirmed scope or runtime proof", err)
					}
					sequence, err := reopened.ReserveReportSequence()
					if err != nil {
						t.Fatal(err)
					}
					report.Schema, report.NetworkID, report.DeviceID, report.ReportSequence = 3, view.NetworkID, view.View.DeviceID, sequence
					report, err = control.SignDeviceReport(report, reopened.PrivateKey())
					if err != nil || report.Verify(reopened.PublicKey()) != nil {
						t.Fatal("native signed preference did not verify", err)
					}
				}
			}
		})
	}
}

func TestWindowsReportCaptureUsesLatestDurablePreference(t *testing.T) {
	root := t.TempDir()
	app := &portableGUI{edition: editionPortableMixed, root: root, ctx: context.Background(), state: guiStopped, joined: true, routeSelected: -1}
	invite, makeView := windowsFixture(t)
	store, err := deviceclient.OpenProtected(windowsProfileStatePath(root), invite, clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	view := makeView(store.PublicKey(), 7, func(view *control.DeviceView) {
		view.Services[0].ProbeURLs = []string{"https://demo.example/"}
		other := view.Policies[0]
		other.ID = "demo-policy-other"
		view.Policies = append(view.Policies, other)
		view.PolicyIDs = append(view.PolicyIDs, other.ID)
	})
	if err := store.SaveLKG(view); err != nil {
		t.Fatal(err)
	}
	previous, err := clientmodel.ChoosePolicy(store.Preference(), view.View, "demo-policy")
	if err != nil || store.SetPreference(previous) != nil {
		t.Fatal("initial preference unavailable", err)
	}
	execution, err := control.ProjectDeviceCandidates(view.View, clientmodel.MeasurementPolicies(previous))
	if err != nil || len(execution.Routes) == 0 {
		t.Fatal("initial candidate unavailable", err)
	}
	activation := clientadapter.Activation{State: clientadapter.State{Preference: previous, NetworkGeneration: "demo-underlay"},
		Selections: []clientadapter.SelectionStatus{{Scope: control.AccessSelectorScope, CandidateID: execution.Routes[0].ID}}}
	at := time.Date(2030, 1, 1, 0, 1, 0, 0, time.UTC)
	activation.State.Observations = []clientmodel.Observation{{CandidateID: execution.Routes[0].ID, Scope: control.AccessSelectorScope,
		Target: "https://demo.example/", Action: "https_request", NetworkGeneration: "demo-underlay", Result: "available",
		ObservedAt: at.Add(-time.Second).Format(time.RFC3339), ValidUntil: at.Add(time.Minute).Format(time.RFC3339)}}
	before, err := captureWindowsReport(store, &view, activation, nil, at, windowsResourceReadback(view.ViewDigest, true, true))
	if err != nil || before.report.PolicyID != previous.PolicyID || len(before.report.Selections) != 1 ||
		before.report.Selections[0].CandidateID != execution.Routes[0].ID {
		t.Fatal("initial report capture unavailable", err)
	}
	if len(activation.State.Observations) != 1 || len(before.report.Observations) != 0 {
		t.Fatal("report capture must leave probe evidence local")
	}
	next, err := clientmodel.ChoosePolicy(previous, view.View, "demo-policy-other")
	if err != nil || app.setRoutePreference(next) != nil {
		t.Fatal("normal UI preference write failed", err)
	}
	// The daemon handle and selector activation deliberately remain at A while
	// the normal UI has committed B through an independent DPAPI handle.
	if !store.Preference().Equal(previous) {
		t.Fatal("fixture lost its independent stale daemon snapshot")
	}
	for _, readback := range []control.RuntimeReadback{
		windowsResourceReadback(view.ViewDigest, true, true),
		windowsResourceReadback(view.ViewDigest, true, false),
	} {
		captured, err := captureWindowsReport(store, &view, activation, nil, at.Add(time.Second), readback)
		if err != nil {
			t.Fatal(err)
		}
		if captured.report.PolicyID != next.PolicyID || len(captured.report.Selections) != 0 || len(captured.report.Observations) != 0 || captured.report.Runtime.State != "unknown" || captured.report.Runtime.AppliedViewDigest != "" || !captured.report.Runtime.HasCurrentPermissions(view.ViewDigest) {
			t.Fatal("new report reused activation A after the UI durably saved B", captured.report.PolicyID, captured.report.Runtime.State, len(captured.report.Selections))
		}
		if windowsReportMatches(before, view.ViewDigest, captured.facts) || before.report.PolicyID != previous.PolicyID || activation.State.Preference.PolicyID != previous.PolicyID {
			t.Fatal("capture mutated prior evidence or allowed its ACK to confirm the new setting")
		}
	}
	// Captured history stays immutable; a later View may not borrow its proof.
	newer, err := deviceclient.LoadProtected(windowsProfileStatePath(root), clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	nextView := makeView(store.PublicKey(), 8, func(view *control.DeviceView) {
		view.Services[0].ProbeURLs = []string{"https://demo.example/changed"}
		other := view.Policies[0]
		other.ID = "demo-policy-other"
		view.Policies = append(view.Policies, other)
		view.PolicyIDs = append(view.PolicyIDs, other.ID)
	})
	if err := newer.SaveLKG(nextView); err != nil {
		t.Fatal(err)
	}
	if _, err := captureWindowsReport(store, &view, activation, nil, at.Add(2*time.Second), windowsResourceReadback(view.ViewDigest, true, true)); !errors.Is(err, errWindowsConfigurationPending) {
		t.Fatal("new View borrowed an old applied or permission proof", err)
	}
}

func TestWindowsReportCaptureKeepsUnchangedConfirmedLAN(t *testing.T) {
	root := t.TempDir()
	invite, makeView := windowsFixture(t)
	store, err := deviceclient.OpenProtected(windowsProfileStatePath(root), invite, clientsecret.MachineProtector{})
	if err != nil {
		t.Fatal(err)
	}
	view := makeView(store.PublicKey(), 7, func(view *control.DeviceView) {
		view.Responsibilities = []string{"access", "forward"}
		other := view.Policies[0]
		other.ID = "demo-policy-other"
		view.Policies = append(view.Policies, other)
		view.PolicyIDs = append(view.PolicyIDs, other.ID)
		prefix, err := control.AllocateLocalNetworkPrefix(view.NetworkID, "demo-z-lan", 0, "192.0.2.0/24", nil)
		if err != nil {
			t.Fatal(err)
		}
		view.Services = append(view.Services, control.Service{ID: "demo-z-lan", Name: "Demo LAN", Kind: "local_network", RestrictToProbeTargets: new(false),
			LocalNetwork: &control.LocalNetwork{GatewayNodeID: view.DeviceID, LocalPrefix: "192.0.2.0/24", VirtualPrefix: prefix.String(), Enabled: true}})
		lan := view.Policies[0]
		lan.ID, lan.ServiceID, lan.ExitScope, lan.AllowDirect, lan.LocalEgressDevices = "demo-policy-z-lan", "demo-z-lan", nil, nil, nil
		view.Policies = append(view.Policies, lan)
		view.PolicyIDs = append(view.PolicyIDs, lan.ID)
	})
	if err := store.SaveLKG(view); err != nil {
		t.Fatal(err)
	}
	previous, err := clientmodel.ChoosePolicy(store.Preference(), view.View, "demo-policy")
	if err != nil || store.SetPreference(previous) != nil {
		t.Fatal(err)
	}
	execution, err := control.ProjectDeviceCandidates(view.View, clientmodel.MeasurementPolicies(previous))
	if err != nil {
		t.Fatal(err)
	}
	activation := clientadapter.Activation{State: clientadapter.State{Preference: previous, NetworkGeneration: "demo-underlay"}}
	for _, route := range execution.Routes {
		scope := control.AccessSelectorScope
		if route.ServiceID == "demo-z-lan" {
			scope = "local_network:demo-z-lan"
		}
		activation.Selections = append(activation.Selections, clientadapter.SelectionStatus{Scope: scope, CandidateID: route.ID})
	}
	if len(activation.Selections) != 2 {
		t.Fatal("fixture requires independent Internet and LAN confirmations")
	}
	writer, err := deviceclient.LoadProtected(windowsProfileStatePath(root), clientsecret.MachineProtector{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := clientmodel.ChoosePolicy(writer.Preference(), view.View, "demo-policy-other")
	if err != nil || writer.SetPreference(next) != nil {
		t.Fatal(err)
	}
	captured, err := captureWindowsReport(store, &view, activation, nil, time.Now(), windowsResourceReadback(view.ViewDigest, true, true))
	if err != nil || captured.report.PolicyID != next.PolicyID || captured.report.LANPolicyIDs["demo-z-lan"] != "demo-policy-z-lan" || len(captured.report.Selections) != 1 || captured.report.Selections[0].ServiceID != "demo-z-lan" || captured.report.Runtime.State != "unknown" || captured.report.Runtime.AppliedViewDigest != "" {
		t.Fatal("changed Internet intent discarded the independent confirmed LAN or claimed whole application", err)
	}
	sequence, err := store.ReserveReportSequence()
	if err != nil {
		t.Fatal(err)
	}
	captured.report.Schema, captured.report.NetworkID, captured.report.DeviceID, captured.report.ReportSequence = 3, view.NetworkID, view.View.DeviceID, sequence
	signed, err := control.SignDeviceReport(captured.report, store.PrivateKey())
	if err != nil || signed.Verify(store.PublicKey()) != nil {
		t.Fatal("latest durable intent and independent confirmed LAN did not sign/verify", err)
	}
}
