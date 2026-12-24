//go:build windows

package main

import (
	"context"
	"testing"
	"time"

	"loom/internal/clientmodel"
	"loom/internal/clientsecret"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

func TestWindowsUIReadSnapshotDoesNotOverwriteNewProtectedPreference(t *testing.T) {
	root := t.TempDir()
	invite, makeView := windowsFixture(t)
	path := windowsProfileStatePath(root)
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
	first := clientmodel.Preference{Schema: 3, PolicyID: "demo-policy"}
	second := clientmodel.Preference{Schema: 3, PolicyID: "demo-policy-other"}
	if err := store.SetPreference(first); err != nil {
		t.Fatal(err)
	}
	before, err := deviceclient.LoadProtected(path, clientsecret.UserProtector{})
	if err != nil {
		t.Fatal(err)
	}
	lkg, preference := before.LKG(), before.Preference()
	if err := store.SetPreference(second); err != nil {
		t.Fatal(err)
	}
	app := &portableGUI{runSequence: 1, runCancel: func() {}, routeSelected: -1}
	var projection windowsRouteProjection
	now := time.Now()
	if err := app.refreshRoutePreferenceSnapshot(context.Background(), 1, lkg, preference, false, &projection, now); err != nil {
		t.Fatal(err)
	}
	if app.routeSelected < 0 || app.routeOptions[app.routeSelected].PolicyID != first.PolicyID {
		t.Fatal("UI did not project the one captured authenticated snapshot")
	}
	after, err := deviceclient.LoadProtected(path, clientsecret.UserProtector{})
	if err != nil || !after.Preference().Equal(second) {
		t.Fatal("read-only UI projection overwrote newer protected intent", err)
	}
	if err := app.refreshRoutePreferenceSnapshot(context.Background(), 1, after.LKG(), after.Preference(), false, &projection, now); err != nil {
		t.Fatal(err)
	}
	if app.routeSelected < 0 || app.routeOptions[app.routeSelected].PolicyID != second.PolicyID {
		t.Fatal("next authenticated read did not replace the displayed preference")
	}
	previous := app.routeSelected
	if err := app.refreshRoutePreferenceSnapshot(context.Background(), 0, lkg, preference, true, &projection, now); err != nil {
		t.Fatal(err)
	}
	if app.routeSelected != previous || app.possiblePermissionRestoration {
		t.Fatal("retired runtime changed the current UI projection")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := app.refreshRoutePreferenceSnapshot(ctx, 1, lkg, preference, true, &projection, now); err == nil || app.routeSelected != previous {
		t.Fatal("cancelled UI read changed the current projection")
	}
}
