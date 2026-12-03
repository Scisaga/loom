//go:build windows

package main

import (
	"reflect"
	"sync"
	"testing"

	"loom/internal/clientmodel"
)

func lockMisakaRouteWorker(t *testing.T, child *portableGUI) func() {
	t.Helper()
	child.routeMu.Lock()
	var once sync.Once
	release := func() { once.Do(child.routeMu.Unlock) }
	t.Cleanup(release)
	return release
}

func newMisakaRouteGUITestWindow(t *testing.T) (*portableGUI, *windowsProfileManager, *portableGUI) {
	t.Helper()
	app := newProfileGUITestWindow(t)
	m := newProfileManagerFixture(t)
	app.brokerClient, app.profiles = false, m
	m.owner = app
	child := m.children[legacyConnectionProfile]
	child.mu.Lock()
	child.joined, child.state, child.routeSelected = true, guiStopped, 0
	child.routeOptions = []portableRouteOption{}
	for _, id := range []string{"demo-policy-a", "demo-policy-b", "demo-policy-c"} {
		preference := clientmodel.Preference{Schema: 3, PolicyID: id}
		child.routeOptions = append(child.routeOptions, portableRouteOption{Label: "Demo service / " + id, ServiceID: "demo-a", PolicyID: id, Preference: preference})
	}

	child.mu.Unlock()
	app.renderControls()
	return app, m, child
}

func assertMisakaRoutePickerVisible(t *testing.T, app *portableGUI, want bool) {
	t.Helper()
	if visible := profileGUIStyle(app.controls.routeCombo)&portableWSVisible != 0; visible != want {
		t.Fatalf("policy picker visibility=%v, wanted=%v", visible, want)
	}
}

func finishMisakaRouteTestRequest(t *testing.T, app *portableGUI, m *windowsProfileManager) {
	t.Helper()
	sequence := app.skin.route.sequence
	m.workers.Wait()
	// §7.2：通过实际窗口消息交付完成通知，不把 worker 入队当成偏好提交。
	procSendMessage.Call(app.hwnd, misakaWMRouteAcknowledged, sequence, 0)
	app.renderControls()
	if app.skin.route.pending != nil {
		t.Fatal("[§7.2] worker 完成后界面仍停留在待确认状态")
	}
}

func TestGUIMisakaServicePolicyNavigationRequiresConfirmation(t *testing.T) {
	app, m, child := newMisakaRouteGUITestWindow(t)
	assertMisakaRoutePickerVisible(t, app, true)
	if len(app.routeVisible) != 3 {
		t.Fatal("service policies missing from native picker")
	}
	before := child.snapshot().routeOptions
	procSendMessage.Call(app.controls.routeCombo, portableCBSetCurSel, 1, 0)
	procSendMessage.Call(app.hwnd, portableWMCommand, portableControlRoute|portableCBNSelChange<<16, app.controls.routeCombo)
	app.cancelMisakaRoutePicker()
	if child.snapshot().routeSelected != 0 || app.skin.route.pending != nil {
		t.Fatal("navigation persisted an unconfirmed policy")
	}
	procSendMessage.Call(app.controls.routeCombo, portableCBSetCurSel, 1, 0)
	procSendMessage.Call(app.hwnd, portableWMCommand, portableControlRoute|portableCBNSelEndOK<<16, app.controls.routeCombo)
	finishMisakaRouteTestRequest(t, app, m)
	snapshot := child.snapshot()
	if snapshot.routeSelected != 1 || snapshot.routeOptions[1].Preference.PolicyID != "demo-policy-b" || !reflect.DeepEqual(snapshot.routeOptions, before) {
		t.Fatal("confirmed Internet Policy was not selected or changed the available choices")
	}
}

func TestGUIMisakaServicePolicyFieldHasVisibleOutline(t *testing.T) {
	app := newProfileGUITestWindow(t)
	colors := app.misakaColors()
	procMisakaSetFocus.Call(0)
	control := app.controls.routeCombo
	field, window := guiWindowRect(t, control), guiWindowRect(t, app.hwnd)
	pathPanel := guiWindowRect(t, app.controls.pathsValue)
	assertField := func(wantBorder uint32) {
		t.Helper()
		picture := readProfileGUITestWindow(t, app)
		pixel := func(x, y int32) uint32 {
			p := picture.NRGBAAt(int(x-window.left), int(y-window.top))
			return uint32(p.R)<<16 | uint32(p.G)<<8 | uint32(p.B)
		}
		x := (field.left + field.right) / 2
		if got := pixel(x, field.top); got != wantBorder {
			t.Errorf("policy field outline = %#06x, want %#06x", got, wantBorder)
		}
		if got := pixel(x, (field.top+field.bottom)/2); got != colors.surface {
			t.Errorf("policy field fill = %#06x, want %#06x", got, colors.surface)
		}
	}
	assertField(colors.outline)

	app.routeUpdating = true
	procSendMessage.Call(control, portableCBShowDropDown, 1, 0)
	t.Cleanup(app.closeMisakaRouteDropDown)
	if dropped, _, _ := procSendMessage.Call(control, portableCBGetDroppedState, 0, 0); dropped == 0 {
		t.Fatal("native policy menu did not open")
	}
	assertField(colors.accent)
	if got := guiWindowRect(t, app.controls.pathsValue); got != pathPanel {
		t.Fatalf("policy menu moved the path panel: got %+v, want %+v", got, pathPanel)
	}
	app.closeMisakaRouteDropDown()
	procMisakaSetFocus.Call(0)
	assertField(colors.outline)
}
