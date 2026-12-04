//go:build windows

package main

import (
	"os"
	"testing"
)

// TestGUIVisualScenarios renders only synthetic state through the production Win32 UI.
// The fixed VM runner supplies LOOM_UI_CAPTURE_DIR; ordinary unit runs skip the expensive captures.
func TestGUIVisualScenarios(t *testing.T) {
	if os.Getenv("LOOM_UI_CAPTURE_DIR") == "" {
		t.Skip("visual capture output is not configured")
	}
	t.Run("connected", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		setFixedExitPathFixture(app)
		app.renderControls()
		captureProfileGUIVisualScenario(t, app, "connected")
	})
	t.Run("profiles-empty", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		app.selectedProfile, app.profileName, app.activeProfile, app.activeProfileName = "", "", "", ""
		app.joined, app.deviceID, app.state, app.paths, app.brokerProfiles = false, "", guiNeedsJoin, nil, nil
		app.renderControls()
		captureProfileGUIVisualScenario(t, app, "profiles-empty")
	})
	t.Run("path-expanded", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		setFixedExitPathFixture(app)
		app.renderControls()
		procSendMessage.Call(app.hwnd, portableWMCommand, portableControlPathDetails, app.controls.pathsDetailsButton)
		captureProfileGUIVisualScenario(t, app, "path-expanded")
	})
	t.Run("profile-rename", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		app.beginMisakaRename()
		setPortableControlText(app.controls.profileNameEdit, "demo-renamed")
		procSendMessage.Call(app.controls.profileNameEdit, 0x00B1, ^uintptr(0), ^uintptr(0))
		procSendMessage.Call(app.controls.profileNameEdit, 0x00B7, 0, 0)
		captureProfileGUIVisualScenario(t, app, "profile-rename")
	})
	t.Run("join-draft", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		app.brokerProfileDraft = &windowsProfileDraftDisplay{
			State:  guiNeedsJoin,
			Name:   "demo-new-profile",
			Detail: "导入中控提供的加入二维码后，才会保存连接配置。",
		}
		app.renderControls()
		setPortableControlText(app.controls.draftName, "demo-unsaved-input")
		captureProfileGUIVisualScenario(t, app, "join-draft")
	})
	t.Run("join-empty", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		configureVisualEmptyProfile(app, guiNeedsJoin, "")
		captureProfileGUIVisualScenario(t, app, "join-empty")
	})
	t.Run("join-error", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		configureVisualEmptyProfile(app, guiError, "演示邀请已过期，请使用新的邀请重试。")
		captureProfileGUIVisualScenario(t, app, "join-error")
	})
	t.Run("viewport-bottom", func(t *testing.T) {
		app := newMisakaViewportTestWindow(t)
		app.scrollMisakaPane(app.skin.scrollMaximum)
		captureProfileGUIVisualScenario(t, app, "viewport-bottom")
	})
	t.Run("fixed-tun", func(t *testing.T) {
		app := newProfileGUITestWindow(t)
		setFixedExitPathFixture(app)
		app.paths = app.paths[:1]
		app.detail = "系统 TUN 已启用；本地 HTTP/SOCKS 代理：127.0.0.1:1080。"
		app.renderControls()
		captureProfileGUIVisualScenario(t, app, "fixed-tun")
	})
}

func setFixedExitPathFixture(app *portableGUI) {
	app.routeOptions[0].Label = "境外 API / 固定出口 demo-intl-exit ✓"
	app.paths[0], app.paths[1] = app.paths[1], app.paths[0]
	row := &app.paths[0]
	row.Chain = "本机 → demo-intl-exit → 目标"
	row.SelectorReadAt = "2030-01-01T00:00:19Z"
	row.Observed = &windowsFixedPaths{Exit: "demo-intl-exit", At: 1893456020000, Rows: []windowsObservedPath{
		{FirstHop: "WG 直达", Chain: "demo-intl-exit", Down: "18.4 MiB", Up: "680 KiB", Reinjected: "0 B", Connections: 1},
		{FirstHop: "Hy2 首跳", Chain: "demo-relay-a › demo-intl-exit", Down: "10.7 MiB", Up: "420 KiB", Reinjected: "64 KiB", Connections: 1},
		{FirstHop: "WG 首跳", Chain: "demo-relay-b › demo-intl-exit", Down: "6.2 MiB", Up: "160 KiB", Reinjected: "0 B", Connections: 1},
		{FirstHop: "Hy2 首跳", Chain: "demo-relay-c › demo-intl-exit", Down: "3.8 MiB", Up: "88 KiB", Reinjected: "16 KiB", Connections: 1},
	}}
}

func configureVisualEmptyProfile(app *portableGUI, state portableGUIState, detail string) {
	app.selectedProfile, app.profileName = profileGUIFixtureB, "演示空配置"
	app.joined, app.deviceID, app.state, app.paths = false, "", state, nil
	app.detail = detail
	app.brokerProfiles[1].Name = app.profileName
	app.brokerProfiles[1].DeviceID = ""
	app.brokerProfiles[1].State = state
	app.renderControls()
}
