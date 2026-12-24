//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"loom/internal/clientjoin"
	"loom/internal/clientsecret"
	"loom/internal/control"
)

type portableGUIState uint8

const (
	guiLoading portableGUIState = iota
	guiNeedsJoin
	guiJoining
	guiNeedsElevation
	guiStarting
	guiConnected
	guiStopping
	guiStopped
	guiError
)

type portableGUISnapshot struct {
	state             portableGUIState
	joined            bool
	deviceID          string
	detail            string
	hostname          string
	routeOptions      []portableRouteOption
	routeSelected     int
	routeBusy         bool
	routeDetail       string
	paths             []windowsPathDisplay
	profilesReady     bool
	profiles          []windowsProfileDisplay
	selectedProfile   string
	profileName       string
	activeProfile     string
	activeProfileName string
	profileDraft      *windowsProfileDraftDisplay
}

func (s portableGUISnapshot) equal(other portableGUISnapshot) bool {
	return s.state == other.state && s.joined == other.joined && s.deviceID == other.deviceID &&
		s.detail == other.detail && s.hostname == other.hostname &&
		s.routeSelected == other.routeSelected && s.routeBusy == other.routeBusy &&
		s.routeDetail == other.routeDetail && equalRouteOptions(s.routeOptions, other.routeOptions) &&
		equalWindowsPaths(s.paths, other.paths) && slices.Equal(s.profiles, other.profiles) &&
		s.profilesReady == other.profilesReady && s.selectedProfile == other.selectedProfile &&
		s.profileName == other.profileName && s.activeProfile == other.activeProfile && s.activeProfileName == other.activeProfileName &&
		equalProfileDraft(s.profileDraft, other.profileDraft)
}

func equalProfileDraft(a, b *windowsProfileDraftDisplay) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func cloneProfileDraft(value *windowsProfileDraftDisplay) *windowsProfileDraftDisplay {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

type portableGUI struct {
	possiblePermissionRestoration bool
	brokerClient                  bool
	brokerMu                      sync.Mutex
	routeMu                       sync.Mutex
	edition                       clientEdition
	root                          string
	hwnd                          uintptr
	presentationOwner             *portableGUI
	repaintPending                atomic.Bool
	windowHidden                  atomic.Bool
	brokerRefresh                 chan struct{}
	windowDPI                     int32
	controls                      portableGUIControls
	skin                          *misakaUI
	rendered                      *portableGUISnapshot // §7.2：仅 UI 线程访问。
	fonts                         []uintptr
	statusIcon                    uintptr
	statusIcons                   *portableStatusIcons
	statusFrame                   int
	statusAnimating               bool
	pathsExpanded                 bool
	profileListUpdating           bool
	trayConnectedIcon             uintptr
	trayAdded                     bool
	trayTitle                     string
	trayConnected                 bool
	routeFiltering                bool
	routeFilter                   string
	routeVisible                  []int
	routeUpdating                 bool

	ctx    context.Context
	cancel context.CancelFunc

	mu                    sync.RWMutex
	state                 portableGUIState
	joined                bool
	deviceID              string
	detail                string
	hostname              string
	runCancel             context.CancelFunc
	joinStarted           time.Time
	runDone               chan struct{}
	stopRequested         bool
	runSequence           uint64
	routeOptions          []portableRouteOption
	routeSelected         int
	routeBusy             bool
	routeDetail           string
	routeHidden           map[string]int64
	routeHiddenViewDigest string
	paths                 []windowsPathDisplay
	profiles              *windowsProfileManager
	profileChild          bool
	profileHost           bool
	profileMessage        string
	brokerProfiles        []windowsProfileDisplay
	brokerProfilesReady   bool
	brokerProfileDraft    *windowsProfileDraftDisplay
	brokerTrayOnly        bool
	selectedProfile       string
	profileName           string
	activeProfile         string
	activeProfileName     string

	lockMu           sync.Mutex
	lock             *windowsNamedLock
	elevationPending bool

	workers sync.WaitGroup
}

func runWindowsGUI(edition clientEdition) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	root, err := windowsGUIStateRoot(edition)
	if err != nil {
		return err
	}
	lock, err := acquireWindowsClientUILock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	hostname, _ := os.Hostname()
	app := &portableGUI{
		profileHost:   true,
		brokerClient:  edition == editionInstalled,
		brokerRefresh: make(chan struct{}, 1),
		edition:       edition,
		root:          root,
		ctx:           ctx,
		cancel:        cancel,
		state:         guiLoading,
		hostname:      hostname,
		lock:          lock,
		routeSelected: -1,
	}
	defer app.releasePortableLock()

	hwnd, err := createPortableWindow(app)
	if err != nil {
		cancel()
		return err
	}
	app.hwnd = hwnd
	portableGUIWindows.Store(hwnd, app)
	if err := app.createControls(); err != nil {
		portableGUIWindows.Delete(hwnd)
		procDestroyWindow.Call(hwnd)
		app.deleteFonts()
		app.deleteIcons()
		cancel()
		return err
	}
	if err := app.addTrayIcon(); err != nil {
		portableGUIWindows.Delete(hwnd)
		procDestroyWindow.Call(hwnd)
		app.deleteFonts()
		cancel()
		return err
	}
	dragAcceptFiles(hwnd, true)
	app.renderControls()
	showPortableWindow(hwnd)

	app.workers.Add(1)
	go func() {
		defer app.workers.Done()
		app.initialize()
	}()

	err = runPortableMessageLoop()
	app.shutdown()
	app.deleteFonts()
	app.deleteIcons()
	return err
}

func (app *portableGUI) initialize() {
	if app.brokerClient {
		app.watchInstalledBroker()
		return
	}
	if app.profileHost {
		app.initializeProfiles()
		return
	}
	result, err := app.joinInput("", nil)
	if errors.Is(err, errWindowsJoinInputRequired) {
		app.update(guiNeedsJoin, false, "", "")
		return
	}
	if err != nil {
		app.update(guiError, false, "", err.Error())
		return
	}
	app.afterJoin(result.NodeID)
}

func (app *portableGUI) afterJoin(deviceID string) {
	app.mu.Lock()
	app.joined = true
	app.deviceID = deviceID
	app.detail = ""
	app.mu.Unlock()
	if app.profileChild {
		app.update(guiStopped, true, deviceID, "加入身份已保存；点击连接即可使用此配置。")
		app.loadOfflineProfileRoutes()
		return
	}
	if windowsEditionRequiresElevation(app.edition) && !windows.GetCurrentProcessToken().IsElevated() {
		app.update(guiNeedsElevation, true, deviceID, app.elevationDetail(true))
		return
	}
	app.startRuntime()
}

func (app *portableGUI) importJoinArtifact(source string) {
	if app.skin != nil && app.snapshot().profileDraft != nil {
		invite, err := clientjoin.Read(source, nil)
		app.acceptMisakaInvite(invite, err)
		return
	}
	if app.profileHost && !app.brokerClient && app.profileManager() == nil {
		return
	}
	if app.profileManager() != nil {
		invite, err := clientjoin.Read(source, nil)
		if err != nil {
			app.profileError(err)
			return
		}
		app.profileCommand(brokerRequest{Operation: "join", Invite: &invite, ProfileID: app.snapshot().selectedProfile})
		return
	}
	if app.brokerClient {
		invite, err := clientjoin.Read(source, nil)
		if err != nil {
			app.update(guiError, false, "", err.Error())
			return
		}
		app.importJoinInvite(invite)
		return
	}
	app.beginJoin(func() (windowsJoinResult, error) {
		return app.joinInput(source, nil)
	})
}

func (app *portableGUI) importJoinInvite(invite control.InvitationReference) {
	if app.skin != nil && app.snapshot().profileDraft != nil {
		app.acceptMisakaInvite(invite, nil)
		return
	}
	if app.profileHost && !app.brokerClient && app.profileManager() == nil {
		return
	}
	if app.profileManager() != nil || app.snapshot().profilesReady {
		app.profileCommand(brokerRequest{Operation: "join", Invite: &invite, ProfileID: app.snapshot().selectedProfile})
		return
	}
	if app.brokerClient {
		app.installedCommand(brokerRequest{Operation: "join", Invite: &invite})
		return
	}
	app.beginJoin(func() (windowsJoinResult, error) {
		return app.joinInput("", &invite)
	})
}

func (app *portableGUI) joinInput(source string, invite *control.InvitationReference) (windowsJoinResult, error) {
	// §13.5：网络请求期间也刷新等待时长；仅重绘，不增加请求或更改加入状态。
	ctx, cancel := context.WithCancel(app.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				app.repaint()
			}
		}
	}()
	defer func() { cancel(); <-done }()
	return ensureWindowsJoinedInput(app.ctx, app.root, app.protector(), source, invite, app.joinProgress)
}

func (app *portableGUI) joinProgress(detail string) {
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.ctx.Err() != nil || app.joined || (app.state != guiLoading && app.state != guiJoining) {
		return
	}
	if app.joinStarted.IsZero() {
		app.joinStarted = time.Now()
	}
	app.state, app.detail = guiJoining, detail
	app.repaint()
}

func (app *portableGUI) beginJoin(join func() (windowsJoinResult, error)) {
	app.mu.Lock()
	if app.joined || app.state == guiJoining || app.state == guiLoading {
		app.mu.Unlock()
		return
	}
	app.state = guiJoining
	app.stopRequested = false
	app.joinStarted = time.Now()
	app.detail = "正在读取加入二维码…"
	app.mu.Unlock()
	app.repaint()

	app.workers.Add(1)
	go func() {
		defer app.workers.Done()
		result, err := join()
		if err != nil {
			if app.ctx.Err() == nil {
				app.update(guiError, false, "", err.Error())
			}
			return
		}
		app.afterJoin(result.NodeID)
	}()
}

func (app *portableGUI) startRuntime() {
	if app.profileHost && !app.brokerClient && app.profileManager() == nil {
		return
	}
	if app.profileManager() != nil || app.snapshot().profilesReady {
		app.profileCommand(brokerRequest{Operation: "connect", ProfileID: app.snapshot().selectedProfile})
		return
	}
	if app.brokerClient {
		app.installedCommand(brokerRequest{Operation: "connect"})
		return
	}
	if windowsEditionRequiresElevation(app.edition) && !windows.GetCurrentProcessToken().IsElevated() {
		app.update(guiNeedsElevation, true, app.snapshot().deviceID, app.elevationDetail(false))
		return
	}
	app.mu.Lock()
	if app.runCancel != nil || !app.joined || app.ctx.Err() != nil {
		app.mu.Unlock()
		return
	}
	if app.stopRequested {
		app.stopRequested = false
		app.state = guiStopped
		app.detail = "加入状态已保存；数据面保持断开。"
		app.mu.Unlock()
		app.repaint()
		return
	}
	runCtx, runCancel := context.WithCancel(app.ctx)
	app.runSequence++
	sequence := app.runSequence
	done := make(chan struct{})
	app.runCancel = runCancel
	app.routeHidden, app.routeHiddenViewDigest = nil, ""
	app.runDone = done
	app.stopRequested = false
	app.state = guiStarting
	app.paths = nil
	app.detail = "正在拉取并验证最新配置…"
	app.mu.Unlock()
	app.repaint()

	app.workers.Add(1)
	go func() {
		defer app.workers.Done()
		defer close(done)
		workload, err := prepareClientAt(app.root, app.protector(), app.edition)
		if err != nil {
			runCancel()
			app.finishRuntime(sequence, runCtx, err)
			return
		}
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			if waitForPortableRuntime(runCtx, app.root) {
				app.runtimeReady(sequence)
			}
		}()
		pathsDone := make(chan struct{})
		changed := make(chan struct{}, 1)
		go func() { defer close(pathsDone); app.watchCurrentPaths(runCtx, sequence, changed) }()
		err = workload(withWindowsRouteVisibility(runCtx, func(viewDigest string, hidden map[string]int64) {
			app.mu.Lock()
			if sequence == app.runSequence && app.runCancel != nil && runCtx.Err() == nil && (viewDigest != app.routeHiddenViewDigest || !maps.Equal(hidden, app.routeHidden)) {
				signalWindowsProfileChange(changed)
				app.routeHiddenViewDigest = viewDigest
				app.routeHidden = maps.Clone(hidden)
			}
			app.mu.Unlock()
		}))
		runCancel()
		<-watchDone
		<-pathsDone
		app.finishRuntime(sequence, runCtx, err)
	}()
}

func waitForPortableRuntime(ctx context.Context, root string) bool {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			status, err := readWindowsRuntimeStatus(root)
			if err == nil && status.DeviceID != "" && status.ViewDigest != "" && status.RuntimeState == "running" {
				return true
			}
		}
	}
}

func (app *portableGUI) runtimeReady(sequence uint64) {
	app.mu.Lock()
	if sequence == app.runSequence && app.runCancel != nil && !app.stopRequested {
		app.state = guiConnected
		if app.edition == editionPortableMixed {
			app.detail = "本地 HTTP/SOCKS 代理：127.0.0.1:1080。"
		} else {
			app.detail = "系统 TUN 已启用；本地 HTTP/SOCKS 代理：127.0.0.1:1080。"
		}
	}
	app.mu.Unlock()
	app.repaint()
}

func (app *portableGUI) finishRuntime(sequence uint64, runCtx context.Context, runErr error) {
	app.mu.Lock()
	if sequence != app.runSequence {
		app.mu.Unlock()
		return
	}
	defer func() { app.mu.Unlock(); app.loadOfflineProfileRoutes() }()
	stopped := app.stopRequested || app.ctx.Err() != nil || errors.Is(runCtx.Err(), context.Canceled)
	app.runCancel = nil
	app.routeHidden, app.routeHiddenViewDigest = nil, ""
	app.paths = nil
	app.runDone = nil
	app.stopRequested = false
	if app.ctx.Err() != nil {
		return
	}
	if stopped && runErr == nil {
		app.state = guiStopped
		app.detail = "数据面已停止；Device 加入状态仍保留在本机。"
	} else if runErr != nil {
		app.state = guiError
		app.detail = runErr.Error()
	} else {
		app.state = guiError
		app.detail = "数据面意外停止。"
	}
	app.repaint()
}

func (app *portableGUI) stopRuntime() {
	if app.profileManager() != nil || app.snapshot().profilesReady {
		app.profileCommand(brokerRequest{Operation: "disconnect", ProfileID: app.snapshot().selectedProfile})
		return
	}
	if app.brokerClient {
		app.installedCommand(brokerRequest{Operation: "disconnect"})
		return
	}
	app.mu.Lock()
	if app.runCancel == nil {
		if app.state == guiJoining || app.state == guiLoading {
			// §13.5：保留服务中的加入事务，但退出 UI 后不能再自动连接。
			app.stopRequested = true
		}
		app.mu.Unlock()
		return
	}
	app.stopRequested = true
	app.state = guiStopping
	app.paths = nil
	app.detail = "正在停止数据面并清理临时运行状态…"
	cancel := app.runCancel
	app.mu.Unlock()
	cancel()
	app.repaint()
}

func (app *portableGUI) deleteLocalDevice(expectedProfile string) {
	snapshot := app.snapshot()
	// §7.2：broker 可在菜单点击后更新快照，确认框与删除请求必须绑定原操作对象。
	if expectedProfile == "" {
		return
	}
	if snapshot.profilesReady {
		profile, ok := app.misakaProfile(expectedProfile)
		if !ok {
			return
		}
		if !misakaProfileDeletable(profile.State) {
			messageBox(app.hwnd, "删除连接配置", "请先停止该配置的连接或加入操作。", portableMBOK|portableMBIconWarning)
			return
		}
		if messageBoxResult(app.hwnd, "删除连接配置", "删除“"+profile.Name+"”及其本机加入身份？此操作无法恢复。\n其他连接配置保留；中控 Device 需另行下线和吊销。", portableMBYesNo|portableMBIconWarning|portableMBDefButton2) == portableIDYes {
			app.profileCommand(brokerRequest{Operation: "delete", ProfileID: expectedProfile})
		}
		return
	}
	if !snapshot.joined || (snapshot.state != guiStopped && snapshot.state != guiError && snapshot.state != guiNeedsElevation) {
		messageBox(app.hwnd, "删除本机 Device", "请先断开 Loom 网络，再删除本机身份和配置。", portableMBOK|portableMBIconWarning)
		return
	}
	answer := messageBoxResult(app.hwnd, "删除本机 Device",
		"此操作只删除这台电脑上的 Loom 身份、配置和运行状态，无法恢复。\n\n中控中的 Device 仍需由管理员下线并吊销。是否继续？",
		portableMBYesNo|portableMBIconWarning|portableMBDefButton2)
	if answer != portableIDYes {
		return
	}
	if app.brokerClient {
		app.installedCommand(brokerRequest{Operation: "delete"})
		return
	}
	app.mu.Lock()
	if app.runCancel != nil {
		app.mu.Unlock()
		messageBox(app.hwnd, "删除本机 Device", "数据面仍在运行，请先断开后重试。", portableMBOK|portableMBIconWarning)
		return
	}
	app.state = guiLoading
	app.detail = "正在删除本机身份和配置…"
	app.mu.Unlock()
	app.repaint()

	app.workers.Add(1)
	go func() {
		defer app.workers.Done()
		if err := removeWindowsLocalDevice(app.root, app.edition); err != nil {
			app.update(guiError, true, snapshot.deviceID, "删除本机 Device 失败："+err.Error())
			return
		}
		app.mu.Lock()
		app.joined = false
		app.possiblePermissionRestoration = false
		app.deviceID = ""
		app.state = guiNeedsJoin
		app.detail = ""
		app.routeOptions = nil
		app.routeSelected = -1
		app.routeBusy = false
		app.routeDetail = ""
		app.mu.Unlock()
		app.repaint()
		messageBox(app.hwnd, "删除本机 Device", "本机身份和配置已删除。请在中控端下线并吊销原 Device。", portableMBOK)
	}()
}

func removeWindowsLocalDevice(root string, edition clientEdition) error {
	expected, err := windowsGUIStateRoot(edition)
	if err != nil {
		return err
	}
	if filepath.Clean(root) != expected || !filepath.IsAbs(root) {
		return fmt.Errorf("拒绝删除非预期状态目录 %q", root)
	}
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("状态目录不是普通目录")
	}
	if edition == editionInstalled {
		// §13.5：保留安装器创建的 ACL 根目录，避免删除后由普通用户抢建。
		entries, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Name() == "client.log" {
				continue
			}
			if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	return os.RemoveAll(root)
}

func (app *portableGUI) primaryAction() {
	snapshot := app.snapshot()
	if snapshot.profilesReady && snapshot.selectedProfile == "" {
		app.profileCommand(brokerRequest{Operation: "add_profile"})
		return
	}
	switch snapshot.state {
	case guiNeedsJoin:
		app.chooseJoinArtifact()
	case guiError:
		if snapshot.joined {
			app.startRuntime()
		} else {
			app.chooseJoinArtifact()
		}
	case guiNeedsElevation:
		app.restartElevated()
	case guiStarting, guiConnected:
		app.stopRuntime()
	case guiStopped:
		app.startRuntime()
	}
}

func (app *portableGUI) chooseJoinArtifact() {
	path, err := openJoinArtifact(app.hwnd)
	if err != nil {
		showWindowsError("导入 Loom 二维码", err)
		return
	}
	if path != "" {
		app.importJoinArtifact(path)
	}
}

func (app *portableGUI) pasteJoinArtifact() {
	snapshot := app.snapshot()
	if app.skin != nil && snapshot.profileDraft != nil {
		app.chooseMisakaInvite(true)
		return
	}
	if snapshot.joined || (snapshot.state != guiNeedsJoin && snapshot.state != guiError) {
		return
	}
	invite, err := readWindowsClipboardInvite(app.hwnd)
	if err != nil {
		showWindowsError("粘贴 Loom 二维码", err)
		return
	}
	app.importJoinInvite(invite)
}

func (app *portableGUI) acceptDroppedFiles(drop uintptr) {
	defer dragFinish(drop)
	paths, err := droppedFiles(drop)
	if err != nil {
		showWindowsError("导入 Loom 二维码", err)
		return
	}
	if len(paths) != 1 {
		showWindowsError("导入 Loom 二维码", errors.New("请一次只拖入一个二维码 PNG 或 .loom-invite 文件"))
		return
	}
	snapshot := app.snapshot()
	if snapshot.profileDraft == nil && (snapshot.joined || (snapshot.state != guiNeedsJoin && snapshot.state != guiError)) {
		showWindowsError("导入 Loom 二维码", errors.New("此 Device 已经加入网络，不能导入另一张二维码"))
		return
	}
	app.importJoinArtifact(paths[0])
}

func (app *portableGUI) restartElevated() {
	app.restartElevatedFor(app.snapshot().selectedProfile)
}

func windowsGUIStateRoot(edition clientEdition) (string, error) {
	switch edition {
	case editionInstalled:
		return installedStateRoot()
	case editionPortableMixed, editionPortableTUN:
		return localAppDataRoot()
	default:
		return "", fmt.Errorf("unsupported Windows client edition %q", edition)
	}
}

func windowsEditionLabel(edition clientEdition) string {
	switch edition {
	case editionInstalled:
		return "Installed"
	case editionPortableTUN:
		return "Portable TUN"
	default:
		return "Portable Mixed"
	}
}

func windowsEditionRequiresElevation(edition clientEdition) bool {
	return edition == editionPortableTUN
}

func (app *portableGUI) protector() clientsecret.Protector {
	if app.edition == editionInstalled {
		return clientsecret.MachineProtector{}
	}
	return clientsecret.UserProtector{}
}

func (app *portableGUI) elevationDetail(afterJoin bool) string {
	if app.edition == editionInstalled {
		return "Installed 版使用机器范围凭据和 ProgramData 状态；请以管理员身份启动。"
	}
	if afterJoin {
		return "启用系统 TUN 需要管理员权限；导入二维码本身不需要提权。"
	}
	return "启用系统 TUN 需要管理员权限。"
}

func (app *portableGUI) update(state portableGUIState, joined bool, deviceID, detail string) {
	app.mu.Lock()
	if app.ctx.Err() == nil {
		app.state = state
		app.joined = joined
		if deviceID != "" {
			app.deviceID = deviceID
		}
		app.detail = detail
	}
	app.mu.Unlock()
	app.repaint()
}

func (app *portableGUI) snapshot() portableGUISnapshot {
	return app.snapshotFor(false)
}

func (app *portableGUI) snapshotFor(trayOnly bool) portableGUISnapshot {
	app.mu.RLock()
	if manager := app.profiles; manager != nil {
		message := app.profileMessage
		app.mu.RUnlock()
		s := manager.snapshotFor(trayOnly)
		if !trayOnly && message != "" {
			s.detail = strings.TrimSpace(message + "\r\n" + s.detail)
		}
		return s
	}
	defer app.mu.RUnlock()
	return app.snapshotLocked(trayOnly)
}

func (app *portableGUI) snapshotLocked(trayOnly bool) portableGUISnapshot {
	s := portableGUISnapshot{
		state: app.state, joined: app.joined, deviceID: app.deviceID,
		profilesReady: app.brokerProfilesReady, selectedProfile: app.selectedProfile, profileName: app.profileName,
		activeProfile: app.activeProfile, activeProfileName: app.activeProfileName,
	}
	if trayOnly {
		for _, profile := range app.brokerProfiles {
			if profile.ID == app.activeProfile || profile.ID == app.selectedProfile {
				s.profiles = append(s.profiles, profile)
			}
		}
		if app.brokerProfileDraft != nil {
			s.profileDraft = &windowsProfileDraftDisplay{}
		}
		return s
	}
	detail := app.detail
	if app.joined && app.possiblePermissionRestoration {
		detail += "\r\n成员变更可能恢复部分权限。已保留原认证记录；请管理员核对并补做遗漏的撤权。"
	}
	if app.state == guiJoining && !app.joinStarted.IsZero() {
		elapsed := int64(time.Since(app.joinStarted) / time.Second)
		detail += fmt.Sprintf("\r\n已用时 %d 分 %02d 秒", elapsed/60, elapsed%60)
	}
	s.detail, s.hostname = detail, app.hostname
	s.routeOptions = slices.Clone(app.routeOptions)
	s.routeSelected, s.routeBusy, s.routeDetail = app.routeSelected, app.routeBusy, app.routeDetail
	s.paths = slices.Clone(app.paths)
	s.profiles = slices.Clone(app.brokerProfiles)
	s.profileDraft = cloneProfileDraft(app.brokerProfileDraft)
	return s
}

func (app *portableGUI) repaint() {
	if app.presentationOwner != nil {
		app = app.presentationOwner
	}
	if app.hwnd == 0 {
		app.requestBrokerRefresh()
		return
	}
	if !app.repaintPending.CompareAndSwap(false, true) {
		return
	}
	if !postPortableMessage(app.hwnd, portableWMAppRepaint, 0, 0) {
		app.repaintPending.Store(false)
	}
}

func (app *portableGUI) setWindowHidden(hidden bool) {
	if app.windowHidden.Swap(hidden) == hidden {
		return
	}
	if hidden {
		app.setStatusAnimation(false)
	} else {
		if app.controls.stateIcon != 0 {
			app.updateStatusIcon(app.snapshot().state)
		}
		app.repaint()
	}
	if app.brokerClient {
		app.requestBrokerRefresh()
	}
}

func (app *portableGUI) beginClose() {
	app.cancel()
	app.mu.Lock()
	if app.runCancel != nil {
		app.stopRequested = true
		app.runCancel()
	}
	app.mu.Unlock()
}

func (app *portableGUI) shutdown() {
	if app.brokerClient {
		// 显式退出仍断开；关闭窗口到托盘不经过这里。服务进程继续等待下一次连接。
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = callInstalledBroker(ctx, brokerRequest{Operation: "disconnect"})
		cancel()
	}
	app.beginClose()
	done := make(chan struct{})
	go func() {
		app.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
}

func (app *portableGUI) releasePortableLock() {
	app.lockMu.Lock()
	defer app.lockMu.Unlock()
	if app.lock != nil {
		app.lock.close()
		app.lock = nil
	}
}

func showWindowsError(title string, err error) {
	if err == nil {
		return
	}
	messageBox(0, title, err.Error(), portableMBOK|portableMBIconError)
}

// §7.2：外观由轻量绘图层统一绘制，原生控件继续提供输入、焦点和辅助技术语义。

const (
	portableWMCreate         = 0x0001
	portableWMDestroy        = 0x0002
	portableWMNull           = 0x0000
	portableWMSize           = 0x0005
	portableWMShowWindow     = 0x0018
	portableWMClose          = 0x0010
	portableWMGetMinMaxInfo  = 0x0024
	portableWMSetFont        = 0x0030
	portableWMGetFont        = 0x0031
	portableWMSetIcon        = 0x0080
	portableWMDrawItem       = 0x002B
	portableWMMeasureItem    = 0x002C
	portableWMKeyDown        = 0x0100
	portableWMChar           = 0x0102
	portableWMCommand        = 0x0111
	portableWMCtlColorStatic = 0x0138
	portableWMLButtonDblClk  = 0x0203
	portableWMRButtonUp      = 0x0205
	portableWMDropFiles      = 0x0233
	portableWMDPIChanged     = 0x02E0
	portableWMAppRepaint     = 0x8001
	portableWMAppTray        = 0x8002
	portableWMAppExit        = 0x8003

	portableWSOverlapped    = 0x00000000
	portableWSCaption       = 0x00C00000
	portableWSSysMenu       = 0x00080000
	portableWSThickFrame    = 0x00040000
	portableWSMinimizeBox   = 0x00020000
	portableWSMaximizeBox   = 0x00010000
	portableWSChild         = 0x40000000
	portableWSClipChildren  = 0x02000000
	portableWSVisible       = 0x10000000
	portableWSVScroll       = 0x00200000
	portableWSTabStop       = 0x00010000
	portableMainWindowStyle = portableWSOverlapped | portableWSCaption | portableWSSysMenu |
		portableWSThickFrame | portableWSMinimizeBox | portableWSClipChildren

	portableWSExClientEdge       = 0x00000200
	portableLBSNotify            = 0x0001
	portableLBSOwnerDraw         = 0x0010
	portableLBSOwnerDrawVariable = 0x0020
	portableLBSHasStrings        = 0x0040
	portableLBSNoIntegral        = 0x0100
	portableCBSDropDownList      = 0x0003
	portableCBSOwnerDrawFixed    = 0x0010
	portableCBSHasStrings        = 0x0200
	portableBSGroupBox           = 0x0007
	portableBSOwnerDraw          = 0x000B
	portableSSLeft               = 0x0000
	portableSSRight              = 0x0002
	portableSSIcon               = 0x0003
	portableSSNoPrefix           = 0x0080
	portableSSCenterImage        = 0x0200
	portableSTMSetIcon           = 0x0170
	portableImageIcon            = 1
	portableLRShared             = 0x00008000
	portableDrawIconNormal       = 0x0003
	portableDIBRGBColors         = 0
	portableBIRGB                = 0
	portableTrayIconSize         = 32
	portableSMCXIcon             = 11
	portableSMCYIcon             = 12
	portableSMCXSmallIcon        = 49
	portableSMCYSmallIcon        = 50
	portableIconSmall            = 0
	portableIconBig              = 1

	portableLBAddString     = 0x0180
	portableLBResetContent  = 0x0184
	portableLBSetCurSel     = 0x0186
	portableLBGetText       = 0x0189
	portableLBGetTextLen    = 0x018A
	portableLBSetItemHeight = 0x01A0
	portableCBAddString     = 0x0143
	portableCBGetCurSel     = 0x0147
	portableCBGetLBText     = 0x0148
	portableCBGetLBTextLen  = 0x0149
	portableCBResetContent  = 0x014B
	portableCBSetCurSel     = 0x014E
	portableCBShowDropDown  = 0x014F
	portableCBSetItemHeight = 0x0153
	portableCBNSelChange    = 1
	portableCBNSelEndOK     = 9
	portableCBNSelEndCancel = 10

	portableControlNetworkList   = 1001
	portableControlPrimary       = 1003
	portableControlPaste         = 1004
	portableControlRoute         = 1005
	portableControlStateIcon     = 1006
	portableControlDelete        = 1007
	portableControlAddProfile    = 1008
	portableControlRenameProfile = 1009
	portableControlProfileName   = 1010
	portableControlPathDetails   = 1011
	portableControlPaths         = 1012
	portableLBGetCurSel          = 0x0188

	portableCWUseDefault       = -2147483648
	portableSWHide             = 0
	portableSWShowNormal       = 1
	portableSWShow             = 5
	portableSWRestore          = 9
	portableSWPNoZOrder        = 0x0004
	portableSWPNoActivate      = 0x0010
	portableMBOK               = 0x00000000
	portableMBIconError        = 0x00000010
	portableMBIconWarning      = 0x00000030
	portableMBYesNo            = 0x00000004
	portableMBDefButton2       = 0x00000100
	portableIDYes              = 6
	portableIDCArrow           = 32512
	portableVKBack             = 0x08
	portableVKReturn           = 0x0D
	portableVKControl          = 0x11
	portableVKEscape           = 0x1B
	portableVKV                = 0x56
	portableGARoot             = 2
	portableColorWindow        = 5
	portableColorWindowText    = 8
	portableColorHighlight     = 13
	portableColorHighlightText = 14
	portableColorBtnFace       = 15
	portableColorGrayText      = 17
	portableOFNPathExists      = 0x00000800
	portableOFNFileExists      = 0x00001000
	portableOFNNoChange        = 0x00000008

	portableFWNormal        = 400
	portableFWSemibold      = 600
	portableClearType       = 5
	portableTransparent     = 1
	portableDTLeft          = 0x0000
	portableDTCenter        = 0x0001
	portableDTVCenter       = 0x0004
	portableDTSingleLine    = 0x0020
	portableDTEndEllipsis   = 0x8000
	portableDTNoPrefix      = 0x0800
	portableDTCalcRect      = 0x0400
	portableRDWInvalidate   = 0x0001
	portableRDWErase        = 0x0004
	portableRDWAllChildren  = 0x0080
	portableODSSelected     = 0x0001
	portableODSGrayed       = 0x0002
	portableODSDisabled     = 0x0004
	portableODSFocus        = 0x0010
	portableODSHotLight     = 0x0040
	portableODSComboBoxEdit = 0x1000
	portableNullPen         = 8
	portableGreenColor      = 0x0075A82A
	portableTagBackground   = 0x00F3F7EF
	portableButtonBorder    = 0x00C6C6C6
	portableButtonFocus     = 0x00D77800
	portableButtonHover     = 0x00F7F7F7
	portableButtonPressed   = 0x00EEEEEE
	portablePSSolid         = 0

	portableNIMAdd     = 0x00000000
	portableNIMModify  = 0x00000001
	portableNIMDelete  = 0x00000002
	portableNIFMessage = 0x00000001
	portableNIFIcon    = 0x00000002
	portableNIFTip     = 0x00000004

	portableMFString       = 0x00000000
	portableMFGrayED       = 0x00000001
	portableMFSeparator    = 0x00000800
	portableTPMRightButton = 0x00000002
	portableTPMReturnCmd   = 0x00000100

	portableTrayID          = 1
	portableTrayMenuShow    = 2001
	portableTrayMenuPrimary = 2002
	portableTrayMenuExit    = 2003

	// Layout dimensions are DPI-independent units. The outer window size is
	// derived from this client area with AdjustWindowRectExForDpi.
	portableLayoutMargin       = 5
	portableLayoutGap          = 10
	portableInterfaceHeight    = 154
	portableLocalMinimumHeight = 220
	portableStatusGap          = 8
	portableStatusHeight       = 20
	portableStatusBottomMargin = 2
	portableMinClientWidth     = 680
	portableMinClientHeight    = portableLayoutMargin + portableInterfaceHeight + portableLayoutGap +
		portableLocalMinimumHeight + portableStatusGap + portableStatusHeight + portableStatusBottomMargin

	// Resource group 2 is the favicon (also the executable default). Each ICO
	// has 13 native DPI sizes, so rsrc assigns the second group (logo v4) ID 16.
	portableIconApp   = 2
	portableIconBrand = 16
)

type portablePoint struct{ x, y int32 }

type portableRect struct {
	left, top, right, bottom int32
}

type portableMinMaxInfo struct {
	reserved     portablePoint
	maxSize      portablePoint
	maxPosition  portablePoint
	minTrackSize portablePoint
	maxTrackSize portablePoint
}

type portableDrawItem struct {
	controlType uint32
	controlID   uint32
	itemID      uint32
	itemAction  uint32
	itemState   uint32
	hwndItem    uintptr
	dc          uintptr
	rect        portableRect
	itemData    uintptr
}

type portableMeasureItem struct {
	controlType uint32
	controlID   uint32
	itemID      uint32
	itemWidth   uint32
	itemHeight  uint32
	itemData    uintptr
}

type portableMSG struct {
	hwnd    uintptr
	msg     uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	point   portablePoint
	private uint32
}

type portableWNDClassEx struct {
	size        uint32
	style       uint32
	wndProc     uintptr
	classExtra  int32
	windowExtra int32
	instance    uintptr
	icon        uintptr
	cursor      uintptr
	background  uintptr
	menuName    *uint16
	className   *uint16
	iconSmall   uintptr
}

type portableOpenFileName struct {
	size             uint32
	owner            uintptr
	instance         uintptr
	filter           *uint16
	customFilter     *uint16
	maxCustomFilter  uint32
	filterIndex      uint32
	file             *uint16
	maxFile          uint32
	fileTitle        *uint16
	maxFileTitle     uint32
	initialDir       *uint16
	title            *uint16
	flags            uint32
	fileOffset       uint16
	fileExtension    uint16
	defaultExtension *uint16
	customData       uintptr
	hook             uintptr
	templateName     *uint16
	reserved         unsafe.Pointer
	reservedSize     uint32
	flagsEx          uint32
}

type portableNotifyIconData struct {
	size             uint32
	hwnd             uintptr
	id               uint32
	flags            uint32
	callbackMessage  uint32
	icon             uintptr
	tip              [128]uint16
	state            uint32
	stateMask        uint32
	info             [256]uint16
	timeoutOrVersion uint32
	infoTitle        [64]uint16
	infoFlags        uint32
	guidItem         [16]byte
	balloonIcon      uintptr
}

type portableBitmapInfoHeader struct {
	size          uint32
	width         int32
	height        int32
	planes        uint16
	bitCount      uint16
	compression   uint32
	sizeImage     uint32
	xPelsPerMeter int32
	yPelsPerMeter int32
	clrUsed       uint32
	clrImportant  uint32
}

type portableIconInfo struct {
	icon     int32
	xHotspot uint32
	yHotspot uint32
	mask     uintptr
	color    uintptr
}

type portableGUIControls struct {
	draftName          uintptr
	draftImport        uintptr
	draftPaste         uintptr
	draftSubmit        uintptr
	draftCancel        uintptr
	brandIcon          uintptr
	brandName          uintptr
	brandEdition       uintptr
	networkList        uintptr
	addProfileButton   uintptr
	profileNameEdit    uintptr
	pathsValue         uintptr
	pathsDetailsButton uintptr
	pathsHint          uintptr
	interfaceGroup     uintptr
	stateCaption       uintptr
	stateIcon          uintptr
	stateValue         uintptr
	modeCaption        uintptr
	modeValue          uintptr
	deviceCaption      uintptr
	deviceValue        uintptr
	endpointCaption    uintptr
	endpointValue      uintptr
	routeCaption       uintptr
	routeCombo         uintptr
	primaryButton      uintptr
	deleteButton       uintptr
	pasteButton        uintptr
	localGroup         uintptr
	profileCaption     uintptr
	profileValue       uintptr
	storageCaption     uintptr
	storageValue       uintptr
	privilegeCaption   uintptr
	privilegeValue     uintptr
	message            uintptr
}

func (controls portableGUIControls) all() []uintptr {
	return []uintptr{
		controls.draftName, controls.draftImport, controls.draftPaste, controls.draftSubmit, controls.draftCancel,
		controls.brandIcon, controls.brandName, controls.brandEdition,
		controls.networkList, controls.interfaceGroup,
		controls.addProfileButton, controls.profileNameEdit,
		controls.pathsValue, controls.pathsDetailsButton, controls.pathsHint,
		controls.stateCaption, controls.stateIcon, controls.stateValue,
		controls.modeCaption, controls.modeValue,
		controls.deviceCaption, controls.deviceValue,
		controls.endpointCaption, controls.endpointValue,
		controls.routeCaption, controls.routeCombo,
		controls.primaryButton, controls.deleteButton, controls.pasteButton, controls.localGroup,
		controls.profileCaption, controls.profileValue,
		controls.storageCaption, controls.storageValue,
		controls.privilegeCaption, controls.privilegeValue,
		controls.message,
	}
}

var (
	portableUser32   = windows.NewLazySystemDLL("user32.dll")
	portableGDI32    = windows.NewLazySystemDLL("gdi32.dll")
	portableKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	portableShell32  = windows.NewLazySystemDLL("shell32.dll")
	portableComdlg32 = windows.NewLazySystemDLL("comdlg32.dll")

	procRegisterClassEx     = portableUser32.NewProc("RegisterClassExW")
	procAdjustWindowRectEx  = portableUser32.NewProc("AdjustWindowRectEx")
	procAdjustWindowRectDPI = portableUser32.NewProc("AdjustWindowRectExForDpi")
	procCreateWindowEx      = portableUser32.NewProc("CreateWindowExW")
	procDefWindowProc       = portableUser32.NewProc("DefWindowProcW")
	procDestroyWindow       = portableUser32.NewProc("DestroyWindow")
	procShowWindow          = portableUser32.NewProc("ShowWindow")
	procIsWindowVisible     = portableUser32.NewProc("IsWindowVisible")
	procIsIconic            = portableUser32.NewProc("IsIconic")
	procUpdateWindow        = portableUser32.NewProc("UpdateWindow")
	procGetMessage          = portableUser32.NewProc("GetMessageW")
	procTranslateMessage    = portableUser32.NewProc("TranslateMessage")
	procDispatchMessage     = portableUser32.NewProc("DispatchMessageW")
	procPostQuitMessage     = portableUser32.NewProc("PostQuitMessage")
	procPostMessage         = portableUser32.NewProc("PostMessageW")
	procSendMessage         = portableUser32.NewProc("SendMessageW")
	procMessageBox          = portableUser32.NewProc("MessageBoxW")
	procLoadCursor          = portableUser32.NewProc("LoadCursorW")
	procLoadIcon            = portableUser32.NewProc("LoadIconW")
	procLoadImage           = portableUser32.NewProc("LoadImageW")
	procDestroyIcon         = portableUser32.NewProc("DestroyIcon")
	procCreateIconIndirect  = portableUser32.NewProc("CreateIconIndirect")
	procGetSystemMetrics    = portableUser32.NewProc("GetSystemMetrics")
	procGetClientRect       = portableUser32.NewProc("GetClientRect")
	procGetCursorPos        = portableUser32.NewProc("GetCursorPos")
	procGetAncestor         = portableUser32.NewProc("GetAncestor")
	procGetKeyState         = portableUser32.NewProc("GetKeyState")
	procGetWindowText       = portableUser32.NewProc("GetWindowTextW")
	procGetWindowTextLength = portableUser32.NewProc("GetWindowTextLengthW")
	procIsWindowEnabled     = portableUser32.NewProc("IsWindowEnabled")
	procInvalidateRect      = portableUser32.NewProc("InvalidateRect")
	procRedrawWindow        = portableUser32.NewProc("RedrawWindow")
	procMoveWindow          = portableUser32.NewProc("MoveWindow")
	procSetWindowPos        = portableUser32.NewProc("SetWindowPos")
	procSetWindowText       = portableUser32.NewProc("SetWindowTextW")
	procEnableWindow        = portableUser32.NewProc("EnableWindow")
	procSetForegroundWindow = portableUser32.NewProc("SetForegroundWindow")
	procBringWindowToTop    = portableUser32.NewProc("BringWindowToTop")
	procDrawIconEx          = portableUser32.NewProc("DrawIconEx")
	procCreatePopupMenu     = portableUser32.NewProc("CreatePopupMenu")
	procAppendMenu          = portableUser32.NewProc("AppendMenuW")
	procTrackPopupMenu      = portableUser32.NewProc("TrackPopupMenu")
	procDestroyMenu         = portableUser32.NewProc("DestroyMenu")
	procDrawText            = portableUser32.NewProc("DrawTextW")
	procDrawFocusRect       = portableUser32.NewProc("DrawFocusRect")
	procFillRect            = portableUser32.NewProc("FillRect")
	procGetSysColor         = portableUser32.NewProc("GetSysColor")
	procGetSysColorBrush    = portableUser32.NewProc("GetSysColorBrush")
	procGetDPIForWindow     = portableUser32.NewProc("GetDpiForWindow")
	procGetDPIForSystem     = portableUser32.NewProc("GetDpiForSystem")
	procGetSystemMetricsDPI = portableUser32.NewProc("GetSystemMetricsForDpi")
	procSetDPIAware         = portableUser32.NewProc("SetProcessDpiAwarenessContext")

	procCreateFont         = portableGDI32.NewProc("CreateFontW")
	procCreateCompatibleDC = portableGDI32.NewProc("CreateCompatibleDC")
	procDeleteDC           = portableGDI32.NewProc("DeleteDC")
	procCreateDIBSection   = portableGDI32.NewProc("CreateDIBSection")
	procCreateBitmap       = portableGDI32.NewProc("CreateBitmap")
	procCreatePen          = portableGDI32.NewProc("CreatePen")
	procCreateSolidBrush   = portableGDI32.NewProc("CreateSolidBrush")
	procDeleteObject       = portableGDI32.NewProc("DeleteObject")
	procEllipse            = portableGDI32.NewProc("Ellipse")
	procGetStockObject     = portableGDI32.NewProc("GetStockObject")
	procRoundRect          = portableGDI32.NewProc("RoundRect")
	procSelectObject       = portableGDI32.NewProc("SelectObject")
	procSetBkMode          = portableGDI32.NewProc("SetBkMode")
	procSetTextColor       = portableGDI32.NewProc("SetTextColor")
	procGetModuleHandle    = portableKernel32.NewProc("GetModuleHandleW")
	procDragAcceptFiles    = portableShell32.NewProc("DragAcceptFiles")
	procDragQueryFile      = portableShell32.NewProc("DragQueryFileW")
	procDragFinish         = portableShell32.NewProc("DragFinish")
	procSHDefExtractIcon   = portableShell32.NewProc("SHDefExtractIconW")
	procShellNotifyIcon    = portableShell32.NewProc("Shell_NotifyIconW")
	procGetOpenFileName    = portableComdlg32.NewProc("GetOpenFileNameW")
	procCommDlgError       = portableComdlg32.NewProc("CommDlgExtendedError")

	portableGUIWindows sync.Map
)

func createPortableWindow(app *portableGUI) (uintptr, error) {
	// PER_MONITOR_AWARE_V2. Failure on an older Windows build is harmless.
	procSetDPIAware.Call(^uintptr(3))
	className, _ := windows.UTF16PtrFromString("LoomPortableClientWindow")
	title := app.windowTitle(app.snapshot())
	titlePtr, _ := windows.UTF16PtrFromString(title)
	instance, _, _ := procGetModuleHandle.Call(0)
	cursor, _, _ := procLoadCursor.Call(0, portableIDCArrow)
	dpiValue, _, _ := procGetDPIForSystem.Call()
	dpi := int32(dpiValue)
	if dpi == 0 {
		dpi = 96
	}
	icon := loadPortableAppIcon(instance, portableSMCXIcon, portableSMCYIcon, dpi)
	iconSmall := loadPortableAppIcon(instance, portableSMCXSmallIcon, portableSMCYSmallIcon, dpi)
	wndClass := portableWNDClassEx{
		size:       uint32(unsafe.Sizeof(portableWNDClassEx{})),
		style:      0, // §7.2：自绘标题只保留最小化与关闭，不注册标题双击最大化。
		wndProc:    windows.NewCallback(portableWindowProc),
		instance:   instance,
		icon:       icon,
		cursor:     cursor,
		background: 0,
		className:  className,
		iconSmall:  iconSmall,
	}
	atom, _, registerErr := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wndClass)))
	if atom == 0 && !errors.Is(registerErr, windows.ERROR_CLASS_ALREADY_EXISTS) {
		return 0, fmt.Errorf("register Windows client UI: %w", registerErr)
	}
	style := uintptr(portableMainWindowStyle)
	width, height := int32(876)*dpi/96, int32(614)*dpi/96
	screenWidth, _, _ := procGetSystemMetrics.Call(0)
	screenHeight, _, _ := procGetSystemMetrics.Call(1)
	x, y := int32(portableCWUseDefault), int32(portableCWUseDefault)
	if screenWidth > uintptr(width) && screenHeight > uintptr(height) {
		x = (int32(screenWidth) - width) / 2
		y = (int32(screenHeight) - height) / 2
	}
	hwnd, _, createErr := procCreateWindowEx.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(titlePtr)), style,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, instance, 0,
	)
	if hwnd == 0 {
		return 0, fmt.Errorf("create Windows client UI: %w", createErr)
	}
	// GetDpiForSystem can still report the virtualized system DPI before the
	// window is attached to its monitor. Correct the initial size using the
	// window's real DPI so controls and the bottom status row cannot overlap.
	if windowDPI, _, _ := procGetDPIForWindow.Call(hwnd); windowDPI != 0 && int32(windowDPI) != dpi {
		dpi = int32(windowDPI)
		width, height = int32(876)*dpi/96, int32(614)*dpi/96
		screenWidth, _, _ = procGetSystemMetrics.Call(0)
		screenHeight, _, _ = procGetSystemMetrics.Call(1)
		if screenWidth > uintptr(width) && screenHeight > uintptr(height) {
			x = (int32(screenWidth) - width) / 2
			y = (int32(screenHeight) - height) / 2
		}
		procMoveWindow.Call(hwnd, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0)
	}
	app.windowDPI = dpi
	configureMisakaFrame(hwnd)
	if err := fitMisakaInitialWindow(hwnd, dpi); err != nil {
		procDestroyWindow.Call(hwnd)
		return 0, err
	}
	runtime.KeepAlive(wndClass)
	return hwnd, nil
}

func portableMinimumWindowSize(dpi int32) (int32, int32) {
	if dpi <= 0 {
		dpi = 96
	}
	return 720 * dpi / 96, 500 * dpi / 96
}

func portableSystemMetricForDPI(metric, dpi int32) int32 {
	if err := procGetSystemMetricsDPI.Find(); err == nil {
		if value, _, _ := procGetSystemMetricsDPI.Call(uintptr(metric), uintptr(dpi)); value != 0 {
			return int32(value)
		}
	}
	value, _, _ := procGetSystemMetrics.Call(uintptr(metric))
	return int32(value)
}

func loadPortableAppIcon(instance uintptr, widthMetric, heightMetric, dpi int32) uintptr {
	width := portableSystemMetricForDPI(widthMetric, dpi)
	height := portableSystemMetricForDPI(heightMetric, dpi)
	icon, _, _ := procLoadImage.Call(instance, portableIconApp, portableImageIcon, uintptr(width), uintptr(height), portableLRShared)
	if icon == 0 {
		icon, _, _ = procLoadIcon.Call(instance, portableIconApp)
	}
	return icon
}

func (app *portableGUI) createControls() error {
	app.rendered = nil
	if app.skin == nil {
		app.skin = &misakaUI{}
	}
	instance, _, _ := procGetModuleHandle.Call(0)
	if err := app.createMisakaPane(instance); err != nil {
		return err
	}
	create := func(target *uintptr, exStyle uintptr, className, text string, style, id uintptr) error {
		classPtr, _ := windows.UTF16PtrFromString(className)
		textPtr, _ := windows.UTF16PtrFromString(text)
		parent := app.skin.pane
		if target == &app.controls.networkList || target == &app.controls.addProfileButton || target == &app.controls.profileNameEdit || target == &app.controls.brandIcon || target == &app.controls.brandName || target == &app.controls.brandEdition {
			parent = app.hwnd
		}
		hwnd, _, callErr := procCreateWindowEx.Call(
			exStyle,
			uintptr(unsafe.Pointer(classPtr)),
			uintptr(unsafe.Pointer(textPtr)),
			portableWSChild|portableWSVisible|style,
			0, 0, 10, 10,
			parent, id, instance, 0,
		)
		if hwnd == 0 {
			return fmt.Errorf("create Windows control %q: %w", className, callErr)
		}
		*target = hwnd
		return nil
	}

	specs := []struct {
		target    *uintptr
		exStyle   uintptr
		className string
		text      string
		style     uintptr
		id        uintptr
	}{
		{&app.controls.brandIcon, 0, "STATIC", "", portableSSIcon, 0},
		{&app.controls.brandName, 0, "STATIC", "Loom", portableSSLeft | portableSSNoPrefix | portableSSCenterImage, 0},
		{&app.controls.brandEdition, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix | portableSSCenterImage, 0},
		{&app.controls.networkList, 0, "LISTBOX", "", portableWSVScroll | portableWSTabStop | portableLBSNotify | portableLBSOwnerDraw | portableLBSHasStrings | portableLBSNoIntegral, portableControlNetworkList},
		{&app.controls.addProfileButton, 0, "BUTTON", "添加配置", portableWSTabStop | portableBSOwnerDraw, portableControlAddProfile},
		{&app.controls.profileNameEdit, 0, "EDIT", "", portableWSTabStop | 0x0080, portableControlProfileName},
		{&app.controls.pathsValue, 0, "LISTBOX", "", portableWSTabStop | portableLBSOwnerDrawVariable | portableLBSHasStrings | portableLBSNoIntegral | 0x4000, portableControlPaths},
		{&app.controls.pathsDetailsButton, 0, "BUTTON", "详细信息", portableWSTabStop | portableBSOwnerDraw, portableControlPathDetails},
		{&app.controls.pathsHint, 0, "STATIC", "当前选路用于新连接；已有连接可能沿用原路径。", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.interfaceGroup, 0, "BUTTON", "连接: Loom 网络", portableBSGroupBox, 0},
		{&app.controls.stateCaption, 0, "STATIC", "状态:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.stateIcon, 0, "STATIC", "", 0x000D, portableControlStateIcon}, // §7.2：状态符号独立自绘，保留旁侧原生状态文字。
		{&app.controls.stateValue, 0, "STATIC", "正在检查", 0x000D, 0},
		{&app.controls.modeCaption, 0, "STATIC", "模式:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.modeValue, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.endpointCaption, 0, "STATIC", "本地入口:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.endpointValue, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.routeCaption, 0, "STATIC", "出口:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.routeCombo, 0, "COMBOBOX", "", portableWSVScroll | portableWSTabStop | portableCBSDropDownList | portableCBSOwnerDrawFixed | portableCBSHasStrings, portableControlRoute},
		{&app.controls.primaryButton, 0, "BUTTON", "请稍候…", portableWSTabStop | portableBSOwnerDraw, portableControlPrimary},
		{&app.controls.deleteButton, 0, "BUTTON", "删除…", portableWSTabStop | portableBSOwnerDraw, portableControlDelete},
		{&app.controls.pasteButton, 0, "BUTTON", "粘贴二维码", portableWSTabStop | portableBSOwnerDraw, portableControlPaste},
		{&app.controls.localGroup, 0, "BUTTON", "设备", portableBSGroupBox, 0},
		{&app.controls.deviceCaption, 0, "STATIC", "Device:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.deviceValue, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.profileCaption, 0, "STATIC", "配置:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.profileValue, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.storageCaption, 0, "STATIC", "状态目录:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.storageValue, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.privilegeCaption, 0, "STATIC", "权限:", portableSSRight | portableSSNoPrefix, 0},
		{&app.controls.privilegeValue, 0, "STATIC", "", portableSSLeft | portableSSNoPrefix, 0},
		{&app.controls.message, 0, "STATIC", "", 0x000D, 0},
		{&app.controls.draftName, 0, "EDIT", "", portableWSTabStop | 0x0080, misakaControlDraftName},
		{&app.controls.draftImport, 0, "BUTTON", "选择邀请文件", portableWSTabStop | portableBSOwnerDraw, misakaControlDraftImport},
		{&app.controls.draftPaste, 0, "BUTTON", "粘贴二维码", portableWSTabStop | portableBSOwnerDraw, misakaControlDraftPaste},
		{&app.controls.draftSubmit, 0, "BUTTON", "加入并保存", portableWSTabStop | portableBSOwnerDraw, misakaControlDraftSubmit},
		{&app.controls.draftCancel, 0, "BUTTON", "取消", portableWSTabStop | portableBSOwnerDraw, misakaControlDraftCancel},
	}
	for _, spec := range specs {
		if err := create(spec.target, spec.exStyle, spec.className, spec.text, spec.style, spec.id); err != nil {
			return err
		}
	}
	if err := app.initializeMisaka(); err != nil {
		return err
	}

	if err := app.updateFonts(); err != nil {
		return err
	}
	statusIcon, err := loadPortableConnectedIcon(app.scale(16))
	if err != nil {
		return err
	}
	app.statusIcon = statusIcon
	statusIcons, err := loadPortableStatusIcons(app.scale(16))
	if err != nil {
		return err
	}
	app.statusIcons = statusIcons
	traySize := uintptr(portableTrayIconSize)
	trayBase, _, _ := procLoadImage.Call(instance, portableIconApp, portableImageIcon, traySize, traySize, portableLRShared)
	if trayBase == 0 {
		trayBase, _, _ = procLoadIcon.Call(instance, portableIconApp)
	}
	trayConnected, err := composePortableConnectedTrayIcon(trayBase, statusIcon, portableTrayIconSize)
	if err != nil {
		return err
	}
	app.trayConnectedIcon = trayConnected
	mode := windowsEditionLabel(app.edition)
	setPortableControlText(app.controls.brandEdition, mode)
	brandSize := uintptr(app.scale(48))
	icon, _, _ := procLoadImage.Call(instance, portableIconBrand, portableImageIcon, brandSize, brandSize, portableLRShared)
	if icon == 0 {
		icon, _, _ = procLoadIcon.Call(instance, portableIconBrand)
	}
	procSendMessage.Call(app.controls.brandIcon, portableSTMSetIcon, icon, 0)
	app.layoutControls()
	return nil
}

func (app *portableGUI) updateFonts() error {
	dpi := app.dpi()
	regular, err := createPortableFont(9, portableFWNormal, dpi)
	if err != nil {
		return err
	}
	brand, err := createPortableFont(11, portableFWSemibold, dpi)
	if err != nil {
		procDeleteObject.Call(regular)
		return err
	}
	profileNormal, err := createMisakaProfileNameFont(dpi, portableFWNormal)
	if err != nil {
		procDeleteObject.Call(regular)
		procDeleteObject.Call(brand)
		return err
	}
	profileSelected, err := createMisakaProfileNameFont(dpi, portableFWSemibold)
	if err != nil {
		procDeleteObject.Call(regular)
		procDeleteObject.Call(brand)
		procDeleteObject.Call(profileNormal)
		return err
	}
	// 所有控件换用新字体后才能释放旧字体；本轮布局完成后统一重绘。
	for _, control := range app.controls.all() {
		procSendMessage.Call(control, portableWMSetFont, regular, 0)
	}
	procSendMessage.Call(app.controls.brandName, portableWMSetFont, brand, 0)
	procSendMessage.Call(app.controls.stateValue, portableWMSetFont, brand, 0)
	procSendMessage.Call(app.controls.profileNameEdit, portableWMSetFont, profileSelected, 0)
	app.deleteFonts()
	app.fonts = []uintptr{regular, brand, profileNormal, profileSelected}
	// Owner-draw 控件不会根据 WM_SETFONT 自动重新测量行高。
	procSendMessage.Call(app.controls.networkList, portableLBSetItemHeight, 0, uintptr(app.scale(72)))
	app.syncMisakaPathItemHeight()
	procSendMessage.Call(app.controls.routeCombo, portableCBSetItemHeight, ^uintptr(0), uintptr(app.scale(23)))
	procSendMessage.Call(app.controls.routeCombo, portableCBSetItemHeight, 0, uintptr(app.scale(23)))
	return nil
}

func createPortableFont(points, weight, dpi int32) (uintptr, error) {
	// §7.2：原生输入框与自绘中文使用同一系统字体，避免默认字体回退成宋体。
	return createPortableFontFace(points, weight, dpi, "Microsoft YaHei UI")
}

func createPortableFontFace(points, weight, dpi int32, faceName string) (uintptr, error) {
	height := -points * dpi / 72
	face, _ := windows.UTF16PtrFromString(faceName)
	font, _, callErr := procCreateFont.Call(
		uintptr(uint32(height)), 0, 0, 0, uintptr(weight), 0, 0, 0,
		1, 0, 0, portableClearType, 0, uintptr(unsafe.Pointer(face)),
	)
	if font == 0 {
		return 0, fmt.Errorf("create Windows UI font: %w", callErr)
	}
	return font, nil
}

func (app *portableGUI) deleteFonts() {
	for _, font := range app.fonts {
		if font != 0 {
			procDeleteObject.Call(font)
		}
	}
	app.fonts = nil
}

func (app *portableGUI) deleteIcons() {
	procKillTimer.Call(app.hwnd, portableStatusTimerID)
	app.statusIcons.destroy()
	app.statusIcons = nil
	if app.statusIcon != 0 {
		procDestroyIcon.Call(app.statusIcon)
		app.statusIcon = 0
	}
	if app.trayConnectedIcon != 0 {
		procDestroyIcon.Call(app.trayConnectedIcon)
		app.trayConnectedIcon = 0
	}
}

func loadPortableConnectedIcon(size int32) (uintptr, error) {
	systemDirectory, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, fmt.Errorf("locate Windows system icons: %w", err)
	}
	path, _ := windows.UTF16PtrFromString(filepath.Join(systemDirectory, "imageres.dll"))
	var large, small uintptr
	packedSize := uintptr(uint32(size)&0xffff | uint32(size)<<16)
	iconIndex := int32(-106) // Same native active-state resource used by WireGuard for Windows.
	result, _, callErr := procSHDefExtractIcon.Call(
		uintptr(unsafe.Pointer(path)), uintptr(iconIndex), 0,
		uintptr(unsafe.Pointer(&large)), uintptr(unsafe.Pointer(&small)), packedSize,
	)
	if int32(result) < 0 || (large == 0 && small == 0) {
		return 0, fmt.Errorf("load Windows connected-state icon: HRESULT 0x%x: %w", uint32(result), callErr)
	}
	if small != 0 {
		if large != 0 {
			procDestroyIcon.Call(large)
		}
		return small, nil
	}
	return large, nil
}

func composePortableConnectedTrayIcon(baseIcon, connectedIcon uintptr, size int32) (uintptr, error) {
	if baseIcon == 0 || connectedIcon == 0 || size < 2 {
		return 0, errors.New("compose connected tray icon: missing source icon")
	}
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return 0, errors.New("compose connected tray icon: get screen DC")
	}
	defer procReleaseDC.Call(0, screenDC)
	memoryDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memoryDC == 0 {
		return 0, errors.New("compose connected tray icon: create memory DC")
	}
	defer procDeleteDC.Call(memoryDC)

	header := portableBitmapInfoHeader{
		size:        uint32(unsafe.Sizeof(portableBitmapInfoHeader{})),
		width:       size,
		height:      -size,
		planes:      1,
		bitCount:    32,
		compression: portableBIRGB,
		sizeImage:   uint32(size * size * 4),
	}
	var pixels *byte
	colorBitmap, _, _ := procCreateDIBSection.Call(
		memoryDC, uintptr(unsafe.Pointer(&header)), portableDIBRGBColors,
		uintptr(unsafe.Pointer(&pixels)), 0, 0,
	)
	if colorBitmap == 0 {
		return 0, errors.New("compose connected tray icon: create color bitmap")
	}
	defer procDeleteObject.Call(colorBitmap)
	if pixels == nil {
		return 0, errors.New("compose connected tray icon: missing pixel buffer")
	}
	clear(unsafe.Slice(pixels, int(header.sizeImage)))
	oldBitmap, _, _ := procSelectObject.Call(memoryDC, colorBitmap)
	if oldBitmap == 0 {
		return 0, errors.New("compose connected tray icon: select color bitmap")
	}
	selected := true
	defer func() {
		if selected {
			procSelectObject.Call(memoryDC, oldBitmap)
		}
	}()
	if drawn, _, _ := procDrawIconEx.Call(memoryDC, 0, 0, baseIcon, uintptr(size), uintptr(size), 0, 0, portableDrawIconNormal); drawn == 0 {
		return 0, errors.New("compose connected tray icon: draw favicon")
	}
	// Start from the requested half-size badge, then enlarge it by 40% so the
	// connected state remains legible in Windows' compact notification area.
	overlaySize := size * 7 / 10
	overlayOffset := size - overlaySize
	if drawn, _, _ := procDrawIconEx.Call(memoryDC, uintptr(overlayOffset), uintptr(overlayOffset), connectedIcon, uintptr(overlaySize), uintptr(overlaySize), 0, 0, portableDrawIconNormal); drawn == 0 {
		return 0, errors.New("compose connected tray icon: draw connected shield")
	}
	procSelectObject.Call(memoryDC, oldBitmap)
	selected = false

	maskBitmap, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, 0)
	if maskBitmap == 0 {
		return 0, errors.New("compose connected tray icon: create mask bitmap")
	}
	defer procDeleteObject.Call(maskBitmap)
	info := portableIconInfo{icon: 1, mask: maskBitmap, color: colorBitmap}
	icon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&info)))
	if icon == 0 {
		return 0, errors.New("compose connected tray icon: create icon")
	}
	runtime.KeepAlive(header)
	runtime.KeepAlive(info)
	return icon, nil
}

func (app *portableGUI) dpi() int32 {
	if app.windowDPI > 0 {
		return app.windowDPI
	}
	dpi, _, _ := procGetDPIForWindow.Call(app.hwnd)
	if dpi == 0 {
		return 96
	}
	return int32(dpi)
}

func (app *portableGUI) changeDPI(dpi int32, suggested portableRect) {
	if dpi <= 0 {
		return
	}
	// WM_DPICHANGED 给出本窗口的新 DPI；字体、图标和布局必须使用同一值。
	app.windowDPI = dpi
	if err := app.updateFonts(); err != nil {
		log.Printf("更新 Windows 缩放字体失败: %v", err)
	}
	if icon, err := loadPortableConnectedIcon(app.scale(16)); err != nil {
		log.Printf("更新 Windows 缩放图标失败: %v", err)
	} else {
		old := app.statusIcon
		app.statusIcon = icon
		app.updateStatusIcon(app.snapshot().state)
		if old != 0 {
			procDestroyIcon.Call(old)
		}
	}
	if icons, err := loadPortableStatusIcons(app.scale(16)); err != nil {
		log.Printf("更新连接状态图标失败: %v", err)
	} else {
		old := app.statusIcons
		app.statusIcons = icons
		app.updateStatusIcon(app.snapshot().state)
		old.destroy()
	}
	app.updateBrandIcon(app.snapshot())
	procSetWindowPos.Call(app.hwnd, 0,
		uintptr(suggested.left), uintptr(suggested.top),
		uintptr(suggested.right-suggested.left), uintptr(suggested.bottom-suggested.top),
		portableSWPNoZOrder|portableSWPNoActivate,
	)
	app.layoutControls()
}

func (app *portableGUI) scale(value int32) int32 {
	return value * app.dpi() / 96
}

func (app *portableGUI) layoutControls() {
	if app.controls.networkList == 0 {
		return
	}
	var client portableRect
	if result, _, _ := procGetClientRect.Call(app.hwnd, uintptr(unsafe.Pointer(&client))); result == 0 {
		return
	}
	app.layoutMisaka(app.snapshot(), client.right, client.bottom)
}

func (app *portableGUI) renderControls() {
	if app.controls.networkList == 0 {
		return
	}
	snapshot := app.snapshot()
	app.modifyTrayIcon(snapshot)
	previous := app.rendered
	if previous != nil && (previous.selectedProfile != snapshot.selectedProfile || (previous.profileDraft == nil) != (snapshot.profileDraft == nil)) {
		app.skin.scrollY = 0
	}
	routeChanged := app.reconcileMisakaRoute(snapshot)
	if previous != nil && !routeChanged && snapshot.equal(*previous) {
		return
	}
	title := app.windowTitle(snapshot)
	titleChanged := previous == nil || title != app.windowTitle(*previous)
	if titleChanged {
		setPortableControlText(app.hwnd, title)
		var bounds portableRect
		procGetClientRect.Call(app.hwnd, uintptr(unsafe.Pointer(&bounds)))
		bounds.bottom = app.scale(misakaTitleHeight)
		procInvalidateRect.Call(app.hwnd, uintptr(unsafe.Pointer(&bounds)), 0)
	}
	// §7.2：仅在页面、连接状态或出口框可见性变化时布局；尺寸与 DPI 由系统消息处理。
	if previous == nil || app.misakaRouteLayoutChanged(snapshot) || previous.state != snapshot.state || previous.joined != snapshot.joined || previous.profilesReady != snapshot.profilesReady ||
		(previous.profileDraft == nil) != (snapshot.profileDraft == nil) {
		app.layoutControls()
	}
	stateText, message, primaryText, primaryEnabled := app.presentation(snapshot)
	if snapshot.profilesReady && snapshot.selectedProfile == "" {
		primaryText = "添加配置"
	}
	if snapshot.activeProfile != "" && snapshot.activeProfile != snapshot.selectedProfile && snapshot.joined &&
		(snapshot.state == guiStopped || snapshot.state == guiError) {
		primaryText = "切换连接"
	}
	if snapshot.routeDetail != "" {
		if message != "" {
			message += "  "
		}
		message += snapshot.routeDetail
	}
	if snapshot.joined && snapshot.activeProfile != "" && snapshot.activeProfile != snapshot.selectedProfile {
		message = "当前连接：“" + snapshot.activeProfileName + "”；正在查看：“" + snapshot.profileName + "”。  " + message
	}
	setPortableControlText(app.controls.stateValue, stateText)
	if previous == nil || previous.state != snapshot.state || !slices.Equal(previous.profiles, snapshot.profiles) ||
		profileDraftBusy(previous.profileDraft) != profileDraftBusy(snapshot.profileDraft) {
		app.statusFrame = 0
		app.updateStatusIcon(snapshot.state)
	}
	setPortableControlText(app.controls.message, message)
	setPortableControlText(app.controls.primaryButton, primaryText)
	enablePortableControl(app.controls.primaryButton, primaryEnabled)
	setPortableControlText(app.controls.deleteButton, "删除配置")
	deleteEnabled := (snapshot.joined || snapshot.profilesReady && snapshot.selectedProfile != "") && (snapshot.state == guiStopped || snapshot.state == guiError || snapshot.state == guiNeedsElevation || snapshot.state == guiNeedsJoin)
	enablePortableControl(app.controls.deleteButton, deleteEnabled)
	setPortableControlText(app.controls.pasteButton, "粘贴二维码")
	pasteEnabled := primaryEnabled && !snapshot.joined && (snapshot.state == guiNeedsJoin || snapshot.state == guiError)
	enablePortableControl(app.controls.pasteButton, pasteEnabled)

	if snapshot.profilesReady {
		app.renderProfileList(snapshot, previous)
	} else if previous == nil || previous.joined != snapshot.joined || previous.deviceID != snapshot.deviceID {
		procSendMessage.Call(app.controls.networkList, portableLBResetContent, 0, 0)
		if snapshot.joined {
			entryPtr, _ := windows.UTF16PtrFromString(snapshot.deviceID)
			procSendMessage.Call(app.controls.networkList, portableLBAddString, 0, uintptr(unsafe.Pointer(entryPtr)))
			procSendMessage.Call(app.controls.networkList, portableLBSetCurSel, 0, 0)
			runtime.KeepAlive(entryPtr)
		}
	} else if previous.state != snapshot.state {
		procInvalidateRect.Call(app.controls.networkList, 0, 0)
	}
	if snapshot.joined && !snapshot.profilesReady {
		setPortableControlText(app.controls.interfaceGroup, "连接: Loom 网络")
		setPortableControlText(app.controls.localGroup, "设备: "+snapshot.deviceID)
	} else if !snapshot.profilesReady {
		setPortableControlText(app.controls.interfaceGroup, "加入 Loom 网络")
		setPortableControlText(app.controls.localGroup, "设备")
	}

	mode := windowsEditionLabel(app.edition)
	deviceValue := "尚未绑定"
	profileValue := "未导入"
	endpointValue := "—"
	if snapshot.joined {
		deviceValue = snapshot.deviceID
		profileValue = "中控签名配置（只读）"
		endpointValue = "127.0.0.1:1080  (HTTP / SOCKS)"
	}
	setPortableControlText(app.controls.modeValue, mode)
	setPortableControlText(app.controls.deviceValue, deviceValue)
	setPortableControlText(app.controls.endpointValue, endpointValue)
	setPortableControlText(app.controls.profileValue, profileValue)
	setPortableControlText(app.controls.storageValue, app.root)

	privilege := "普通用户"
	if windows.GetCurrentProcessToken().IsElevated() {
		privilege = "管理员"
	}
	setPortableControlText(app.controls.privilegeValue, fmt.Sprintf("%s  ·  Windows/%s", privilege, runtime.GOARCH))
	if snapshot.profilesReady {
		app.renderProfileDetails(snapshot, previous)
	}
	app.renderMisakaRoutes(snapshot, previous)
	if previous == nil {
		app.updateBrandIcon(snapshot)
	}
	app.renderMisaka(snapshot, previous)
	app.rendered = &snapshot
}

func (app *portableGUI) updateBrandIcon(_ portableGUISnapshot) {
	instance, _, _ := procGetModuleHandle.Call(0)
	brandSize := uintptr(app.scale(48))
	icon, _, _ := procLoadImage.Call(instance, portableIconBrand, portableImageIcon, brandSize, brandSize, portableLRShared)
	if icon == 0 {
		icon, _, _ = procLoadIcon.Call(instance, portableIconBrand)
	}
	procSendMessage.Call(app.controls.brandIcon, portableSTMSetIcon, icon, 0)
	dpi := app.dpi()
	smallIcon := loadPortableAppIcon(instance, portableSMCXSmallIcon, portableSMCYSmallIcon, dpi)
	bigIcon := loadPortableAppIcon(instance, portableSMCXIcon, portableSMCYIcon, dpi)
	procSendMessage.Call(app.hwnd, portableWMSetIcon, portableIconSmall, smallIcon)
	procSendMessage.Call(app.hwnd, portableWMSetIcon, portableIconBig, bigIcon)
}

func (app *portableGUI) addTrayIcon() error {
	snapshot := app.snapshotFor(true)
	data := app.trayIconData(snapshot)
	result, _, callErr := procShellNotifyIcon.Call(portableNIMAdd, uintptr(unsafe.Pointer(&data)))
	if result == 0 {
		return fmt.Errorf("add Windows tray icon: %w", callErr)
	}
	app.trayAdded = true
	app.trayTitle = app.windowTitle(snapshot)
	app.trayConnected = windowsTitleSnapshot(snapshot).state == guiConnected
	return nil
}

func (app *portableGUI) modifyTrayIcon(snapshot portableGUISnapshot) {
	if !app.trayAdded {
		return
	}
	title := app.windowTitle(snapshot)
	connected := windowsTitleSnapshot(snapshot).state == guiConnected
	if app.trayTitle == title && app.trayConnected == connected {
		return
	}
	data := app.trayIconData(snapshot)
	if result, _, _ := procShellNotifyIcon.Call(portableNIMModify, uintptr(unsafe.Pointer(&data))); result != 0 {
		app.trayTitle, app.trayConnected = title, connected
	}
}

func (app *portableGUI) removeTrayIcon() {
	if !app.trayAdded {
		return
	}
	data := portableNotifyIconData{
		size: uint32(unsafe.Sizeof(portableNotifyIconData{})),
		hwnd: app.hwnd,
		id:   portableTrayID,
	}
	procShellNotifyIcon.Call(portableNIMDelete, uintptr(unsafe.Pointer(&data)))
	app.trayAdded = false
}

// §7.2：窗口与托盘优先表示实际连接；浏览另一配置时不能把它标成已连接。
func windowsTitleSnapshot(snapshot portableGUISnapshot) portableGUISnapshot {
	if snapshot.activeProfile != "" {
		snapshot.profileName = snapshot.activeProfileName
		for _, profile := range snapshot.profiles {
			if profile.ID == snapshot.activeProfile {
				snapshot.state, snapshot.joined = profile.State, profile.DeviceID != ""
				break
			}
		}
	}
	return snapshot
}

func (app *portableGUI) windowTitle(snapshot portableGUISnapshot) string {
	snapshot = windowsTitleSnapshot(snapshot)
	if snapshot.profilesReady && snapshot.selectedProfile == "" && snapshot.profileDraft == nil {
		return "Loom"
	}
	state, _, _, _ := app.presentation(snapshot)
	title := "Loom (" + windowsEditionLabel(app.edition) + ") " + state
	if snapshot.profileName != "" {
		title += " · " + snapshot.profileName
	}
	return title
}

func (app *portableGUI) trayIconData(snapshot portableGUISnapshot) portableNotifyIconData {
	snapshot = windowsTitleSnapshot(snapshot)
	instance, _, _ := procGetModuleHandle.Call(0)
	icon, _, _ := procLoadIcon.Call(instance, portableIconApp)
	if snapshot.state == guiConnected && app.trayConnectedIcon != 0 {
		icon = app.trayConnectedIcon
	}
	data := portableNotifyIconData{
		size:            uint32(unsafe.Sizeof(portableNotifyIconData{})),
		hwnd:            app.hwnd,
		id:              portableTrayID,
		flags:           portableNIFMessage | portableNIFIcon | portableNIFTip,
		callbackMessage: portableWMAppTray,
		icon:            icon,
	}
	tipText := app.windowTitle(snapshot)
	tip, _ := windows.UTF16FromString(tipText)
	if len(tip) > len(data.tip) {
		tip = tip[:len(data.tip)]
		tip[len(tip)-1] = 0
	}
	copy(data.tip[:], tip)
	return data
}

func (app *portableGUI) showMainWindow() {
	procShowWindow.Call(app.hwnd, portableSWRestore)
	procBringWindowToTop.Call(app.hwnd)
	procSetForegroundWindow.Call(app.hwnd)
}

func (app *portableGUI) showTrayMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	appendPortableMenuText(menu, portableMFString, portableTrayMenuShow, "显示窗口")
	_, _, button, enabled := app.presentation(app.snapshotFor(true))
	primaryFlags := uintptr(portableMFString)
	if !enabled {
		primaryFlags |= portableMFGrayED
	}
	appendPortableMenuText(menu, primaryFlags, portableTrayMenuPrimary, button)
	procAppendMenu.Call(menu, portableMFSeparator, 0, 0)
	appendPortableMenuText(menu, portableMFString, portableTrayMenuExit, "退出 Loom")
	var point portablePoint
	if result, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&point))); result == 0 {
		return
	}
	procSetForegroundWindow.Call(app.hwnd)
	command, _, _ := procTrackPopupMenu.Call(
		menu, portableTPMRightButton|portableTPMReturnCmd,
		uintptr(point.x), uintptr(point.y), 0, app.hwnd, 0,
	)
	switch command {
	case portableTrayMenuShow:
		app.showMainWindow()
	case portableTrayMenuPrimary:
		if enabled {
			app.primaryAction()
		}
	case portableTrayMenuExit:
		postPortableMessage(app.hwnd, portableWMAppExit, 0, 0)
	}
	postPortableMessage(app.hwnd, portableWMNull, 0, 0)
}

func appendPortableMenuText(menu, flags, id uintptr, label string) {
	wide, _ := windows.UTF16PtrFromString(label)
	procAppendMenu.Call(menu, flags, id, uintptr(unsafe.Pointer(wide)))
	runtime.KeepAlive(wide)
}

func (app *portableGUI) presentation(snapshot portableGUISnapshot) (state, message, button string, enabled bool) {
	detail := snapshot.detail
	if app.profileHost && !snapshot.profilesReady && snapshot.state == guiError {
		return "连接配置不可用", detail, "无法连接", false
	}
	switch snapshot.state {
	case guiLoading:
		return "正在检查", "正在检查本机身份和发行包。", "请稍候…", false
	case guiNeedsJoin:
		if snapshot.profilesReady && snapshot.selectedProfile == "" {
			return "尚无连接配置", "完成加入并保存后，配置才会出现在列表中。", "添加连接配置", true
		}
		message := "导入此配置的加入邀请，加入后保持断开。"
		if !snapshot.profilesReady {
			message = "导入加入邀请以连接 Loom 网络。"
		}
		return "此配置尚未加入", message + "\n支持二维码 PNG 或 .loom-invite 文件。", "选择邀请文件", true
	case guiJoining:
		return "正在加入", detail, "正在加入…", false
	case guiNeedsElevation:
		return "需要管理员权限", detail, "管理员启动", true
	case guiStarting:
		return "正在连接", detail, "取消连接", true
	case guiConnected:
		return "已连接", detail, "断开", true
	case guiStopping:
		return "正在断开", detail, "正在断开…", false
	case guiStopped:
		return "已断开", detail, "连接", true
	case guiError:
		if snapshot.joined {
			return "连接错误", detail, "重新连接", true
		}
		return "导入失败", detail, "重新选择…", true
	default:
		return "未知状态", detail, "连接", false
	}
}

func setPortableControlText(hwnd uintptr, value string) {
	// §7.2：STATIC 的重复 WM_SETTEXT 也会擦除背景，进度更新不能连带闪烁其他字段。
	length, _, _ := procGetWindowTextLength.Call(hwnd)
	current := make([]uint16, length+1)
	procGetWindowText.Call(hwnd, uintptr(unsafe.Pointer(&current[0])), uintptr(len(current)))
	if windows.UTF16ToString(current) == value {
		return
	}
	wide, _ := windows.UTF16PtrFromString(value)
	procSetWindowText.Call(hwnd, uintptr(unsafe.Pointer(wide)))
	runtime.KeepAlive(wide)
}

func enablePortableControl(hwnd uintptr, enabled bool) {
	current, _, _ := procIsWindowEnabled.Call(hwnd)
	if (current != 0) == enabled {
		return
	}
	value := uintptr(0)
	if enabled {
		value = 1
	}
	procEnableWindow.Call(hwnd, value)
}

func setPortableControlVisible(hwnd uintptr, visible bool) {
	if hwnd == 0 {
		return
	}
	style, _, _ := procMisakaGetWindowLong.Call(hwnd, ^uintptr(15))
	if (style&portableWSVisible != 0) == visible {
		return
	}
	command := uintptr(portableSWHide)
	if visible {
		command = portableSWShow
	}
	procShowWindow.Call(hwnd, command)
}

func showPortableWindow(hwnd uintptr) {
	procShowWindow.Call(hwnd, portableSWShowNormal)
	procUpdateWindow.Call(hwnd)
}

func runPortableMessageLoop() error {
	var message portableMSG
	for {
		result, _, err := procGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(result) == -1 {
			return fmt.Errorf("read Windows client UI message: %w", err)
		}
		if result == 0 {
			return nil
		}
		if handleMisakaKeyboard(message) {
			continue
		}
		if handlePortableRouteFilter(message) {
			continue
		}
		if handlePortablePasteShortcut(message) {
			continue
		}
		if misakaDialogMessage(message) {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
}

func handlePortableRouteFilter(message portableMSG) bool {
	root, _, _ := procGetAncestor.Call(message.hwnd, portableGARoot)
	value, found := portableGUIWindows.Load(root)
	app, ok := value.(*portableGUI)
	if !found || !ok || message.hwnd != app.controls.routeCombo {
		return false
	}
	snapshot := app.snapshot()
	if app.skin != nil {
		if !app.misakaRouteSelectable(snapshot) || !app.misakaRouteVisible(snapshot) {
			return false
		}
		if app.misakaRouteFilterKey(message) {
			return true
		}
	}
	if !portableRouteSelectable(snapshot) {
		return false
	}
	switch message.msg {
	case portableWMKeyDown:
		switch message.wParam {
		case portableVKBack:
			query := ""
			if app.routeFiltering {
				runes := []rune(app.routeFilter)
				if len(runes) > 0 {
					query = string(runes[:len(runes)-1])
				}
			}
			app.applyRouteFilter(snapshot, query)
			return true
		case portableVKEscape:
			if app.routeFiltering {
				app.cancelRouteFilter(snapshot)
				return true
			}
		case portableVKReturn:
			if app.routeFiltering {
				selection, _, _ := procSendMessage.Call(app.controls.routeCombo, portableCBGetCurSel, 0, 0)
				if selection == ^uintptr(0) && len(app.routeVisible) == 1 {
					app.routeUpdating = true
					procSendMessage.Call(app.controls.routeCombo, portableCBSetCurSel, 0, 0)
					app.routeUpdating = false
				}
				app.routeSelectionChanged()
				return true
			}
		}
	case portableWMChar:
		character := rune(message.wParam)
		if character >= ' ' && character != 0x7f {
			query := app.routeFilter
			if !app.routeFiltering {
				query = ""
			}
			app.applyRouteFilter(snapshot, query+string(character))
			return true
		}
	}
	return false
}

func portableRouteSelectable(snapshot portableGUISnapshot) bool {
	selectableState := snapshot.state == guiConnected || snapshot.state == guiStopped || snapshot.state == guiError || snapshot.state == guiNeedsElevation
	return selectableState && !snapshot.routeBusy && len(snapshot.routeOptions) > 0
}

func (app *portableGUI) applyRouteFilter(snapshot portableGUISnapshot, query string) {
	app.routeFiltering = true
	app.routeFilter = query
	app.renderRouteCombo(snapshot)
	procSendMessage.Call(app.controls.routeCombo, portableCBShowDropDown, 1, 0)
	procInvalidateRect.Call(app.controls.routeCombo, 0, 1)
}

func (app *portableGUI) cancelRouteFilter(snapshot portableGUISnapshot) {
	if !app.routeFiltering {
		return
	}
	app.routeFiltering = false
	app.routeFilter = ""
	app.routeUpdating = true
	procSendMessage.Call(app.controls.routeCombo, portableCBShowDropDown, 0, 0)
	app.routeUpdating = false
	app.renderRouteCombo(snapshot)
	procInvalidateRect.Call(app.controls.routeCombo, 0, 1)
}

func (app *portableGUI) renderRouteCombo(snapshot portableGUISnapshot) {
	if app.skin != nil {
		app.renderMisakaRouteCombo(snapshot)
		return
	}
	app.routeUpdating = true
	defer func() { app.routeUpdating = false }()
	procSendMessage.Call(app.controls.routeCombo, portableCBResetContent, 0, 0)
	app.routeVisible = app.routeVisible[:0]
	query := strings.ToLower(app.routeFilter)
	for index, option := range snapshot.routeOptions {

		if app.routeFiltering && !strings.Contains(strings.ToLower(option.Label), query) {
			continue
		}
		label, _ := windows.UTF16PtrFromString(option.Label)
		procSendMessage.Call(app.controls.routeCombo, portableCBAddString, 0, uintptr(unsafe.Pointer(label)))
		runtime.KeepAlive(label)
		app.routeVisible = append(app.routeVisible, index)
	}
	if app.routeFiltering {
		procSendMessage.Call(app.controls.routeCombo, portableCBSetCurSel, ^uintptr(0), 0)
		return
	}
	for visibleIndex, optionIndex := range app.routeVisible {
		if optionIndex == snapshot.routeSelected {
			procSendMessage.Call(app.controls.routeCombo, portableCBSetCurSel, uintptr(visibleIndex), 0)
			return
		}
	}
}

func handlePortablePasteShortcut(message portableMSG) bool {
	if message.msg != portableWMKeyDown || message.wParam != portableVKV {
		return false
	}
	control, _, _ := procGetKeyState.Call(portableVKControl)
	if uint16(control)&0x8000 == 0 {
		return false
	}
	root, _, _ := procGetAncestor.Call(message.hwnd, portableGARoot)
	value, found := portableGUIWindows.Load(root)
	app, ok := value.(*portableGUI)
	if !found || !ok {
		return false
	}
	if message.hwnd == app.controls.profileNameEdit || message.hwnd == app.controls.draftName {
		return false
	}
	app.pasteJoinArtifact()
	return true
}

func portableWindowProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	value, found := portableGUIWindows.Load(hwnd)
	app, _ := value.(*portableGUI)
	if result, handled := misakaWindowMessage(app, hwnd, message, wParam, lParam); handled {
		return result
	}
	switch message {
	case portableWMGetMinMaxInfo:
		if lParam != 0 {
			dpi := int32(96)
			if found {
				dpi = app.dpi()
			} else if systemDPI, _, _ := procGetDPIForSystem.Call(); systemDPI != 0 {
				dpi = int32(systemDPI)
			}
			var minimum portablePoint
			minimum.x, minimum.y = portableMinimumWindowSize(dpi)
			if writeWindowField(lParam, unsafe.Offsetof(portableMinMaxInfo{}.minTrackSize), &minimum) {
				return 0
			}
		}
	case portableWMSize:
		if found {
			if wParam == 1 { // SIZE_MINIMIZED
				app.setWindowHidden(true)
				return 0
			}
			visible, _, _ := procIsWindowVisible.Call(hwnd)
			app.setWindowHidden(visible == 0)
			app.layoutControls()
			return 0
		}
	case portableWMShowWindow:
		if found {
			iconic, _, _ := procIsIconic.Call(hwnd)
			app.setWindowHidden(wParam == 0 || iconic != 0)
		}
	case portableWMDPIChanged:
		if found && lParam != 0 {
			// Windows 提供的 RECT 仅在本次回调内有效；先复制，再调整窗口。
			if suggested, ok := readWindowMessage[portableRect](lParam); ok {
				app.changeDPI(int32((wParam>>16)&0xffff), suggested)
				return 0
			}
		}
	case portableWMCommand:
		if found {
			controlID := uint16(wParam & 0xffff)
			notification := uint16((wParam >> 16) & 0xffff)
			switch controlID {
			case portableControlNetworkList:
				if notification == 2 {
					app.beginMisakaRename()
					return 0
				}
				if notification == 1 && !app.profileListUpdating {
					app.selectProfileFromList()
				}
				return 0
			case portableControlAddProfile:
				if notification != 0 {
					return 0
				}
				app.openMisakaDraft()
				return 0
			case portableControlPathDetails:
				if notification != 0 {
					return 0
				}
				app.pathsExpanded = !app.pathsExpanded
				app.renderProfileDetails(app.snapshot(), nil)
				app.updateMisakaPaths(app.snapshot(), true)
				app.layoutControls()
				return 0
			case portableControlPrimary:
				if notification != 0 {
					return 0
				}
				app.primaryAction()
				return 0
			case portableControlPaste:
				if notification != 0 {
					return 0
				}
				app.pasteJoinArtifact()
				return 0
			case portableControlDelete:
				if notification == 0 {
					app.deleteLocalDevice(app.snapshot().selectedProfile)
				}
				return 0
			case portableControlRoute:
				if app.skin != nil {
					app.misakaRouteNotification(notification)
					return 0
				}
				if app.routeUpdating {
					return 0
				}
				if notification == portableCBNSelChange || notification == portableCBNSelEndOK {
					app.routeSelectionChanged()
				} else if notification == portableCBNSelEndCancel && app.routeFiltering {
					app.cancelRouteFilter(app.snapshot())
				}
				return 0
			}
		}
	case portableWMCtlColorStatic:
		procSetBkMode.Call(wParam, portableTransparent)
		brush, _, _ := procGetSysColorBrush.Call(portableColorWindow)
		return brush
	case 0x0113: // WM_TIMER：更新动画与本地加入计时。
		if found && wParam == portableStatusTimerID {
			if app.windowHidden.Load() {
				return 0
			}
			snapshot := app.snapshot()
			if app.statusAnimating {
				app.statusFrame++
				if portableStatusAnimated(snapshot.state) {
					app.updateStatusIcon(snapshot.state)
				}
				app.animateMisakaProfiles(snapshot)
			}
			if !app.brokerClient && app.rendered != nil &&
				(snapshot.state == guiJoining && snapshot.detail != app.rendered.detail ||
					snapshot.profileDraft != nil && snapshot.profileDraft.Busy && !equalProfileDraft(snapshot.profileDraft, app.rendered.profileDraft)) {
				app.repaint()
			}
			return 0
		}
	case portableWMDrawItem:
		if found {
			if item, ok := readWindowMessage[portableDrawItem](lParam); ok && app.drawMisakaItem(&item) {
				return 1
			}
		}
	case portableWMMeasureItem:
		if found && lParam != 0 {
			item, ok := readWindowMessage[portableMeasureItem](lParam)
			if !ok {
				break
			}
			if item.controlID == portableControlPaths {
				item.itemHeight = uint32(app.scale(app.misakaPathHeightAt(int(item.itemID))))
			} else if item.controlID == portableControlRoute {
				item.itemHeight = uint32(app.scale(23))
			} else {
				break
			}
			if writeWindowField(lParam, unsafe.Offsetof(item.itemHeight), &item.itemHeight) {
				return 1
			}
		}
	case portableWMAppTray:
		if found {
			switch uint32(lParam) {
			case portableWMLButtonDblClk:
				app.showMainWindow()
			case portableWMRButtonUp:
				app.showTrayMenu()
			}
			return 0
		}
	case portableWMAppRepaint:
		if found {
			app.repaintPending.Store(false)
			app.mu.RLock()
			trayOnly := app.brokerTrayOnly
			app.mu.RUnlock()
			if app.windowHidden.Load() || trayOnly {
				app.modifyTrayIcon(app.snapshotFor(true))
			} else {
				app.renderControls()
			}
			return 0
		}
	case portableWMDropFiles:
		if found {
			app.acceptDroppedFiles(wParam)
			return 0
		}
	case portableWMClose:
		if found {
			procShowWindow.Call(hwnd, portableSWHide)
			return 0
		}
		procDestroyWindow.Call(hwnd)
		return 0
	case 0x0011: // WM_QUERYENDSESSION：允许 Windows Installer / 注销正常结束界面。
		return 1
	case 0x0016: // WM_ENDSESSION
		if app != nil && wParam != 0 {
			app.beginClose()
			app.removeTrayIcon()
			procDestroyWindow.Call(hwnd)
		}
		return 0
	case portableWMAppExit:
		if found {
			app.beginClose()
		}
		procDestroyWindow.Call(hwnd)
		return 0
	case portableWMDestroy:
		if found {
			app.removeTrayIcon()
		}
		portableGUIWindows.Delete(hwnd)
		procPostQuitMessage.Call(0)
		return 0
	case portableWMCreate:
		return 0
	}
	result, _, _ := procDefWindowProc.Call(hwnd, uintptr(message), wParam, lParam)
	return result
}

func postPortableMessage(hwnd uintptr, message uint32, wParam, lParam uintptr) bool {
	if hwnd == 0 {
		return false
	}
	result, _, _ := procPostMessage.Call(hwnd, uintptr(message), wParam, lParam)
	return result != 0
}

func dragAcceptFiles(hwnd uintptr, accept bool) {
	value := uintptr(0)
	if accept {
		value = 1
	}
	procDragAcceptFiles.Call(hwnd, value)
}

func dragFinish(drop uintptr) { procDragFinish.Call(drop) }

func droppedFiles(drop uintptr) ([]string, error) {
	count, _, _ := procDragQueryFile.Call(drop, 0xffffffff, 0, 0)
	if count == 0 || count > 16 {
		return nil, errors.New("没有可导入的本地文件")
	}
	paths := make([]string, 0, count)
	for index := uintptr(0); index < count; index++ {
		length, _, _ := procDragQueryFile.Call(drop, index, 0, 0)
		if length == 0 || length > 32767 {
			return nil, errors.New("拖入的文件路径无效")
		}
		buffer := make([]uint16, length+1)
		written, _, _ := procDragQueryFile.Call(drop, index, uintptr(unsafe.Pointer(&buffer[0])), length+1)
		if written != length {
			return nil, errors.New("读取拖入的文件路径失败")
		}
		paths = append(paths, windows.UTF16ToString(buffer))
		runtime.KeepAlive(buffer)
	}
	return paths, nil
}

func openJoinArtifact(owner uintptr) (string, error) {
	buffer := make([]uint16, 32768)
	filterText := "二维码图片 (*.png)\x00*.png\x00Loom 加入文件 (*.loom-invite)\x00*.loom-invite\x00所有文件 (*.*)\x00*.*\x00"
	filter := append(utf16.Encode([]rune(filterText)), 0)
	title, _ := windows.UTF16PtrFromString("导入中控生成的 Device 二维码")
	dialog := portableOpenFileName{
		size: uint32(unsafe.Sizeof(portableOpenFileName{})), owner: owner,
		filter: &filter[0], filterIndex: 1, file: &buffer[0], maxFile: uint32(len(buffer)),
		title: title, flags: portableOFNPathExists | portableOFNFileExists | portableOFNNoChange,
	}
	result, _, callErr := procGetOpenFileName.Call(uintptr(unsafe.Pointer(&dialog)))
	runtime.KeepAlive(filter)
	runtime.KeepAlive(buffer)
	if result == 0 {
		code, _, _ := procCommDlgError.Call()
		if code == 0 {
			return "", nil
		}
		return "", fmt.Errorf("打开文件选择器失败（0x%x）: %w", code, callErr)
	}
	return windows.UTF16ToString(buffer), nil
}

func messageBoxResult(owner uintptr, title, message string, flags uint32) int32 {
	titlePtr, _ := windows.UTF16PtrFromString(title)
	messagePtr, _ := windows.UTF16PtrFromString(message)
	result, _, _ := procMessageBox.Call(owner, uintptr(unsafe.Pointer(messagePtr)), uintptr(unsafe.Pointer(titlePtr)), uintptr(flags))
	return int32(result)
}

func messageBox(owner uintptr, title, message string, flags uint32) {
	messageBoxResult(owner, title, message, flags)
}
