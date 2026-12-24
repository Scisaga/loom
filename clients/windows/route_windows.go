//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

type portableRouteOption struct {
	Label      string
	ServiceID  string
	PolicyID   string
	Selected   bool
	Preference clientmodel.Preference
}

func equalRouteOptions(left, right []portableRouteOption) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		a, b := left[i], right[i]
		if a.Label != b.Label || a.ServiceID != b.ServiceID || a.PolicyID != b.PolicyID || a.Selected != b.Selected || !a.Preference.Equal(b.Preference) {
			return false
		}
	}
	return true
}

func windowsRouteOptions(view control.DeviceView, preference clientmodel.Preference, hidden map[string]int64, now time.Time) ([]portableRouteOption, error) {
	if err := view.Validate(); err != nil {
		return nil, err
	}
	preference, err := clientmodel.ReconcilePreference(preference, view)
	if err != nil {
		return nil, err
	}
	options := []portableRouteOption{}
	for _, service := range view.Services {
		if service.HasInternetScope() || service.NodeService != nil {
			if next, err := clientmodel.DisableService(preference, view, service.ID); err == nil {
				options = append(options, portableRouteOption{Label: service.Name + " / 停用", ServiceID: service.ID, Preference: next})
			}
		}
		for _, policy := range view.Policies {
			if policy.ServiceID != service.ID || policy.Action != "allow" {
				continue
			}
			next, err := clientmodel.ChoosePolicy(preference, view, policy.ID)
			if err != nil {
				continue
			}
			selected := preference.PolicyForScope(service.Scope()) == policy.ID
			if service.Kind == "internet" && !service.HasInternetScope() {
				selected = preference.PolicyID == policy.ID
			}
			if !selected && service.Kind == "internet" && hidden[policy.ID] > now.UnixMilli() {
				continue
			}
			label := service.Name + " / " + policy.Name
			if selected {
				label += " ✓"
			}
			options = append(options, portableRouteOption{Label: label, ServiceID: service.ID, PolicyID: policy.ID, Selected: selected, Preference: next})
		}
	}
	sort.Slice(options, func(i, j int) bool {
		a, b := options[i], options[j]
		if a.ServiceID != b.ServiceID {
			return a.ServiceID < b.ServiceID
		}
		return a.PolicyID < b.PolicyID
	})
	return options, nil
}

type windowsRouteVisibilityKey struct{}
type windowsRouteVisibility func(string, map[string]int64)

func withWindowsRouteVisibility(ctx context.Context, publish windowsRouteVisibility) context.Context {
	return context.WithValue(ctx, windowsRouteVisibilityKey{}, publish)
}

func publishWindowsRouteVisibility(ctx context.Context, view *control.DeviceViewEnvelope, state *clientadapter.State) {
	if publish, ok := ctx.Value(windowsRouteVisibilityKey{}).(windowsRouteVisibility); ok {
		local := []control.Observation{}
		for _, samples := range [][]control.Observation{state.LocalMeasurements, state.ResourceObservations} {
			for _, sample := range samples {
				if sample.Level == "egress" {
					local = append(local, sample)
				}
			}
		}
		hidden, err := control.HiddenInternetPolicies(view.View, "", state.LinkObservations, local, state.NetworkGeneration, time.Now())
		if err == nil {
			publish(view.ViewDigest, hidden)
		}
	}
}

func (app *portableGUI) routeHiddenForView(sequence uint64, viewDigest string) map[string]int64 {
	app.mu.Lock()
	defer app.mu.Unlock()
	if sequence != app.runSequence {
		return nil
	}
	if app.routeHiddenViewDigest != viewDigest || app.runCancel == nil {
		app.routeHidden, app.routeHiddenViewDigest = nil, ""
		return nil
	}
	return maps.Clone(app.routeHidden)
}
func windowsRuntimeSelector(root, viewDigest string) (*clientadapter.HTTPSelector, error) {
	status, err := readWindowsRuntimeStatus(root)
	if err != nil || status.ViewDigest != viewDigest || status.RuntimeState != "running" {
		return nil, errors.New("accepted View is not the running generation")
	}
	paths, err := filepath.Glob(filepath.Join(root, "runtime", ".sing-box-active-*.json"))
	if err != nil || len(paths) != 1 {
		return nil, errors.New("runtime configuration is unavailable")
	}
	info, err := os.Lstat(paths[0])
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16<<20 {
		return nil, errors.New("runtime configuration is not a bounded regular file")
	}
	body, err := os.ReadFile(paths[0])
	if err != nil {
		return nil, err
	}
	defer clear(body)
	return clientadapter.NewHTTPSelector(string(body))
}

func routeOptionIndex(options []portableRouteOption, preference clientmodel.Preference) int {
	for index, option := range options {
		if option.Preference.Equal(preference) {
			return index
		}
	}
	return -1
}

type windowsRouteProjection struct {
	viewDigest string
	preference clientmodel.Preference
	hidden     map[string]int64
	options    []portableRouteOption
	selected   int
}

// Each caller supplies a newly authenticated snapshot. Only its display
// options survive the poll.
func (app *portableGUI) refreshRoutePreferenceSnapshot(ctx context.Context, sequence uint64, lkg *control.DeviceViewEnvelope, preference clientmodel.Preference, possibleRestoration bool, projection *windowsRouteProjection, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lkg == nil {
		return errors.New("DPAPI profile 暂不可读")
	}
	hidden := app.routeHiddenForView(sequence, lkg.ViewDigest)
	maps.DeleteFunc(hidden, func(_ string, expires int64) bool { return expires <= now.UnixMilli() })
	if projection.viewDigest != lkg.ViewDigest || !projection.preference.Equal(preference) || !maps.Equal(projection.hidden, hidden) {
		options, err := windowsRouteOptions(lkg.View, preference, hidden, now)
		if err != nil {
			return err
		}
		*projection = windowsRouteProjection{
			viewDigest: lkg.ViewDigest, preference: preference, hidden: hidden, options: options,
			selected: routeOptionIndex(options, preference),
		}
	}
	app.mu.Lock()
	if ctx.Err() == nil && sequence == app.runSequence && app.runCancel != nil && !app.stopRequested &&
		(app.possiblePermissionRestoration != possibleRestoration || app.routeSelected != projection.selected ||
			app.routeBusy || app.routeDetail != "" || !equalRouteOptions(app.routeOptions, projection.options)) {
		app.possiblePermissionRestoration = possibleRestoration
		app.routeOptions = projection.options
		app.routeSelected = projection.selected
		app.routeBusy = false
		app.routeDetail = ""
		app.repaint()
	}
	app.mu.Unlock()
	return nil
}

func (app *portableGUI) routeSnapshotUnavailable(sequence uint64, err error) {
	app.mu.Lock()
	defer app.mu.Unlock()
	detail := err.Error()
	if sequence != app.runSequence || app.runCancel == nil || app.stopRequested {
		return
	}
	if len(app.routeOptions) != 0 || app.routeSelected != -1 || app.routeBusy || app.routeDetail != detail {
		app.routeOptions, app.routeSelected = nil, -1
		app.routeBusy, app.routeDetail = false, detail
		app.repaint()
	}
}

func (app *portableGUI) routeFailure(sequence uint64, err error) {
	app.mu.Lock()
	if sequence == app.runSequence && app.runCancel != nil {
		app.routeBusy = false
		app.routeDetail = err.Error()
	}
	app.mu.Unlock()
	app.repaint()
}

func (app *portableGUI) routeSelectionChanged() {
	if app.skin != nil {
		app.commitMisakaRouteSelection()
		return
	}
	selection, _, _ := procSendMessage.Call(app.controls.routeCombo, portableCBGetCurSel, 0, 0)
	if selection == ^uintptr(0) {
		return
	}
	visibleIndex := int(selection)
	if visibleIndex < 0 || visibleIndex >= len(app.routeVisible) {
		return
	}
	index := app.routeVisible[visibleIndex]
	snapshot := app.snapshot()
	if index < 0 || index >= len(snapshot.routeOptions) || index == snapshot.routeSelected || snapshot.routeBusy {
		return
	}
	preference := snapshot.routeOptions[index].Preference
	if snapshot.profilesReady {
		app.profileCommand(brokerRequest{Operation: "preference", ProfileID: snapshot.selectedProfile, Preference: &preference})
		return
	}
	app.workers.Add(1)
	go func() {
		defer app.workers.Done()
		if err := app.setRoutePreference(preference); err != nil {
			app.routeFailure(app.runSequence, fmt.Errorf("服务策略切换失败: %w", err))
		}
	}()
}

func (app *portableGUI) setRoutePreference(preference clientmodel.Preference) (resultErr error) {
	app.routeMu.Lock()
	defer app.routeMu.Unlock()
	store, err := deviceclient.LoadProtected(windowsProfileStatePath(app.root), app.protector())
	if err != nil || store.LKG() == nil {
		return errors.New("无法读取 DPAPI profile")
	}
	options, err := windowsRouteOptions(store.LKG().View, store.Preference(), nil, time.Now())
	if err != nil || routeOptionIndex(options, preference) < 0 {
		return errors.New("策略未获当前签名配置授权")
	}
	previous := store.Preference()
	changedScopes := map[string]bool{}
	for _, scope := range clientmodel.ChangedSelectorScopes(previous, preference, store.LKG().View) {
		changedScopes[scope] = true
	}
	if err := store.SetPreference(preference); err != nil {
		return err
	}
	defer func() {
		app.mu.Lock()
		hidden := app.routeHidden
		if app.routeHiddenViewDigest != store.LKG().ViewDigest {
			hidden = nil
		}
		app.routeOptions, _ = windowsRouteOptions(store.LKG().View, preference, hidden, time.Now())
		app.routeSelected = routeOptionIndex(app.routeOptions, preference)
		app.routeBusy = false
		app.routeDetail = ""
		if resultErr != nil {
			app.routeDetail = "服务策略已保存；应用未确认：" + resultErr.Error()
		}
		paths := app.paths[:0]
		for _, path := range app.paths {
			if !changedScopes[path.Service] {
				paths = append(paths, path)
			}
		}
		app.paths = paths
		app.mu.Unlock()
		app.repaint()
	}()
	app.mu.RLock()
	online := app.state == guiConnected && app.runCancel != nil
	app.mu.RUnlock()
	if online && len(changedScopes) > 0 {
		lkg := store.LKG()
		selector, selectErr := windowsRuntimeSelector(app.root, lkg.ViewDigest)
		if selectErr == nil {
			_, selectErr = clientadapter.RejectSelections(app.ctx, selector, clientmodel.ChangedSelectorScopes(previous, preference, lkg.View), preference)
		}
		if selectErr == nil {
			selectErr = func() error {
				routes, err := clientadapter.AccessCandidates(lkg.View, clientmodel.MeasurementPolicies(preference, lkg.View))
				if err != nil {
					return err
				}
				status, err := readWindowsRuntimeStatus(app.root)
				if err != nil || status.ViewDigest != lkg.ViewDigest || status.DeviceID != lkg.View.DeviceID || status.RuntimeState != "running" {
					return errors.New("runtime evidence does not match the accepted profile")
				}
				generation, err := windowsNetworkGeneration()
				if err != nil {
					return err
				}
				_, err = activateWindowsServices(app.ctx, selector, lkg.View, routes, clientadapter.State{Preference: preference, NetworkGeneration: generation})
				return err
			}()
		}
		if selectErr != nil {
			if errors.Is(selectErr, clientadapter.ErrSelectionSuperseded) {
				return selectErr
			}
			confirmed := false
			if selector != nil {
				scopes := []string{}
				for scope := range changedScopes {
					scopes = append(scopes, scope)
				}
				sort.Strings(scopes)
				blocked, rejectErr := clientadapter.RejectSelections(app.ctx, selector, scopes, preference)
				confirmed = rejectErr == nil && len(blocked) == len(scopes)
				selectErr = errors.Join(selectErr, rejectErr)
			}
			if !confirmed {
				app.mu.RLock()
				cancel := app.runCancel
				app.mu.RUnlock()
				if cancel != nil {
					cancel()
				}
			}
			return selectErr
		}
	}
	return nil
}
