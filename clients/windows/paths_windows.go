//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

// windowsPathDisplay remains the established Misaka presentation DTO. Every
// populated row now comes from selector readback plus real transport/business
// outcomes in the deletable runtime status projection.
type windowsPathDisplay struct {
	Service            string             `json:"service"`
	Candidate          string             `json:"candidate,omitempty"`
	Chain              string             `json:"chain"`
	Health             string             `json:"health"`
	MeasurementSummary string             `json:"measurement_summary,omitempty"`
	Comparison         string             `json:"comparison,omitempty"`
	SelectedQuality    string             `json:"selected_quality"`
	BestQuality        string             `json:"best_quality"`
	Reason             string             `json:"reason"`
	DecisionScope      string             `json:"decision_scope,omitempty"`
	UpdatedAt          string             `json:"updated_at,omitempty"`
	LinkLabels         string             `json:"link_labels,omitempty"`
	LinkDetails        string             `json:"link_details,omitempty"`
	BusinessDetails    string             `json:"business_details,omitempty"`
	SelectorReadAt     string             `json:"selector_read_at,omitempty"`
	Observed           *windowsFixedPaths `json:"observed,omitempty"`
}

type windowsFixedPaths struct {
	Exit string
	At   int64
	Rows []windowsObservedPath
}

type windowsObservedPath struct {
	FirstHop, Chain, Down, Up, Reinjected string
	Connections                           uint32
}

func equalWindowsPaths(a, b []windowsPathDisplay) bool {
	return slices.EqualFunc(a, b, func(left, right windowsPathDisplay) bool {
		paths, otherPaths := left.Observed, right.Observed
		left.Observed, right.Observed = nil, nil
		if left != right || (paths == nil) != (otherPaths == nil) {
			return false
		}
		return paths == nil || paths.Exit == otherPaths.Exit && paths.At == otherPaths.At && slices.Equal(paths.Rows, otherPaths.Rows)
	})
}

func windowsFixedPolicy(view control.DeviceView, policyID string) (control.NetworkPolicy, bool) {
	for _, policy := range view.Policies {
		if policy.ID != policyID || !slices.Contains(view.PolicyIDs, policy.ID) || policy.Action != "allow" ||
			policy.AllowDirect != nil && *policy.AllowDirect || policy.ExitScope == nil || policy.ExitScope.Mode != "only" ||
			len(policy.ExitScope.NodeIDs) != 1 || policy.ExitScope.NodeIDs[0] == view.DeviceID {
			continue
		}
		for _, service := range view.Services {
			if service.ID == policy.ServiceID && service.Kind == "internet" {
				return policy, true
			}
		}
	}
	return control.NetworkPolicy{}, false
}

const windowsPathSampleLifetime = time.Minute

func windowsObservedPaths(view control.DeviceView, status windowsRuntimeStatus, scope string, now time.Time) *windowsFixedPaths {
	policy, fixed := windowsFixedPolicy(view, status.Preference.PolicyForScope(scope))
	if !fixed {
		return nil
	}
	result := &windowsFixedPaths{Exit: policy.ExitScope.NodeIDs[0]}
	snapshot := status.Multipath
	if status.RuntimeState != "running" || snapshot == nil || snapshot.ObservedAt <= 0 ||
		snapshot.ObservedAt > now.UnixMilli() || now.UnixMilli()-snapshot.ObservedAt >= windowsPathSampleLifetime.Milliseconds() {
		return result
	}
	result.At = snapshot.ObservedAt
	resources := make(map[string]string, len(view.Resources))
	for _, resource := range view.Resources {
		resources[resource.ID] = resource.Kind
	}
	for _, path := range control.MultipathPathsForView(view, snapshot.Paths) {
		if path.PolicyID != policy.ID || path.ServiceID != policy.ServiceID || path.State != "active" {
			continue
		}
		nodes := path.Nodes
		kind := map[string]string{"wireguard": "WG", "hysteria2": "Hy2"}[resources[path.FirstResource]]
		firstHop := kind + " 首跳"
		if nodes[0] == view.DeviceID {
			firstHop, nodes = "本机转发", nodes[1:]
		} else if len(nodes) == 1 {
			firstHop = kind + " 直达"
		}
		result.Rows = append(result.Rows, windowsObservedPath{FirstHop: firstHop, Chain: strings.Join(nodes, " › "),
			Down: windowsPathByteCount(path.Download), Up: windowsPathByteCount(path.Upload),
			Reinjected: windowsPathByteCount(path.Reinjected), Connections: path.Connections})
	}
	return result
}

func windowsPathByteCount(count string) string {
	bytes, _ := strconv.ParseUint(count, 10, 64)
	if bytes < 1024 {
		return count + " B"
	}
	size := float64(bytes) / 1024
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		if size < 1024 || unit == "EiB" {
			return strings.TrimSuffix(fmt.Sprintf("%.1f", size), ".0") + " " + unit
		}
		size /= 1024
	}
	return count + " B"
}

func (paths *windowsFixedPaths) statusLabel() string {
	if len(paths.Rows) != 0 {
		return fmt.Sprintf("%d 条路径使用中", len(paths.Rows))
	}
	if paths.At == 0 {
		return "路径状态未知"
	}
	return "暂无活跃业务"
}

// Business text is a one-way projection of the original authorized samples.
// It is never parsed into a decision, report, or persisted client identity.
func windowsBusinessDetails(view control.DeviceView, status windowsRuntimeStatus, scope, selected string, now time.Time) string {
	_, targets := windowsProbeTargets(view, status.Preference.PolicyForScope(scope))
	allowed := map[string]bool{}
	execution, _ := control.ProjectDeviceCandidates(view, clientmodel.MeasurementPolicies(status.Preference, view))
	for _, route := range execution.Routes {
		if route.PolicyID == status.Preference.PolicyForScope(scope) {
			allowed[route.ID] = true
		}
	}
	lines := []string{}
	for _, target := range targets {
		values := []clientmodel.Observation{}
		for _, value := range status.Observations {
			observed, _ := time.Parse(time.RFC3339, value.ObservedAt)
			if value.Scope == scope && value.Target == target && value.NetworkGeneration == status.NetworkGeneration &&
				value.Action == "https_request" && allowed[value.CandidateID] && value.Validate() == nil && !observed.After(now) &&
				value.Result != "unknown" && (selected == "" || value.CandidateID == selected) {
				values = append(values, value)
			}
		}
		var sample clientmodel.Observation
		found, ambiguous := false, false
		for _, value := range values {
			if !found || value.ObservedAt > sample.ObservedAt {
				sample, found, ambiguous = value, true, false
			} else if value.ObservedAt == sample.ObservedAt && value != sample {
				ambiguous = true
			}
		}
		if !found || ambiguous {
			lines = append(lines, "业务目标："+target+" · 未知（没有对应唯一样本）")
			continue
		}
		label, _, _ := windowsObservationDisplay(sample.Result)
		if selected == "" || status.RuntimeState != "running" || !sample.CurrentAt(now) {
			label = "历史" + label + "；当前结果未知"
		}
		lines = append(lines, "业务目标："+target+" · "+label,
			"观测范围："+scope+" · 候选 "+sample.CandidateID+" · 网络 "+sample.NetworkGeneration,
			"业务采样："+windowsDetailTime(sample.ObservedAt)+" · 有效至："+windowsDetailTime(sample.ValidUntil))
	}
	if len(lines) == 0 {
		lines = append(lines, "业务目标：未知（没有当前授权探测目标）")
	}
	return strings.Join(lines, "\n")
}

func windowsObservationDisplay(result string) (health, summary, selected string) {
	switch result {
	case "available":
		return "可用", "已配置目标的真实探测成功", "真实业务成功"
	case "unavailable":
		return "不可用", "已配置目标的真实探测失败", "真实业务失败"
	default:
		return "未知", "尚无真实业务结果", "未知"
	}
}

func readWindowsRuntimeStatus(root string) (windowsRuntimeStatus, error) {
	var reader windowsRuntimeStatusReader
	return reader.read(root)
}

type windowsRuntimeStatusReader struct {
	previous bytes.Buffer
	current  bytes.Buffer
	status   windowsRuntimeStatus
}

func (r *windowsRuntimeStatusReader) read(root string) (windowsRuntimeStatus, error) {
	file, err := openWindowsRuntimeStatus(root)
	if err != nil {
		*r = windowsRuntimeStatusReader{}
		return windowsRuntimeStatus{}, err
	}
	defer file.Close()
	r.current.Reset()
	if _, err := r.current.ReadFrom(file); err != nil {
		*r = windowsRuntimeStatusReader{}
		return windowsRuntimeStatus{}, err
	}
	// Reopen the atomic readback on each poll. Identical verified bytes
	// already have a display input, and that input carries its original times.
	if r.previous.Len() != 0 && bytes.Equal(r.previous.Bytes(), r.current.Bytes()) {
		return r.status, nil
	}
	status, err := decodeWindowsRuntimeStatus(r.current.Bytes())
	if err != nil {
		*r = windowsRuntimeStatusReader{}
		return windowsRuntimeStatus{}, err
	}
	r.previous, r.current = r.current, r.previous
	r.status = status
	return status, nil
}

func decodeWindowsRuntimeStatus(body []byte) (windowsRuntimeStatus, error) {
	var status windowsRuntimeStatus
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&status); err != nil {
		return status, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || status.Schema != 3 || status.Multipath != nil && status.Multipath.Validate() != nil {
		return windowsRuntimeStatus{}, errors.New("Windows runtime status is invalid")
	}
	return status, nil
}

// The status writer atomically replaces a disposable projection. UI readers
// must keep their opened snapshot without preventing that replace or cleanup.
// This does not relax the separately pinned executable or identity handles.
func openWindowsRuntimeStatus(root string) (*os.File, error) {
	path := windowsRuntimeStatusPath(root)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

// Root.Rename uses Windows replacement semantics that preserve an opened
// reader's snapshot. Limit this to the disposable status projection; identity
// and profile writes retain their existing durable replacement contract.
func writeWindowsRuntimeStatusFile(path string, body []byte) error {
	return writeWindowsMetadata(path, body, func(temporary, path string) error {
		directory, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer directory.Close()
		return directory.Rename(filepath.Base(temporary), filepath.Base(path))
	})
}

type windowsPathProjection struct {
	preference clientmodel.Preference
	status     windowsRuntimeStatus
	rows       []windowsPathDisplay
	sampledAt  time.Time
	nextChange time.Time
}

func (p *windowsPathProjection) project(view control.DeviceView, preference clientmodel.Preference, status windowsRuntimeStatus, now time.Time) []windowsPathDisplay {
	// These two fields affect reporting and runtime observations outside the
	// path display. A new ACK alone does not invalidate its rows.
	status.Reported = false
	status.ResourceObservations = nil
	if !preference.Equal(status.Preference) {
		status.Multipath = nil
	}
	if !p.sampledAt.IsZero() && !now.Before(p.sampledAt) && (p.nextChange.IsZero() || now.Before(p.nextChange)) &&
		p.preference.Equal(preference) && reflect.DeepEqual(p.status, status) {
		return p.rows
	}
	p.preference, p.status = preference, status
	p.sampledAt = now.Round(0)
	p.nextChange = windowsPathDisplayChangesAt(status, now)
	p.rows = windowsPathRows(view, preference, status, now)
	return p.rows
}

func windowsPathDisplayChangesAt(status windowsRuntimeStatus, now time.Time) time.Time {
	var next time.Time
	consider := func(at time.Time) {
		if at.After(now) && (next.IsZero() || at.Before(next)) {
			next = at
		}
	}
	for _, sample := range status.Observations {
		at, _ := time.Parse(time.RFC3339, sample.ObservedAt)
		until, _ := time.Parse(time.RFC3339, sample.ValidUntil)
		consider(at)
		consider(until)
	}
	if status.Multipath != nil && status.Multipath.ObservedAt > 0 {
		at := time.UnixMilli(status.Multipath.ObservedAt)
		consider(at)
		consider(at.Add(windowsPathSampleLifetime))
	}
	return next
}

func windowsPathRows(view control.DeviceView, preference clientmodel.Preference, status windowsRuntimeStatus, now time.Time) []windowsPathDisplay {
	var rows []windowsPathDisplay
	byID := map[string]string{}
	execution, _ := control.ProjectDeviceCandidates(view, clientmodel.MeasurementPolicies(preference, view))
	for _, route := range execution.Routes {
		nodes, _, _ := control.CandidateTopologyEstimate(execution, route)
		chain := "本机 → 目标（直连）"
		if route.FinalExit != "direct" && len(nodes) == 0 {
			chain = "本机（出口 " + route.FinalExit + "）→ 目标"
		} else if len(nodes) > 0 {
			chain = "拓扑估计：本机 → " + strings.Join(nodes, " → ") + " → 目标"
		}
		byID[route.ID] = chain
	}
	for _, selection := range status.Selections {
		_, targets := windowsProbeTargets(view, selection.PolicyID)
		result, stateErr := clientmodel.ObservationState(status.Observations, selection.CandidateID, selection.Scope, status.NetworkGeneration, targets, now)
		if stateErr != nil {
			result = "unknown"
		}
		health, summary, selected := windowsObservationDisplay(result)
		details := []string{}
		updated := ""
		for _, target := range targets {
			sample, found, sampleErr := clientmodel.LatestObservation(status.Observations, selection.CandidateID, selection.Scope, status.NetworkGeneration, target)
			targetState := "unknown"
			if found && sampleErr == nil && sample.CurrentAt(now) {
				targetState = sample.Result
			}
			label, _, _ := windowsObservationDisplay(targetState)
			details = append(details, target+" · "+label+" · "+sample.ObservedAt)
			if sample.ObservedAt > updated {
				updated = sample.ObservedAt
			}
		}
		if len(details) > 0 {
			summary = strings.Join(details, "\n")
		}
		rows = append(rows, windowsPathDisplay{Service: selection.Scope, Candidate: selection.CandidateID,
			Chain: byID[selection.CandidateID], Health: health, MeasurementSummary: summary, SelectedQuality: selected,
			BestQuality: "当前 selector 候选", Reason: "selector 回读为当前候选", UpdatedAt: updated,
			BusinessDetails: windowsBusinessDetails(view, status, selection.Scope, selection.CandidateID, now), SelectorReadAt: status.SelectorReadAt,
			Observed: windowsObservedPaths(view, status, selection.Scope, now)})
	}
	for _, scope := range status.BlockedScopes {
		rows = append(rows, windowsPathDisplay{Service: scope, Chain: "暂无可用路径", Health: "不可用", MeasurementSummary: "当前偏好下没有可用候选", Reason: "该服务 selector 已拒绝；其他服务继续运行",
			BusinessDetails: windowsBusinessDetails(view, status, scope, "", now), SelectorReadAt: status.SelectorReadAt,
			Observed: windowsObservedPaths(view, status, scope, now)})
	}
	return rows
}

func (app *portableGUI) watchCurrentPaths(ctx context.Context, sequence uint64, inputsChanged chan struct{}) {
	watchCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); watchWindowsProfileFiles(watchCtx, app.root, inputsChanged) }()
	defer func() { cancel(); <-stopped }()
	timer := time.NewTimer(0)
	defer timer.Stop()
	var routeProjection windowsRouteProjection
	var pathProjection windowsPathProjection
	var readback windowsRuntimeStatusReader
	for {
		status, err := readback.read(app.root)
		store, loadErr := deviceclient.LoadProtected(windowsProfileStatePath(app.root), app.protector())
		now := time.Now()
		var lkg *control.DeviceViewEnvelope
		var preference clientmodel.Preference
		if loadErr == nil {
			lkg, preference = store.LKG(), store.Preference()
			loadErr = app.refreshRoutePreferenceSnapshot(ctx, sequence, lkg, preference, store.PossiblePermissionRestoration(), &routeProjection, now)
		} else {
			loadErr = errors.New("DPAPI profile 暂不可读")
		}
		if loadErr != nil {
			routeProjection = windowsRouteProjection{}
			app.routeSnapshotUnavailable(sequence, loadErr)
		}

		if err == nil && (loadErr != nil || lkg == nil || lkg.ViewDigest != status.ViewDigest || lkg.View.DeviceID != status.DeviceID) {
			err = errors.New("runtime status does not match accepted View")
		}
		var rows []windowsPathDisplay
		if err == nil {
			rows = pathProjection.project(lkg.View, preference, status, now)
		} else {
			pathProjection = windowsPathProjection{}
		}
		app.mu.Lock()
		if ctx.Err() != nil || sequence != app.runSequence || app.runCancel == nil {
			app.mu.Unlock()
			return
		}
		changed := !equalWindowsPaths(app.paths, rows)
		if changed {
			app.paths = slices.Clone(rows)
		}
		ready := err == nil && status.DeviceID != "" && status.ViewDigest != "" && status.RuntimeState == "running"
		becameReady := ready && app.state == guiStarting && !app.stopRequested
		if !ready && app.state == guiConnected && !app.stopRequested {
			app.state = guiStarting
			app.detail = "认证配置已保存；正在等待运行路径回读…"
			changed = true
		}
		app.mu.Unlock()
		if becameReady {
			app.runtimeReady(sequence)
		} else if changed {
			app.repaint()
		}
		// Reconcile rare missed events and wall-clock changes. Earlier display
		// deadlines and real file/route changes take precedence.
		next := now.Add(30 * time.Second)
		if !pathProjection.nextChange.IsZero() && pathProjection.nextChange.Before(next) {
			next = pathProjection.nextChange
		}
		for _, expires := range routeProjection.hidden {
			if at := time.UnixMilli(expires); at.After(now) && at.Before(next) {
				next = at
			}
		}
		timer.Reset(time.Until(next))

		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-inputsChanged:
		}
	}
}

func formatWindowsPaths(rows []windowsPathDisplay, details bool) string {
	if len(rows) == 0 {
		return "未连接"
	}
	var lines []string
	for _, row := range rows {
		line := row.Service + "：" + row.Chain + "（" + row.Health + "）"
		if paths := row.Observed; paths != nil {
			line = strings.TrimPrefix(row.Service, "internet:") + "　固定出口 " + paths.Exit + "　" + paths.statusLabel()
			for _, path := range paths.Rows {
				line += "\r\n" + path.FirstHop + "　本机 › " + path.Chain + "　有效下行 " + path.Down + "　有效上行 " + path.Up
				if details {
					line += fmt.Sprintf("　%d 条连接　补发 %s", path.Connections, path.Reinjected)
				}
			}
		}
		if details {
			line += "\r\n候选：" + row.Candidate + "\r\n依据：" + row.Reason
			if row.BusinessDetails != "" {
				line += "\r\n" + row.BusinessDetails
			}
			if row.SelectorReadAt != "" {
				line += "\r\nselector 回读完成：" + windowsDetailTime(row.SelectorReadAt)
			}
			if row.UpdatedAt != "" {
				line += "\r\n观测时间：" + row.UpdatedAt
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\r\n\r\n")
}
