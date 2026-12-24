//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"loom/internal/clientadapter"
	"loom/internal/clientsecret"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/protocol"
)

type scopedBrowserFixture struct {
	ProfileRoot, DeviceID, ServiceID, PolicyID, FinalExit string
	VideoURL, MediaSuffix, Mode                           string
	Width, Height                                         int
	UsePlayerQualityMenu, Diagnostics                     bool
	FaultWarmupSeconds                                    int
}

type browserPlaybackSample struct {
	Position, BufferEnd            float64
	Width, Height, Frames, Dropped int
	PlayerError, Paused            bool
	ReadyState, MediaError         int
}

func (s *browserPlaybackSample) presentedSince(previous *browserPlaybackSample) bool {
	// VideoPlaybackQuality.totalVideoFrames includes frames dropped before presentation.
	return s != nil && s.Position > previous.Position &&
		s.Frames >= previous.Frames && s.Dropped >= previous.Dropped &&
		s.Frames-s.Dropped > previous.Frames-previous.Dropped
}

type browserTransfer struct {
	segments  int
	bodyBytes int64
	wireBytes float64
}

// TestWindowsScopedBrowserVideoLive uses the running Installed product and a
// fresh Edge profile in the interactive desktop. Fixture inputs and evidence
// are private and contain no transferable device identity material.
func TestWindowsScopedBrowserVideoLive(t *testing.T) {
	input := os.Getenv("LOOM_ACCEPT_WINDOWS_SCOPED_VIDEO")
	if input == "" {
		t.Skip("requires an interactive Windows VM and the authorized browser fixture")
	}
	var fixture scopedBrowserFixture
	body, err := os.ReadFile(input)
	if err != nil || json.Unmarshal(body, &fixture) != nil || !filepath.IsAbs(fixture.ProfileRoot) {
		t.Fatal("invalid browser fixture input")
	}
	for _, id := range []string{fixture.DeviceID, fixture.ServiceID, fixture.PolicyID, fixture.FinalExit} {
		if control.ValidateID(id) != nil || id == "direct" {
			t.Fatal("browser fixture requires exact Device, Service, Policy, and managed exit IDs")
		}
	}
	target, err := url.Parse(fixture.VideoURL)
	if err != nil || target.Scheme != "https" || target.User != nil || target.Port() != "" || target.Hostname() == "" ||
		target.Path != "/watch" || target.Query().Get("v") == "" || fixture.MediaSuffix == "" || strings.HasPrefix(fixture.MediaSuffix, ".") ||
		fixture.Width < 1 || fixture.Height < 1 {
		t.Fatal("browser fixture requires an HTTPS watch URL, media domain suffix, and fixed resolution")
	}
	if fixture.Mode != "playback" && fixture.Mode != "denied" && fixture.Mode != "failover" {
		t.Fatal("invalid browser fixture mode")
	}
	if fixture.FaultWarmupSeconds != 0 && (fixture.Mode != "failover" || fixture.FaultWarmupSeconds < 15 || fixture.FaultWarmupSeconds > 300) {
		t.Fatal("a standalone fault sample needs 15 to 300 seconds of pre-fault playback")
	}
	evidence := filepath.Join(filepath.Dir(input), "evidence")
	if err := os.MkdirAll(evidence, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) {
		t.Helper()
		body, err := json.MarshalIndent(value, "", "  ")
		if err != nil || os.WriteFile(filepath.Join(evidence, name+".json"), body, 0600) != nil {
			t.Fatal("could not save browser evidence")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	initial, ranges := readScopedBrowserRoute(t, fixture)
	verifyHost := func(host string) bool {
		match, policy, err := ranges.Pick(host, 443)
		return err == nil && match.ServiceID == fixture.ServiceID && match.Rule != "" && policy == fixture.PolicyID
	}
	if fixture.Mode == "denied" {
		if _, _, err := ranges.Pick(target.Hostname(), 443); !errors.Is(err, protocol.ErrNoDefaultInternetExit) {
			t.Fatal("negative fixture still routes the watch page through an enabled Service")
		}
	} else if !verifyHost(target.Hostname()) {
		t.Fatal("watch host does not match the exact enabled Internet Service and Policy")
	}
	edge := openScopedBrowser(t, ctx, fixture.MediaSuffix, verifyHost)
	var browserBuild struct{ Product, Revision string }
	edge.call(t, ctx, "Browser.getVersion", nil, &browserBuild)
	if browserBuild.Product == "" || browserBuild.Revision == "" {
		t.Fatal("Edge could not report its build coordinates")
	}
	write("browser-build", browserBuild)
	if fixture.Diagnostics {
		edge.call(t, ctx, "Media.enable", nil, nil)
	}
	defer func() { write("browser-diagnostics", edge.metrics(false)) }()
	edge.call(t, ctx, "Network.enable", nil, nil)
	if fixture.Mode != "denied" {
		edge.call(t, ctx, "Target.setAutoAttach", map[string]any{"autoAttach": true, "flatten": true, "waitForDebuggerOnStart": false,
			"filter": []map[string]any{{"type": "worker"}, {"type": "shared_worker"}, {"type": "service_worker"}, {"type": "iframe"}, {"exclude": true}}}, nil)
	}
	started := time.Now()
	var navigation struct{ ErrorText string }
	edge.call(t, ctx, "Page.navigate", map[string]string{"url": target.String()}, &navigation)
	videoID, _ := json.Marshal(target.Query().Get("v"))
	host, _ := json.Marshal(target.Hostname())
	observe := fmt.Sprintf(`(() => {
 const video = document.querySelector('video');
 if (!video || location.hostname !== %s || new URLSearchParams(location.search).get('v') !== %s) return null;
 if (video.error || document.querySelector('#movie_player .ytp-error')) return {playerError:true, mediaError:video.error?.code || 0};
 if (document.querySelector('.ad-showing') || video.playbackRate !== 1) return null;
 const quality = video.getVideoPlaybackQuality();
 return {paused:video.paused, readyState:video.readyState, position: video.currentTime, bufferEnd: video.buffered.length ? video.buffered.end(video.buffered.length - 1) : video.currentTime,
         width: video.videoWidth, height: video.videoHeight, frames: quality.totalVideoFrames, dropped: quality.droppedVideoFrames};
})()`, host, videoID)
	pageState := func() json.RawMessage {
		var state struct {
			Result struct{ Value json.RawMessage }
		}
		diagnostic := fmt.Sprintf(`(() => {
 const player = document.querySelector('#movie_player');
 const video = document.querySelector('video');
 const menu = player?.querySelector('.ytp-settings-menu');
 const status = player?.getPlayerResponse?.()?.playabilityStatus?.status;
 const msg = (player?.querySelector('.ytp-error-content-wrap')?.innerText || document.querySelector('yt-playability-error-supported-renderers')?.innerText || '').toLowerCase();
 return {playability: ['OK','ERROR','LOGIN_REQUIRED','UNPLAYABLE','AGE_CHECK_REQUIRED','CONTENT_CHECK_REQUIRED'].includes(status) ? status : 'unknown',
         signInPrompt: /sign in|confirm you.re not a bot/.test(msg), consentForm: !!document.querySelector('form[action*="consent.youtube"],form[action*="consent.google"]'), sameWatchPage: location.pathname === '/watch', player: !!player, video: !!video,
         paused: video?.paused, mediaError: video?.error?.code, readyState: video?.readyState,
         playerError: !!player?.querySelector('.ytp-error'), menuOpen: !!menu?.offsetParent,
         leftWatchHost: location.hostname !== %s, adPlaying: !!player?.classList.contains('ad-showing')};
})()`, host)
		edge.call(t, ctx, "Runtime.evaluate", map[string]any{"returnByValue": true, "expression": diagnostic}, &state)
		return state.Result.Value
	}
	if fixture.Mode == "denied" {
		if navigation.ErrorText != "net::ERR_TUNNEL_CONNECTION_FAILED" && navigation.ErrorText != "net::ERR_CONNECTION_CLOSED" &&
			navigation.ErrorText != "net::ERR_CONNECTION_RESET" {
			t.Fatal("the connected Loom proxy did not reject the browser tunnel")
		}
		if edge.sample(t, ctx, observe) != nil || edge.metrics(false).Segments != 0 {
			t.Fatal("the browser received playable video with the required Service disabled")
		}
		readScopedBrowserRoute(t, fixture)
		write("browser-denied", map[string]bool{"navigation_blocked": true, "no_playback": true})
		return
	}
	if navigation.ErrorText != "" {
		t.Fatalf("browser watch navigation failed: %s", navigation.ErrorText)
	}
	var first *browserPlaybackSample
	quality := fmt.Sprintf(`(() => {
 const player = document.querySelector('#movie_player');
 if (!player || player.classList.contains('ad-showing')) return false;
 const menu = Array.from(player.querySelectorAll('.ytp-settings-menu .ytp-menuitem')).filter(item => item.offsetParent);
 const quality = menu.find(item => item.querySelector('.ytp-menuitem-label')?.textContent.trim() === 'Quality');
 if (quality) { quality.click(); return false; }
 const choice = menu.find(item => /^%dp(?:\d+)?(?:\s|$)/.test(item.querySelector('.ytp-menuitem-label')?.textContent.trim() ?? ''));
 if (choice) { choice.click(); return true; }
 if (!menu.length) player.querySelector('.ytp-settings-button')?.click();
 return false;
})()`, fixture.Height)
	qualitySelected := !fixture.UsePlayerQualityMenu
	var lastStartupSample *browserPlaybackSample
	var nextPlayAttempt time.Time
	for time.Since(started) < 90*time.Second && first == nil {
		sample := edge.sample(t, ctx, observe)
		if sample != nil {
			if sample.PlayerError {
				break
			}
			lastStartupSample = sample
			if sample.Paused && time.Now().After(nextPlayAttempt) {
				edge.clickPlay(t, ctx)
				nextPlayAttempt = time.Now().Add(5 * time.Second)
			}
			if !qualitySelected && sample.Width > 0 {
				var configured struct{ Result struct{ Value bool } }
				edge.call(t, ctx, "Runtime.evaluate", map[string]any{"returnByValue": true, "expression": quality}, &configured)
				qualitySelected = configured.Result.Value
			}
			if !sample.Paused && sample.Position > 0 && sample.Frames > sample.Dropped && sample.Width == fixture.Width && sample.Height == fixture.Height && qualitySelected {
				first = sample
				break
			}
		}
		time.Sleep(time.Second)
	}
	if first == nil {

		metrics := edge.metrics(false)
		write("browser-startup", map[string]any{"page": pageState(), "last_sample": lastStartupSample,
			"quality_selected": qualitySelected, "uncached_media_responses": metrics.Segments, "network_bytes": metrics.WireBytes})
		t.Fatal("watch page did not start decoding the selected video at the requested resolution")
	}
	startup := time.Since(started)
	write("browser-measuring", map[string]any{"utc": time.Now().UTC(), "startup_ms": startup.Milliseconds(), "video": first})
	var observeFault func(windowsRuntimeStatus)
	measure := func(name string, from *browserPlaybackSample, duration time.Duration, transfer browserTransfer) *browserPlaybackSample {
		t.Helper()
		began := time.Now()
		last := from
		var stalls int
		status, _ := readWindowsRuntimeStatus(fixture.ProfileRoot)
		firstTraffic := scopedBrowserCarriers(status, fixture)
		lastTraffic := firstTraffic
		nextEvidence := began.Add(15 * time.Second)
		record := func() {
			metrics := edge.metrics(false)
			write(name, map[string]any{"before": from, "after": last, "duration_ms": time.Since(began).Milliseconds(),
				"startup_ms": startup.Milliseconds(), "stalled_samples": stalls, "uncached_media_responses": metrics.Segments - transfer.segments,
				"fresh_media_body_bytes": metrics.BodyBytes - transfer.bodyBytes, "network_bytes": metrics.WireBytes - transfer.wireBytes,
				"media_responses": metrics.MediaResponses, "media_status_codes": metrics.MediaStatusCodes,
				"media_request_errors": metrics.MediaRequestErrors, "outside_service": metrics.OutsideService,
				"initial_carriers": firstTraffic, "last_carriers": lastTraffic})
		}
		for time.Since(began) < duration {
			time.Sleep(2 * time.Second)
			current, err := readWindowsRuntimeStatus(fixture.ProfileRoot)
			route := browserRoute(current, fixture.ServiceID)
			if err != nil || current.DeviceID != initial.DeviceID || current.ViewDigest != initial.ViewDigest || current.NetworkGeneration != initial.NetworkGeneration ||
				current.RuntimeState != "running" || !current.Preference.Equal(initial.Preference) || route.CandidateID == "" ||
				route.PolicyID != fixture.PolicyID || route.FinalExit != fixture.FinalExit {
				record()
				t.Fatal("browser playback left the authenticated Service, Policy, exit, or network generation")
			}
			if observeFault != nil {
				observeFault(current)
			}
			lastTraffic = scopedBrowserCarriers(current, fixture)
			sample := edge.sample(t, ctx, observe)
			if sample != nil && sample.PlayerError {
				write(name+"-page", pageState())
				record()
				t.Fatal("the browser player reported an error during the declared sample")
			}
			if !sample.presentedSince(last) {
				stalls++
			} else if sample.Width != fixture.Width || sample.Height != fixture.Height {
				record()
				t.Fatal("browser resolution changed during the declared sample")
			} else {
				last = sample
			}
			if time.Now().After(nextEvidence) {
				record()
				nextEvidence = nextEvidence.Add(15 * time.Second)
			}
		}
		record()
		metrics := edge.metrics(false)
		if last.Position-from.Position < duration.Seconds()*0.90 || !last.presentedSince(from) ||
			metrics.Segments <= transfer.segments || metrics.BodyBytes <= transfer.bodyBytes || metrics.OutsideService {
			t.Fatal("fresh media bytes and sustained video progress through the exact Service were not both observed")
		}
		readScopedBrowserRoute(t, fixture)
		return last
	}
	playbackWindow := 5 * time.Minute
	firstTransfer := edge.metrics(false).transfer()
	if fixture.FaultWarmupSeconds != 0 {
		playbackWindow = time.Duration(fixture.FaultWarmupSeconds) * time.Second
		// A short pre-fault warmup can play the first network segment from its
		// buffer. The post-fault seek still needs a new completed response.
		firstTransfer = browserTransfer{}
	}
	last := measure("browser-playback", first, playbackWindow, firstTransfer)
	if fixture.Mode != "failover" {
		return
	}
	current, _ := readScopedBrowserRoute(t, fixture)
	before := browserRoute(current, fixture.ServiceID)
	fault := filepath.Join(filepath.Dir(input), "fault-applied")
	if _, err := os.Stat(fault); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failover fixture must start without a prior fault marker")
	}
	edge.call(t, ctx, "Runtime.evaluate", map[string]any{"expression": `document.querySelector('video')?.pause()`}, nil)
	ready := time.Now()
	write("browser-fault-ready", before)
	var applied time.Time
	for time.Since(ready) < 75*time.Second {
		if marker, err := os.Stat(fault); err == nil && !marker.ModTime().Before(ready.Truncate(time.Millisecond)) {
			applied = marker.ModTime()
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if applied.IsZero() {
		t.Fatal("the executor did not confirm application of the bounded guest fault")
	}
	var plan struct{ DeviceID, PolicyID, FinalExit, CandidateID, FirstResource string }
	body, err = os.ReadFile(filepath.Join(filepath.Dir(input), "fault-plan.json"))
	if err != nil || json.Unmarshal(body, &plan) != nil || plan.DeviceID != fixture.DeviceID || plan.PolicyID != fixture.PolicyID ||
		plan.FinalExit != fixture.FinalExit || plan.CandidateID != before.CandidateID || plan.FirstResource == "" {
		t.Fatal("fault attribution requires the current candidate and exact first resource")
	}
	store, err := deviceclient.LoadProtected(windowsProfileStatePath(fixture.ProfileRoot), clientsecret.MachineProtector{})
	if err != nil || store.LKG() == nil || store.LKG().ViewDigest != initial.ViewDigest {
		t.Fatal("could not authenticate the faulted candidate")
	}
	execution, err := control.ProjectDeviceCandidates(store.LKG().View, []string{fixture.PolicyID})
	if err != nil || !slices.ContainsFunc(execution.Routes, func(r control.RouteCandidate) bool {
		return r.ID == plan.CandidateID && r.ServiceID == fixture.ServiceID && r.PolicyID == fixture.PolicyID &&
			r.FinalExit == fixture.FinalExit && r.FirstResourceID == plan.FirstResource
	}) {
		t.Fatal("the injected first hop does not match the authenticated candidate")
	}
	replacementHops := make(map[string]string)
	for _, candidate := range execution.Routes {
		if candidate.ServiceID == fixture.ServiceID && candidate.PolicyID == fixture.PolicyID && candidate.FinalExit == fixture.FinalExit &&
			candidate.FirstResourceID != "" && candidate.FirstResourceID != plan.FirstResource {
			replacementHops[candidate.ID] = candidate.FirstResourceID
		}
	}
	if len(replacementHops) == 0 {
		t.Fatal("there is no authorized replacement first hop to the same exit")
	}
	deadline := applied.Add(75 * time.Second)
	var traffic []*protocol.MultipathReadback
	var after clientadapter.SelectionStatus
	var selectorMS, resumeMS *int64
	defer func() {
		write("browser-fault-observations", map[string]any{
			"applied_utc": applied.UTC(), "first_resource": plan.FirstResource, "replacement_first_resource": replacementHops[after.CandidateID],
			"selector_change_ms": selectorMS,
			"resumed_ms":         resumeMS, "before": before, "after": after, "carrier_observations": traffic,
		})
	}()
	observeFault = func(status windowsRuntimeStatus) {
		route := browserRoute(status, fixture.ServiceID)
		if status.DeviceID != initial.DeviceID || status.ViewDigest != initial.ViewDigest ||
			status.NetworkGeneration != initial.NetworkGeneration || !status.Preference.Equal(initial.Preference) ||
			status.RuntimeState != "running" || route.PolicyID != fixture.PolicyID || route.FinalExit != fixture.FinalExit {
			t.Fatal("fault observation left the original authenticated route")
		}
		at, err := time.Parse(time.RFC3339Nano, status.SelectorReadAt)
		if selectorMS == nil && status.Reported && err == nil && at.After(applied) && !at.After(deadline) &&
			replacementHops[route.CandidateID] != "" {
			ms := at.Sub(applied).Milliseconds()
			selectorMS, after = &ms, route
		}
		if mp := scopedBrowserCarriers(status, fixture); mp != nil &&
			(len(traffic) == 0 || mp.ObservedAt > traffic[len(traffic)-1].ObservedAt) {
			traffic = append(traffic, mp)
		}
	}
	observeFault(current)
	// Seek outside the buffered media so playback requires a fresh response
	// after the first-hop fault, independently of selector publication.
	if later := edge.sample(t, ctx, observe); later != nil && !later.PlayerError {
		last = later
	}
	transfer := edge.metrics(true).transfer()
	seek := last.BufferEnd + 10
	var positioned struct{ Result struct{ Value bool } }
	edge.call(t, ctx, "Runtime.evaluate", map[string]any{"returnByValue": true, "expression": fmt.Sprintf(`(() => {
const video = document.querySelector('video');
if (!video || video.duration < %f + 45) return false;
video.currentTime = %f;
void video.play();
return true;
})()`, seek, seek)}, &positioned)
	if !positioned.Result.Value {
		t.Fatal("the test video has insufficient remaining unbuffered content for failover")
	}
	for time.Now().Before(deadline) {
		status, err := readWindowsRuntimeStatus(fixture.ProfileRoot)
		if err != nil {
			t.Fatal("could not read the current route following the applied guest fault")
		}
		observeFault(status)
		if resumeMS == nil {
			sample := edge.sample(t, ctx, observe)
			if sample != nil && sample.PlayerError {
				write("browser-after-fault-page", pageState())
				t.Fatal("the player reported an error after the guest fault")
			}
			if sample != nil && !sample.Paused && sample.Position > seek && sample.Width == fixture.Width &&
				sample.Height == fixture.Height && edge.metrics(false).Segments > transfer.segments {
				ms := time.Since(applied).Milliseconds()
				if ms > 75000 {
					break
				}
				resumeMS = &ms
				measure("browser-after-fault", sample, 30*time.Second, transfer)
			}
		}
		if selectorMS != nil && resumeMS != nil {
			write("browser-replacement-route", after)
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("guest first-hop fault: timely selector replacement=%t, verified fresh playback=%t", selectorMS != nil, resumeMS != nil)
}

func scopedBrowserCarriers(status windowsRuntimeStatus, fixture scopedBrowserFixture) *protocol.MultipathReadback {
	mp := status.Multipath
	if status.DeviceID != fixture.DeviceID || mp == nil || mp.Validate() != nil {
		return nil
	}
	scoped := &protocol.MultipathReadback{ObservedAt: mp.ObservedAt, Paths: []protocol.MultipathPath{}}
	for _, path := range mp.Paths {
		if path.ServiceID == fixture.ServiceID && path.PolicyID == fixture.PolicyID && path.FinalExit == fixture.FinalExit {
			scoped.Paths = append(scoped.Paths, path)
		}
	}
	return scoped
}

func browserRoute(status windowsRuntimeStatus, serviceID string) clientadapter.SelectionStatus {
	for _, route := range status.Selections {
		if route.Scope == "internet:"+serviceID {
			return route
		}
	}
	return clientadapter.SelectionStatus{}
}

func readScopedBrowserRoute(t *testing.T, fixture scopedBrowserFixture) (windowsRuntimeStatus, protocol.InternetRangeSelection) {
	t.Helper()
	store, err := deviceclient.LoadProtected(windowsProfileStatePath(fixture.ProfileRoot), clientsecret.MachineProtector{})
	if err != nil {
		t.Fatal("could not authenticate the Installed test profile")
	}
	lkg := store.LKG()
	status, err := readWindowsRuntimeStatus(fixture.ProfileRoot)
	if err != nil || lkg == nil || lkg.View.DeviceID != fixture.DeviceID || status.DeviceID != fixture.DeviceID ||
		status.ViewDigest != lkg.ViewDigest || status.RuntimeState != "running" || !status.Reported ||
		!status.Preference.HasScopedChoices() || !status.Preference.Equal(store.Preference()) {
		t.Fatal("current browser test runtime and signed report do not match the authenticated test identity and preference")
	}
	chosen := status.Preference.PolicyForScope("internet:" + fixture.ServiceID)
	route := browserRoute(status, fixture.ServiceID)
	if fixture.Mode == "denied" {
		if chosen == fixture.PolicyID || route.CandidateID != "" {
			t.Fatal("negative browser fixture has an active route under the required Service")
		}
	} else if policy, fixed := windowsFixedPolicy(lkg.View, fixture.PolicyID); !fixed || policy.ServiceID != fixture.ServiceID ||
		policy.ExitScope.NodeIDs[0] != fixture.FinalExit || chosen != fixture.PolicyID || route.PolicyID != fixture.PolicyID ||
		route.FinalExit != fixture.FinalExit || route.CandidateID == "" {
		t.Fatal("the exact granted Service, Policy, and fixed exit are required before browser traffic")
	}
	content, err := store.InternetRangeFiles().Content(lkg.View)
	if err != nil {
		t.Fatal("could not check the authenticated Internet ranges")
	}
	manifests, err := control.AuthenticatedInternetRanges(lkg.View, content)
	if err != nil {
		t.Fatal("could not bind the Internet ranges to the current View")
	}
	index, err := protocol.NewInternetRangeIndex(manifests)
	if err != nil {
		t.Fatal("could not project the authenticated Internet range index")
	}
	choices := make(map[string]string)
	for _, service := range *status.Preference.EnabledInternetServiceIDs {
		choices[service] = status.Preference.SavedPolicyID(service)
	}
	selected, err := index.SelectServices(choices)
	if err != nil {
		t.Fatal("could not project the current enabled Internet Services")
	}
	return status, selected
}

type scopedBrowser struct {
	connection         *websocket.Conn
	mediaSuffix        string
	verifyHost         func(string) bool
	id                 atomic.Int64
	replies            chan browserMessage
	done               chan struct{}
	mu                 sync.Mutex
	started            time.Time
	requests           map[browserRequest]string
	diagnostics        []browserMediaEvent
	observerErrors     int
	transfer           browserTransfer
	outstanding        map[browserRequest]browserTransfer
	cacheHits          map[browserRequest]bool
	mediaRequests      map[browserRequest]bool
	outsideService     bool
	mediaResponses     int
	mediaStatusCodes   map[int]int
	mediaRequestErrors map[string]int
}

type browserRequest struct{ session, id string }

func openScopedBrowser(t *testing.T, ctx context.Context, suffix string, verifyHost func(string) bool) *scopedBrowser {
	t.Helper()
	path := filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe")
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the Windows VM does not have the installed Edge browser")
	}
	profile, err := os.MkdirTemp("", "loom-scoped-edge-")
	if err != nil {
		t.Fatal("could not create the dedicated Edge profile")
	}
	t.Cleanup(func() {
		for deadline := time.Now().Add(15 * time.Second); ; {
			if err := os.RemoveAll(profile); err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Error("the dedicated Edge profile remained in use after shutdown")
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("could not reserve an Edge debugger port on loopback")
	}
	origin := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal("could not release the reserved port to Edge")
	}
	cmd := exec.CommandContext(ctx, path, "--user-data-dir="+profile, "--remote-debugging-address=127.0.0.1", fmt.Sprintf("--remote-debugging-port=%d", port),
		"--no-first-run", "--disable-background-networking", "--mute-audio", "--lang=en-US", "--proxy-server=http://127.0.0.1:1080", "about:blank")
	if err := cmd.Start(); err != nil {
		t.Fatal("could not launch the dedicated Edge process")
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(done) }()
	var browser *scopedBrowser
	client := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
	t.Cleanup(func() {
		defer client.CloseIdleConnections()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		closeEdgeBrowser(shutdown, client, origin)
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if browser != nil {
			_ = browser.connection.CloseNow()
			<-browser.done
		}
	})
	deadline := time.Now().Add(45 * time.Second)
	var targetListRead bool
	for time.Now().Before(deadline) {
		select {
		case <-done:
			if exitErr != nil {
				t.Fatalf("dedicated Edge exited before debugger startup: %v", exitErr)
			}
		default:
		}
		if response, err := client.Get("http://" + origin + "/json/list"); err == nil {
			var pages []struct{ Type, URL, WebSocketDebuggerURL string }
			err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&pages)
			response.Body.Close()
			targetListRead = targetListRead || err == nil
			if i := slices.IndexFunc(pages, func(page struct{ Type, URL, WebSocketDebuggerURL string }) bool {
				return page.Type == "page" && page.WebSocketDebuggerURL != ""
			}); err == nil && i >= 0 {
				socket, err := url.Parse(pages[i].WebSocketDebuggerURL)
				if err != nil || socket.Scheme != "ws" || socket.Host != origin || socket.User != nil {
					t.Fatal("Edge debugger did not resolve to the dedicated loopback endpoint")
				}
				connection, _, err := websocket.Dial(ctx, socket.String(), &websocket.DialOptions{HTTPClient: client})
				if err != nil {
					t.Fatal("could not open the dedicated Edge debugger")
				}
				connection.SetReadLimit(1 << 20)
				browser = &scopedBrowser{connection: connection, mediaSuffix: suffix, verifyHost: verifyHost,
					outstanding: map[browserRequest]browserTransfer{}, cacheHits: map[browserRequest]bool{}, mediaRequests: map[browserRequest]bool{},
					mediaStatusCodes: map[int]int{}, mediaRequestErrors: map[string]int{}, started: time.Now(), replies: make(chan browserMessage, 1),
					done: make(chan struct{}), requests: map[browserRequest]string{}}
				go browser.readEvents(ctx)
				return browser
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("dedicated Edge debugger did not expose a page (target list received: %t)", targetListRead)
	return nil
}

func closeEdgeBrowser(ctx context.Context, client *http.Client, origin string) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+origin+"/json/version", nil)
	if err != nil {
		return
	}
	response, err := client.Do(request)
	if err != nil {
		return
	}
	defer response.Body.Close()
	var version struct{ WebSocketDebuggerURL string }
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&version); err != nil {
		return
	}
	socket, err := url.Parse(version.WebSocketDebuggerURL)
	if err != nil || socket.Scheme != "ws" || socket.Host != origin || socket.User != nil || !strings.HasPrefix(socket.Path, "/devtools/browser/") {
		return
	}
	connection, _, err := websocket.Dial(ctx, socket.String(), &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return
	}
	defer connection.CloseNow()
	if wsjson.Write(ctx, connection, map[string]any{"id": 1, "method": "Browser.close"}) == nil {
		// Edge may close the browser socket before replying.
		var reply json.RawMessage
		_ = wsjson.Read(ctx, connection, &reply)
	}
}

func (browser *scopedBrowser) sample(t *testing.T, ctx context.Context, expression string) *browserPlaybackSample {
	t.Helper()
	var evaluated struct {
		Result           struct{ Value *browserPlaybackSample }
		ExceptionDetails json.RawMessage
	}
	browser.call(t, ctx, "Runtime.evaluate", map[string]any{"expression": expression, "returnByValue": true}, &evaluated)
	if len(evaluated.ExceptionDetails) != 0 {
		t.Fatal("could not read playback from the Edge media element")
	}
	return evaluated.Result.Value
}

func (browser *scopedBrowser) mediaURL(value string) (*url.URL, bool) {
	target, err := url.Parse(value)
	return target, err == nil && target.Scheme == "https" && target.Port() == "" && target.Path == "/videoplayback" &&
		(target.Hostname() == browser.mediaSuffix || strings.HasSuffix(target.Hostname(), "."+browser.mediaSuffix))
}

type browserMessage struct {
	ID                int64
	Method, SessionID string
	Result, Error     json.RawMessage
	Params            struct {
		RequestID, SessionID, ErrorText string
		Request                         struct{ URL string }
		EncodedDataLength               float64
		DataLength                      int
		Response                        struct {
			URL                                                 string
			Status                                              int
			FromDiskCache, FromServiceWorker, FromPrefetchCache bool
		}
		Errors []struct {
			Group string
			Code  int
		}
		Properties []struct{ Name, Value string }
		Events     []struct{ Value string }
	}
}

type browserMediaEvent struct {
	ElapsedMS   int64
	Kind, Value string
}

type browserMetrics struct {
	Segments, MediaResponses, ObserverErrors int
	BodyBytes                                int64
	WireBytes                                float64
	MediaStatusCodes                         map[int]int
	MediaRequestErrors                       map[string]int
	OutsideService                           bool
	Events                                   []browserMediaEvent
}

func (m browserMetrics) transfer() browserTransfer {
	return browserTransfer{segments: m.Segments, bodyBytes: m.BodyBytes, wireBytes: m.WireBytes}
}

func (browser *scopedBrowser) metrics(discardPending bool) browserMetrics {
	browser.mu.Lock()
	defer browser.mu.Unlock()
	if discardPending {
		clear(browser.mediaRequests)
		clear(browser.outstanding)
	}
	return browserMetrics{Segments: browser.transfer.segments, BodyBytes: browser.transfer.bodyBytes, WireBytes: browser.transfer.wireBytes,
		MediaResponses: browser.mediaResponses, ObserverErrors: browser.observerErrors, MediaStatusCodes: maps.Clone(browser.mediaStatusCodes),
		MediaRequestErrors: maps.Clone(browser.mediaRequestErrors), OutsideService: browser.outsideService, Events: slices.Clone(browser.diagnostics)}
}

// Keep only media classifications and bounded diagnostic codes. Request URLs,
// response bodies, browser messages and CDN query parameters can contain tokens.
func mediaCode(word string) string {
	if len(word) == 0 || len(word) > 80 {
		return "unknown"
	}
	for _, c := range word {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.:", c)) {
			return "unknown"
		}
	}
	return word
}

func (browser *scopedBrowser) recordEvent(kind, value string) {
	const limit = 128
	if len(browser.diagnostics) == limit {
		copy(browser.diagnostics, browser.diagnostics[1:])
		browser.diagnostics = browser.diagnostics[:limit-1]
	}
	browser.diagnostics = append(browser.diagnostics, browserMediaEvent{time.Since(browser.started).Milliseconds(), kind, value})
}

func (browser *scopedBrowser) readEvents(ctx context.Context) {
	defer close(browser.done)
	for {
		var msg browserMessage
		if err := wsjson.Read(ctx, browser.connection, &msg); err != nil {
			return
		}
		if msg.ID != 0 {
			if msg.SessionID != "" {
				if len(msg.Error) != 0 {
					browser.mu.Lock()
					browser.observerErrors++
					browser.mu.Unlock()
				}
				continue
			}
			select {
			case browser.replies <- msg:
			case <-ctx.Done():
				return
			}
			continue
		}
		if msg.Method == "Target.attachedToTarget" {
			// New workers run normally while we attach their network observer.
			command := map[string]any{"id": browser.id.Add(1), "sessionId": msg.Params.SessionID, "method": "Network.enable"}
			if err := wsjson.Write(ctx, browser.connection, command); err != nil {
				return
			}
			continue
		}
		browser.mu.Lock()
		browser.event(msg)
		browser.mu.Unlock()
	}
}

func (browser *scopedBrowser) event(msg browserMessage) {
	event := msg.Params
	key := browserRequest{msg.SessionID, event.RequestID}
	switch msg.Method {
	case "Media.playerPropertiesChanged":
		for _, p := range event.Properties {
			switch p.Name {
			case "kVideoDecoderName", "kAudioDecoderName", "kIsPlatformVideoDecoder":
				browser.recordEvent(p.Name, mediaCode(p.Value))
			case "kVideoTracks":
				var tracks []struct{ Codec string }
				if json.Unmarshal([]byte(p.Value), &tracks) == nil {
					for _, track := range tracks {
						browser.recordEvent("video_codec", mediaCode(track.Codec))
					}
				}
			}
		}
	case "Media.playerErrorsRaised":
		for _, e := range event.Errors {
			browser.recordEvent("pipeline_error", fmt.Sprintf("%s/%d", mediaCode(e.Group), e.Code))
		}
	case "Media.playerEventsAdded":
		for _, entry := range event.Events {
			var info struct {
				Event                                    string
				AudioBufferingState, VideoBufferingState struct{ State string }
			}
			if json.Unmarshal([]byte(entry.Value), &info) == nil {
				for _, v := range []struct{ k, v string }{{"media_event", info.Event}, {"audio_buffer", info.AudioBufferingState.State}, {"video_buffer", info.VideoBufferingState.State}} {
					if v.v != "" {
						browser.recordEvent(v.k, mediaCode(v.v))
					}
				}
			}
		}
	case "Network.requestWillBeSent":
		u, err := url.Parse(event.Request.URL)
		if err != nil || u.Scheme != "https" {
			return
		}
		kind := ""
		switch {
		case u.Path == "/videoplayback":
			kind = "media"
			if _, expected := browser.mediaURL(event.Request.URL); expected && browser.verifyHost(u.Hostname()) {
				browser.mediaRequests[key] = true
			} else {
				browser.outsideService = true
			}
		case u.Path == "/youtubei/v1/player" || strings.HasPrefix(u.Path, "/s/player/") || u.Path == "/watch":
			kind = "player"
		}
		if kind != "" {
			if !browser.verifyHost(u.Hostname()) {
				kind += "_outside_scope"
			}
			browser.requests[key] = kind
		}
	case "Network.responseReceived":
		response := event.Response
		if kind := browser.requests[key]; kind != "" && response.Status >= 400 {
			browser.recordEvent(kind+"_http", fmt.Sprint(response.Status))
		}
		target, media := browser.mediaURL(response.URL)
		if !media {
			return
		}
		browser.mediaResponses++
		browser.mediaStatusCodes[response.Status]++
		if !browser.verifyHost(target.Hostname()) {
			browser.outsideService = true
			return
		}
		if !browser.mediaRequests[key] || browser.cacheHits[key] || (response.Status != 200 && response.Status != 206) || response.FromDiskCache || response.FromServiceWorker || response.FromPrefetchCache {
			return
		}
		browser.outstanding[key] = browserTransfer{}
	case "Network.requestServedFromCache":
		browser.cacheHits[key] = true
		delete(browser.outstanding, key)
	case "Network.dataReceived":
		if received, ok := browser.outstanding[key]; ok && event.DataLength > 0 {
			received.bodyBytes += int64(event.DataLength)
			received.wireBytes += event.EncodedDataLength
			browser.outstanding[key] = received
		}
	case "Network.loadingFinished", "Network.loadingFailed":
		if msg.Method == "Network.loadingFinished" {
			if received := browser.outstanding[key]; received.bodyBytes > 0 && max(received.wireBytes, event.EncodedDataLength) > 0 {
				browser.transfer.segments++
				browser.transfer.bodyBytes += received.bodyBytes
				browser.transfer.wireBytes += max(received.wireBytes, event.EncodedDataLength)
			}
		} else if kind := browser.requests[key]; kind != "" {
			code := mediaCode(event.ErrorText)
			browser.recordEvent(kind+"_failed", code)
			if browser.mediaRequests[key] {
				browser.mediaRequestErrors[code]++
			}
		}
		delete(browser.requests, key)
		delete(browser.outstanding, key)
		delete(browser.cacheHits, key)
		delete(browser.mediaRequests, key)
	}
}

func (browser *scopedBrowser) call(t *testing.T, ctx context.Context, method string, args any, result any) {
	t.Helper()
	limit, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	id := browser.id.Add(1)
	request := map[string]any{"id": id, "method": method}
	if args != nil {
		request["params"] = args
	}
	if err := wsjson.Write(limit, browser.connection, request); err != nil {
		t.Fatalf("could not send Edge command %s", method)
	}
	select {
	case reply := <-browser.replies:
		if reply.ID != id || len(reply.Error) != 0 || result != nil && json.Unmarshal(reply.Result, result) != nil {
			t.Fatalf("Edge command %s failed", method)
		}
	case <-limit.Done():
		t.Fatalf("Edge command %s timed out", method)
	case <-browser.done:
		t.Fatalf("Edge closed the debugger during %s", method)
	}
}

func (browser *scopedBrowser) clickPlay(t *testing.T, ctx context.Context) {
	t.Helper()
	var position struct {
		Result struct{ Value *struct{ X, Y float64 } }
	}
	const button = "(() => {const p=document.querySelector('#movie_player'); if(!p || p.classList.contains('ad-showing') || !p.querySelector('video')?.paused) return null; for(const el of p.querySelectorAll('.ytp-large-play-button,.ytp-play-button')) {const r=el.getBoundingClientRect(); const x=r.left+r.width/2,y=r.top+r.height/2; if(r.width && r.height && el.contains(document.elementFromPoint(x,y))) return {x,y};} return null})()"
	browser.call(t, ctx, "Runtime.evaluate", map[string]any{"expression": button, "returnByValue": true}, &position)
	if p := position.Result.Value; p != nil {
		for _, kind := range []string{"mousePressed", "mouseReleased"} {
			browser.call(t, ctx, "Input.dispatchMouseEvent", map[string]any{"type": kind, "x": p.X, "y": p.Y, "button": "left", "clickCount": 1}, nil)
		}
	}
}

func TestScopedBrowserPlaybackRequiresPresentedFrames(t *testing.T) {
	before := &browserPlaybackSample{Position: 1, Frames: 20, Dropped: 5}
	for _, tc := range []struct {
		name   string
		after  *browserPlaybackSample
		played bool
	}{
		{"no sample", nil, false},
		{"all new frames dropped", &browserPlaybackSample{Position: 2, Frames: 30, Dropped: 15}, false},
		{"time did not advance", &browserPlaybackSample{Position: 1, Frames: 30, Dropped: 6}, false},
		{"counters reset", &browserPlaybackSample{Position: 2, Frames: 19, Dropped: 0}, false},
		{"new presented frame", &browserPlaybackSample{Position: 2, Frames: 30, Dropped: 14}, true},
	} {
		if played := tc.after.presentedSince(before); played != tc.played {
			t.Errorf("%s: presentation progress = %t, want %t", tc.name, played, tc.played)
		}
	}
}

func TestScopedBrowserCountsFreshMediaAcrossWorkerSessions(t *testing.T) {
	const host = "media.example"
	browser := &scopedBrowser{
		mediaSuffix: host, verifyHost: func(name string) bool { return name == host },
		outstanding: map[browserRequest]browserTransfer{}, mediaRequests: map[browserRequest]bool{},
		cacheHits: map[browserRequest]bool{}, requests: map[browserRequest]string{},
		mediaRequestErrors: map[string]int{}, mediaStatusCodes: map[int]int{}, started: time.Now(),
	}
	const media = "https://media.example/videoplayback"
	// CDP reuses request IDs between the page and its workers.
	emit := func(session, method string, status int, cached bool) {
		msg := browserMessage{Method: method, SessionID: session}
		msg.Params.RequestID = "demo-request"
		msg.Params.Request.URL, msg.Params.Response.URL = media, media
		msg.Params.Response.Status, msg.Params.Response.FromServiceWorker = status, cached
		msg.Params.DataLength, msg.Params.EncodedDataLength = 32, 40
		browser.event(msg)
	}
	for _, session := range []string{"page", "old-worker"} {
		emit(session, "Network.requestWillBeSent", 0, false)
	}
	emit("page", "Network.responseReceived", 200, false)
	emit("page", "Network.dataReceived", 0, false)
	browser.metrics(true) // Fresh traffic must begin after the fault boundary.
	emit("page", "Network.loadingFinished", 0, false)
	emit("old-worker", "Network.responseReceived", 200, false)
	emit("old-worker", "Network.dataReceived", 0, false)
	emit("old-worker", "Network.loadingFinished", 0, false)
	for _, item := range []struct {
		session string
		status  int
		cache   bool
	}{
		{"fresh", 206, false}, {"cached", 200, true}, {"denied", 403, false},
	} {
		emit(item.session, "Network.requestWillBeSent", 0, false)
		emit(item.session, "Network.responseReceived", item.status, item.cache)
		emit(item.session, "Network.dataReceived", 0, false)
	}
	for _, session := range []string{"cached", "denied", "fresh"} {
		emit(session, "Network.loadingFinished", 0, false)
	}
	got := browser.metrics(false)
	if got.Segments != 1 || got.BodyBytes != 32 || got.WireBytes != 40 || got.MediaStatusCodes[403] != 1 || got.OutsideService {
		t.Fatalf("unexpected scoped media accounting: %+v", got)
	}
}
