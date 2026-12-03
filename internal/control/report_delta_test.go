package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

type reportTransferCapture struct {
	mu          sync.Mutex
	calls       int
	indexBytes  int
	indexCalls  int
	bodyIndexes []int
	failCall    int
	sent        map[string]int
	forgedID    string
	forgedScope reportScope
	delay       time.Duration
	connections map[string]string
	closed      map[string]bool
}

func (capture *reportTransferCapture) handler(t *testing.T, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture.mu.Lock()
		if capture.connections != nil {
			capture.connections[r.URL.Path] = r.RemoteAddr
		}
		forgedID, forgedScope, delay := capture.forgedID, capture.forgedScope, capture.delay
		capture.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if forgedID != "" && (r.URL.Path == "/internal/report-ranges" || r.URL.Path == "/internal/report-ids") {
			recorded := httptest.NewRecorder()
			next.ServeHTTP(recorded, r)
			if recorded.Code != http.StatusOK {
				http.Error(w, "demo index unavailable", recorded.Code)
				return
			}
			var encoded []byte
			if r.URL.Path == "/internal/report-ranges" {
				var value reportRanges
				if err := DecodeCanonical(capturedReportBody(t, recorded), &value, ContractDecodeLimits{MaxBytes: maxControlInputBytes, MaxDepth: 128, MaxItems: recorded.Body.Len()}); err != nil {
					t.Error(err)
					http.Error(w, "demo decode failed", 500)
					return
				}
				ids, _ := CanonicalEncode([]string{forgedID})
				value.Ranges = []reportRangeSummary{summaryOf(reportScope{forgedScope.DeviceID, 1, 64}, ReleaseDigest(ids))}
				value.Heads = []reportRangeSummary{summaryOf(forgedScope, ReleaseDigest(ids))}
				encoded, _ = CanonicalEncode(value)
			} else {
				var value reportIDs
				if err := DecodeCanonical(capturedReportBody(t, recorded), &value, ContractDecodeLimits{MaxBytes: maxControlInputBytes, MaxDepth: 128, MaxItems: recorded.Body.Len()}); err != nil {
					t.Error(err)
					http.Error(w, "demo decode failed", 500)
					return
				}
				value.Ranges = []reportRangeIDs{{forgedScope.DeviceID, forgedScope.FirstSequence, reportLeafHeight, []reportRangeSummary{}, []string{forgedID}}}
				encoded, _ = CanonicalEncode(value)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(encoded)
			return
		}
		if r.URL.Path == "/internal/report-ranges" || r.URL.Path == "/internal/report-ids" {
			recorded := httptest.NewRecorder()
			next.ServeHTTP(recorded, r)
			capture.mu.Lock()
			capture.indexBytes += recorded.Body.Len() + int(max(0, r.ContentLength))
			capture.indexCalls++
			capture.mu.Unlock()
			for key, values := range recorded.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(recorded.Code)
			_, _ = w.Write(recorded.Body.Bytes())
			return
		}
		if r.URL.Path != "/internal/reports" {
			next.ServeHTTP(w, r)
			return
		}
		capture.mu.Lock()
		capture.calls++
		capture.bodyIndexes = append(capture.bodyIndexes, capture.indexCalls)
		fail := capture.calls == capture.failCall
		capture.mu.Unlock()
		if fail {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff})
			return
		}
		recorded := httptest.NewRecorder()
		var uploaded reportBatch
		if r.Method == http.MethodPut {
			body, err := io.ReadAll(r.Body)
			if err != nil || DecodeCanonical(body, &uploaded, ContractDecodeLimits{MaxBytes: reportBatchBytes, MaxDepth: 128, MaxItems: len(body)}) != nil {
				t.Error("invalid captured upload", err)
				http.Error(w, "demo decode failed", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		next.ServeHTTP(recorded, r)
		if recorded.Code == http.StatusOK || recorded.Code == http.StatusNoContent {
			var batch reportBatch
			var err error
			if r.Method == http.MethodPut {
				batch = uploaded
			} else {
				err = DecodeCanonical(capturedReportBody(t, recorded), &batch, ContractDecodeLimits{MaxBytes: reportBatchBytes, MaxDepth: 128, MaxItems: recorded.Body.Len()})
			}
			if err != nil {
				t.Error(err)
			} else {
				capture.mu.Lock()
				for _, report := range batch.Reports {
					body, _ := CanonicalEncode(report)
					capture.sent[ReleaseDigest(body)]++
				}
				capture.mu.Unlock()
			}
		}
		for key, values := range recorded.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})
}

type reportTestPeer struct {
	server  *Server
	channel *PrivateChannel
	http    *http.Server
}

func (peer reportTestPeer) close() {
	peer.http.Close()
	peer.channel.Close()
	peer.server.Runtime.Close()
}

func TestReportMemberDeltaFillsOldHolesAndForksThroughPrivateTLS(t *testing.T) {
	parent := t.TempDir()
	ca := testTransportCA(t, parent)
	firstRoot, firstConfig, genesis := authorityFixture(t)
	firstKey, err := firstConfig.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PrivateKey{firstKey, testKey(t)}
	initial := genesis.Payload.(Genesis)
	initial.ControlConfig.Members = append(initial.ControlConfig.Members, Member{ControlID: "demo-control-b", NodeID: "demo-node-b", PublicKey: base64.RawURLEncoding.EncodeToString(keys[1].Public().(ed25519.PublicKey))})
	genesis.Payload, genesis.Signature = initial, ""
	genesis, err = SignMaterial(genesis, firstKey)
	if err != nil {
		t.Fatal(err)
	}
	genesisID, _ := MaterialID(genesis)
	members := initial.ControlConfig.Members
	roots := []string{firstRoot, filepath.Join(parent, "demo-second-authority")}
	addresses := []string{testLoopbackAddress(t), testLoopbackAddress(t)}
	configs := []NodeConfig{}
	for i, member := range members {
		files, _, _ := testTransportIdentity(t, parent, member.ControlID, int64(i+10), keys[i], ca, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
		browser, _, _ := testTransportIdentity(t, parent, member.ControlID+"-browser", int64(i+20), testKey(t), ca, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
		config := NodeConfig{Schema: 3, NetworkID: firstConfig.NetworkID, ControlID: member.ControlID, NodeID: member.NodeID, GenesisID: genesisID, SigningKeyFile: files.KeyFile, PeerTLS: &files, BrowserTLS: &browser}
		configs = append(configs, config)
		if _, err := InitializeAuthority(roots[i], config, genesis); err != nil {
			t.Fatal(err)
		}
	}
	capture := &reportTransferCapture{failCall: 2, sent: map[string]int{}}
	start := func(i int) reportTestPeer {
		t.Helper()
		// Drive the same reconciliation function explicitly to make partition
		// and interruption ordering deterministic; transport is actual TLS.
		runtime, err := OpenRuntime(roots[i], nil)
		if err != nil {
			t.Fatal(err)
		}
		channel, err := OpenPrivateChannel(PrivateChannelConfig{Schema: 3, Node: members[i].NodeID, Listen: []string{addresses[i]}, Peers: []PrivatePeer{{Node: members[1-i].NodeID, Addresses: []string{addresses[1-i]}}}}, configs[i])
		if err != nil {
			t.Fatal(err)
		}
		channel.AttachAuthority(runtime.Authority)
		runtime.Channel = channel
		server := &Server{Runtime: runtime, Channel: channel, Config: configs[i], Now: func() time.Time { return time.Unix(2000000000, 0).UTC() }}
		httpServer := &http.Server{Handler: capture.handler(t, server.Handler()), ConnContext: controlConnContext, ReadHeaderTimeout: time.Second}
		httpServer.ConnState = func(connection net.Conn, state http.ConnState) {
			capture.mu.Lock()
			defer capture.mu.Unlock()
			if state == http.StateClosed && capture.closed != nil {
				capture.closed[connection.RemoteAddr().String()] = true
			}
		}
		go httpServer.Serve(channel.ControlListener())
		return reportTestPeer{server, channel, httpServer}
	}
	peers := []reportTestPeer{start(0), start(1)}
	t.Cleanup(func() {
		for _, peer := range peers {
			peer.close()
		}
	})
	syncPeer := func(to, from int) error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return peers[to].server.Runtime.reconcilePeer(ctx, members[from])
	}
	joining, invite, _, claim, deviceKey, _ := enrollmentFixtureWithRuntime(t, peers[0].server.Runtime)
	setServiceProbeURLs(t, joining.Runtime, "demo-service", "demo-report-target", "https://demo-service.example/probe")
	if response := enrollmentHTTP(t, joining, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("formal enrollment failed", response.Code)
	}
	otherInvite := invite
	otherInvite.ID, otherInvite.DeviceID, otherInvite.Name = "demo-second-enrollment", "demo-second-access", "Demo second access"
	dependencies := []string{}
	for _, target := range joining.Runtime.Authority.Snapshot().Targets {
		if target.TargetKind == "service" || target.TargetKind == "policy" || target.TargetKind == "endpoint" {
			dependencies = append(dependencies, target.MaterialIDs...)
		}
	}
	issued := submitAuthority(t, joining.Runtime, Operation{Schema: 3, RequestID: "demo-issue-second", Operation: "invite.issue", TargetKind: "invite", TargetID: otherInvite.ID, Dependencies: sortedUniqueDependencies(dependencies), Payload: otherInvite})
	otherKey := testKey(t)
	otherClaim, err := SignEnrollmentClaim(EnrollmentClaimRequest{Schema: 3, NetworkID: firstConfig.NetworkID, GenesisDigest: genesisID, TransactionID: otherInvite.ID, InviteMaterialID: issued.MaterialID, RequestID: "demo-claim-second", DevicePublicKey: base64.RawURLEncoding.EncodeToString(otherKey.Public().(ed25519.PublicKey)), Platform: "linux"}, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if response := enrollmentHTTP(t, joining, "/enrollment/claim", otherClaim, enrollmentTunnel(otherInvite)); response.Code != http.StatusOK {
		t.Fatal("second formal enrollment failed", response.Code)
	}
	if err := syncPeer(1, 0); err != nil {
		t.Fatal("ordinary authorization did not precede report exchange", err)
	}
	view, err := joining.deviceEnvelope(invite.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	route := testDeviceExecution(view.View).Routes[0]
	reportFor := func(sequence U64, state string) DeviceReport {
		t.Helper()
		at := joining.now().Add(-time.Duration(10000-int64(sequence)) * time.Second).UnixMilli()
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: firstConfig.NetworkID, DeviceID: invite.DeviceID, ReportSequence: sequence, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-underlay", ReportedAt: joining.now().UnixMilli(), PolicyID: route.PolicyID, Selections: []ReportSelection{{ServiceID: route.ServiceID, PolicyID: route.PolicyID, CandidateID: route.ID}}, Observations: []Observation{{NetworkGeneration: "demo-underlay", Level: "service", ServiceID: route.ServiceID, CandidateID: route.ID, SpecDigest: route.SpecDigest, Target: "https://demo-service.example/probe", Action: "https_request", Result: "available", ObservedAt: at, ValidUntil: at + 60000}}, Runtime: RuntimeReadback{State: state, AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}, deviceKey)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	post := func(node int, report DeviceReport, want int) {
		t.Helper()
		response := enrollmentHTTP(t, peers[node].server, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: report.DeviceID})
		if response.Code != want {
			t.Fatalf("device upload status = %d, want %d: %s", response.Code, want, response.Body.String())
		}
	}
	history := []DeviceReport{}
	for sequence := U64(1); sequence <= 1200; sequence++ {
		history = append(history, reportFor(sequence, "running"))
	}
	if err := peers[0].server.Runtime.Reports.mergeReportHistory(context.Background(), history, peers[0].server.Runtime.Authority.Snapshot()); err != nil {
		t.Fatal(err)
	}
	// The latest observation shares a range with historical reports. Prioritizing
	// only the newest range must not leave it behind a content-ID-sorted backlog.
	latest := reportFor(1250, "running")
	post(0, latest, http.StatusOK)
	otherView, err := joining.deviceEnvelope(otherInvite.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	otherReport, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: firstConfig.NetworkID, DeviceID: otherInvite.DeviceID, ReportSequence: 1, ViewDigest: otherView.ViewDigest, NetworkGeneration: "demo-underlay", ReportedAt: joining.now().UnixMilli(), Selections: []ReportSelection{}, Observations: []Observation{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: otherView.ViewDigest}, Components: []ComponentReadback{}}, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	post(0, otherReport, http.StatusOK)
	// One bounded batch must return successfully even with a historical
	// backlog. A subsequent attempt must refresh the ranges for new reports.
	capture.mu.Lock()
	capture.delay = 3 * time.Second
	capture.connections, capture.closed = map[string]string{}, map[string]bool{}
	capture.mu.Unlock()
	if err := peers[1].server.Runtime.reconcilePeerAttempt(context.Background(), members[0]); err != nil {
		t.Fatal("committed batch did not yield before another historical request", err)
	}
	capture.mu.Lock()
	capture.delay = 0
	callsAfterBatch := capture.calls
	connection := capture.connections["/internal/frontier"]
	for _, path := range []string{"/internal/report-ranges", "/internal/report-ids", "/internal/reports"} {
		if connection == "" || capture.connections[path] != connection {
			t.Error("ordinary requests in one member attempt rebuilt their TLS connection", path)
		}
	}
	if capture.connections["/internal/control-proof"] != "" && capture.connections["/internal/control-proof"] == connection {
		t.Error("proof-only connection was shared with ordinary requests")
	}
	capture.connections = nil
	capture.mu.Unlock()
	closed := false
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		capture.mu.Lock()
		closed = capture.closed[connection]
		capture.mu.Unlock()
		if closed {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !closed {
		t.Error("member attempt retained its idle TLS connection after returning")
	}
	if callsAfterBatch != 1 {
		t.Fatal("one attempt continued draining the old report directory", callsAfterBatch)
	}
	if got := peers[1].server.Runtime.Reports.History(); len(got) != reportTransferCount {
		t.Fatal("complete prefix was not durable before interruption", len(got))
	}
	if got := peers[1].server.Runtime.Reports.All(); len(got) != 2 || got[0].ReportSequence != latest.ReportSequence || got[1].DeviceID != otherInvite.DeviceID {
		t.Fatal("historical backlog hid the latest report or split the cross-device batch")
	}
	// Both controls already have the same highest sequence. Restart and retry
	// must still request only the missing historical IDs, including old slots.
	peers[1].close()
	peers[1] = start(1)
	if err := syncPeer(1, 0); err == nil {
		t.Fatal("interrupted batch was acknowledged")
	}
	if got := peers[1].server.Runtime.Reports.History(); len(got) != reportTransferCount {
		t.Fatal("failed batch changed the durable prefix", len(got))
	}
	latest = reportFor(2050, "running")
	post(0, latest, http.StatusOK)
	if err := syncPeer(1, 0); err != nil {
		t.Fatal("restart could not resume member exchange", err)
	}
	if got := peers[1].server.Runtime.Reports.All(); len(got) != 2 || got[0].ReportSequence != latest.ReportSequence {
		t.Fatal("new highest range waited behind an older historical backlog")
	}
	for attempt := 0; attempt < 32 && testReportCount(t, peers[1].server.Runtime.Reports) < len(history)+3; attempt++ {
		if err := syncPeer(1, 0); err != nil {
			t.Fatal("bounded retries could not fill historical gaps", err)
		}
	}
	capture.mu.Lock()
	for _, times := range capture.sent {
		if times != 1 {
			t.Error("already received original report was retransmitted")
		}
	}
	if len(capture.sent) != len(history)+3 {
		t.Error("some original reports never crossed the member channel", len(capture.sent))
	}
	calls := capture.calls
	indexBefore, callsBefore := capture.indexBytes, capture.indexCalls
	capture.mu.Unlock()
	if err := syncPeer(1, 0); err != nil {
		t.Fatal(err)
	}
	capture.mu.Lock()
	if capture.calls != calls {
		t.Error("equal tree roots caused another report body transfer")
	}
	idleBytes, idleCalls := capture.indexBytes-indexBefore, capture.indexCalls-callsBefore
	if idleCalls != 1 || idleBytes > 2048 {
		t.Error("unchanged history retransmitted a directory", idleBytes, idleCalls)
	}
	t.Log("unchanged two-device history index bytes", idleBytes)

	capture.mu.Unlock()
	readHistory := func(node int) []byte {
		t.Helper()
		return testObservationBytes(t, peers[node].server.Runtime.Reports)
	}
	if !bytes.Equal(readHistory(0), readHistory(1)) {
		t.Fatal("member history changed original canonical signed bytes")
	}
	query := url.Values{"device": {invite.DeviceID}, "service": {route.ServiceID}, "candidate": {route.ID}, "target": {"https://demo-service.example/probe"}}
	for _, peer := range peers {
		response := httptest.NewRecorder()
		peer.server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/control/ui/path-history?"+query.Encode(), nil))
		var history WebPathHistory
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &history) != nil {
			t.Fatal("normal authorized history read failed", response.Code)
		}
		found := false
		for _, bucket := range history.Buckets {
			found = found || bucket.Observation != nil && reflect.DeepEqual(*bucket.Observation, latest.Observations[0])
		}
		if !found {
			t.Fatal("expired original sample was lost instead of shown as scoped history")
		}
	}
	capture.mu.Lock()
	indexBefore, callsBefore = capture.indexBytes, capture.indexCalls
	calls = capture.calls
	capture.mu.Unlock()
	latest = reportFor(latest.ReportSequence+1, "running")
	post(0, latest, http.StatusOK)
	if err := syncPeer(0, 1); err != nil {
		t.Fatal("reading a temporarily older member failed", err)
	}
	capture.mu.Lock()
	behindBytes := capture.indexBytes - indexBefore
	behindCalls := capture.indexCalls - callsBefore
	if behindCalls > 3 || behindBytes > 4096 || capture.calls != calls+1 {
		t.Error("local-only latest report was not sent with bounded metadata", behindBytes, behindCalls, capture.calls-calls)
	}
	calls = capture.calls
	indexBefore, callsBefore = capture.indexBytes, capture.indexCalls
	capture.mu.Unlock()
	if err := syncPeer(1, 0); err != nil {
		t.Fatal("new report failed after tree convergence", err)
	}
	capture.mu.Lock()
	changedBytes := capture.indexBytes - indexBefore
	changedCalls := capture.indexCalls - callsBefore
	changedBodies := capture.calls - calls
	capture.mu.Unlock()
	if changedBytes > 2048 || changedCalls != 1 || changedBodies != 0 {
		t.Error("reverse attempt retransmitted an already exchanged report", changedBytes, changedCalls, changedBodies)
	}
	if !bytes.Equal(readHistory(0), readHistory(1)) {
		t.Fatal("new report did not preserve exact convergence")
	}
	t.Log("one new report index bytes", changedBytes, "requests", changedCalls)
	post(1, reportFor(1, "stopped"), http.StatusConflict)
	if err := syncPeer(0, 1); err != nil {
		t.Fatal("old signed fork did not propagate", err)
	}
	if !bytes.Equal(readHistory(0), readHistory(1)) || len(peers[0].server.Runtime.Reports.All()) != 2 {
		t.Fatal("old fork replaced latest or original histories diverged")
	}
	post(1, reportFor(latest.ReportSequence, "stopped"), http.StatusConflict)
	if err := syncPeer(0, 1); err != nil || len(peers[0].server.Runtime.Reports.All()) != 1 || peers[0].server.Runtime.Reports.All()[0].DeviceID != otherInvite.DeviceID {
		t.Fatal("equal-height signed fork acquired a current winner", err)
	}
	post(0, reportFor(1201, "running"), http.StatusConflict)
	for _, path := range []string{
		"/internal/report-ranges?extra=1",
		"/internal/report-ids?device_id=" + url.QueryEscape(invite.DeviceID) + "&first_sequence=01",
		"/internal/report-ids?device_id=" + url.QueryEscape(invite.DeviceID) + "&first_sequence=1&first_sequence=65",
	} {
		if _, err := peers[1].server.Runtime.peerBody(context.Background(), members[0], http.MethodGet, path, nil); err == nil {
			t.Fatal("member entry accepted ambiguous range query")
		}
	}
	for _, request := range []reportRangesRequest{{3, []reportScope{{invite.DeviceID, 2, reportLeafHeight}}}, {3, []reportScope{{invite.DeviceID, 1, reportLeafHeight}, {invite.DeviceID, 1, reportLeafHeight}}}} {
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peers[1].server.Runtime.peerBody(context.Background(), members[0], http.MethodPost, "/internal/report-ids", body); err == nil {
			t.Fatal("member entry accepted invalid or duplicated scopes")
		}
	}

	for _, peer := range peers {
		for _, path := range []string{"/internal/report-ranges", "/internal/report-ids?device_id=demo-access&first_sequence=1"} {
			response := httptest.NewRecorder()
			peer.server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusNotFound {
				t.Fatal("admin entry exposed private member report exchange")
			}
		}
	}
	outside := reportFor(4097, "running")
	post(0, outside, http.StatusOK)
	raw, _ := CanonicalEncode(outside)
	capture.mu.Lock()
	capture.forgedID, capture.forgedScope = ReleaseDigest(raw), reportScope{invite.DeviceID, 1, reportLeafHeight}
	capture.mu.Unlock()
	beforeForgedIndex := readHistory(1)
	if err := syncPeer(1, 0); err == nil || !bytes.Equal(beforeForgedIndex, readHistory(1)) {
		t.Fatal("a valid signed report entered the wrong range claimed by its peer index")
	}
	// A right-heavy sparse tree must not keep a newly found latest report in
	// memory while traversing its entire history just to fill a 64-item batch.
	capture.mu.Lock()
	capture.forgedID = ""
	capture.delay = 100 * time.Millisecond
	indexBefore = capture.indexCalls
	bodyBefore := len(capture.bodyIndexes)
	capture.mu.Unlock()
	sparse := []DeviceReport{}
	base := reportFor(1, "stopped")
	base.Selections = []ReportSelection{}
	base.Observations = []Observation{}
	for shift := uint(4); shift <= 64; shift++ {
		next := base
		next.ReportSequence = ^U64(0)
		if shift < 64 {
			next.ReportSequence -= U64(1) << shift
		}
		next.Signature = ""
		next, err = SignDeviceReport(next, deviceKey)
		if err != nil {
			t.Fatal(err)
		}
		sparse = append(sparse, next)
	}
	if err := peers[0].server.Runtime.Reports.mergeReportHistory(context.Background(), sparse, peers[0].server.Runtime.Authority.Snapshot()); err != nil {
		t.Fatal(err)
	}
	beforeSparse := testReportCount(t, peers[1].server.Runtime.Reports)
	if err := syncPeer(1, 0); err != nil {
		t.Fatal("sparse history prevented a bounded commit", err)
	}
	capture.mu.Lock()
	sparseCalls := capture.indexCalls - indexBefore
	firstBodyIndex := capture.bodyIndexes[bodyBefore] - indexBefore
	capture.delay = 0
	capture.mu.Unlock()
	afterSparse := testReportCount(t, peers[1].server.Runtime.Reports)
	// One roots request and one local highest-leaf comparison precede the
	// bounded incoming walk. Outgoing historical work follows its body commit.
	if firstBodyIndex > reportIndexRounds+2 || afterSparse <= beforeSparse || afterSparse-beforeSparse >= len(sparse) {
		t.Fatal("sparse history did not yield a smaller durable batch before further index work", firstBodyIndex, sparseCalls, afterSparse-beforeSparse)
	}
	got := peers[1].server.Runtime.Reports.All()
	if len(got) != 2 || got[0].ReportSequence != ^U64(0) {
		t.Fatal("historical index work hid the latest report")
	}
	sourceCount := testReportCount(t, peers[0].server.Runtime.Reports)
	received := afterSparse
	for attempt := 0; attempt < len(sparse)+2 && received < sourceCount; attempt++ {
		if err := syncPeer(1, 0); err != nil {
			t.Fatal(err)
		}
		next := testReportCount(t, peers[1].server.Runtime.Reports)
		if next <= received {
			t.Fatal("sparse retry made no durable progress", attempt, received, next)
		}
		received = next
	}
	// Progress counts above avoid repeatedly decoding the unchanged backlog.
	// At convergence, still verify every original's key/content binding on both
	// members and compare the complete content-ID locations before the bytes.
	sourceOriginals := testCollectReports(t, peers[0].server.Runtime.Reports).reports
	receivedOriginals := testCollectReports(t, peers[1].server.Runtime.Reports).reports
	if len(sourceOriginals) != sourceCount || len(receivedOriginals) != received || !reflect.DeepEqual(sourceOriginals, receivedOriginals) {
		t.Fatal("bounded sparse retries changed the original content-ID locations")
	}
	if !bytes.Equal(readHistory(0), readHistory(1)) {
		t.Fatal("bounded sparse retries did not converge to the exact originals")
	}
	// A capacity boundary is advertised through the same private member TLS.
	// Neither direction may refill discarded originals, and the peer's boundary
	// cannot delete this member's independently retained history.
	if err := peers[0].server.Runtime.Reports.withDatabase(context.Background(), true, func(tx *bolt.Tx) error {
		removed, err := pruneReportLeaves(context.Background(), tx, 1)
		if err == nil && removed == 0 {
			return errors.New("fixture did not prune history")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	counts := []int{testReportCount(t, peers[0].server.Runtime.Reports), testReportCount(t, peers[1].server.Runtime.Reports)}
	peers[0].close()
	peers[0] = start(0)
	for attempt := 0; attempt < 2; attempt++ {
		for i := range peers {
			if err := syncPeer(i, 1-i); err != nil {
				t.Fatal("retained histories failed member reconciliation", err)
			}
			if testReportCount(t, peers[i].server.Runtime.Reports) != counts[i] {
				t.Fatal("member pruning refilled local history or deleted a peer's history")
			}
		}
	}

}

func TestReportHistoryMergeRejectsUntrustedBatchWithoutChangingOriginals(t *testing.T) {
	server, invite, _, claim, key, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal(response.Code)
	}
	projection := server.Runtime.Authority.Snapshot()
	view, _ := server.deviceEnvelope(invite.DeviceID)
	base := DeviceReport{Schema: 3, NetworkID: projection.NetworkID, DeviceID: invite.DeviceID, ReportSequence: 5, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-underlay", ReportedAt: 1, Selections: []ReportSelection{}, Observations: []Observation{}, Runtime: RuntimeReadback{State: "stopped", AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}
	base, err := SignDeviceReport(base, key)
	if err != nil || server.Runtime.Reports.Put(base, claim.DevicePublicKey) != nil {
		t.Fatal("could not persist original report", err)
	}
	path := filepath.Join(server.Runtime.Authority.root, "observations.db")
	before, _ := os.ReadFile(path)
	lower := base
	lower.ReportSequence, lower.Signature = 2, ""
	lower, _ = SignDeviceReport(lower, key)
	wrongNetwork := lower
	wrongNetwork.NetworkID, wrongNetwork.Signature = "demo-other-network", ""
	wrongNetwork, _ = SignDeviceReport(wrongNetwork, key)
	wrongKey, _ := SignDeviceReport(lower, testKey(t))
	for _, invalid := range []DeviceReport{wrongNetwork, wrongKey} {
		if err := server.Runtime.Reports.mergeReportHistory(context.Background(), []DeviceReport{lower, invalid}, projection); err == nil {
			t.Fatal("partially valid peer batch was accepted")
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Fatal("rejected peer batch changed original history")
		}
	}
	revoked := projection
	revoked.DeviceAuthorizations = nil
	if err := server.Runtime.Reports.mergeReportHistory(context.Background(), []DeviceReport{lower}, revoked); err == nil {
		t.Fatal("member transfer restored a revoked device authorization")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("revoked report transfer changed original history")
	}
	if err := server.Runtime.Reports.Put(lower, claim.DevicePublicKey); !errors.Is(err, ErrReportReplay) {
		t.Fatal("device upload filled an unknown old slot", err)
	}
	if err := server.Runtime.Reports.mergeReportHistory(context.Background(), []DeviceReport{lower}, projection); err != nil {
		t.Fatal("authenticated history could not fill the old slot", err)
	}
	if got := server.Runtime.Reports.All(); len(got) != 1 || got[0].ReportSequence != base.ReportSequence {
		t.Fatal("historical merge lowered the durable high-water mark")
	}
	for _, first := range []U64{1, 1025, reportRangeStart(^U64(0))} {
		if !validReportRange("demo-access", first) {
			t.Fatal("valid sparse or final uint64 range was refused")
		}
	}
	for _, first := range []U64{0, 2, 1024, ^U64(0)} {
		if validReportRange("demo-access", first) {
			t.Fatal("ambiguous report range was accepted")
		}
	}
	request := reportBatchRequest{3, []string{"sha256:" + strings.Repeat("0", 64)}}
	body, _ := CanonicalEncode(request)
	var decoded reportBatchRequest
	for _, invalid := range [][]byte{append(append([]byte{}, body...), '\n'), []byte(strings.Replace(string(body), `"schema":3`, `"schema":3,"unknown":1`, 1))} {
		if DecodeCanonical(invalid, &decoded, ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 16, MaxItems: 128}) == nil {
			t.Fatal("noncanonical or unknown report request was accepted")
		}
	}
	priority := reportRangeIDs{invite.DeviceID, 1, reportLeafHeight, []reportRangeSummary{}, []string{"sha256:" + strings.Repeat("f", 64), "sha256:" + strings.Repeat("0", 64)}}
	body, err = CanonicalEncode(priority)
	var restored reportRangeIDs
	if err != nil || DecodeCanonical(body, &restored, ContractDecodeLimits{MaxBytes: 4096, MaxDepth: 16, MaxItems: 128}) != nil || !reflect.DeepEqual(priority, restored) {
		t.Fatal("transfer priority order did not round-trip")
	}
	if (reportBatchRequest{3, priority.ReportIDs}).Validate() == nil {
		t.Fatal("transfer priority relaxed the canonical original-body request order")
	}
	for _, ids := range [][]string{nil, {priority.ReportIDs[0], priority.ReportIDs[0]}, {"invalid"}} {
		if (reportRangeIDs{invite.DeviceID, 1, reportLeafHeight, []reportRangeSummary{}, ids}).Validate() == nil {
			t.Fatal("invalid or duplicated transfer priority IDs were accepted")
		}
	}
	index := testCollectReports(t, server.Runtime.Reports)
	if err != nil {
		t.Fatal(err)
	}
	scope := reportScope{invite.DeviceID, 1, reportLeafHeight}
	group := storedReportRange{projection.NetworkID, scope}
	beforeIDs := append([]string{}, index.groups[group]...)
	beforeDigest := index.digests[group]
	ids, err := server.Runtime.Reports.reportIDs(context.Background(), projection, scope)
	if err != nil || len(ids) != 2 || index.reports[ids[0]].ReportSequence != base.ReportSequence || !reflect.DeepEqual(beforeIDs, index.groups[group]) || index.digests[group] != beforeDigest {
		t.Fatal("latest-first transfer changed the immutable range set or digest")
	}
}

func TestReportMemberBatchReturnsBoundedOriginalPrefix(t *testing.T) {
	server, invite, _, claim, key, _ := enrollmentAuthorityFixture(t)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal(response.Code)
	}
	projection := server.Runtime.Authority.Snapshot()
	view, _ := server.deviceEnvelope(invite.DeviceID)
	route := testDeviceExecution(view.View).Routes[0]
	// Each original fits the device boundary, while three exceed a member
	// response. A long canonical target exercises bytes rather than item count.
	target := "https://demo-service.example/" + strings.Repeat("a", 6<<20)
	reports := []DeviceReport{}
	originals := map[string][]byte{}
	for sequence := U64(1); sequence <= 3; sequence++ {
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: projection.NetworkID, DeviceID: invite.DeviceID, ReportSequence: sequence, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-underlay", ReportedAt: 1, Selections: []ReportSelection{}, Observations: []Observation{{NetworkGeneration: "demo-underlay", Level: "service", ServiceID: route.ServiceID, CandidateID: route.ID, SpecDigest: route.SpecDigest, Target: target, Action: "https_request", Result: "unknown", ObservedAt: 1, ValidUntil: 2}}, Runtime: RuntimeReadback{State: "stopped", AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}, key)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := CanonicalEncode(report)
		if len(raw) >= controlHTTPBodyLimit {
			t.Fatal("fixture exceeds individual device report boundary")
		}
		reports = append(reports, report)
		originals[ReleaseDigest(raw)] = raw
	}
	if err := server.Runtime.Reports.mergeReportHistory(context.Background(), reports, projection); err != nil {
		t.Fatal(err)
	}
	missing := sortedReportIDs(originals)
	for _, wantCount := range []int{2, 1} {
		body, _ := CanonicalEncode(reportBatchRequest{3, missing})
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/internal/reports", bytes.NewReader(body))
		request.Header.Set("Accept-Encoding", "gzip")
		server.internalReports(response, request)
		var batch reportBatch
		if response.Code != http.StatusOK || response.Body.Len() > reportBatchBytes || DecodeCanonical(capturedReportBody(t, response), &batch, ContractDecodeLimits{MaxBytes: reportBatchBytes, MaxDepth: 128, MaxItems: response.Body.Len()}) != nil || len(batch.Reports) != wantCount {
			t.Fatal("member response did not provide the fitting original prefix", response.Code, response.Body.Len())
		}
		for i, report := range batch.Reports {
			raw, _ := CanonicalEncode(report)
			if !bytes.Equal(raw, originals[missing[i]]) {
				t.Fatal("bounded response changed or reordered signed originals")
			}
		}
		missing = missing[wantCount:]
	}
	if len(missing) != 0 {
		t.Fatal("bounded responses left requested originals behind")
	}
}

func capturedReportBody(t *testing.T, response *httptest.ResponseRecorder) []byte {
	t.Helper()
	if response.Header().Get("Content-Encoding") != "gzip" {
		return response.Body.Bytes()
	}
	reader, err := gzip.NewReader(bytes.NewReader(response.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxControlInputBytes+1))
	closed := reader.Close()
	if err != nil || closed != nil || len(body) > maxControlInputBytes {
		t.Fatal("invalid captured compressed report", err, closed)
	}
	return body
}
func TestReportResponseCompressionPreservesCanonicalBody(t *testing.T) {
	body, _ := CanonicalEncode(map[string]string{"demo": "demo-" + strings.Repeat("value ", 2048)})
	for _, test := range []struct {
		header     string
		compressed bool
	}{{"gzip", true}, {"br, gzip;q=0.7", true}, {"gzip;q=0", false}, {"gzip;q=NaN", false}, {"identity", false}, {"", false}} {
		request := httptest.NewRequest(http.MethodGet, "/internal/report-ranges", nil)
		request.Header.Set("Accept-Encoding", test.header)
		response := httptest.NewRecorder()
		writeReportBody(response, request, body)
		if (response.Header().Get("Content-Encoding") == "gzip") != test.compressed || !bytes.Equal(capturedReportBody(t, response), body) {
			t.Fatal("HTTP encoding changed canonical report bytes", test.header)
		}
		if test.compressed && response.Body.Len()*10 >= len(body) {
			t.Fatal("repeated report content was not compressed")
		}
	}
}

func TestPeerCompressedResponseBoundsBothStreams(t *testing.T) {
	body := bytes.Repeat([]byte("demo-"), 512)
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	_, _ = writer.Write(body)
	_ = writer.Close()
	encoded := buffer.Bytes()
	response := func(raw []byte, encoding string) *http.Response {
		return &http.Response{ContentLength: -1, Header: http.Header{"Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(raw))}
	}
	decoded, err := readPeerResponseBody(response(encoded, "gzip"), 4096)
	if err != nil || !bytes.Equal(decoded, body) {
		t.Fatal("bounded peer gzip changed bytes", err)
	}
	if _, err := readPeerResponseBody(response(encoded, "gzip"), 1024); err == nil {
		t.Fatal("decoded gzip exceeded body budget")
	}
	// Multiple valid empty members consume wire bytes without producing output.
	buffer.Reset()
	writer = gzip.NewWriter(&buffer)
	_ = writer.Close()
	empty := bytes.Clone(buffer.Bytes())
	if _, err := readPeerResponseBody(response(bytes.Repeat(empty, 128), "gzip"), 1024); err == nil {
		t.Fatal("empty gzip members evaded encoded byte budget")
	}
	for _, test := range []struct {
		raw      []byte
		encoding string
	}{{encoded[:len(encoded)-3], "gzip"}, {encoded, "br"}, {body, ""}} {
		if _, err := readPeerResponseBody(response(test.raw, test.encoding), 1024); err == nil {
			t.Fatal("invalid or oversize peer response accepted", test.encoding)
		}
	}
}
