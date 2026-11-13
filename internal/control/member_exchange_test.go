package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemberExchangeWithOnlyOneDialDirection(t *testing.T) {
	f := newMaterialFixture(t)
	peers := membershipTLSPeers(t, f)
	var reverseDials atomic.Int32
	peers[1].channel.underlayDial = func(context.Context, string, string) (net.Conn, error) {
		reverseDials.Add(1)
		return nil, errors.New("demo reverse entry unavailable")
	}
	server, invite, _, claim, key, _ := enrollmentFixtureWithRuntime(t, peers[0].server.Runtime)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal("formal claim failed", response.Code)
	}
	view, err := server.deviceEnvelope(invite.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	post := func(target *Server, sequence U64, state string) []byte {
		t.Helper()
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: view.View.NetworkID, DeviceID: invite.DeviceID,
			ReportSequence: sequence, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-network", ReportedAt: target.now().UnixMilli(),
			Selections: []ReportSelection{}, Observations: []Observation{}, Runtime: RuntimeReadback{State: state, AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if response := enrollmentHTTP(t, target, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}); response.Code != http.StatusOK {
			t.Fatal("formal report failed", response.Code)
		}
		body, _ := CanonicalEncode(report)
		return body
	}
	first := post(server, 1, "running")
	exchange := func() {
		t.Helper()
		if err := peers[0].server.Runtime.reconcilePeerAttempt(context.Background(), f.members[1]); err != nil {
			t.Fatal("available member connection could not exchange originals", err)
		}
	}
	exchange()
	if _, ok := authorizationFor(peers[1].server.Runtime.Authority.Snapshot(), invite.DeviceID); !ok {
		t.Fatal("outgoing member connection did not deliver its local authorization")
	}
	read := func(target *Server, want []byte) {
		t.Helper()
		values := target.Runtime.Reports.All()
		if len(values) != 1 {
			t.Fatal("report missing after member exchange", len(values))
		}
		body, _ := CanonicalEncode(values[0])
		if !bytes.Equal(body, want) {
			t.Fatal("member exchange changed or failed to deliver signed report bytes")
		}
	}
	read(peers[1].server, first)
	second := post(peers[1].server, 2, "running")
	exchange()
	read(server, second)
	third := post(server, 3, "running")
	exchange()
	read(peers[1].server, third)
	before := testObservationBytes(t, peers[1].server.Runtime.Reports)
	old := peers[1]
	old.close()
	reopened, err := OpenRuntime(old.server.Runtime.Authority.root, nil)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := OpenPrivateChannel(old.channel.config, old.server.Config)
	if err != nil {
		t.Fatal(err)
	}
	channel.AttachAuthority(reopened.Authority)
	channel.underlayDial = func(context.Context, string, string) (net.Conn, error) {
		reverseDials.Add(1)
		return nil, errors.New("demo reverse entry still unavailable after restart")
	}
	reopened.Channel = channel
	receiver := &Server{Runtime: reopened, Channel: channel, Config: old.server.Config}
	httpServer := &http.Server{Handler: receiver.Handler(), ConnContext: controlConnContext, ReadHeaderTimeout: time.Second}
	go httpServer.Serve(channel.ControlListener())
	peers[1] = reportTestPeer{receiver, channel, httpServer}
	if !bytes.Equal(before, testObservationBytes(t, reopened.Reports)) {
		t.Fatal("restart changed the received signed originals")
	}
	fourth := post(server, 4, "running")
	exchange()
	read(receiver, fourth)
	if reverseDials.Load() != 0 {
		t.Fatal("exchange depended on a reverse member connection", reverseDials.Load())
	}
	if !bytes.Equal(testObservationBytes(t, server.Runtime.Reports), testObservationBytes(t, peers[1].server.Runtime.Reports)) {
		t.Fatal("exchanged history did not retain the same original set")
	}
}

func TestMemberReportUploadIsAtomicAndPrivate(t *testing.T) {
	f := newMaterialFixture(t)
	peers := membershipTLSPeers(t, f)
	server, invite, _, claim, key, _ := enrollmentFixtureWithRuntime(t, peers[0].server.Runtime)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal(response.Code)
	}
	if err := peers[0].server.Runtime.reconcilePeerAttempt(context.Background(), f.members[1]); err != nil {
		t.Fatal(err)
	}
	view, _ := server.deviceEnvelope(invite.DeviceID)
	reports := []DeviceReport{}
	for sequence := U64(1); sequence <= 2; sequence++ {
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: view.View.NetworkID, DeviceID: invite.DeviceID,
			ReportSequence: sequence, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-network", ReportedAt: server.now().UnixMilli(),
			Selections: []ReportSelection{}, Observations: []Observation{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}, key)
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, report)
	}
	sortReports := func(values []DeviceReport) {
		sort.Slice(values, func(i, j int) bool {
			a, _ := CanonicalEncode(values[i])
			b, _ := CanonicalEncode(values[j])
			return ReleaseDigest(a) < ReleaseDigest(b)
		})
	}
	put := func(body []byte) int {
		t.Helper()
		status := 0
		_, err := peers[0].server.Runtime.peerRead(context.Background(), f.members[1], http.MethodPut, "/internal/reports", body, nil, func(response *http.Response) ([]byte, error) {
			status = response.StatusCode
			return readPeerResponseBody(response, 4096)
		})
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	bad := append([]DeviceReport{}, reports...)
	bad[1].Signature = strings.Repeat("A", len(bad[1].Signature))
	sortReports(bad)
	body, _ := CanonicalEncode(reportBatch{3, bad})
	if put(body) != http.StatusUnprocessableEntity || testReportCount(t, peers[1].server.Runtime.Reports) != 0 {
		t.Fatal("one bad signature committed part of an upload")
	}
	sortReports(reports)
	body, _ = CanonicalEncode(reportBatch{3, reports})
	for _, malformed := range [][]byte{append(append([]byte{}, body...), '\n'), bytes.Replace(body, []byte(`"schema":3`), []byte(`"schema":3,"extra":true`), 1)} {
		if put(malformed) != http.StatusBadRequest || testReportCount(t, peers[1].server.Runtime.Reports) != 0 {
			t.Fatal("noncanonical upload was admitted")
		}
	}
	if put(body) != http.StatusNoContent || testReportCount(t, peers[1].server.Runtime.Reports) != 2 {
		t.Fatal("valid canonical upload failed")
	}
	before := testObservationBytes(t, peers[1].server.Runtime.Reports)
	if put(body) != http.StatusNoContent || !bytes.Equal(before, testObservationBytes(t, peers[1].server.Runtime.Reports)) {
		t.Fatal("duplicate upload rewrote original history")
	}
	response := httptest.NewRecorder()
	peers[1].server.AdminHandler().ServeHTTP(response, httptest.NewRequest(http.MethodPut, "/internal/reports", bytes.NewReader(body)))
	if response.Code != http.StatusNotFound {
		t.Fatal("administrator socket gained member upload authority", response.Code)
	}
}

func TestMemberExchangeSharesBudgetAndKeepsNewestReports(t *testing.T) {
	f := newMaterialFixture(t)
	peers := membershipTLSPeers(t, f)
	server, invite, _, claim, key, _ := enrollmentFixtureWithRuntime(t, peers[0].server.Runtime)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal(response.Code)
	}
	exchange := func() {
		t.Helper()
		if err := peers[0].server.Runtime.reconcilePeerAttempt(context.Background(), f.members[1]); err != nil {
			t.Fatal(err)
		}
	}
	exchange()
	view, _ := server.deviceEnvelope(invite.DeviceID)
	for sequence := U64(1); sequence <= 160; sequence++ {
		target := peers[int(sequence+1)%2].server
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: view.View.NetworkID, DeviceID: invite.DeviceID,
			ReportSequence: sequence, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-network", ReportedAt: target.now().UnixMilli(),
			Selections: []ReportSelection{}, Observations: []Observation{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if response := enrollmentHTTP(t, target, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}); response.Code != http.StatusOK {
			t.Fatal("formal report failed", response.Code)
		}
	}
	exchange()
	first, second := testReportCount(t, peers[0].server.Runtime.Reports), testReportCount(t, peers[1].server.Runtime.Reports)
	if first <= 80 || second <= 80 || first+second-160 > reportTransferCount {
		t.Fatal("one direction starved or the shared transfer budget grew", first, second)
	}
	for _, peer := range peers {
		values := peer.server.Runtime.Reports.All()
		if len(values) != 1 || values[0].ReportSequence < 159 {
			t.Fatal("historical backlog hid the newest report")
		}
	}
	for attempt := 0; attempt < 6 && (first != 160 || second != 160); attempt++ {
		exchange()
		first, second = testReportCount(t, peers[0].server.Runtime.Reports), testReportCount(t, peers[1].server.Runtime.Reports)
	}
	if first != 160 || second != 160 || !bytes.Equal(testObservationBytes(t, peers[0].server.Runtime.Reports), testObservationBytes(t, peers[1].server.Runtime.Reports)) {
		t.Fatal("bounded exchanges lost historical originals", first, second)
	}
}

func TestMemberExchangeSendsProofSupportWithoutReverseDial(t *testing.T) {
	f := threeSchedulingMembers(t)
	var notificationLost atomic.Bool
	notificationLost.Store(true)
	peers, _ := membershipTLSPeersWithHandler(t, f, -1, func(index int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if index == 1 && notificationLost.Load() && strings.HasPrefix(r.URL.Path, "/internal/control-") {
				http.Error(w, "demo member notification unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	original := submitAuthority(t, peers[2].server.Runtime, authorityService("demo-retained-service", "demo-original-owner"))
	for _, index := range []int{0, 1} {
		if err := peers[index].server.Runtime.reconcilePeerAttempt(context.Background(), f.members[2]); err != nil {
			t.Fatal(err)
		}
	}
	response := memberAdminHTTP(t, peers[0].server, ControlChangeRequest{Schema: 3, BaseConfigID: f.configID, Operation: "revoke", TargetNodeID: f.members[2].NodeID})
	if response.Code != http.StatusOK {
		t.Fatal("normal majority removal failed", response.Code, response.Body.String())
	}
	if peers[1].server.Runtime.Authority.Snapshot().ControlConfigID != f.configID {
		t.Fatal("fixture did not retain the missed member certificate")
	}
	notificationLost.Store(false)
	var reverseDials atomic.Int32
	peers[1].channel.underlayDial = func(context.Context, string, string) (net.Conn, error) {
		reverseDials.Add(1)
		return nil, errors.New("demo reverse certificate dependency route unavailable")
	}
	newFact := submitAuthority(t, peers[0].server.Runtime, authorityService("demo-new-table-service", "demo-new-table-write"))
	if err := peers[0].server.Runtime.reconcilePeerAttempt(context.Background(), f.members[1]); err != nil {
		t.Fatal("new proof depended on a reverse fetch", err)
	}
	if reverseDials.Load() != 0 || peers[1].server.Runtime.Authority.Snapshot().ControlConfigID != peers[0].server.Runtime.Authority.Snapshot().ControlConfigID {
		t.Fatal("original certificate did not advance on the outgoing member connection", reverseDials.Load())
	}
	for _, id := range []string{original.MaterialID, newFact.MaterialID} {
		want, err := peers[0].server.Runtime.Authority.Material(id)
		got, readErr := peers[1].server.Runtime.Authority.Material(id)
		if err != nil || readErr != nil || !bytes.Equal(got, want) {
			t.Fatal("member proof exchange lost an original fact", err, readErr)
		}
	}
}

func TestMemberExchangeCommitsIncomingBeforeOutgoingHistory(t *testing.T) {
	f := newMaterialFixture(t)
	var source atomic.Pointer[ObservationStore]
	var premature atomic.Bool
	peers, _ := membershipTLSPeersWithHandler(t, f, -1, func(index int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if index == 1 && r.URL.Path == "/internal/report-ids" {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var request reportRangesRequest
				if DecodeCanonical(body, &request, ContractDecodeLimits{MaxBytes: maxControlInputBytes, MaxDepth: 128, MaxItems: len(body)}) == nil {
					root, latest := false, false
					for _, scope := range request.Ranges {
						root = root || scope.Height == 64
						latest = latest || scope.FirstSequence == 17
					}
					if root && !latest && source.Load() != nil && testReportCount(t, source.Load()) < 3 {
						premature.Store(true)
						<-r.Context().Done()
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	server, invite, _, claim, key, _ := enrollmentFixtureWithRuntime(t, peers[0].server.Runtime)
	if response := enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)); response.Code != http.StatusOK {
		t.Fatal(response.Code)
	}
	view, _ := server.deviceEnvelope(invite.DeviceID)
	post := func(target *Server, sequence U64) {
		t.Helper()
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: view.View.NetworkID, DeviceID: invite.DeviceID,
			ReportSequence: sequence, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-network", ReportedAt: 1,
			Selections: []ReportSelection{}, Observations: []Observation{}, Runtime: RuntimeReadback{State: "stopped"}, Components: []ComponentReadback{}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if response := enrollmentHTTP(t, target, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}); response.Code != http.StatusOK {
			t.Fatal(response.Code)
		}
	}
	post(server, 1)
	if err := peers[0].server.Runtime.reconcilePeerAttempt(context.Background(), f.members[1]); err != nil {
		t.Fatal(err)
	}
	post(peers[1].server, 2)
	post(peers[1].server, 17)
	source.Store(server.Runtime.Reports)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := peers[0].server.Runtime.reconcilePeerAttempt(ctx, f.members[1]); err != nil {
		t.Fatal("outgoing subset comparison blocked the incoming latest original", err)
	}
	if premature.Load() || testReportCount(t, server.Runtime.Reports) != 3 {
		t.Fatal("history comparison ran before incoming originals became durable")
	}
}
