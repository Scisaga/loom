package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

//go:embed static/*
var staticFiles embed.FS

const controlHTTPBodyLimit = 8 << 20

type Server struct {
	measurements    []measurementSnapshot
	Runtime         *Runtime
	Channel         *PrivateChannel
	Config          NodeConfig
	AdminSocket     string
	Now             func() time.Time
	Endpoints       *EndpointRuntime
	Releases        ReleaseSource
	SSH             SSHExecutor
	EnrollmentSSH   EnrollmentSSHExecutor
	mu              sync.Mutex
	endpointsMu     sync.RWMutex
	sshMu           sync.Mutex
	sshContext      context.Context
	sshExecutions   map[string]SSHExecution
	sshWorkers      sync.WaitGroup
	geographyMu     sync.Mutex
	geography       map[string]*webGeographyEntry
	geographySlots  chan struct{}
	geographyLookup func(context.Context, string) (WebEndpointLocation, error)
	presetSource    func(context.Context, string, string) ([]byte, error)
}

func (server *Server) Serve(ctx context.Context) (retErr error) {
	if server.Runtime == nil || server.Runtime.Reports == nil || server.AdminSocket == "" {
		return errors.New("control runtime, protected report history and admin socket are required")
	}
	if err := server.Config.Validate(); err != nil {
		return err
	}
	requests, cancelRequests := context.WithCancel(ctx)
	defer cancelRequests()
	parent := filepath.Dir(server.AdminSocket)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("admin socket requires an owner-only parent directory")
	}
	admin, err := listenControlAdmin(ctx, server.AdminSocket)
	if err != nil {
		return fmt.Errorf("listen local control admin socket: %w", err)
	}
	defer func() {
		if err := admin.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			retErr = errors.Join(retErr, err)
		}
	}()
	stopSSH := server.startSSHWorkers(ctx)
	defer stopSSH()
	endpoint := server.endpointRuntime()
	if endpoint == nil {
		endpoint, err = NewEndpointRuntime(server.Runtime.Authority, server.Config.ControlID, server.now)
		if err != nil {
			return err
		}
		server.endpointsMu.Lock()
		server.Endpoints = endpoint
		server.endpointsMu.Unlock()
	}
	defer func() { retErr = errors.Join(retErr, endpoint.Close()) }()
	listeners := []net.Listener{admin}
	handlers := []http.Handler{server.AdminHandler()}
	if server.Channel != nil {
		listeners = append(listeners, server.Channel.ControlListener())
		handlers = append(handlers, server.Handler())
	}
	listeners = append(listeners, endpoint, endpoint.WebListener())
	handlers = append(handlers, server.DeviceHandler(), server.Handler())
	servers := make([]*http.Server, len(listeners))
	errorsOut := make(chan error, len(listeners))
	for i, listener := range listeners {
		service := &http.Server{Handler: handlers[i], BaseContext: func(net.Listener) context.Context { return requests }, ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return endpointConnContext(controlConnContext(ctx, conn), conn)
		},
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute}
		servers[i] = service
		go func() { errorsOut <- service.Serve(listener) }()
	}
	defer func() {
		// End long-lived requests on cancellation and listener failure before
		// waiting for the existing graceful HTTP shutdown boundary.
		cancelRequests()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, service := range servers {
			if err := service.Shutdown(shutdown); err != nil {
				retErr = errors.Join(retErr, err, service.Close())
			}
		}
	}()
	stopWGRecovery := server.startWGPortRecovery(ctx)
	defer stopWGRecovery()
	expiry := time.NewTimer(0)
	defer expiry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-expiry.C:
			if server.Runtime.Writable() {
				check, cancel := context.WithTimeout(ctx, 5*time.Second)
				changed, err := server.Runtime.Authority.ExpireUnboundInvites(check, server.now(), server.Config)
				cancel()
				if changed > 0 && server.Runtime.Channel != nil {
					select {
					case server.Runtime.wake <- struct{}{}:
					default:
					}
				}
				if err != nil && ctx.Err() == nil {
					// Keep repair access and the original facts. Endpoint expiry
					// still refuses new claims; logs contain no invitation input.
					log.Print("control: could not persist expired invitation; will retry")
				}
				server.reconcileNodeScopes(ctx)
			}
			memberCheck, cancelMembers := context.WithTimeout(ctx, 5*time.Second)
			if err := server.Runtime.ReconcileControlChanges(memberCheck, server.now()); err != nil && ctx.Err() == nil {
				log.Print("control: member decision remains pending; original evidence retained")
			}
			cancelMembers()
			expiry.Reset(5 * time.Second)
		case err := <-errorsOut:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	}
}

func (server *Server) endpointRuntime() *EndpointRuntime {
	server.endpointsMu.RLock()
	defer server.endpointsMu.RUnlock()
	return server.Endpoints
}

type adminContextKey struct{}

func localAdmin(request *http.Request) bool {
	value, _ := request.Context().Value(adminContextKey{}).(bool)
	return value
}
func (server *Server) AdminHandler() http.Handler {
	handler := server.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/internal/") {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), adminContextKey{}, true)))
	})
}

func (server *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	assets, _ := fs.Sub(staticFiles, "static")
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", secureFiles(http.FileServer(http.FS(assets)))))
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, r *http.Request) { serveEmbedded(w, r, "favicon.svg", "image/svg+xml") })
	mux.HandleFunc("GET /api/control/ui/snapshot", server.snapshot)
	mux.HandleFunc("GET /api/control/ui/geography", server.webGeography)
	mux.HandleFunc("GET /api/control/ui/path-history", server.pathHistory)
	mux.HandleFunc("GET /api/control/ui/runtime-history", server.runtimeHistory)
	mux.HandleFunc("GET /api/control/ui/link-history", server.linkHistory)
	mux.HandleFunc("GET /api/control/ui/traffic-history", server.trafficHistory)
	mux.HandleFunc("GET /api/control/ui/events", server.events)
	mux.HandleFunc("GET /api/control/ui/live", server.live)
	mux.HandleFunc("POST /api/control/operations", server.operation)
	mux.HandleFunc("GET /api/control/ui/configuration", server.configurationReview)
	mux.HandleFunc("GET /api/control/ui/devices/{device}/wg-ingress", server.wireGuardIngress)
	mux.HandleFunc("PUT /api/control/ui/devices/{device}/wg-ingress", server.wireGuardIngress)
	mux.HandleFunc("POST /api/control/services/local-network-allocation", server.localNetworkAllocation)
	mux.HandleFunc("GET /api/control/services/{service}/range", server.serviceRangePage)
	mux.HandleFunc("GET /api/control/services/range-match", server.serviceRangeTarget)
	mux.HandleFunc("GET /api/control/services/{service}/range/export", server.serviceRangeExport)
	mux.HandleFunc("POST /api/control/services/{service}/range/edit-preview", server.serviceRangeEditPreview)
	mux.HandleFunc("POST /api/control/services/{service}/range/preset", server.serviceRangePreset)
	mux.HandleFunc("POST /api/control/services/{service}/range/delete", server.serviceRangeDelete)
	mux.HandleFunc("GET /api/control/devices/{device}/view", server.exportDeviceView)
	mux.HandleFunc("POST /api/control/members", server.controlChange)
	mux.HandleFunc("GET /api/control/ui/enrollment-options", server.enrollmentOptions)
	mux.HandleFunc("POST /api/control/ui/ssh/host-key", server.sshHostKey)
	mux.HandleFunc("POST /api/control/ui/ssh/check", server.sshPreflight)
	mux.HandleFunc("POST /api/control/ui/invites/{transaction}/ssh", server.sshExecute)
	mux.HandleFunc("GET /api/control/ui/invites/{transaction}/certificate-requests", server.nodeCertificateRequests)
	mux.HandleFunc("POST /api/control/ui/node-certificates", server.nodeCertificateImport)
	mux.HandleFunc("GET /api/control/ui/invites/{transaction}", server.inviteReadback)
	mux.HandleFunc("GET /api/control/ui/invites/{transaction}/qr.png", server.inviteQR)
	mux.HandleFunc("GET /api/control/ui/invites/{transaction}/download", server.inviteDownload)
	mux.HandleFunc("GET /api/control/releases/{catalog}/{artifact}/{file}", server.releaseDownload)
	mux.HandleFunc("GET /api/control/releases/inputs", server.releaseDeploymentInputs)
	mux.HandleFunc("GET /api/control/public-trust/{id}/certificate", server.websiteRootDownload)
	mux.HandleFunc("GET /api/control/website/{id}/{generation}/request", server.websiteRequest)
	mux.HandleFunc("POST /api/control/website/{id}/{generation}/request", server.websiteRequest)
	mux.HandleFunc("POST /api/control/website/certificate", server.websiteInstall)
	mux.HandleFunc("GET /api/control/website/{id}/{generation}/{kind}", server.websiteCertificateDownload)
	mux.HandleFunc("POST /api/control/website/retire-previous", server.websiteRetirePrevious)
	mux.HandleFunc("POST /internal/control-prepare", server.internalControlPrepare)
	mux.HandleFunc("POST /internal/control-vote", server.internalControlVote)
	mux.HandleFunc("POST /internal/ranges/prepare", server.internalRangePrepare)
	mux.HandleFunc("POST /internal/ranges/accept", server.internalRangeAccept)
	mux.HandleFunc("POST /internal/ranges/confirm", server.internalRangeConfirm)
	mux.HandleFunc("GET /internal/ranges/value/{digest}", server.internalRangeValue)
	mux.HandleFunc("GET /internal/ranges/confirmed/{sequence}", server.internalRangeAt)
	mux.HandleFunc("GET /internal/control-proof", server.internalControlProof)
	mux.HandleFunc("POST /internal/endpoint-probe", server.internalEndpointProbe)
	mux.HandleFunc("PUT /internal/control-proof", server.internalControlProof)
	mux.HandleFunc("GET /internal/frontier", server.internalFrontier)
	mux.HandleFunc("GET /internal/material-conflicts", server.internalMaterialConflicts)
	mux.HandleFunc("GET /internal/materials", server.internalMaterialsAfter)
	mux.HandleFunc("GET /internal/materials/{digest}", server.internalMaterial)
	mux.HandleFunc("PUT /internal/materials/{digest}", server.internalMaterial)
	mux.HandleFunc("GET /internal/report-ranges", server.internalReportRanges)
	mux.HandleFunc("POST /internal/report-ids", server.internalReportIDs)
	mux.HandleFunc("POST /internal/reports", server.internalReports)
	mux.HandleFunc("PUT /internal/reports", server.internalReportMerge)
	mux.HandleFunc("/", server.page)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil {
			if state, ok := r.Context().Value(memberTLSContextKey{}).(tls.ConnectionState); ok {
				r = r.Clone(r.Context())
				r.TLS = &state
			}
		}
		if r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
			http.NotFound(w, r)
			return
		}
		internal := strings.HasPrefix(r.URL.Path, "/internal/")
		if !localAdmin(r) {
			if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 {
				http.NotFound(w, r)
				return
			}
			if internal {
				if !server.memberRequest(r) && !(r.Method == http.MethodGet && r.URL.Path == "/internal/control-proof" && r.URL.RawQuery == "" && server.historicalProofRequest(r)) {
					http.NotFound(w, r)
					return
				}
			} else if !server.exactHost(r.Host) {
				http.NotFound(w, r)
				return
			}
		}
		if internal {
			if localAdmin(r) {
				http.NotFound(w, r)
				return
			}
			if _, err := activeLocalMember(server.Runtime.Config, server.Runtime.Authority.Snapshot().Config); err != nil && !(r.Method == http.MethodGet && r.URL.Path == "/internal/control-proof" && r.URL.RawQuery == "") {
				http.Error(w, "local control qualification has ended", http.StatusServiceUnavailable)
				return
			}
		} else if strings.HasPrefix(r.URL.Path, "/api/") && !server.admin(r) {
			http.Error(w, "administrator certificate required", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (server *Server) exactHost(host string) bool {
	if server.Channel != nil {
		for _, address := range server.Channel.ListenAddresses() {
			if host == address {
				return true
			}
		}
	}
	for _, endpoint := range server.Runtime.Authority.Snapshot().EndpointGenerations {
		if endpoint.OwnerControlID != server.Config.ControlID || endpoint.State != "serving" && endpoint.State != "prepared" || !containsString(endpoint.Modes, "web") {
			continue
		}
		expected := net.JoinHostPort(endpoint.ServerName, strconv.Itoa(endpoint.Port))
		if host == expected || endpoint.Port == 443 && host == endpoint.ServerName {
			return true
		}
	}
	return false
}
func (server *Server) memberRequest(r *http.Request) bool {
	return server.Runtime != nil && memberTLSRequest(r, server.Runtime.Authority.Snapshot().Config)
}

func memberTLSRequest(r *http.Request, membership ControlConfig) bool {
	if r.TLS == nil || r.TLS.NegotiatedProtocol != controlALPN || !certificateChainsCurrent(r.TLS.VerifiedChains, time.Now()) || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	public, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return false
	}
	for _, member := range membership.Members {
		key, err := decodePublicKey(member.PublicKey)
		if err == nil && member.ControlID == leaf.Subject.CommonName && key.Equal(public) {
			return true
		}
	}
	return false
}
func (server *Server) historicalProofRequest(r *http.Request) bool {
	if server.Runtime == nil || r.TLS == nil || r.TLS.NegotiatedProtocol != controlALPN || !certificateChainsCurrent(r.TLS.VerifiedChains, time.Now()) || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	public, ok := leaf.PublicKey.(ed25519.PublicKey)
	return ok && server.Runtime.Authority.historicalMember(leaf.Subject.CommonName, base64.RawURLEncoding.EncodeToString(public))
}

func (server *Server) admin(r *http.Request) bool {
	if localAdmin(r) {
		return true
	}
	if server.Runtime == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !certificateChainsCurrent(r.TLS.VerifiedChains, server.now()) {
		return false
	}
	allowed := []string{}
	for _, certificate := range server.Runtime.Authority.Snapshot().AdminCertificates {
		allowed = append(allowed, certificate.CertificateDER)
	}
	return exactCertificate(r, allowed)
}
func (server *Server) authorized(r *http.Request) bool { return server.admin(r) }
func exactCertificate(r *http.Request, allowed []string) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	raw := r.TLS.PeerCertificates[0].Raw
	for _, encoded := range allowed {
		candidate, err := base64.RawURLEncoding.DecodeString(encoded)
		if err == nil && subtle.ConstantTimeCompare(candidate, raw) == 1 {
			return true
		}
	}
	return false
}

func (server *Server) snapshotValue(r *http.Request) (WebSnapshot, error) {
	if server.Runtime == nil || server.Runtime.Authority == nil {
		return WebSnapshot{}, errors.New("control projection unavailable")
	}
	authority := server.Runtime.Authority
	authority.mu.RLock()
	projection := cloneAuthorityProjection(authority.projection)
	input := deviceConfigInputs{revision: authority.deviceConfigRevision, projection: authority.projection,
		proof: ControlProof{Genesis: authority.genesis, Successors: authority.certificates}, changed: authority.deviceConfigChanged, ranges: authority.internetRanges}
	authority.mu.RUnlock()
	var currentRelease ReleaseSet
	var releaseErr error
	verified := []ReleaseSet{}
	if server.Releases != nil {
		currentRelease, releaseErr = server.Releases.Read()
		if releaseErr == nil {
			verified = append(verified, currentRelease)
		}
	}
	releases := server.expectedReleaseSets(projection, verified...)
	// Read-only or blocked controls keep their ordinary pure UI projection. A
	// missing signing identity must not make an otherwise readable page fail.
	writable := server.Runtime.Writable()
	var configuration *deviceConfigRequest
	if writable {
		configuration, _ = server.newDeviceConfigRequestUsing(authority, input, releases)
	}
	views := map[string]struct {
		view   DeviceView
		digest string
	}{}
	var viewErr error
	viewForDigest := func(id string) (DeviceView, string, error) {
		if value, ok := views[id]; ok {
			return value.view, value.digest, nil
		}
		var view DeviceView
		var digest string
		if configuration != nil {
			currentView, currentDigest, err := configuration.view(r.Context(), id)
			if err == nil {
				view, digest = currentView, currentDigest
			} else if errors.Is(err, errDeviceConfigChanged) || r.Context().Err() != nil {
				viewErr = err
				return DeviceView{}, "", err
			}
		}
		if digest == "" {
			var err error
			view, err = ProjectDeviceView(projection, id, releases...)
			if err != nil {
				return DeviceView{}, "", err
			}
			digest, err = DeviceViewDigest(view)
			if err != nil {
				return DeviceView{}, "", err
			}
		}
		views[id] = struct {
			view   DeviceView
			digest string
		}{view, digest}
		return view, digest, nil
	}
	viewFor := func(id string) (DeviceView, error) {
		view, _, err := viewForDigest(id)
		return view, err
	}
	snapshot := buildWebSnapshotUsing(projection, server.admin(r), localAdmin(r), writable, viewFor, releases...)
	server.memberSnapshot(&snapshot)
	snapshot.EndpointCertificates = webEndpointCertificates(server.Runtime.Authority.root, server.Config.ControlID, projection, server.now())
	server.websiteSnapshot(&snapshot, r, projection)
	snapshot.PolicyInvites = projectWebPolicyInvites(projection, server.now())
	if server.Runtime.Reports != nil {
		latest, err := server.Runtime.Reports.Latest(r.Context())
		if err != nil {
			return WebSnapshot{}, err
		}
		projectWebLastReportTimes(&snapshot, latest, projection)
		reports := []DeviceReport{}
		queries := []reportMeasurementQuery{}
		for _, report := range latest {
			if verifyCurrentReportUsingDigest(report, projection, viewForDigest) == nil {
				reports = append(reports, report)
				view, _, err := viewForDigest(report.DeviceID)
				if err != nil {
					return WebSnapshot{}, err
				}
				items, err := ownMeasurementQueries(view, report)
				if err != nil {
					return WebSnapshot{}, err
				}
				queries = append(queries, items...)
			}
		}
		samples, err := server.Runtime.Reports.latestMeasurements(r.Context(), projection.NetworkID, queries, server.now())
		if err != nil {
			return WebSnapshot{}, err
		}
		measurements := map[string][]WebObservation{}
		displayUntil := map[string]int64{}
		for _, report := range reports {
			_, displayUntil[report.DeviceID] = webReportTime(report, server.now())
		}
		for _, sample := range samples {
			measurements[sample.DeviceID] = append(measurements[sample.DeviceID], WebObservation{Observation: sample.Observation, CurrentUntil: min(sample.CurrentUntil, displayUntil[sample.DeviceID])})
		}
		snapshot.Paths = projectWebPathsUsing(projection, viewFor, reports...)
		projectWebObservations(&snapshot, reports, measurements, server.now())
	}
	if server.Releases != nil {
		if releaseErr != nil {
			snapshot.UIState.Warnings = append(snapshot.UIState.Warnings, WebWarning{Code: "release_catalog_unavailable", Message: "Signed release catalog or referenced artifacts could not be verified."})
		} else {
			projectReleases(&snapshot, currentRelease)
		}
	}
	if viewErr != nil {
		return WebSnapshot{}, viewErr
	}
	if err := r.Context().Err(); err != nil {
		return WebSnapshot{}, err
	}
	if configuration != nil {
		if err := configuration.current(); err != nil {
			return WebSnapshot{}, err
		}
	}
	return snapshot, nil
}

var errSnapshotAccessRemoved = errors.New("administrator authorization removed")

// A concurrent commit invalidates the entire projection. Start over once,
// including authorization and release verification. Never mix revisions or
// spin on a constantly changing authority.
func (server *Server) adminSnapshot(r *http.Request) (WebSnapshot, error) {
	value, err := server.snapshotValue(r)
	if errors.Is(err, errDeviceConfigChanged) && r.Context().Err() == nil {
		if !server.admin(r) {
			return WebSnapshot{}, errSnapshotAccessRemoved
		}
		value, err = server.snapshotValue(r)
	}
	if err == nil && !value.Capabilities.Admin {
		return WebSnapshot{}, errSnapshotAccessRemoved
	}
	return value, err
}

func (server *Server) snapshot(w http.ResponseWriter, r *http.Request) {
	value, err := server.adminSnapshot(r)
	if errors.Is(err, errSnapshotAccessRemoved) {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "control projection unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if r.Header.Get("Range") == "" && acceptsReportGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		writer := gzip.NewWriter(w)
		_ = json.NewEncoder(writer).Encode(value)
		_ = writer.Close()
		return
	}
	writeJSON(w, http.StatusOK, value)
}
func (server *Server) live(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-WebSocket-Protocol") != "loom.control.ui" {
		http.Error(w, "reload the management page for the current live projection", http.StatusBadRequest)
		return
	}
	connection, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"loom.control.ui"}, CompressionMode: websocket.CompressionNoContextTakeover})
	if err != nil {
		return
	}
	defer connection.Close(websocket.StatusNormalClosure, "")
	connection.SetReadLimit(1024)
	ctx := connection.CloseRead(r.Context())
	r = r.WithContext(ctx)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	previous := []byte(nil)
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		if !server.admin(r) {
			_ = connection.Close(websocket.StatusPolicyViolation, errSnapshotAccessRemoved.Error())
			return
		}
		value, err := server.adminSnapshot(r)
		if errors.Is(err, errSnapshotAccessRemoved) {
			_ = connection.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		if errors.Is(err, errDeviceConfigChanged) {
			// Preserve the last frame and use the normal refresh interval.
			continue
		}
		if err != nil {
			_ = connection.Close(websocket.StatusInternalError, "control projection unavailable")
			return
		}
		body, err := json.Marshal(value)
		if err != nil {
			return
		}
		message, err := encodeWebLive(previous, body)
		if err != nil {
			return
		}
		if message != nil {
			if err := connection.Write(r.Context(), websocket.MessageText, message); err != nil {
				return
			}
			previous = body
		}
	}
}
func boundedBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, controlHTTPBodyLimit))
}
func (server *Server) operation(w http.ResponseWriter, r *http.Request) {
	if !server.admin(r) {
		http.Error(w, "administrator certificate required", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); !localAdmin(r) && origin != "" && origin != "https://"+r.Host {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	body, err := boundedBody(w, r)
	if err != nil {
		http.Error(w, "operation exceeds entry-point bounds", http.StatusRequestEntityTooLarge)
		return
	}
	operation, err := DecodeOperation(body)
	if err != nil {
		if server.handleScopeNameOperation(w, r, body) || server.handleRangeOperation(w, r, body) {
			return
		}
		http.Error(w, "invalid canonical operation", http.StatusBadRequest)
		return
	}
	result, extra, err := server.HandleOperation(r.Context(), operation)
	if err != nil {
		var ownership *ScopeOwnershipConflict
		if errors.As(err, &ownership) {
			writeRangeError(w, err)
		} else {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		}
		return
	}
	// Operation readback concerns this fact, not every device's executable
	// configuration. The ordinary snapshot/live entry owns the network view.
	target, _ := result.Projection.CurrentTarget(operation.TargetKind, operation.TargetID)
	response := map[string]any{"material_id": result.MaterialID, "status": "accepted", "target": target}
	if extra != nil && extra.Invite != "" {
		response["invite"] = extra.Invite
	}
	writeJSON(w, http.StatusOK, response)
}

func (server *Server) internalMaterialsAfter(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if len(query) != 2 || len(query["key_id"]) != 1 || len(query["after"]) != 1 {
		http.Error(w, "invalid fact range", http.StatusBadRequest)
		return
	}
	keyID := query.Get("key_id")
	after, err := ParseU64(query.Get("after"))
	if err != nil || ValidateDigest(keyID) != nil {
		http.Error(w, "invalid fact range", http.StatusBadRequest)
		return
	}
	materials, err := server.Runtime.Authority.MaterialsAfter(keyID, after)
	if err != nil {
		http.Error(w, "fact range unavailable", http.StatusServiceUnavailable)
		return
	}
	body := []byte(`{"materials":[`)
	more := false
	for i, material := range materials {
		if len(body)+len(material)+32 > controlHTTPBodyLimit {
			if i == 0 {
				http.Error(w, "one fact exceeds this response boundary", http.StatusRequestEntityTooLarge)
				return
			}
			more = true
			break
		}
		if i > 0 {
			body = append(body, ',')
		}
		body = append(body, material...)
	}
	body = append(body, []byte(`],"more":`)...)
	if more {
		body = append(body, []byte("true}")...)
	} else {
		body = append(body, []byte("false}")...)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
func (server *Server) internalMaterial(w http.ResponseWriter, r *http.Request) {
	id := "sha256:" + r.PathValue("digest")
	if ValidateDigest(id) != nil {
		http.Error(w, "invalid fact ID", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet {
		body, err := server.Runtime.Authority.Material(id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		return
	}
	body, err := boundedBody(w, r)
	if err != nil {
		http.Error(w, "fact exceeds entry-point bounds", http.StatusRequestEntityTooLarge)
		return
	}
	_, actual, err := EncodeMaterialFromBytes(body)
	if err != nil || actual != id {
		http.Error(w, "fact does not match its ID", http.StatusBadRequest)
		return
	}
	if _, err := server.Runtime.Authority.PutMaterial(body); err != nil && !errors.Is(err, ErrMaterialEquivocation) {
		http.Error(w, "fact rejected", http.StatusUnprocessableEntity)
		return
	}
	writeCanonical(w, http.StatusOK, struct {
		MaterialID string `json:"material_id"`
		Status     string `json:"status"`
	}{id, "accepted"})
}

func decodeRawStrict(body []byte, value any) error {
	return DecodeCanonical(body, value, ContractDecodeLimits{MaxBytes: controlHTTPBodyLimit, MaxDepth: 64, MaxItems: 1 << 20})
}

func (server *Server) page(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		http.NotFound(writer, request)
		return
	}
	for _, prefix := range []string{"/api/", "/private/", "/loom-client/", "/device-dist/", "/act/"} {
		if strings.HasPrefix(request.URL.Path, prefix) {
			http.NotFound(writer, request)
			return
		}
	}
	allowed := map[string]bool{"/": true, "/devices": true, "/topology": true, "/routing": true,
		"/services": true, "/policies": true, "/releases": true, "/deployments": true, "/events": true, "/ssot": true}
	devicePath := strings.TrimPrefix(request.URL.Path, "/devices/")
	validDevicePath := devicePath != request.URL.Path && devicePath != "" && !strings.Contains(devicePath, "/")
	if strings.HasPrefix(devicePath, "invites/") {
		transaction := strings.TrimPrefix(devicePath, "invites/")
		validDevicePath = transaction != "" && !strings.Contains(transaction, "/")
	}
	if !allowed[request.URL.Path] && !validDevicePath {
		http.NotFound(writer, request)
		return
	}
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	writer.Header().Set("Cache-Control", "no-store")
	page := "guest.html"
	if server.admin(request) {
		page = "index.html"
	}
	serveEmbedded(writer, request, page, "text/html; charset=utf-8")
}

func secureFiles(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-cache")
		name := strings.TrimPrefix(request.URL.Path, "/")
		switch path.Ext(name) {
		case ".html":
			http.NotFound(writer, request)
			return
		case ".js", ".css", ".svg":
			if !strings.Contains(name, "/") {
				if body, err := staticFiles.ReadFile("static/" + name); err == nil {
					writer.Header().Add("Vary", "Accept-Encoding")
					if compressed, ok := staticGzip(request, body); ok {
						writer.Header().Set("Content-Encoding", "gzip")
						writer.Header().Set("Content-Length", strconv.Itoa(len(compressed)))
						http.ServeContent(writer, request, name, time.Time{}, bytes.NewReader(compressed))
						return
					}
				}
			}
		}
		next.ServeHTTP(writer, request)
	})
}

// Static compression has no retained state. Range requests keep the existing
// identity representation and FileServer's byte-range and conditional behavior.
func staticGzip(request *http.Request, body []byte) ([]byte, bool) {
	if request.Header.Get("Range") != "" || !acceptsReportGzip(request.Header.Get("Accept-Encoding")) {
		return nil, false
	}
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(body); err != nil {
		return nil, false
	}
	if err := writer.Close(); err != nil {
		return nil, false
	}
	return buffer.Bytes(), true
}

func serveEmbedded(writer http.ResponseWriter, request *http.Request, name, contentType string) {
	body, err := staticFiles.ReadFile("static/" + name)
	if err != nil {
		http.NotFound(writer, request)
		return
	}
	if contentType == "" {
		contentType = mime.TypeByExtension(path.Ext(name))
	}
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Add("Vary", "Accept-Encoding")
	if compressed, ok := staticGzip(request, body); ok {
		body = compressed
		writer.Header().Set("Content-Encoding", "gzip")
		writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	if request.Method != http.MethodHead {
		_, _ = writer.Write(body)
	}
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeCanonical(w http.ResponseWriter, status int, value any) {
	body, err := CanonicalEncode(value)
	if err != nil {
		http.Error(w, "canonical response unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
