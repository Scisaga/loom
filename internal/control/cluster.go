package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Runtime uses the same local authority with or without an attached private
// transport. Transport availability is not signing authority or a quorum.
type Runtime struct {
	Config    NodeConfig
	Authority *Authority
	Reports   *ObservationStore
	Channel   *PrivateChannel
	stop      chan struct{}
	done      chan struct{}
	wake      chan struct{}
	once      sync.Once
	now       func() time.Time

	reportTransferMu   sync.Mutex
	reportTransferDone chan struct{}
}

func OpenRuntime(root string, channel *PrivateChannel) (*Runtime, error) {
	return openRuntime(root, func(NodeConfig) (*PrivateChannel, error) { return channel, nil })
}

// OpenRuntimeWithPrivateChannel verifies the local authority and opens its
// report owner before constructing optional network execution adapters.
func OpenRuntimeWithPrivateChannel(root string, config PrivateChannelConfig) (*Runtime, error) {
	return openRuntime(root, func(node NodeConfig) (*PrivateChannel, error) { return OpenPrivateChannel(config, node) })
}

func openRuntime(root string, openChannel func(NodeConfig) (*PrivateChannel, error)) (*Runtime, error) {
	config, err := LoadNodeConfig(root)
	if err != nil {
		return nil, err
	}
	a, err := OpenAuthority(root)
	if err != nil {
		return nil, err
	}
	if _, err := activeLocalMember(config, a.Snapshot().Config); err != nil {
		return nil, err
	}
	reports, err := openObservationStore(root, a.reportVerificationKeys)
	if err != nil {
		return nil, err
	}
	channel, err := openChannel(config)
	if err != nil {
		return nil, errors.Join(err, reports.Close())
	}
	runtime := &Runtime{Config: config, Authority: a, Reports: reports, Channel: channel, stop: make(chan struct{}), done: make(chan struct{}), wake: make(chan struct{}, 1)}
	if channel != nil {
		channel.AttachAuthority(a)
		go runtime.reconcileLoop()
	} else {
		close(runtime.done)
	}
	return runtime, nil
}
func (runtime *Runtime) Close() error {
	runtime.once.Do(func() { close(runtime.stop) })
	<-runtime.done
	return runtime.Reports.Close()
}
func (runtime *Runtime) Writable() bool {
	return runtime.Authority != nil && runtime.Authority.signingReady(runtime.Config)
}
func (runtime *Runtime) Submit(ctx context.Context, body []byte) (Submission, error) {
	return runtime.submitChecked(ctx, body, nil)
}

func (runtime *Runtime) submitChecked(ctx context.Context, body []byte, check func(Projection) error) (Submission, error) {
	operation, err := DecodeOperation(body)
	if err != nil {
		return Submission{}, err
	}
	result, err := runtime.Authority.submitChecked(ctx, operation, runtime.Config, check)
	if err != nil {
		return Submission{}, err
	}
	runtime.wakeReplication()
	return result, nil
}
func (runtime *Runtime) wakeReplication() {
	if runtime.Channel != nil {
		select {
		case runtime.wake <- struct{}{}:
		default:
		}
	}
}
func (a *Authority) signingReady(config NodeConfig) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.blocked != nil {
		return false
	}
	member, err := activeLocalMember(config, a.projection.Config)
	if err != nil {
		return false
	}
	keyID, err := KeyID(member.PublicKey)
	if err != nil {
		return false
	}
	if _, stopped, err := a.stoppedOrdinaryKey(keyID); err != nil || stopped {
		return false
	}
	sequence := U64(0)
	for _, frontier := range a.projection.Frontier {
		if frontier.KeyID == keyID {
			sequence = frontier.Sequence
		}
	}
	for _, m := range a.materials {
		if m.IssuerKeyID == keyID && m.Sequence > sequence {
			return false
		}
	}
	return true
}
func (runtime *Runtime) reconcileLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	runtime.reconcilePeers(ticker.C)
}

// Connections belong to current members; only calls have an in-flight lifetime.
// Membership and missing originals are reread on every attempt.
func (runtime *Runtime) reconcilePeers(ticks <-chan time.Time) {
	defer close(runtime.done)
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	inflight := map[string]*memberCall{}
	defer func() {
		cancel()
		workers.Wait()
		for _, active := range inflight {
			active.close()
		}
	}()
	for {
		select {
		case <-runtime.stop:
			return
		default:
		}
		_, configurationChanged := runtime.Authority.deviceConfigurationChanges()
		members := map[string]Member{}
		config := runtime.Authority.Snapshot().Config
		for _, member := range config.Members {
			if member.ControlID != runtime.Config.ControlID {
				members[member.ControlID] = member
			}
		}
		for id, active := range inflight {
			member, present := members[id]
			eligible := present && member == active.member
			if !eligible {
				active.stop()
			}
			select {
			case <-active.done:
				active.done = nil
				active.finishAttempt(runtime, eligible)
			default:
			}
			if !eligible {
				checking := false
				if active.direct != nil {
					select {
					case <-active.direct.done:
					default:
						checking = true
					}
				}
				if active.done == nil && !checking {
					active.close()
					delete(inflight, id)
				}
			}
		}
		// Use the canonical member order, with at most one call per control.
		// A slow member must not gate the next attempt of an available member.
		for _, member := range config.Members {
			active := inflight[member.ControlID]
			if _, eligible := members[member.ControlID]; !eligible || active != nil && active.member != member {
				continue
			}
			if active == nil {
				clients, err := runtime.memberClients(member)
				if err != nil {
					log.Printf("private member transport unavailable: %v", err)
					continue
				}
				memberCtx, memberStop := context.WithCancel(ctx)
				active = &memberCall{member: member, ctx: memberCtx, stop: memberStop, http: clients}
				inflight[member.ControlID] = active
			}
			active.checkDirect(runtime, &workers)
			if active.done != nil {
				continue
			}
			scope := active.attemptScope()
			peerCtx, peerCancel := context.WithCancel(active.ctx)
			active.done = make(chan struct{})
			finished := active.done
			inputRevision, _ := runtime.Authority.deviceConfigurationChanges()
			scope.factsChanged = active.notifiedRevision != inputRevision
			active.notifiedRevision = inputRevision
			peerCtx = context.WithValue(peerCtx, memberHTTPAttemptKey{}, scope)
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() {
					close(finished)
					current, _ := runtime.Authority.deviceConfigurationChanges()
					if current != inputRevision {
						select {
						case runtime.wake <- struct{}{}:
						default:
						}
					}
				}()
				defer peerCancel()
				active.result = runtime.reconcilePeerAttempt(peerCtx, member)
				if active.result != nil && peerCtx.Err() == nil {
					log.Printf("private control synchronization unavailable for member %s: %v", member.ControlID, active.result)
				}
			}()
		}
		select {
		case <-runtime.stop:
			return
		case <-runtime.wake:
		case <-configurationChanged:
		case <-ticks:
		}
	}
}

func (runtime *Runtime) reconcilePeerAttempt(ctx context.Context, member Member) error {
	// Frontier, ranges, IDs and originals retain the existing combined budget.
	// Cancelling the runtime or replacing this member also ends the attempt.
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if _, ok := ctx.Value(memberHTTPAttemptKey{}).(memberHTTPAttempt); !ok {
		clients, err := runtime.memberClients(member)
		if err != nil {
			return err
		}
		defer clients.close()
		ctx = context.WithValue(ctx, memberHTTPAttemptKey{}, clients)
	}
	return runtime.reconcilePeer(ctx, member)
}

// Current-member transport resources, never a sync cursor or authorization cache.
type memberHTTPAttemptKey struct{}
type memberHTTPAttempt struct {
	member       Member
	client       *http.Client
	proof        *http.Client
	factsChanged bool
}

func (clients memberHTTPAttempt) close() {
	clients.client.CloseIdleConnections()
	clients.proof.CloseIdleConnections()
}

func (runtime *Runtime) memberClients(member Member) (memberHTTPAttempt, error) {
	if runtime.Channel == nil {
		return memberHTTPAttempt{}, errors.New("private member transport is unavailable")
	}
	client, err := runtime.Channel.peerClient(member.NodeID)
	if err != nil {
		return memberHTTPAttempt{}, err
	}
	proof, err := runtime.Channel.peerClientFor(member.NodeID, true)
	if err != nil {
		client.CloseIdleConnections()
		return memberHTTPAttempt{}, err
	}
	runtime.retainMemberClient(client)
	proof.Transport.(controlProofRoundTripper).transport.(*memberHTTPTransport).transport.DisableKeepAlives = false
	return memberHTTPAttempt{member: member, client: client, proof: proof}, nil
}

func frontierFor(values []FactFrontier, keyID string) FactFrontier {
	for _, value := range values {
		if value.KeyID == keyID {
			return value
		}
	}
	return FactFrontier{KeyID: keyID, Sequence: 0, TipMaterialID: emptyAuthorityChainID()}
}
func validateRemoteFrontier(values []FactFrontier) error {
	for i, value := range values {
		if ValidateDigest(value.KeyID) != nil || ValidateDigest(value.TipMaterialID) != nil || i > 0 && values[i-1].KeyID >= value.KeyID || value.Sequence == 0 && value.TipMaterialID != emptyAuthorityChainID() {
			return errors.New("peer fact frontier is invalid")
		}
	}
	return nil
}
func (runtime *Runtime) reconcilePeer(ctx context.Context, member Member) error {
	var remoteRange InternetRangeFrontier
	remote, confirmed, noConflicts, err := runtime.peerFrontier(ctx, member, &remoteRange)
	if err != nil || !confirmed {
		// A denied ordinary read can be the only remaining withdrawal signal.
		// Never consume the provisional frontier before the full proof path.
		if err := runtime.reconcileControlProof(ctx, member); err != nil {
			return err
		}
		remote, err = runtime.peerFullFrontier(ctx, member, &remoteRange)
		if err != nil {
			return err
		}
		noConflicts = false
	}
	if remote == nil {
		return errors.New("peer frontier is missing")
	}
	if err := validateRemoteFrontier(remote); err != nil {
		return err
	}
	if remoteRange.Sequence != 0 {
		if err := runtime.reconcileInternetRanges(ctx, member, remoteRange); err != nil {
			return err
		}
	}
	runtime.Authority.mu.RLock()
	localRange := runtime.Authority.internetRanges.frontier
	runtime.Authority.mu.RUnlock()
	if err := runtime.pushInternetRanges(ctx, member, remote, remoteRange, localRange, nil); err != nil {
		return err
	}
	conflicts, err := runtime.Authority.materialConflictsAfter("")
	if err != nil {
		return err
	}
	if !noConflicts || len(conflicts.MaterialIDs) > 0 {
		changed, err := runtime.exchangeMaterialConflicts(ctx, member, remote)
		if err != nil {
			return err
		}
		if changed {
			if err := runtime.peerJSON(ctx, member, http.MethodGet, "/internal/frontier", nil, &remote); err != nil {
				return err
			}
			if err := validateRemoteFrontier(remote); err != nil {
				return err
			}
		}
	}
	for _, tip := range remote {
		local := frontierFor(runtime.Authority.Frontier(), tip.KeyID)
		if tip.Sequence > 0 && tip.Sequence <= local.Sequence {
			id, err := runtime.Authority.materialAtSequence(tip.KeyID, tip.Sequence)
			if err != nil {
				return err
			}
			if id != tip.TipMaterialID {
				if err := runtime.fetchMaterial(ctx, member, tip.TipMaterialID); err != nil {
					return err
				}
				return errors.New("peer has a conflicting signed fact frontier")
			}
		}
		for tip.Sequence > local.Sequence {
			path := "/internal/materials?key_id=" + url.QueryEscape(tip.KeyID) + "&after=" + fmt.Sprint(uint64(local.Sequence))
			var batch struct {
				Materials []json.RawMessage `json:"materials"`
				More      bool              `json:"more"`
			}
			if err := runtime.peerJSON(ctx, member, http.MethodGet, path, nil, &batch); err != nil {
				return err
			}
			if len(batch.Materials) == 0 {
				return errors.New("peer material batch made no progress")
			}
			last := local.Sequence
			for _, body := range batch.Materials {
				material, err := DecodeMaterial(body)
				if err != nil {
					return err
				}
				if material.IssuerKeyID != tip.KeyID || material.Sequence <= last {
					return errors.New("peer material batch is not ordered for the requested signing key")
				}
				last = material.Sequence
				if _, err := runtime.Authority.PutMaterial(body); err != nil {
					return err
				}
			}
			if err := runtime.fillDependencies(ctx, member); err != nil {
				return err
			}
			next := frontierFor(runtime.Authority.Frontier(), tip.KeyID)
			if next.Sequence <= local.Sequence {
				return errors.New("peer material prefix remains unresolved")
			}
			local = next
			if !batch.More {
				if local.Sequence < tip.Sequence {
					return errors.New("peer batch ended before its advertised frontier")
				}
				break
			}
		}
		if tip.Sequence > 0 {
			id, err := runtime.Authority.materialAtSequence(tip.KeyID, tip.Sequence)
			if err != nil {
				return err
			}
			if id != tip.TipMaterialID {
				if err := runtime.fetchMaterial(ctx, member, tip.TipMaterialID); err != nil {
					return err
				}
				return errors.New("peer batch does not match its advertised signed frontier")
			}
		}
	}
	if err := runtime.fillDependencies(ctx, member); err != nil {
		return err
	}
	if err := runtime.pushMaterialPrefixes(ctx, member, remote, nil); err != nil {
		return err
	}
	return runtime.reconcileReports(ctx, member)
}
func (runtime *Runtime) fillDependencies(ctx context.Context, member Member) error {
	fetched := map[string]bool{}
	for {
		missing, err := runtime.Authority.PendingDependencies()
		if err != nil {
			return err
		}
		if len(missing) == 0 {
			return nil
		}
		progress := false
		for _, id := range missing {
			if fetched[id] {
				continue
			}
			fetched[id] = true
			if err := runtime.fetchMaterial(ctx, member, id); err != nil && !errors.Is(err, ErrMaterialEquivocation) {
				return err
			}
			progress = true
		}
		if !progress {
			return errors.New("peer dependencies remain unresolved")
		}
	}
}
func (runtime *Runtime) fetchMaterial(ctx context.Context, member Member, id string) error {
	if ValidateDigest(id) != nil {
		return errors.New("invalid missing material ID")
	}
	body, err := runtime.peerBody(ctx, member, http.MethodGet, "/internal/materials/"+strings.TrimPrefix(id, "sha256:"), nil)
	if err != nil {
		return err
	}
	_, actual, err := EncodeMaterialFromBytes(body)
	if err != nil || actual != id {
		return errors.New("peer material does not match requested ID")
	}
	_, err = runtime.Authority.PutMaterial(body)
	return err
}
func (runtime *Runtime) peerJSON(ctx context.Context, member Member, method, path string, body []byte, result any) error {
	raw, err := runtime.peerBody(ctx, member, method, path, body)
	if err != nil {
		return err
	}
	if result == nil {
		return nil
	}
	parsed, err := parseContractJSON(raw, ContractDecodeLimits{MaxBytes: 64 << 20, MaxDepth: 256, MaxItems: 1 << 20})
	if err != nil || !bytes.Equal(appendContractJSON(nil, parsed), raw) {
		return errors.New("peer response is not canonical JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(result)
}
func (runtime *Runtime) peerBody(ctx context.Context, member Member, method, path string, body []byte) ([]byte, error) {
	var knownProof []byte
	var proofETag string
	header := http.Header{}
	proofOnly := method == http.MethodGet && path == "/internal/control-proof"
	if proofOnly {
		proof, err := runtime.Authority.ControlProof()
		if err != nil {
			return nil, err
		}
		knownProof, proofETag, err = controlProofRepresentation(proof)
		if err != nil {
			return nil, err
		}
		header.Set("If-None-Match", proofETag)
	}
	return runtime.peerRead(ctx, member, method, path, body, header, func(response *http.Response) ([]byte, error) {
		if proofOnly && response.StatusCode == http.StatusNotModified {
			if !confirmedRepresentation(response, proofETag) {
				return nil, errors.New("unchanged member proof was not confirmed")
			}
			return knownProof, nil
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("private member request failed: HTTP %d", response.StatusCode)
		}
		limit := 64 << 20
		if path == "/internal/reports" {
			limit = reportBatchBytes
		}
		return readPeerResponseBody(response, limit)
	})
}

func confirmedRepresentation(response *http.Response, etag string) bool {
	body, err := readPeerResponseBody(response, 1)
	return err == nil && len(body) == 0 && len(response.Header.Values("ETag")) == 1 && response.Header.Get("ETag") == etag
}

// The callback consumes the response while its body and any request-owned
// transport remain open. Every entry retains the same member/TLS checks.
func (runtime *Runtime) peerRead(ctx context.Context, member Member, method, path string, body []byte, header http.Header, consume func(*http.Response) ([]byte, error)) ([]byte, error) {
	if runtime.Channel == nil {
		return nil, errors.New("private member transport is unavailable")
	}
	current := false
	for _, candidate := range runtime.Authority.Snapshot().Config.Members {
		if candidate == member {
			current = true
			break
		}
	}
	if !current {
		return nil, errors.New("peer is no longer a control member")
	}
	proofOnly := method == http.MethodGet && path == "/internal/control-proof"
	var client *http.Client
	if attempt, ok := ctx.Value(memberHTTPAttemptKey{}).(memberHTTPAttempt); ok {
		if attempt.member != member {
			return nil, errors.New("member request differs from its connection scope")
		}
		client = attempt.client
		if proofOnly {
			client = attempt.proof
		}
	}
	reusedScope := client != nil
	if client == nil {
		var err error
		client, err = runtime.Channel.peerClientFor(member.NodeID, proofOnly)
		if err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()
	}
	// NodeID is an opaque domain ID, not a DNS name or a URL component. The
	// member is already fixed by peerClient and its authenticated dial closure.
	request, err := http.NewRequestWithContext(ctx, method, "https://control.loom"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	for name, values := range header {
		request.Header[name] = append([]string(nil), values...)
	}
	if path == "/internal/report-ranges" || path == "/internal/report-ids" || path == "/internal/reports" {
		request.Header.Set("Accept-Encoding", "gzip")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if reusedScope {
		if response.TLS == nil {
			return nil, errors.New("member response has no TLS identity")
		}
		// A connection established earlier cannot preserve an
		// expired certificate or a peer key removed by a concurrent proof.
		if err := runtime.Channel.relayTargetTLS(member.NodeID, controlALPN, proofOnly).VerifyConnection(*response.TLS); err != nil {
			return nil, err
		}
	}
	return consume(response)
}

// Limit the encoded stream as well as its decoded canonical body. HTTP's
// automatic inflater is disabled so empty or malformed gzip members cannot
// evade the existing byte budget while producing little decoded output.
func readPeerResponseBody(response *http.Response, limit int) ([]byte, error) {
	if response.ContentLength > int64(limit) {
		return nil, errors.New("peer encoded response exceeds its resource bound")
	}
	wire := &io.LimitedReader{R: response.Body, N: int64(limit) + 1}
	var reader io.Reader = wire
	switch response.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		decoded, err := gzip.NewReader(wire)
		if err != nil {
			return nil, err
		}
		defer decoded.Close()
		reader = decoded
	default:
		return nil, errors.New("unsupported peer response encoding")
	}
	raw, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if wire.N == 0 || len(raw) > limit {
		return nil, errors.New("peer response exceeds its resource bound")
	}
	return raw, nil
}
