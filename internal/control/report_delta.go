package control

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"
)

const reportLeafHeight = 4
const reportRangeSize U64 = 1 << reportLeafHeight
const reportBatchBytes = 16 << 20
const reportBatchCount = 1024
const reportScopeCount = 8

// A transport work bound, below the unchanged wire input limit. Keep room in
// one reconciliation round for verification and the durable report transaction.
const reportTransferCount = 64

// Once any original is missing, yield index work before a sparse history can
// consume the whole member attempt merely trying to fill the body batch.
const reportIndexRounds = 8

type reportScope struct {
	DeviceID      string `json:"device_id"`
	FirstSequence U64    `json:"first_sequence"`
	Height        int    `json:"height"`
}

func reportRangeStart(sequence U64) U64 {
	if sequence == 0 {
		return 0
	}
	return 1 + (sequence-1)/reportRangeSize*reportRangeSize
}
func validReportRange(device string, first U64) bool {
	return (reportScope{device, first, reportLeafHeight}).Validate() == nil
}
func (v reportScope) Validate() error {
	if ValidateID(v.DeviceID) != nil || v.FirstSequence == 0 || v.Height < reportLeafHeight || v.Height > 64 || v.Height == 64 && v.FirstSequence != 1 || v.Height < 64 && (uint64(v.FirstSequence)-1)&((uint64(1)<<v.Height)-1) != 0 {
		return errors.New("invalid report tree scope")
	}
	return nil
}
func scopeBefore(a, b reportScope) bool {
	return a.DeviceID < b.DeviceID || a.DeviceID == b.DeviceID && (a.FirstSequence < b.FirstSequence || a.FirstSequence == b.FirstSequence && a.Height > b.Height)
}
func (v reportScope) contains(other reportScope) bool {
	return v.DeviceID == other.DeviceID && other.Height < v.Height && (v.Height == 64 || (uint64(v.FirstSequence)-1)>>v.Height == (uint64(other.FirstSequence)-1)>>v.Height)
}
func (v reportScope) halves() [2]reportScope {
	h := v.Height - 1
	return [2]reportScope{{v.DeviceID, v.FirstSequence, h}, {v.DeviceID, v.FirstSequence + U64(1)<<h, h}}
}

type reportRangeSummary struct {
	DeviceID      string `json:"device_id"`
	FirstSequence U64    `json:"first_sequence"`
	Height        int    `json:"height"`
	Digest        string `json:"digest"`
}

func (v reportRangeSummary) scope() reportScope {
	return reportScope{v.DeviceID, v.FirstSequence, v.Height}
}
func (v reportRangeSummary) Validate() error {
	if v.scope().Validate() != nil || ValidateDigest(v.Digest) != nil {
		return errors.New("invalid report tree summary")
	}
	return nil
}
func summaryOf(scope reportScope, digest string) reportRangeSummary {
	return reportRangeSummary{scope.DeviceID, scope.FirstSequence, scope.Height, digest}
}

type reportRanges struct {
	Schema    int                  `json:"schema"`
	NetworkID string               `json:"network_id"`
	Ranges    []reportRangeSummary `json:"ranges"`
	Heads     []reportRangeSummary `json:"heads"`
	Pruned    []reportPruneBound   `json:"pruned,omitempty"`
}

type reportPruneBound struct {
	DeviceID string `json:"device_id"`
	Through  U64    `json:"through"`
}

func (v reportRanges) Validate() error {
	if v.Schema != 3 || ValidateID(v.NetworkID) != nil || v.Ranges == nil || v.Heads == nil || len(v.Ranges) != len(v.Heads) {
		return errors.New("invalid report tree roots")
	}
	for i, item := range v.Ranges {
		head := v.Heads[i]
		if item.Validate() != nil || item.Height != 64 || head.Validate() != nil || head.Height != reportLeafHeight || item.DeviceID != head.DeviceID || i > 0 && v.Ranges[i-1].DeviceID >= item.DeviceID {
			return errors.New("invalid or unsorted report tree roots/heads")
		}
	}
	if v.Pruned != nil && len(v.Pruned) == 0 {
		return errors.New("empty report pruning list must be omitted")
	}
	for i, bound := range v.Pruned {
		if ValidateID(bound.DeviceID) != nil || bound.Through == 0 || bound.Through%reportRangeSize != 0 || i > 0 && v.Pruned[i-1].DeviceID >= bound.DeviceID {
			return errors.New("invalid or unsorted report pruning boundary")
		}
		position := sort.Search(len(v.Heads), func(i int) bool { return v.Heads[i].DeviceID >= bound.DeviceID })
		if position == len(v.Heads) || v.Heads[position].DeviceID != bound.DeviceID || bound.Through >= v.Heads[position].FirstSequence {
			return errors.New("report pruning boundary reaches or lacks a highest leaf")
		}
	}
	return nil
}

type reportRangesRequest struct {
	Schema int           `json:"schema"`
	Ranges []reportScope `json:"ranges"`
}

func (v reportRangesRequest) Validate() error {
	if v.Schema != 3 || len(v.Ranges) == 0 || len(v.Ranges) > reportScopeCount {
		return errors.New("invalid report tree request")
	}
	for i, s := range v.Ranges {
		if s.Validate() != nil || i > 0 && !scopeBefore(v.Ranges[i-1], s) {
			return errors.New("invalid or unsorted report tree scopes")
		}
	}
	return nil
}

type reportRangeIDs struct {
	DeviceID      string               `json:"device_id"`
	FirstSequence U64                  `json:"first_sequence"`
	Height        int                  `json:"height"`
	Children      []reportRangeSummary `json:"children"`
	ReportIDs     []string             `json:"report_ids"`
}

func (v reportRangeIDs) scope() reportScope {
	return reportScope{v.DeviceID, v.FirstSequence, v.Height}
}
func validateReportIDs(ids []string) error {
	if ids == nil {
		return errors.New("missing report IDs")
	}
	for i, id := range ids {
		if ValidateDigest(id) != nil || i > 0 && ids[i-1] >= id {
			return errors.New("report IDs are not uniquely sorted")
		}
	}
	return nil
}
func (v reportRangeIDs) Validate() error {
	scope := v.scope()
	if scope.Validate() != nil || v.Children == nil || v.ReportIDs == nil || len(v.Children) > 2 {
		return errors.New("invalid report tree expansion")
	}
	if scope.Height == reportLeafHeight && len(v.Children) != 0 || scope.Height > reportLeafHeight && len(v.ReportIDs) != 0 {
		return errors.New("report leaf and branch differ")
	}
	seen := map[string]bool{}
	for _, id := range v.ReportIDs {
		if ValidateDigest(id) != nil || seen[id] {
			return errors.New("invalid or repeated report IDs")
		}
		seen[id] = true
	}
	prior := -1
	for _, child := range v.Children {
		if child.Validate() != nil || !scope.contains(child.scope()) {
			return errors.New("report child is outside its parent")
		}
		half := int(((uint64(child.FirstSequence) - 1) >> (scope.Height - 1)) & 1)
		if half <= prior {
			return errors.New("report children are repeated or unsorted")
		}
		prior = half
	}
	return nil
}

type reportIDs struct {
	Schema    int              `json:"schema"`
	NetworkID string           `json:"network_id"`
	Ranges    []reportRangeIDs `json:"ranges"`
}

func (v reportIDs) Validate() error {
	if v.Schema != 3 || ValidateID(v.NetworkID) != nil || len(v.Ranges) == 0 || len(v.Ranges) > reportScopeCount {
		return errors.New("invalid report tree expansion response")
	}
	seen := map[string]bool{}
	for i, item := range v.Ranges {
		if item.Validate() != nil || i > 0 && !scopeBefore(v.Ranges[i-1].scope(), item.scope()) {
			return errors.New("invalid or unsorted report expansions")
		}
		for _, id := range item.ReportIDs {
			if seen[id] {
				return errors.New("one report ID occurs in different leaves")
			}
			seen[id] = true
		}
	}
	return nil
}

type reportBatchRequest struct {
	Schema    int      `json:"schema"`
	ReportIDs []string `json:"report_ids"`
}

func (v reportBatchRequest) Validate() error {
	if v.Schema != 3 || len(v.ReportIDs) == 0 || len(v.ReportIDs) > reportBatchCount {
		return errors.New("invalid report batch")
	}
	return validateReportIDs(v.ReportIDs)
}

type reportBatch struct {
	Schema  int            `json:"schema"`
	Reports []DeviceReport `json:"reports"`
}

func (v reportBatch) Validate() error {
	if v.Schema != 3 || len(v.Reports) == 0 || len(v.Reports) > reportBatchCount {
		return errors.New("invalid report batch")
	}
	prior := ""
	for _, report := range v.Reports {
		body, err := CanonicalEncode(report)
		if err != nil || len(body) > controlHTTPBodyLimit {
			return errors.New("invalid report batch member")
		}
		id := ReleaseDigest(body)
		if id <= prior {
			return errors.New("report batch is not in unique content ID order")
		}
		prior = id
	}
	return nil
}

type storedReportRange struct {
	network string
	scope   reportScope
}

func sortedReportIDs[T any](values map[string]T) []string {
	ids := make([]string, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
func (runtime *Runtime) peerReportJSON(ctx context.Context, member Member, method, path string, body []byte, result any, limit int) error {
	raw, err := runtime.peerBody(ctx, member, method, path, body)
	if err != nil {
		return err
	}
	return DecodeCanonical(raw, result, ContractDecodeLimits{MaxBytes: limit, MaxDepth: 128, MaxItems: len(raw)})
}

// A notification says only that another pull ended. Committed originals remain
// the source of truth. A slow member cannot serialize other members' transfers.
func (runtime *Runtime) awaitReportTransfer(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runtime.reportTransferMu.Lock()
	done := runtime.reportTransferDone
	if done == nil {
		done = make(chan struct{})
		runtime.reportTransferDone = done
		runtime.reportTransferMu.Unlock()
		return func() {
			runtime.reportTransferMu.Lock()
			runtime.reportTransferDone = nil
			close(done)
			runtime.reportTransferMu.Unlock()
		}, nil
	}
	runtime.reportTransferMu.Unlock()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
	case <-timer.C:
	}
	return func() {}, nil
}

func (runtime *Runtime) reportExpander(member Member) reportRangeExpander {
	return func(ctx context.Context, scopes []reportScope) (reportIDs, error) {
		body, err := CanonicalEncode(reportRangesRequest{3, scopes})
		if err != nil {
			return reportIDs{}, err
		}
		var value reportIDs
		err = runtime.peerReportJSON(ctx, member, http.MethodPost, "/internal/report-ids", body, &value, maxControlInputBytes)
		return value, err
	}
}

func (runtime *Runtime) reconcileReports(ctx context.Context, member Member) error {
	if runtime.Reports == nil {
		return errors.New("local report history unavailable")
	}
	projection := runtime.Authority.Snapshot()
	var remote reportRanges
	if err := runtime.peerReportJSON(ctx, member, http.MethodGet, "/internal/report-ranges", nil, &remote, maxControlInputBytes); err != nil {
		return err
	}
	if remote.NetworkID != projection.NetworkID {
		return errors.New("peer report tree belongs to another network")
	}
	local, err := runtime.Reports.reportRanges(ctx, projection)
	if err != nil {
		return err
	}
	pruned := map[string]U64{}
	for _, ranges := range []reportRanges{local, remote} {
		for _, bound := range ranges.Pruned {
			pruned[bound.DeviceID] = max(pruned[bound.DeviceID], bound.Through)
		}
	}
	localExpand := reportRangeExpander(func(ctx context.Context, scopes []reportScope) (reportIDs, error) {
		return runtime.Reports.expandReportTree(ctx, projection, scopes)
	})
	remoteExpand := runtime.reportExpander(member)
	outgoing, err := runtime.outgoingReportRanges(ctx, projection, remote)
	if err != nil {
		return err
	}
	heads, historical := []reportRangeSummary{}, []reportRangeSummary{}
	for _, item := range outgoing {
		if item.Height == reportLeafHeight {
			heads = append(heads, item)
		} else {
			historical = append(historical, item)
		}
	}
	// Reserve room for local latest leaves. Defer ambiguous outgoing history
	// until incoming originals are durable: proving that an old local tree is
	// merely a subset must not block receiving the peer's latest report.
	sendBudget, receiveBudget := &reportDifferenceBudget{}, &reportDifferenceBudget{}
	push, err := missingReportIDs(ctx, projection, heads, reportTransferCount/2, localExpand, remoteExpand, sendBudget, pruned)
	if err != nil {
		return err
	}
	pending := []reportRangeSummary{}
	for _, head := range remote.Heads {
		digest, err := runtime.Reports.reportTreeDigest(ctx, projection.NetworkID, head.scope())
		if err != nil {
			return err
		}
		if digest != head.Digest {
			pending = append(pending, head)
		}
	}
	for i, root := range remote.Ranges {
		matched, err := runtime.Reports.reportPrefixMatches(ctx, projection.NetworkID, root, remote.Heads[i])
		if err != nil {
			return err
		}
		if !matched {
			pending = append(pending, root)
		}
	}
	pull, err := missingReportIDs(ctx, projection, pending, reportTransferCount-len(push), remoteExpand, localExpand, receiveBudget, pruned)
	if err != nil {
		return err
	}
	pulled := 0
	if len(pull) > 0 {
		pulled, err = runtime.pullReportOriginals(ctx, member, projection, pull)
		if err != nil {
			return err
		}
	}
	remaining := min(reportTransferCount/2, reportTransferCount-pulled)
	if len(push) < remaining && len(historical) > 0 {
		extra, err := missingReportIDs(ctx, projection, historical, remaining-len(push), localExpand, remoteExpand, sendBudget, pruned)
		if err != nil {
			return err
		}
		for id, scope := range extra {
			push[id] = scope
		}
	}
	if len(push) > 0 {
		return runtime.pushReportOriginals(ctx, member, push)
	}
	return nil
}

func (runtime *Runtime) outgoingReportRanges(ctx context.Context, projection Projection, remote reportRanges) ([]reportRangeSummary, error) {
	local, err := runtime.Reports.reportRanges(ctx, projection)
	if err != nil {
		return nil, err
	}
	positions := map[string]int{}
	for i, root := range remote.Ranges {
		positions[root.DeviceID] = i
	}
	pending, historical := []reportRangeSummary{}, []reportRangeSummary{}
	for i, root := range local.Ranges {
		position, found := positions[root.DeviceID]
		if found && root.Digest == remote.Ranges[position].Digest {
			continue
		}
		pending = append(pending, local.Heads[i])
		if found && local.Heads[i].FirstSequence <= remote.Heads[position].FirstSequence {
			matched, err := runtime.Reports.reportPrefixMatches(ctx, projection.NetworkID, remote.Ranges[position], remote.Heads[position])
			if err != nil {
				return nil, err
			}
			if matched {
				continue
			}
		}
		historical = append(historical, root)
	}
	return append(pending, historical...), nil
}

func (runtime *Runtime) pullReportOriginals(ctx context.Context, member Member, projection Projection, wanted map[string]reportScope) (int, error) {
	release, err := runtime.awaitReportTransfer(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	ordered := sortedReportIDs(wanted)
	known, err := runtime.Reports.knownReports(ctx, ordered)
	if err != nil {
		return 0, err
	}
	missing := make([]string, 0, len(ordered))
	for _, id := range ordered {
		if report, ok := known[id]; ok {
			scope := wanted[id]
			if report.NetworkID != projection.NetworkID || report.DeviceID != scope.DeviceID || reportRangeStart(report.ReportSequence) != scope.FirstSequence {
				return 0, errors.New("concurrently received report differs from peer leaf")
			}
			continue
		}
		missing = append(missing, id)
	}
	ordered = missing
	if len(ordered) == 0 {
		return 0, nil
	}
	body, err := CanonicalEncode(reportBatchRequest{3, ordered})
	if err != nil {
		return 0, err
	}
	var batch reportBatch
	if err := runtime.peerReportJSON(ctx, member, http.MethodPost, "/internal/reports", body, &batch, reportBatchBytes); err != nil {
		return 0, err
	}
	if len(batch.Reports) > len(ordered) {
		return 0, errors.New("peer supplied unrequested reports")
	}
	for i, report := range batch.Reports {
		raw, err := CanonicalEncode(report)
		scope := wanted[ordered[i]]
		if err != nil || ReleaseDigest(raw) != ordered[i] || report.NetworkID != projection.NetworkID || report.DeviceID != scope.DeviceID || reportRangeStart(report.ReportSequence) != scope.FirstSequence {
			return 0, errors.New("peer report differs from requested content or leaf")
		}
	}
	if err := runtime.Reports.mergeReportHistory(ctx, batch.Reports, runtime.Authority.Snapshot()); err != nil && !errors.Is(err, ErrReportEquivocation) {
		return 0, err
	}
	return len(batch.Reports), nil
}
