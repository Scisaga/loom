package control

import (
	"context"
	"errors"
	"sort"
)

// The expansion already contains the committed child digests. Lift compressed
// children through empty siblings using the same original sparse-tree algebra.
func expandedReportDigest(value reportRangeIDs) (string, error) {
	if err := value.Validate(); err != nil {
		return "", err
	}
	if value.Height == reportLeafHeight {
		if len(value.ReportIDs) == 0 {
			return "", nil
		}
		ids := append([]string{}, value.ReportIDs...)
		sort.Strings(ids)
		body, err := CanonicalEncode(ids)
		if err != nil {
			return "", err
		}
		return ReleaseDigest(body), nil
	}
	if len(value.Children) == 0 {
		return "", nil
	}
	halves := value.scope().halves()
	digests := [2]string{}
	for _, child := range value.Children {
		scope, digest := child.scope(), child.Digest
		half := int(((uint64(scope.FirstSequence) - 1) >> (value.Height - 1)) & 1)
		for scope.Height < halves[half].Height {
			parent := parentReportScope(scope)
			if scope == parent.halves()[0] {
				digest = reportParentDigest(digest, "")
			} else {
				digest = reportParentDigest("", digest)
			}
			scope = parent
		}
		digests[half] = digest
	}
	return reportParentDigest(digests[0], digests[1]), nil
}

type reportRangeExpander func(context.Context, []reportScope) (reportIDs, error)

// Only the metadata-work counters of this direction in this one attempt.
type reportDifferenceBudget struct {
	rounds int
	found  bool
}

func checkedReportExpansion(value reportIDs, network string, scopes []reportScope) error {
	if err := value.Validate(); err != nil {
		return err
	}
	if value.NetworkID != network || len(value.Ranges) != len(scopes) {
		return errors.New("peer report tree differs from requested scope")
	}
	for i, item := range value.Ranges {
		if item.scope() != scopes[i] {
			return errors.New("peer report tree differs from requested scope")
		}
	}
	return nil
}

// Both directions select missing originals from the same bounded tree walk.
// Readers are this attempt's local index or its authenticated member transport;
// neither the pending ranges nor the returned IDs survive the attempt.
func missingReportIDs(ctx context.Context, projection Projection, pending []reportRangeSummary, limit int, source, destination reportRangeExpander, budget *reportDifferenceBudget, pruned ...map[string]U64) (map[string]reportScope, error) {
	wanted := map[string]reportScope{}
	queued, visited := map[reportScope]bool{}, map[reportScope]bool{}
	for _, item := range pending {
		queued[item.scope()] = true
	}
	for len(pending) > 0 && len(wanted) < limit && (!budget.found || budget.rounds < reportIndexRounds) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		items := map[reportScope]reportRangeSummary{}
		scopes := []reportScope{}
		for len(pending) > 0 && len(scopes) < reportScopeCount {
			item := pending[0]
			pending = pending[1:]
			scope := item.scope()
			if visited[scope] {
				continue
			}
			visited[scope] = true
			if _, ok := identityFor(projection, scope.DeviceID); !ok || item.Validate() != nil {
				return nil, errors.New("peer report tree is outside current authorization")
			}
			if len(pruned) > 0 && scope.Height < 64 {
				through := pruned[0][scope.DeviceID]
				// Subtraction avoids wrapping the final uint64 subtree's end.
				if through >= scope.FirstSequence && through-scope.FirstSequence >= (U64(1)<<scope.Height)-1 {
					continue
				}
			}
			scopes = append(scopes, scope)
			items[scope] = item
		}
		if len(scopes) == 0 {
			continue
		}
		sort.Slice(scopes, func(i, j int) bool { return scopeBefore(scopes[i], scopes[j]) })
		known, err := destination(ctx, scopes)
		budget.rounds++
		if err != nil {
			return nil, err
		}
		if err := checkedReportExpansion(known, projection.NetworkID, scopes); err != nil {
			return nil, err
		}
		selected := []reportScope{}
		knownByScope := map[reportScope]reportRangeIDs{}
		for _, value := range known.Ranges {
			digest, err := expandedReportDigest(value)
			if err != nil {
				return nil, err
			}
			knownByScope[value.scope()] = value
			if digest != items[value.scope()].Digest {
				selected = append(selected, value.scope())
			}
		}
		if len(selected) == 0 {
			continue
		}
		originals, err := source(ctx, selected)
		if err != nil {
			return nil, err
		}
		if err := checkedReportExpansion(originals, projection.NetworkID, selected); err != nil {
			return nil, err
		}
		byScope := map[reportScope][]string{}
		children := []reportRangeSummary{}
		for _, value := range originals.Ranges {
			present := map[string]bool{}
			for _, id := range knownByScope[value.scope()].ReportIDs {
				present[id] = true
			}
			for _, id := range value.ReportIDs {
				if !present[id] {
					byScope[value.scope()] = append(byScope[value.scope()], id)
				}
			}
			children = append(children, value.Children...)
		}
		for position := 0; len(wanted) < limit; position++ {
			remaining := false
			for _, scope := range selected {
				ids := byScope[scope]
				if position >= len(ids) {
					continue
				}
				remaining = true
				id := ids[position]
				if prior, ok := wanted[id]; ok && prior != scope {
					return nil, errors.New("peer assigned one report to different leaves")
				}
				wanted[id] = scope
				budget.found = true
				if len(wanted) == limit {
					break
				}
			}
			if !remaining {
				break
			}
		}
		sort.Slice(children, func(i, j int) bool {
			a, b := children[i].scope(), children[j].scope()
			return a.DeviceID < b.DeviceID || a.DeviceID == b.DeviceID && (a.FirstSequence > b.FirstSequence || a.FirstSequence == b.FirstSequence && a.Height < b.Height)
		})
		next := []reportRangeSummary{}
		for _, child := range children {
			if !queued[child.scope()] {
				queued[child.scope()] = true
				next = append(next, child)
			}
		}
		pending = append(next, pending...)
	}
	return wanted, nil
}
