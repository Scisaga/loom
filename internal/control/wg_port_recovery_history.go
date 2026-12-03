package control

import (
	"bytes"
	"context"
	"errors"
	"time"
)

// Read original positions, including reports which break a failure sequence.
// The policy, rather than this reader, checks current View and sample scope.
// Passing a prior acceptance time also provides the pre-change baseline; the
// pinned database high-water remains real even when its original is later.
func (server *Server) wgPortRecoveryReports(ctx context.Context, projection Projection, now time.Time, nodes []string) ([]WGPortRecoveryReports, error) {
	if server.Runtime == nil || server.Runtime.Reports == nil || now.IsZero() || now.Add(-wgPortRecoveryWindow).UnixMilli() < 0 {
		return nil, errors.New("WG port recovery report originals or time unavailable")
	}
	result := make([]WGPortRecoveryReports, 0, len(nodes))
	for _, id := range nodes {
		history := WGPortRecoveryReports{DeviceID: id, Reports: []DeviceReport{}}
		err := server.Runtime.Reports.walkDeviceHistorySnapshot(ctx, projection.NetworkID, id, func(highest U64, ref reportReference, original *reportHistoryOriginal) error {
			history.Highest = highest
			if original == nil {
				if ref.ReportedAt >= now.Add(-wgPortRecoveryWindow).UnixMilli() && ref.ReportedAt <= now.UnixMilli() {
					history.Forked = true
				}
				return nil
			}
			report := original.report
			if report.ReportedAt <= now.UnixMilli() {
				history.Reports = append(history.Reports, report)
			}
			return nil
		}, reportHistoryWindow{kind: reportTime, from: now.Add(-wgPortRecoveryWindow).UnixMilli(), until: now.UnixMilli()})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// History corruption or ambiguity for this device invalidates its
			// observations, without preventing a different pair from recovering.
			history.Forked = true
			history.Reports = nil
		}
		result = append(result, history)
	}
	return result, nil
}

func wgPortRecoveryResourceValue(material Material, resourceID string) (TransportResource, bool) {
	switch value := effectiveMaterial(material).Payload.(type) {
	case TransportResource:
		return value, value.ID == resourceID
	}
	return TransportResource{}, false
}

// Capture immutable references under the authority lock; original-byte and
// reception reads run outside it, as they do for the existing event projection.
func (authority *Authority) wgPortRecoveryResourceFacts(resourceID string, now time.Time) (string, map[string]Material, error) {
	if ValidateID(resourceID) != nil || now.IsZero() || now.UnixNano() <= 0 {
		return "", nil, errors.New("WG port recovery resource history scope is invalid")
	}
	authority.mu.RLock()
	if authority.blocked != nil {
		err := authority.blocked
		authority.mu.RUnlock()
		return "", nil, err
	}
	target, found := authority.projection.CurrentTarget("resource", resourceID)
	target.MaterialIDs = append([]string{}, target.MaterialIDs...)
	originals := []Material{}
	for _, material := range authority.materials {
		if material.TargetKind == "resource" && material.TargetID == resourceID {
			originals = append(originals, material)
		}
	}
	authority.mu.RUnlock()
	if !found || target.Deleted || target.Conflicted || len(target.MaterialIDs) != 1 {
		return "", nil, errors.New("WG port recovery requires one active resource head")
	}
	facts := map[string]Material{}
	for _, material := range originals {
		if _, found := wgPortRecoveryResourceValue(material, resourceID); !found {
			continue
		}
		id, err := MaterialID(material)
		if err != nil {
			return "", nil, err
		}
		facts[id] = material
	}
	head := target.MaterialIDs[0]
	if _, found := facts[head]; !found {
		return "", nil, errors.New("WG port recovery resource head original unavailable")
	}
	return head, facts, nil
}

func (authority *Authority) wgPortRecoveryReceipt(id string, material Material, now time.Time) (time.Time, error) {
	original, expectedID, err := EncodeMaterial(material)
	if err != nil || expectedID != id {
		return time.Time{}, errors.New("WG port recovery material identity changed")
	}
	body, err := authority.Material(id)
	if err != nil || !bytes.Equal(original, body) {
		return time.Time{}, errors.New("WG port recovery material original unavailable or changed")
	}
	path, err := authority.materialPath(id)
	if err != nil {
		return time.Time{}, err
	}
	received, err := fileReception(path, receptionAttribute)
	if err != nil || received.IsZero() || received.After(now) {
		return time.Time{}, errors.New("WG port recovery resource receipt is absent or not yet valid")
	}
	return received, nil
}
