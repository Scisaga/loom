package control

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ScopeOwnershipEdit is an atomic change of the keys held by one object in
// the existing certified range history. The two explicit sets make a stale
// retry distinguishable from a request to replace the new owner's keys.
type ScopeOwnershipEdit struct {
	Kind         string   `json:"kind"`
	ID           string   `json:"id"`
	Before       []string `json:"before"`
	After        []string `json:"after"`
	BeforeInvite string   `json:"before_invite,omitempty"`
	AfterInvite  string   `json:"after_invite,omitempty"`
}

type scopeOwner struct {
	kind string
	id   string
}

func (edit ScopeOwnershipEdit) owner() scopeOwner {
	return scopeOwner{edit.Kind, edit.ID}
}

func NodeDNSName(label string) (string, error) {
	ascii, err := idna.Lookup.ToASCII(label)
	if err != nil || strings.Contains(ascii, ".") {
		return "", errors.New("node name must be a single DNS label")
	}
	name := strings.ToLower(ascii) + ".loom"
	if name == "control.loom" || !contractDNSName(name) {
		return "", errors.New("invalid or reserved node name")
	}
	return name, nil
}

func (edit ScopeOwnershipEdit) Validate() error {
	if ValidateID(edit.ID) != nil || edit.Before == nil || edit.After == nil ||
		slices.Equal(edit.Before, edit.After) && edit.BeforeInvite == edit.AfterInvite {
		return errors.New("scope ownership edit requires one owner and different explicit key sets")
	}
	if edit.Kind == "node" && edit.ID == "direct" || edit.BeforeInvite != "" && (edit.Kind != "node" || ValidateID(edit.BeforeInvite) != nil || len(edit.Before) != 1) ||
		edit.AfterInvite != "" && (edit.Kind != "node" || ValidateID(edit.AfterInvite) != nil || len(edit.After) != 1) ||
		edit.BeforeInvite != "" && edit.AfterInvite != "" && edit.BeforeInvite != edit.AfterInvite {
		return errors.New("invalid invitation binding for a confirmed name")
	}
	for _, keys := range [][]string{edit.Before, edit.After} {
		for index, key := range keys {
			if index > 0 && keys[index-1] >= key {
				return errors.New("scope ownership keys must be uniquely sorted")
			}
			switch edit.Kind {
			case "node", "dns_record":
				if len(keys) > 1 || !contractDNSName(key) || !strings.HasSuffix(key, ".loom") || key == "control.loom" ||
					edit.Kind == "node" && strings.Count(key, ".") != 1 {
					return errors.New("invalid .loom ownership key")
				}
			case "node_service":
				nodeID, endpoint, found := strings.Cut(key, "\x00")
				network, portText, hasPort := strings.Cut(endpoint, ":")
				port, err := strconv.ParseUint(portText, 10, 16)
				if !found || ValidateID(nodeID) != nil || !hasPort || (network != "tcp" && network != "udp") ||
					err != nil || port == 0 || strconv.FormatUint(port, 10) != portText {
					return errors.New("invalid node service ownership key")
				}
			default:
				return errors.New("unknown scope owner kind")
			}
		}
	}
	return nil
}

func compareScopeOwners(a, b scopeOwner) int {
	if order := strings.Compare(a.kind, b.kind); order != 0 {
		return order
	}
	return strings.Compare(a.id, b.id)
}

// ScopeOwnershipConflict is also used for the authenticated admin readback.
type ScopeOwnershipConflict struct {
	Key   string
	Owner string
}

func (conflict *ScopeOwnershipConflict) Error() string {
	key := strings.ReplaceAll(conflict.Key, "\x00", " ")
	return fmt.Sprintf("scope %q is already held by %q", key, conflict.Owner)
}

// Nil denotes a history before authority for these keys was established.
// Each successor is private until its range certificate is durable.
type scopeClaim struct {
	keys   []string
	invite string
}

type scopeOwnership map[scopeOwner]scopeClaim

func (ownership scopeOwnership) occupiedNames() map[string]bool {
	used := map[string]bool{}
	for owner, claim := range ownership {
		if owner.kind != "node_service" && len(claim.keys) == 1 {
			used[claim.keys[0]] = true
		}
	}
	return used
}

func availableNodeName(id, label string, used map[string]bool) string {
	for _, preferred := range []string{label, id} {
		if name, err := NodeDNSName(preferred); err == nil && !used[name] {
			return name
		}
	}
	digest := sha256.Sum256([]byte(id))
	base := fmt.Sprintf("node-%x", digest[:12])
	name := base + ".loom"
	for suffix := 1; used[name]; suffix++ {
		name = base + "-" + strconv.Itoa(suffix) + ".loom"
	}
	return name
}

func applyScopeOwnership(current scopeOwnership, edits []ScopeOwnershipEdit) (scopeOwnership, error) {
	next := maps.Clone(current)
	if next == nil {
		next = scopeOwnership{}
	}
	for _, edit := range edits {
		owner := edit.owner()
		if !slices.Equal(current[owner].keys, edit.Before) || current[owner].invite != edit.BeforeInvite {
			return nil, errors.New("reviewed scope ownership changed")
		}
		if len(edit.After) == 0 {
			delete(next, owner)
		} else {
			next[owner] = scopeClaim{slices.Clone(edit.After), edit.AfterInvite}
		}
	}
	reverse := map[string]scopeOwner{}
	owners := slices.SortedFunc(maps.Keys(next), compareScopeOwners)
	for _, owner := range owners {
		for _, key := range next[owner].keys {
			if holder, found := reverse[key]; found {
				if !slices.Contains(current[holder].keys, key) && slices.Contains(current[owner].keys, key) {
					holder = owner
				}
				return nil, &ScopeOwnershipConflict{Key: key, Owner: holder.id}
			}
			reverse[key] = owner
		}
	}
	return next, nil
}

func (projection Projection) NodeDNSName(id string) string {
	if keys := projection.scopeOwnership[scopeOwner{"node", id}].keys; len(keys) == 1 {
		return keys[0]
	}
	return ""
}

func (projection Projection) confirmedNodeLabel(id, display string) string {
	if name := projection.NodeDNSName(id); name != "" {
		return strings.TrimSuffix(name, ".loom")
	}
	return display
}
