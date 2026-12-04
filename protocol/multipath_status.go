package protocol

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

const MaxMultipathPathsReported = 32

// MultipathReadback contains an observation of delivered bytes from the
// current native instance. It is never used as a routing or authorization input.
type MultipathReadback struct {
	ObservedAt int64           `json:"observed_at"`
	Paths      []MultipathPath `json:"paths"`
}

type MultipathPath struct {
	ServiceID     string   `json:"service_id"`
	PolicyID      string   `json:"policy_id"`
	FinalExit     string   `json:"final_exit"`
	FirstResource string   `json:"first_resource,omitempty"`
	Nodes         []string `json:"nodes"`
	Download      string   `json:"download"`
	Upload        string   `json:"upload"`
	Reinjected    string   `json:"reinjected"`
	Connections   uint32   `json:"connections"`
	State         string   `json:"state"`
}

func (p MultipathPath) Key() string {
	values := []string{p.ServiceID, p.PolicyID, p.FinalExit, p.FirstResource}
	return strings.Join(append(values, p.Nodes...), "\x00")
}

func (p MultipathPath) Validate() error {
	if ValidateID(p.ServiceID) != nil || ValidateID(p.PolicyID) != nil || ValidateID(p.FinalExit) != nil || p.FinalExit == "direct" ||
		p.FirstResource != "" && ValidateID(p.FirstResource) != nil || len(p.Nodes) == 0 || len(p.Nodes) > 128 || p.Nodes[len(p.Nodes)-1] != p.FinalExit ||
		!slices.Contains([]string{"active", "closed", "idle", "no_gain", "path_failed"}, p.State) || (p.Connections > 0) != (p.State == "active") {
		return errors.New("invalid multipath readback path")
	}
	for _, count := range [...]string{p.Download, p.Upload, p.Reinjected} {
		value, err := strconv.ParseUint(count, 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != count {
			return errors.New("invalid multipath byte count")
		}
	}
	seen := make(map[string]bool, len(p.Nodes))
	for _, node := range p.Nodes {
		if ValidateID(node) != nil || node == "direct" || seen[node] {
			return errors.New("invalid observed hop")
		}
		seen[node] = true
	}
	return nil
}

func (v MultipathReadback) Validate() error {
	if v.ObservedAt <= 0 || v.Paths == nil || len(v.Paths) > MaxMultipathPathsReported {
		return errors.New("invalid multipath readback")
	}
	for i, p := range v.Paths {
		if p.Validate() != nil || i > 0 && v.Paths[i-1].Key() >= p.Key() {
			return errors.New("noncanonical multipath readback")
		}
	}
	return nil
}
