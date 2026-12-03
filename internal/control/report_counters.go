package control

import (
	"encoding/hex"
	"errors"
	"reflect"
	"sort"
	"strings"
)

// WireGuardCounters is an original observation within a DeviceReport. Counters
// belong to one actual endpoint instance, not to each directed logical Link.
type WireGuardCounters struct {
	Interface  string                 `json:"interface"`
	Epoch      string                 `json:"epoch"`
	ObservedAt int64                  `json:"observed_at"`
	Peers      []WireGuardPeerCounter `json:"peers"`
}
type WireGuardPeerCounter struct {
	PublicKey string                 `json:"public_key"`
	RXBytes   U64                    `json:"rx_bytes"`
	TXBytes   U64                    `json:"tx_bytes"`
	Links     []WireGuardCounterLink `json:"links"`
}
type WireGuardCounterLink struct {
	LinkID     string `json:"link_id"`
	SpecDigest string `json:"spec_digest"`
}

func (value WireGuardCounters) Validate() error {
	epoch, err := hex.DecodeString(value.Epoch)
	if err != nil || len(epoch) != 16 || hex.EncodeToString(epoch) != value.Epoch || !validateTime(value.ObservedAt) || value.Peers == nil {
		return errors.New("WireGuard counter instance or sample is invalid")
	}
	if value.Interface != wireGuardSharedCredential && (!strings.HasPrefix(value.Interface, "resource:") || ValidateID(strings.TrimPrefix(value.Interface, "resource:")) != nil) {
		return errors.New("WireGuard counter interface is invalid")
	}
	links := map[string]bool{}
	for i, peer := range value.Peers {
		if validateWireGuardPublicKey(peer.PublicKey) != nil || peer.Links == nil || i > 0 && value.Peers[i-1].PublicKey >= peer.PublicKey {
			return errors.New("WireGuard counter peers are invalid or not uniquely sorted")
		}
		for j, link := range peer.Links {
			if ValidateID(link.LinkID) != nil || ValidateDigest(link.SpecDigest) != nil || links[link.LinkID] || j > 0 && peer.Links[j-1].LinkID >= link.LinkID {
				return errors.New("WireGuard counter Link binding is invalid or duplicated")
			}
			links[link.LinkID] = true
		}
	}
	return nil
}

// WireGuardCounterBindings shares the native endpoint's peer projection.
// Reading counters and verifying their scope need only the certified View.
func WireGuardCounterBindings(view DeviceView) (string, []WireGuardPeerCounter, error) {
	hasWG := false
	for _, resource := range view.Resources {
		hasWG = hasWG || resource.Kind == "wireguard"
	}
	if !hasWG {
		return "", nil, nil
	}
	execution, err := ProjectDeviceCandidates(view, nil)
	if err != nil {
		return "", nil, err
	}
	_, receiving, err := ownedWireGuard(view.Resources, view.DeviceID)
	if err != nil {
		return "", nil, err
	}
	senders := wireGuardSendResources(execution)
	if len(senders) == 0 && !receiving {
		return "", nil, nil
	}
	_, keys, err := sharedWireGuardEndpoint(execution, nil, senders)
	if err != nil {
		return "", nil, err
	}
	peers := make([]WireGuardPeerCounter, len(keys))
	byKey := make(map[string]int, len(keys))
	for i, key := range keys {
		peers[i] = WireGuardPeerCounter{PublicKey: key, Links: []WireGuardCounterLink{}}
		byKey[key] = i
	}
	resources := make(map[string]TransportResource, len(view.Resources))
	for _, resource := range view.Resources {
		resources[resource.ID] = resource
	}
	nodes := viewNodes(view)
	for _, link := range execution.Links {
		if link.FromNodeID != view.DeviceID && link.ToNodeID != view.DeviceID {
			continue
		}
		resource := resources[link.ResourceID]
		if resource.Kind != "wireguard" {
			continue
		}
		remoteID := link.ToNodeID
		if link.ToNodeID == view.DeviceID {
			remoteID = link.FromNodeID
		}
		peer, found := byKey[nodes[remoteID].WireGuardPublicKey]
		if !found {
			return "", nil, errors.New("WG Link peer is absent from the shared endpoint")
		}
		spec, err := directedLinkSpec(view.NetworkID, link, nodes[link.FromNodeID], resource)
		if err != nil {
			return "", nil, err
		}
		peers[peer].Links = append(peers[peer].Links, WireGuardCounterLink{LinkID: link.ID, SpecDigest: spec})
	}
	return WireGuardEndpointTag, peers, nil
}
func verifyWireGuardCounters(value *WireGuardCounters, view DeviceView) error {
	if value == nil {
		return nil
	}
	if err := value.Validate(); err != nil {
		return err
	}
	tag, expected, err := WireGuardCounterBindings(view)
	if err != nil || tag == "" || value.Interface != tag {
		return errors.New("WG counters are outside the applied View")
	}
	for _, peer := range value.Peers {
		i := sort.Search(len(expected), func(i int) bool { return expected[i].PublicKey >= peer.PublicKey })
		if i == len(expected) || peer.PublicKey != expected[i].PublicKey || !reflect.DeepEqual(peer.Links, expected[i].Links) {
			return errors.New("WG counter peer scope does not match the View")
		}
	}
	return nil
}
