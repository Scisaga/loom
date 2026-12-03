package control

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"sync"
	"time"

	"loom/internal/localconfig"
)

const wgPortRecoveryVerification = 2 * time.Minute

// This is the existing deployment adapter's bounded management capability.
// Mappings locate supplied infrastructure; signed resources remain authority.
type WGPortRecoveryExecutor interface {
	SSHExecutor
	WGPortCheck(context.Context, string, DeviceView) error
	WGPortDeliver(context.Context, string, DeviceViewEnvelope) error
}

func (server *Server) startWGPortRecovery(parent context.Context) func() {
	if server.wgRecoveryExecutor() == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		for {
			if server.Runtime.Writable() {
				if err := server.reconcileWGPorts(ctx); err != nil && ctx.Err() == nil {
					// Never log SSH output, execution inputs or device credentials.
					log.Print("control: UDP peer port recovery remains unverified; authenticated originals retained")
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (server *Server) reconcileWGPorts(ctx context.Context) error {
	return server.reconcilePeerPorts(ctx)
}

// A previously failed port is only avoided for a week by the original-fact
// projection passed here. Ascending cyclic order gives each supplied port a
// turn, without random choices or a persistent allocation index.
func wgPortRecoveryPorts(ingress []localconfig.IngressMapping, p Projection, resource TransportResource, avoided []int) []int {
	occupied := map[int]bool{resource.DialPort: true}
	for _, port := range avoided {
		occupied[port] = true
	}
	for _, other := range p.NetworkIntent.Resources {
		if other.ID == resource.ID || other.DialHost != resource.DialHost || other.Kind != "wireguard" && other.Kind != "hysteria2" {
			continue
		}
		occupied[other.DialPort] = true
		for _, peer := range other.PeerPorts() {
			occupied[peer.Port] = true
		}
	}
	ports := []int{}
	for _, mapping := range localconfig.UDPReserveMappings(ingress) {
		if mapping.PublicHost != resource.DialHost {
			continue
		}
		for port := mapping.PublicPorts.First; port <= mapping.PublicPorts.Last; port++ {
			if !occupied[port] {
				ports = append(ports, port)
			}
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		a, b := ports[i], ports[j]
		if (a > resource.DialPort) != (b > resource.DialPort) {
			return a > resource.DialPort
		}
		return a < b
	})
	return slices.Compact(ports)
}

func wgPortRecoveryResource(p Projection, id string) TransportResource {
	for _, resource := range p.NetworkIntent.Resources {
		if resource.ID == id {
			return resource
		}
	}
	return TransportResource{}
}

func (server *Server) wgPortRecoveryHead(p Projection, id string) (Material, error) {
	target, ok := p.CurrentTarget("resource", id)
	if !ok || target.Deleted || target.Conflicted || len(target.MaterialIDs) != 1 {
		return Material{}, errors.New("UDP resource does not have one active fact")
	}
	body, err := server.Runtime.Authority.Material(target.MaterialIDs[0])
	if err != nil {
		return Material{}, err
	}
	return DecodeMaterial(body)
}

func wgPortRecoveryParallel(ctx context.Context, views []DeviceView, run func(context.Context, DeviceView) error) error {
	var workers sync.WaitGroup
	var mu sync.Mutex
	var joined error
	limit := make(chan struct{}, 4)
	for _, view := range views {
		workers.Add(1)
		go func() {
			defer workers.Done()
			select {
			case limit <- struct{}{}:
				defer func() { <-limit }()
			case <-ctx.Done():
				return
			}
			check, cancel := context.WithTimeout(ctx, 35*time.Second)
			defer cancel()
			if err := run(check, view); err != nil {
				mu.Lock()
				joined = errors.Join(joined, fmt.Errorf("UDP recovery management operation failed for %s", view.DeviceID))
				mu.Unlock()
			}
		}()
	}
	workers.Wait()
	return errors.Join(joined, ctx.Err())
}
