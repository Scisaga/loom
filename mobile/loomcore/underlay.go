package loomcore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"syscall"

	"loom/internal/clientadapter"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

func androidConnectedUnderlayPrefixes(body []byte) (*[]string, error) {
	var addresses []string
	if len(body) > 1<<20 || json.Unmarshal(body, &addresses) != nil {
		return nil, errors.New("Android interface readback is invalid")
	}
	return clientadapter.InterfaceUnderlayPrefixes(addresses)
}

// AndroidSocketProtector is the platform VpnService boundary, not identity or
// saved runtime state. It is installed before capture and removed after close.
type AndroidSocketProtector interface {
	ProtectSocket(fd int64) bool
}

var androidUnderlay struct {
	sync.RWMutex
	protector AndroidSocketProtector
	dns       *deviceclient.EndpointDNSCache
	follow    *deviceclient.ConfigurationFollow
}

func SetAndroidSocketProtector(protector AndroidSocketProtector) {
	androidUnderlay.Lock()
	defer androidUnderlay.Unlock()
	androidUnderlay.protector = protector
	clearAndroidEndpointBinding()
}

func clearAndroidEndpointBinding() {
	if androidUnderlay.follow != nil {
		androidUnderlay.follow.Close()
		androidUnderlay.follow = nil
	}
	if androidUnderlay.dns != nil {
		androidUnderlay.dns.Close()
	}
	androidUnderlay.dns = nil
}

// ResetAndroidEndpointDNS is called when the VPN changes its actual underlay
// binding. Cancel old configuration waits and discard their connection and DNS.
func ResetAndroidEndpointDNS(bound bool) {
	androidUnderlay.Lock()
	defer androidUnderlay.Unlock()
	clearAndroidEndpointBinding()
	if bound && androidUnderlay.protector != nil {
		androidUnderlay.dns = new(deviceclient.EndpointDNSCache)
		androidUnderlay.follow = deviceclient.NewConfigurationFollow()
	}
}

func androidNetworkContext() context.Context {
	return androidUnderlayContext(false)
}

func androidUnderlayContext(configurationWait bool) context.Context {
	androidUnderlay.RLock()
	dns, follow := androidUnderlay.dns, androidUnderlay.follow
	androidUnderlay.RUnlock()
	dialer := &net.Dialer{Control: func(_, _ string, connection syscall.RawConn) error {
		var protectErr error
		err := connection.Control(func(fd uintptr) {
			androidUnderlay.RLock()
			defer androidUnderlay.RUnlock()
			if androidUnderlay.protector != nil && !androidUnderlay.protector.ProtectSocket(int64(fd)) {
				protectErr = errors.New("Android private underlay socket protection failed")
			}
		})
		return errors.Join(err, protectErr)
	}}
	// A bounded long poll already has a deadline and an authenticated reply.
	// Do not arm an independent TCP keepalive on the waiting socket. Leave
	// ordinary dials, inbound paths and other transport keepalives alone.
	if configurationWait {
		dialer.KeepAlive = -1
	}
	ctx := control.WithEndpointDialer(context.Background(), func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if net.ParseIP(host) == nil {
			return nil, errors.New("Android underlay requires a resolved literal address")
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
	})
	if dns != nil {
		ctx = deviceclient.WithEndpointDNSCache(ctx, dns)
		ctx = deviceclient.WithConfigurationFollow(ctx, follow)
	}
	return ctx
}
