//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"loom/internal/clientruntime"
)

var getWindowsBestRoute = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute2")

// windowsIPForwardRow is the MIB_IPFORWARD_ROW2 layout. The destination and
// next hop fields contain SOCKADDR_INET unions.
type windowsIPForwardRow struct {
	interfaceLUID     uint64
	interfaceIndex    uint32
	destination       windows.RawSockaddrInet6
	destinationBits   uint8
	nextHop           windows.RawSockaddrInet6
	sitePrefixLength  uint8
	validLifetime     uint32
	preferredLifetime uint32
	metric            uint32
	protocol          uint32
	loopback          uint8
	autoconfigure     uint8
	publish           uint8
	immortal          uint8
	age               uint32
	origin            uint32
}

// The hook serves only the device client's certified resolver and TLS dials.
// It does not add a route exception for application traffic.
func dialWindowsUnderlay(ctx context.Context, network, address string) (net.Conn, error) {
	peer, err := netip.ParseAddrPort(address)
	if err != nil || peer.Addr().Zone() != "" {
		return nil, errors.New("private Windows dial requires a resolved endpoint address")
	}
	ip := peer.Addr().Unmap()
	dialer := &net.Dialer{}
	if !ip.IsLoopback() {
		adapter, err := windowsUnderlayRoute(ip)
		if err != nil {
			return nil, err
		}
		if adapter != 0 {
			dialer.Control = func(_, _ string, socket syscall.RawConn) error {
				// Winsock takes IP_UNICAST_IF in network byte order and the
				// corresponding IPv6 option in host byte order.
				const unicastInterface = 31
				level, index := windows.IPPROTO_IPV6, adapter
				if ip.Is4() {
					level, index = windows.IPPROTO_IP, bits.ReverseBytes32(adapter)
				}
				var bindErr error
				err := socket.Control(func(fd uintptr) {
					bindErr = windows.SetsockoptInt(windows.Handle(fd), level, unicastInterface, int(index))
				})
				return errors.Join(err, bindErr)
			}
		}
	}
	return dialer.DialContext(ctx, network, address)
}

func windowsUnderlayRoute(ip netip.Addr) (uint32, error) {
	var sockaddr windows.Sockaddr = &windows.SockaddrInet6{Addr: ip.As16()}
	destination := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: ip.As16()}
	if ip.Is4() {
		sockaddr = &windows.SockaddrInet4{Addr: ip.As4()}
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&destination)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: ip.As4()}
	}
	var selected uint32
	if err := windows.GetBestInterfaceEx(sockaddr, &selected); err != nil {
		return 0, fmt.Errorf("read Windows route for private endpoint: %w", err)
	}
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(15 << 10)
	for {
		buffer := make([]byte, size)
		adapters := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, adapters, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && size > uint32(len(buffer)) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("read Windows underlay adapters: %w", err)
		}
		return selectWindowsUnderlayRoute(adapters, selected, destination)
	}
}

func selectWindowsUnderlayRoute(adapters *windows.IpAdapterAddresses, selected uint32, destination windows.RawSockaddrInet6) (uint32, error) {
	ipv4 := destination.Family == windows.AF_INET
	var bestIndex uint32
	bestBits := -1
	var bestMetric uint64
	var captured bool
	for a := adapters; a != nil; a = a.Next {
		index, metric := a.Ipv6IfIndex, a.Ipv6Metric
		if ipv4 {
			index, metric = a.IfIndex, a.Ipv4Metric
		}
		if index == 0 || a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		if windowsCaptureAdapter(a) {
			captured = captured || index == selected
			continue
		}
		if index == selected {
			return 0, nil // Windows already selected the underlay.
		}
		var route windowsIPForwardRow
		var source windows.RawSockaddrInet6
		result, _, _ := getWindowsBestRoute.Call(0, uintptr(index), 0, uintptr(unsafe.Pointer(&destination)), 0,
			uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&source)))
		if result != 0 || route.interfaceIndex != index || route.loopback != 0 {
			continue
		}
		prefixBits := int(route.destinationBits)
		cost := uint64(route.metric) + uint64(metric)
		if prefixBits > bestBits || prefixBits == bestBits && cost < bestMetric {
			bestIndex, bestBits, bestMetric = index, prefixBits, cost
		}
	}
	if !captured || bestIndex == 0 {
		return 0, errors.New("no Windows underlay route for the private endpoint")
	}
	return bestIndex, nil
}

func windowsCaptureAdapter(adapter *windows.IpAdapterAddresses) bool {
	for entry := adapter.FirstUnicastAddress; entry != nil; entry = entry.Next {
		if entry.Address.Sockaddr == nil {
			continue
		}
		if address, ok := netip.AddrFromSlice(entry.Address.IP()); ok && clientruntime.WindowsCaptureAddress(address.Unmap()) {
			return true
		}
	}
	return false
}
