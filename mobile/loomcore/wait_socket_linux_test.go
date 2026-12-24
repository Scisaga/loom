package loomcore

import (
	"net"
	"syscall"
	"testing"

	"loom/internal/control"
)

func TestOnlyConfigurationWaitSuppressesClientTCPKeepalive(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	protector := &testAndroidProtector{allow: true}
	SetAndroidSocketProtector(protector)
	defer SetAndroidSocketProtector(nil)
	for _, wait := range []bool{false, true} {
		ctx := androidUnderlayContext(wait)
		conn, err := control.EndpointDialer(ctx)(ctx, "tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		raw, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var enabled int
		if e := raw.Control(func(fd uintptr) {
			enabled, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		}); e != nil || err != nil || (enabled == 0) != wait {
			t.Fatalf("configuration wait %v: keepalive=%d control=%v read=%v", wait, enabled, e, err)
		}
	}
	if protector.calls.Load() != 2 {
		t.Fatal("private dial did not honor socket protection")
	}
}
