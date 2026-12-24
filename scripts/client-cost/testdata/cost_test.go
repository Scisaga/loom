// This workload runs inside the generated multipath package on both guests.
// Stream endpoints use real loopback sockets. Counters include both endpoints.
package multipath

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

type costConn struct {
	net.Conn
	calls atomic.Uint64
}

func (c *costConn) Write(p []byte) (int, error) { c.calls.Add(1); return c.Conn.Write(p) }

func costStart(t *testing.T) func(uint64, uint64, uint64) {
	t.Helper()
	runtime.GC()
	var start, end runtime.MemStats
	runtime.ReadMemStats(&start)
	cpu := costCPU(t)
	begin := time.Now()
	return func(n, writes, feedback uint64) {
		elapsed := time.Since(begin)
		cpuTime := costCPU(t) - cpu
		runtime.ReadMemStats(&end)
		t.Logf("transfer size=%d ns=%d cpu=%d alloc=%d objects=%d gc=%d writes=%d control=%d", n, elapsed.Nanoseconds(), cpuTime.Nanoseconds(), end.TotalAlloc-start.TotalAlloc, end.Mallocs-start.Mallocs, end.NumGC-start.NumGC, writes, feedback)
	}
}

func costStream(t *testing.T, lanes, blockSize, iterations int) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, b := NewStream(nil, nil, nil, nil), NewStream(nil, nil, nil, nil)
	defer a.Stop()
	defer b.Stop()
	var sent, recv []*costConn
	for i := 0; i < lanes; i++ {
		x, e := net.DialTimeout("tcp4", l.Addr().String(), 3*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		y, e := l.Accept()
		if e != nil {
			t.Fatal(e)
		}
		key := fmt.Sprintf("demo-%d", i)
		p, q := &costConn{Conn: x}, &costConn{Conn: y}
		sent, recv = append(sent, p), append(recv, q)
		if a.Attach(p, key) != nil || b.Attach(q, key) != nil {
			t.Fatal("attach")
		}
	}
	limit := time.Now().Add(40 * time.Second)
	a.SetWriteDeadline(limit)
	b.SetReadDeadline(limit)
	data, body := make([]byte, blockSize), make([]byte, blockSize)
	for i := range data {
		data[i] = byte(i*77 + 11)
	}
	ch := make(chan error, 1)
	done := costStart(t)
	go func() {
		frame := bytes.Clone(data)
		for i := 0; i < iterations; i++ {
			binary.BigEndian.PutUint64(frame, uint64(i))
			n, e := a.Write(frame)
			if e != nil || n != len(frame) {
				ch <- fmt.Errorf("block %d count %d %v", i, n, e)
				return
			}
		}
		ch <- a.CloseWrite()
	}()
	for i := 0; i < iterations; i++ {
		binary.BigEndian.PutUint64(data, uint64(i))
		if _, err := io.ReadFull(b, body); err != nil || !bytes.Equal(body, data) {
			t.Fatalf("bad block %d %v", i, err)
		}
	}
	if n, err := b.Read(body); err != io.EOF || n != 0 {
		t.Fatalf("unexpected tail %d %v", n, err)
	}
	if err := <-ch; err != nil {
		t.Fatal(err)
	}
	var writes, feedback uint64
	for i := range sent {
		writes += sent[i].calls.Load()
		feedback += recv[i].calls.Load()
	}
	done(uint64(blockSize*iterations), writes, feedback)
}

func costPackets(t *testing.T) {
	// The downloader owns JOIN decisions. A nil callback here would measure
	// two passive endpoints and skip the client's receive-side work.
	var attempts atomic.Uint64
	a := NewPackets(nil, nil, nil, nil)
	b := NewPackets(nil, nil, func(context.Context, map[string]bool) (PacketCarrier, string, error) {
		attempts.Add(1)
		return PacketCarrier{}, "", net.ErrClosed
	}, nil)
	defer a.Stop()
	defer b.Stop()
	left, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	right, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	x, y := net.Pipe()
	ack := &costConn{Conn: y}
	if a.Attach(PacketCarrier{Control: x, Packets: left, Target: right.LocalAddr()}, "demo-a") != nil ||
		b.Attach(PacketCarrier{Control: ack, Packets: right, Target: left.LocalAddr()}, "demo-a") != nil {
		t.Fatal("attach")
	}
	sizes := []int{96, 1184, 1200, 1248}
	expected := make([][]byte, len(sizes))
	for i, size := range sizes {
		expected[i] = bytes.Repeat([]byte{byte(i + 9)}, size)
	}
	recv := make([]byte, 2048)
	b.SetReadDeadline(time.Now().Add(40 * time.Second))
	done := costStart(t)
	var total uint64
	const groups = 4096
	for group := 0; group < groups; group++ {
		for i, block := range expected {
			binary.BigEndian.PutUint64(block, uint64(group*len(sizes)+i))
			if n, err := a.WriteTo(block, nil); err != nil || n != len(block) {
				t.Fatal("write", group, i, n, err)
			}
		}
		seen := uint64(0)
		for range expected {
			n, _, err := b.ReadFrom(recv)
			if err != nil || n < 8 {
				t.Fatal("read", group, n, err)
			}
			id := binary.BigEndian.Uint64(recv[:8]) % uint64(len(sizes))
			if (seen>>id)&1 != 0 || !bytes.Equal(expected[id], recv[:n]) {
				t.Fatal("duplicate or wrong packet", group, id)
			}
			seen |= 1 << id
			total += uint64(n)
		}
	}
	done(total, groups*uint64(len(sizes)), ack.calls.Load())
	if n := attempts.Load(); n != 0 {
		t.Fatalf("unexpected JOIN attempts during healthy UDP transfer: %d", n)
	}
}

func TestVirtualCost(t *testing.T) {
	t.Run("one", func(t *testing.T) { costStream(t, 1, 256<<10, 512) })
	t.Run("two", func(t *testing.T) { costStream(t, 2, 256<<10, 512) })
	t.Run("short", func(t *testing.T) { costStream(t, 1, 1400, 16384) })
	t.Run("udp", costPackets)
}
