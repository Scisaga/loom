package multipath

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Each write carries one datagram, small enough to avoid fragmentation.
// Delivery runs on the test clock. Only the downlink is impaired.
type timedCarrier struct {
	in, out   chan []byte
	done      chan struct{}
	closeOnce sync.Once
	writes    int
	delay     func(int) time.Duration
}

func (c *timedCarrier) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writes++
	delay := c.delay(c.writes)
	if delay >= 0 {
		data := bytes.Clone(p)
		time.AfterFunc(delay, func() {
			select {
			case c.out <- data:
			case <-c.done:
			}
		})
	}
	return len(p), nil
}

func (c *timedCarrier) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case data := <-c.in:
		return copy(p, data), c.LocalAddr(), nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}
func (c *timedCarrier) Close() error { c.closeOnce.Do(func() { close(c.done) }); return nil }
func (c *timedCarrier) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345}
}
func (c *timedCarrier) SetDeadline(time.Time) error      { return nil }
func (c *timedCarrier) SetReadDeadline(time.Time) error  { return nil }
func (c *timedCarrier) SetWriteDeadline(time.Time) error { return nil }

type trialInput struct {
	name       string
	slow       bool
	start, end int
	lag        time.Duration
}

// Characterize the decision to try a second carrier independently of its
// ranking, authentication and gain. The trial callback never supplies one.
func TestDatagramTrialTiming(t *testing.T) {
	for _, tc := range []trialInput{
		{"clean", false, 0, 0, 0},
		{"clean-slow", true, 0, 0, 0},
		{"pulse", false, 400, 550, -1},
		{"shifted-pulse", false, 420, 570, -1},
		{"late", false, 400, 0, 1800 * time.Millisecond},
		{"sustained", false, 400, 0, -1},
		{"sustained-slow", true, 0, 0, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The package statistics clock must also use this test’s virtual epoch.
			old := statisticsStart
			defer func() { statisticsStart = old }()
			synctest.Test(t, func(t *testing.T) {
				tc.run(t)
			})
		})
	}
}

func (tc trialInput) run(t *testing.T) {
	statisticsStart = time.Now()
	const transit = 30 * time.Millisecond
	delay := func(i int) time.Duration {
		if i > tc.start && (tc.end == 0 || i < tc.end) && i*7%20 < 3 {
			if tc.lag < 0 {
				return -1
			}
			return transit + tc.lag
		}
		return transit
	}
	a, b := make(chan []byte, 128), make(chan []byte, 128)
	down := &timedCarrier{in: a, out: b, done: make(chan struct{}), delay: delay}
	up := &timedCarrier{in: b, out: a, done: make(chan struct{}), delay: func(int) time.Duration { return transit }}
	start := time.Now()
	var attempts, first atomic.Int64
	client := NewPackets(nil, nil, func(ctx context.Context, used map[string]bool) (PacketCarrier, string, error) {
		if !used["demo-path"] || DemandDirection(ctx) != Download {
			t.Error("unexpected recovery or upload trial")
		}
		if attempts.Add(1) == 1 {
			first.Store(time.Since(start).Milliseconds())
		}
		return PacketCarrier{}, "", net.ErrClosed
	}, nil)
	budget := new(TrialBudget)
	client.TrialBudget = func(Direction) *TrialBudget { return budget }
	server := NewPackets(nil, nil, nil, nil)
	defer client.Stop()
	defer server.Stop()
	x, y := net.Pipe()
	if err := client.Attach(PacketCarrier{Control: x, Packets: up, Target: down.LocalAddr()}, "demo-path"); err != nil {
		t.Fatal(err)
	}
	if err := server.Attach(PacketCarrier{Control: y, Packets: down, Target: up.LocalAddr()}, "demo-path"); err != nil {
		t.Fatal(err)
	}
	const size = 1024
	payload := make([]byte, size)
	seen := make(map[int]bool)
	go func() {
		var buf [size + 1]byte
		var padding [size - 8]byte
		for {
			n, _, err := client.ReadFrom(buf[:])
			if err != nil {
				return
			}
			id := int(binary.BigEndian.Uint64(buf[:8]))
			if n != size || id < 1 || seen[id] || delay(id) < 0 || !bytes.Equal(buf[8:n], padding[:]) {
				t.Errorf("invalid delivery n=%d id=%d", n, id)
				return
			}
			seen[id] = true
		}
	}()
	go func() {
		var buf [64]byte
		for {
			if _, _, err := server.ReadFrom(buf[:]); err != nil {
				return
			}
		}
	}()
	sent, want := 0, 0
	// Give the faster stream an initial burst. The slow stream never has one.
	for tick := 0; tick < 2000; tick++ {
		if tick%10 == 0 {
			if _, err := client.WriteTo(payload[:48], nil); err != nil {
				t.Fatal(err)
			}
		}
		if !tc.slow || tick%5 == 0 {
			sent++
			binary.BigEndian.PutUint64(payload, uint64(sent))
			if _, err := server.WriteTo(payload, nil); err != nil {
				t.Fatal(err)
			}
			if delay(sent) >= 0 {
				want++
			}
		}
		interval := 10 * time.Millisecond
		if !tc.slow && tick < 400 {
			interval /= 2
		}
		time.Sleep(interval)
	}
	time.Sleep(transit + max(tc.lag, 0))
	synctest.Wait()
	if down.writes != sent || up.writes != 200 || len(seen) != want {
		t.Fatalf("down=%d/%d up=%d received=%d/%d", down.writes, sent, up.writes, len(seen), want)
	}
	for id := 1; id <= sent; id++ {
		if seen[id] != (delay(id) >= 0) {
			t.Fatalf("wrong delivery for %d", id)
		}
	}
	count := attempts.Load()
	// Wait through a retry opportunity without generating further traffic.
	time.Sleep(30 * time.Second)
	synctest.Wait()
	if attempts.Load() != count || (tc.lag == 0 && count != 0) {
		t.Fatal("unexpected trial while idle or on an unimpaired path")
	}
	t.Logf("sent=%d delivered=%d trials=%d first_ms=%d", sent, len(seen), count, first.Load())
}
