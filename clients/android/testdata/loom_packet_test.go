package libbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	udpnat "github.com/sagernet/sing/common/udpnat2"
)

type capturePackets chan N.PacketConn

func (ch capturePackets) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	ch <- conn
}

type mappedPackets struct {
	conn   N.PacketConn
	want   []M.Socksaddr
	bodies [][]byte
	seen   int
	t      *testing.T
}

func (*mappedPackets) FrontHeadroom() int { return 8 }
func (*mappedPackets) RearHeadroom() int  { return 4 }

func (w *mappedPackets) WritePacket(b *buf.Buffer, addr M.Socksaddr) error {
	defer b.Release()
	i := w.seen
	if i >= len(w.want) || addr != w.want[i] || !bytes.Equal(w.bodies[i], b.Bytes()) || b.Start() < 8 || b.FreeLen() < 4 {
		w.t.Fatalf("packet %d: destination %v, bytes %d, head %d, tail %d", i, addr, b.Len(), b.Start(), b.FreeLen())
	}
	if b.Len() == 1200 && b.RawCap() > 2048 {
		w.t.Errorf("small datagram reserved %d bytes", b.RawCap())
	}
	w.seen++
	if w.seen == len(w.want) {
		return w.conn.Close()
	}
	return nil
}

// Exercise the same capture, counters, FakeIP address mapping and packet copier
// as an Android UDP upload. A direct queue read alone misses wrapper regressions.
func TestLoomMappedCaptureDeliversWholeDatagrams(t *testing.T) {
	src := M.ParseSocksaddr("192.0.2.2:12345")
	mapped := M.ParseSocksaddr("192.0.2.10:443")
	service := M.ParseSocksaddr("media.example:443")
	ch := make(capturePackets, 1)
	sink := &mappedPackets{t: t}
	queue := udpnat.New(ch, func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		return true, context.Background(), sink, nil
	}, time.Minute, true)
	var total int64
	for i, size := range []int{65507, 1200, 16384, 16385, 32768, 1} {
		dest, want := mapped, service
		if i == 1 {
			dest.Port = 8443
			want.Port = 8443
		}
		if i == 5 {
			dest = M.ParseSocksaddr("192.0.2.11:443")
			want = dest
		}
		body := bytes.Repeat([]byte{byte(i + 1)}, size)
		sink.bodies = append(sink.bodies, body)
		sink.want = append(sink.want, want)
		total += int64(size)
		queue.NewPacket([][]byte{body[:size/2], body[size/2:]}, src, dest, nil)
	}
	select {
	case sink.conn = <-ch:
	case <-time.After(time.Second):
		t.Fatal("capture did not open")
	}
	defer sink.conn.Close()
	if err := sink.conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var counted int64
	tracked := bufio.NewCounterPacketConn(sink.conn, []N.CountFunc{func(n int64) { counted += n }}, nil)
	routed := bufio.NewNATPacketConn(bufio.NewNetPacketConn(tracked), mapped, service)
	n, err := bufio.CopyPacket(sink, routed)
	if !errors.Is(err, io.ErrClosedPipe) || n != total || counted != total || sink.seen != len(sink.want) {
		t.Fatalf("delivered %d datagrams, copied %d, counted %d, expected %d bytes, error %v", sink.seen, n, counted, total, err)
	}
}
