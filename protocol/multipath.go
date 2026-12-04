package protocol

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
)

// StreamIdentity belongs to one TCP connection, including its retransmissions
// and path changes. Its ephemeral key can attach paths, never grant a Policy.
type StreamIdentity struct {
	ID        [16]byte
	PublicKey [ed25519.PublicKeySize]byte
}

func (s StreamIdentity) Valid() bool {
	return s.ID != [16]byte{} && s.PublicKey != [ed25519.PublicKeySize]byte{}
}

func readStreamIdentity(r *reader) (*StreamIdentity, error) {
	var s StreamIdentity
	if len(r.body)-r.offset < len(s.ID)+len(s.PublicKey) {
		return nil, io.ErrUnexpectedEOF
	}
	r.offset += copy(s.ID[:], r.body[r.offset:])
	r.offset += copy(s.PublicKey[:], r.body[r.offset:])
	return &s, nil
}

// StreamAttachment binds the exit's one-time challenge to the same original
// target. Hop-local authenticators still check the actual path on every join.
func StreamAttachment(s StreamIdentity, connection Connection, host string, port uint16, challenge [32]byte) []byte {
	body := append([]byte("loom-stream-attachment-v3\x00"), s.ID[:]...)
	body = append(body, s.PublicKey[:]...)
	body = appendText(body, connection.PolicyID)
	body = appendText(body, connection.Path.OriginID)
	body = appendText(body, connection.Path.FinalExitID)
	body = appendText(body, host)
	body = binary.BigEndian.AppendUint16(body, port)
	return append(body, challenge[:]...)
}

type streamRequestKey struct{}

// StreamRequest is carried through the existing route context alongside
// Connection. Transport authentication and hop permissions remain independent.
type StreamRequest struct {
	Identity StreamIdentity
	Join     bool
	Datagram bool
}

func WithStreamRequest(ctx context.Context, request StreamRequest) context.Context {
	return context.WithValue(ctx, streamRequestKey{}, request)
}

func StreamRequestFrom(ctx context.Context) (StreamRequest, bool) {
	request, ok := ctx.Value(streamRequestKey{}).(StreamRequest)
	return request, ok
}

// SetStream adds a stream envelope only to a TCP business execution request.
func (r *Request) SetStream(stream StreamRequest) {
	r.Stream = &stream.Identity
	r.Operation = OpenStream
	if stream.Join {
		r.Operation = JoinStream
	}
	if stream.Datagram {
		r.Operation = OpenDatagram
		if stream.Join {
			r.Operation = JoinDatagram
		}
	}
}

type datagramBindingKey struct{}

type DatagramBinding struct {
	Identity StreamIdentity
	Token    [16]byte
}

func WithDatagramBinding(ctx context.Context, binding DatagramBinding) context.Context {
	return context.WithValue(ctx, datagramBindingKey{}, binding)
}

func DatagramBindingFrom(ctx context.Context) (DatagramBinding, bool) {
	binding, ok := ctx.Value(datagramBindingKey{}).(DatagramBinding)
	return binding, ok
}

func (r *Request) SetDatagram(binding DatagramBinding) {
	r.Operation = BindDatagram
	r.Stream = &binding.Identity
	r.PathToken = binding.Token
}

func (r Request) IsStreamControl() bool {
	return r.Operation >= OpenStream && r.Operation <= JoinDatagram
}

func (r Request) StreamControl() StreamRequest {
	return StreamRequest{Identity: *r.Stream, Join: r.Operation == JoinStream || r.Operation == JoinDatagram, Datagram: r.Operation == OpenDatagram || r.Operation == JoinDatagram}
}

const StreamBlockSize = 16 * 1024
const StreamHeaderSize = 1 + 8

type StreamFrameType byte

const (
	StreamData StreamFrameType = iota + 1
	StreamAck
	StreamFin
	StreamFinAck
	StreamDemand
	StreamClose
	StreamPathAck
	StreamPathReceived
)

type StreamFrame struct {
	Type   StreamFrameType
	Offset uint64
	Data   []byte
}

func (f StreamFrame) valid() bool {
	switch f.Type {
	case StreamData:
		return len(f.Data) > 0 && len(f.Data) <= StreamBlockSize && f.Offset+uint64(len(f.Data)) >= f.Offset
	case StreamAck, StreamFin, StreamFinAck, StreamPathAck, StreamPathReceived:
		return len(f.Data) == 0
	case StreamDemand, StreamClose:
		return len(f.Data) == 0 && f.Offset == 0
	default:
		return false
	}
}

func (f StreamFrame) Write(w io.Writer) error {
	if !f.valid() {
		return errors.New("invalid stream frame")
	}
	var header [4 + StreamHeaderSize]byte
	binary.BigEndian.PutUint32(header[:4], uint32(StreamHeaderSize+len(f.Data)))
	header[4] = byte(f.Type)
	binary.BigEndian.PutUint64(header[5:], f.Offset)
	if err := writeStreamBytes(w, header[:]); err != nil {
		return err
	}
	return writeStreamBytes(w, f.Data)
}

func ReadStreamFrame(r io.Reader) (StreamFrame, error) {
	body, err := ReadFrame(r, StreamHeaderSize+StreamBlockSize)
	if err != nil {
		return StreamFrame{}, err
	}
	if len(body) < StreamHeaderSize {
		return StreamFrame{}, errors.New("short stream frame")
	}
	frame := StreamFrame{Type: StreamFrameType(body[0]), Offset: binary.BigEndian.Uint64(body[1:]), Data: body[StreamHeaderSize:]}
	if !frame.valid() {
		return StreamFrame{}, errors.New("invalid stream frame")
	}
	return frame, nil
}

func writeStreamBytes(w io.Writer, value []byte) error {
	for len(value) > 0 {
		n, err := w.Write(value)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(value) {
			return io.ErrShortWrite
		}
		value = value[n:]
	}
	return nil
}
