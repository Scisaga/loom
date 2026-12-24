package deviceclient

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"loom/internal/control"
)

type configurationFollowKey struct{}

// ConfigurationFollow belongs to one live VPN underlay. The two waiting
// positions advance by one, so two rounds can cover at most three members.
type ConfigurationFollow struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	next   waitRotation
	ranges atomic.Pointer[rangeFilesSeen]
}

// Positions are relative to the next call's rotated endpoint list. A slot
// carries no authority: it must still match this exact device configuration.
type waitRotation [3]*waitConnection

type waitConnection struct {
	raw        net.Conn
	http       *http.ClientConn
	digest     string
	endpoint   string
	generation control.U64
	round      uint64
	expires    time.Time
}

func NewConfigurationFollow() *ConfigurationFollow {
	ctx, cancel := context.WithCancel(context.Background())
	return &ConfigurationFollow{ctx: ctx, cancel: cancel}
}

func WithConfigurationFollow(ctx context.Context, follow *ConfigurationFollow) context.Context {
	return context.WithValue(ctx, configurationFollowKey{}, follow)
}

func (f *ConfigurationFollow) Close() {
	f.cancel()
	f.exchange(waitRotation{}).close()
}

func (r waitRotation) close() {
	for _, c := range r {
		if c != nil {
			_ = c.http.Close()
		}
	}
}

func (f *ConfigurationFollow) exchange(next waitRotation) waitRotation {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Close drains the last rotation. Never accept a late handoff.
	if f.ctx.Err() != nil && next != (waitRotation{}) {
		return next
	}
	old := f.next
	f.next = next
	return old
}

func (c *waitConnection) matches(digest string, round uint64, endpoint control.EndpointGeneration, now time.Time) bool {
	return c.digest == digest && c.round == round && c.endpoint == endpoint.ID && c.generation == endpoint.Generation &&
		now.Before(c.expires) && c.http.Err() == nil && control.DeviceEndpointCertificateCurrent(c.raw, endpoint, now)
}

func openConfigurationConnection(ctx context.Context, endpoint control.EndpointGeneration, deviceID string, private ed25519.PrivateKey) (*waitConnection, error) {
	raw, err := authenticateDeviceEndpoint(ctx, endpoint, deviceID, private, control.DialEndpoint)
	if err != nil {
		return nil, err
	}
	// NewClientConn wraps exactly this authenticated stream, outside the
	// Transport's connection pool. Its owner controls handoff and cancellation.
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return raw, nil }}
	cc, err := transport.NewClientConn(ctx, "http", "loom.private:80")
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &waitConnection{raw: raw, http: cc, endpoint: endpoint.ID, generation: endpoint.Generation}, nil
}

func (f *ConfigurationFollow) await(ctx context.Context, endpoints []control.EndpointGeneration, deviceID string, private ed25519.PrivateKey, digest string, round uint64, timeout time.Duration,
	read func(context.Context, func(*http.Request) (*http.Response, error)) (control.DeviceViewEnvelope, error)) (control.DeviceViewEnvelope, error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(f.ctx, cancel)
	defer func() { stop(); cancel() }()
	if err := f.ctx.Err(); err != nil {
		return control.DeviceViewEnvelope{}, err
	}
	previous := f.exchange(waitRotation{})
	var pending waitRotation
	value, err := tryDeviceEndpoints(ctx, endpoints, 2, timeout, func(attempt context.Context, index int, endpoint control.EndpointGeneration) (control.DeviceViewEnvelope, error) {
		// Each index executes at most once. Rotation maps distinct candidates
		// to distinct slots, including replacements following a failure.
		next := (index + len(endpoints) - 1) % len(endpoints)
		var c *waitConnection
		if index < len(previous) {
			c, previous[index] = previous[index], nil
			if c != nil && (!c.matches(digest, round, endpoint, time.Now()) || c.raw.SetDeadline(time.Time{}) != nil) {
				_ = c.http.Close()
				c = nil
			}
		}
		for {
			reused := c != nil
			if c == nil {
				var err error
				c, err = openConfigurationConnection(attempt, endpoint, deviceID, private)
				if err != nil {
					return control.DeviceViewEnvelope{}, err
				}
			}
			var transportFailure, keepAlive bool
			value, err := read(attempt, func(request *http.Request) (*http.Response, error) {
				response, err := c.http.RoundTrip(request)
				transportFailure = err != nil
				keepAlive = err == nil && !response.Close && request.Header.Get(control.DeviceConfigWaitHeader) != ""
				return response, err
			})
			expires := time.Now().Add(timeout)
			if errors.Is(err, errConfigurationUnchanged) && keepAlive && next < len(pending) &&
				attempt.Err() == nil && c.http.Err() == nil && c.raw.SetDeadline(expires) == nil {
				c.digest, c.round, c.expires = digest, round+1, expires
				pending[next] = c
				return value, err
			}
			_ = c.http.Close()
			// A remote close can race the first write. Only a reused stream
			// with a transport failure gets one fresh, authenticated attempt.
			if !reused || !transportFailure || attempt.Err() != nil {
				return value, err
			}
			c = nil
		}
	})
	// All workers are joined. Only the third slot can have sat out a
	// successful two-member wait. Never refresh its original idle deadline.
	if ctx.Err() == nil && errors.Is(err, errConfigurationUnchanged) {
		if c := previous[2]; c != nil && len(endpoints) > 2 && c.matches(digest, round, endpoints[2], time.Now()) {
			c.round = round + 1
			pending[1], previous[2] = c, nil
		}
		f.exchange(pending).close()
	} else {
		pending.close()
	}
	previous.close()
	return value, err
}
