package deviceclient

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"sync"
	"time"

	"loom/internal/control"
)

const deviceRequestTimeout = 5 * time.Second

// A candidate wins only after the caller has validated its complete response.
// Candidate work never commits the LKG or reserves another report sequence.
func requestDevice[T any](ctx context.Context, store IdentityStore, lkg *control.DeviceViewEnvelope, parallel int, timeout time.Duration,
	request func(context.Context, net.Conn) (T, error)) (T, error) {
	var zero T
	if lkg == nil {
		return zero, errors.New("device has no accepted LKG")
	}
	endpoints := servingDeviceEndpoints(lkg)
	if len(endpoints) == 0 {
		return zero, errors.New("device LKG has no serving endpoint")
	}
	return requestDeviceEndpoints(withCertifiedDNS(ctx, lkg.View.DNSServers), endpoints, lkg.View.DeviceID, store.PrivateKey(), parallel, timeout, control.DialEndpoint, request)
}

// Only periodic reports and shared measurements on a bound mobile VPN can
// defer a duplicate request. Configuration waits always start both members.
func requestPeriodic[T any](ctx context.Context, store IdentityStore, lkg *control.DeviceViewEnvelope,
	request func(context.Context, net.Conn) (T, error)) (T, error) {
	follow, _ := ctx.Value(configurationFollowKey{}).(*ConfigurationFollow)
	if follow == nil || lkg == nil {
		return requestDevice(ctx, store, lkg, 2, deviceRequestTimeout, request)
	}
	delay := 250 * time.Millisecond
	// Do not spend more than a tenth of the caller's remaining budget.
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 10*delay {
		delay = 0
	}
	return raceDeviceEndpoints(withCertifiedDNS(ctx, lkg.View.DNSServers), servingDeviceEndpoints(lkg), 2, deviceRequestTimeout, delay,
		authenticatedAttempt(lkg.View.DeviceID, store.PrivateKey(), control.DialEndpoint, request))
}

func servingDeviceEndpoints(lkg *control.DeviceViewEnvelope) []control.EndpointGeneration {
	endpoints := []control.EndpointGeneration{}
	for _, endpoint := range endpointOrder(lkg.View.Endpoints) {
		if endpoint.State == "serving" {
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints
}

func requestDeviceEndpoints[T any](ctx context.Context, endpoints []control.EndpointGeneration, deviceID string, private ed25519.PrivateKey, parallel int, timeout time.Duration,
	dial func(context.Context, control.EndpointGeneration, control.TunnelHello, ed25519.PrivateKey) (net.Conn, error),
	request func(context.Context, net.Conn) (T, error)) (T, error) {
	return tryDeviceEndpoints(ctx, endpoints, parallel, timeout, authenticatedAttempt(deviceID, private, dial, request))
}

func authenticatedAttempt[T any](deviceID string, private ed25519.PrivateKey,
	dial func(context.Context, control.EndpointGeneration, control.TunnelHello, ed25519.PrivateKey) (net.Conn, error),
	request func(context.Context, net.Conn) (T, error)) func(context.Context, int, control.EndpointGeneration) (T, error) {
	return func(attempt context.Context, _ int, endpoint control.EndpointGeneration) (T, error) {
		var zero T
		connection, err := authenticateDeviceEndpoint(attempt, endpoint, deviceID, private, dial)
		if err != nil {
			return zero, err
		}
		defer connection.Close()
		closed := make(chan struct{})
		stop := context.AfterFunc(attempt, func() {
			_ = connection.Close()
			close(closed)
		})
		defer func() {
			if !stop() {
				<-closed
			}
		}()
		if err := attempt.Err(); err != nil {
			return zero, err
		}
		return request(attempt, connection)
	}
}

func authenticateDeviceEndpoint(ctx context.Context, endpoint control.EndpointGeneration, deviceID string, private ed25519.PrivateKey,
	dial func(context.Context, control.EndpointGeneration, control.TunnelHello, ed25519.PrivateKey) (net.Conn, error)) (net.Conn, error) {
	auth, cancel := context.WithTimeout(ctx, deviceRequestTimeout)
	defer cancel()
	hello := control.TunnelHello{Schema: 3, Mode: "device", EndpointID: endpoint.ID, Generation: endpoint.Generation, DeviceID: deviceID}
	conn, err := dial(auth, endpoint, hello, private)
	if err == nil {
		err = auth.Err()
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("private endpoint returned no connection")
	}
	return conn, nil
}

func tryDeviceEndpoints[T any](ctx context.Context, endpoints []control.EndpointGeneration, parallel int, timeout time.Duration,
	request func(context.Context, int, control.EndpointGeneration) (T, error)) (T, error) {
	return raceDeviceEndpoints(ctx, endpoints, parallel, timeout, 0, request)
}

func raceDeviceEndpoints[T any](ctx context.Context, endpoints []control.EndpointGeneration, parallel int, timeout, delay time.Duration,
	request func(context.Context, int, control.EndpointGeneration) (T, error)) (T, error) {
	var zero T
	if len(endpoints) == 0 || parallel < 1 || parallel > 2 || timeout < 0 {
		return zero, errors.New("invalid private request bounds")
	}
	type result struct {
		index int
		value T
		err   error
	}
	activeContext, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	results := make(chan result, parallel)
	started, active := 0, 0
	failures := make([]error, len(endpoints))
	start := func(index int) {
		started++
		active++
		workers.Add(1)
		go func() {
			defer workers.Done()
			attempt, finish := context.WithCancel(activeContext)
			if timeout > 0 {
				finish()
				attempt, finish = context.WithTimeout(activeContext, timeout)
			}
			defer finish()
			value, err := request(attempt, index, endpoints[index])
			if err == nil {
				err = attempt.Err()
			}
			results <- result{index, value, err}
		}()
	}
	// Receiving every started result also waits for its connection cleanup.
	drain := func() {
		cancel()
		for active > 0 {
			<-results
			active--
		}
		workers.Wait()
	}
	fill := func() {
		for started < len(endpoints) && active < parallel && ctx.Err() == nil {
			start(started)
		}
	}
	var backup <-chan time.Time
	if delay > 0 && parallel > 1 && len(endpoints) > 1 && ctx.Err() == nil {
		start(0)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		backup = timer.C
	} else {
		fill()
	}
	for active > 0 {
		select {
		case <-ctx.Done():
			drain()
			return zero, ctx.Err()
		case <-backup:
			backup = nil
			fill()
		case value := <-results:
			active--
			if value.err == nil {
				drain()
				if err := ctx.Err(); err != nil {
					return zero, err
				}
				return value.value, nil
			}
			failures[value.index] = value.err
			// A confirmed unchanged configuration is a completed wait.
			// Keep waiting for any already running candidate that can
			// return a newer View, then let the next round rotate.
			if started < len(endpoints) && ctx.Err() == nil && !errors.Is(value.err, errConfigurationUnchanged) {
				// Do not wait for a timer after an actual failure.
				if backup != nil {
					backup = nil
					fill()
				} else {
					start(started)
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return zero, errors.Join(failures...)
}
