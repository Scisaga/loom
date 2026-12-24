package loomcore

import (
	"bytes"
	"crypto/sha256"
	"sync"

	"loom/internal/deviceclient"
)

const androidStateReadLimit = 1 << 20

// Successful canonical inputs retain only disposable owned validation results.
// A hit returns a deep copy, never the mutable value held by this reader.
type androidStateReadCache struct {
	mu      sync.Mutex
	routes  *androidRouteProjection
	digests [4][sha256.Size]byte
	states  [4]deviceclient.State
	count   int
	next    int
}

var androidStateReads androidStateReadCache

func (cache *androidStateReadCache) decode(input []byte, validate func([]byte) (deviceclient.State, error)) (deviceclient.State, error) {
	// This is a cache allocation budget, not a second wire limit. Larger inputs
	// retain the sole canonical decoder's original acceptance and rejection.
	if len(input) == 0 || len(input) > androidStateReadLimit {
		return validate(input)
	}
	body := bytes.Clone(input)
	defer clear(body)
	return cache.decodeOwned(body, validate)
}

// The caller owns this bounded snapshot throughout validation and use.
func (cache *androidStateReadCache) decodeOwned(body []byte, validate func([]byte) (deviceclient.State, error)) (deviceclient.State, error) {
	digest := sha256.Sum256(body)
	cache.mu.Lock()
	for index, prior := range cache.digests[:cache.count] {
		if prior == digest {
			state := cache.states[index].Clone()
			cache.mu.Unlock()
			return state, nil
		}
	}
	cache.mu.Unlock()
	state, err := validate(body)
	if err == nil {
		cache.remember(digest, state.Clone())
	}
	return state, err
}

// The caller transfers its owned value. No read here proves that the host
// committed these bytes, or that they may replace a more recent record.
func (cache *androidStateReadCache) remember(digest [sha256.Size]byte, state deviceclient.State) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for _, prior := range cache.digests[:cache.count] {
		if prior == digest {
			return
		}
	}
	if cache.routes != nil && !cache.routes.matches(state) {
		cache.routes = nil
	}
	cache.digests[cache.next] = digest
	cache.states[cache.next] = state
	cache.next = (cache.next + 1) % len(cache.digests)
	if cache.count < len(cache.digests) {
		cache.count++
	}
}
