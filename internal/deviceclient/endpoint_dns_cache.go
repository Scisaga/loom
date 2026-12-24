package deviceclient

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// EndpointDNSCache retains only finite DNS dial addresses. The protected
// underlay owner must discard it when its network changes.
type EndpointDNSCache struct {
	mu      sync.Mutex
	entries [8]*cachedEndpointDNS
	next    int
	closed  bool
}

type cachedEndpointDNS struct {
	host      string
	resolvers []string
	addresses []netip.Addr
	expires   time.Time
	queried   time.Time
}

type endpointDNSCacheKey struct{}

func WithEndpointDNSCache(ctx context.Context, cache *EndpointDNSCache) context.Context {
	return context.WithValue(ctx, endpointDNSCacheKey{}, cache)
}

func (cache *EndpointDNSCache) get(host string, resolvers []string, now time.Time) *cachedEndpointDNS {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for _, entry := range cache.entries {
		if entry != nil && entry.host == host && slices.Equal(entry.resolvers, resolvers) && now.Before(entry.expires) {
			return entry
		}
	}
	return nil
}

func (cache *EndpointDNSCache) store(host string, resolvers []string, addresses []netip.Addr, queried, expires, now time.Time) {
	if len(addresses) == 0 || len(addresses) > 16 || !now.Before(expires) {
		return
	}
	value := &cachedEndpointDNS{host: host, resolvers: slices.Clone(resolvers), addresses: slices.Clone(addresses), expires: expires, queried: queried}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.closed {
		return
	}
	for i, entry := range cache.entries {
		if entry != nil && entry.host == host && slices.Equal(entry.resolvers, resolvers) {
			if !queried.Before(entry.queried) {
				cache.entries[i] = value
			}
			return
		}
	}
	cache.entries[cache.next] = value
	cache.next = (cache.next + 1) % len(cache.entries)
}

func (cache *EndpointDNSCache) Close() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.closed = true
	clear(cache.entries[:])
}

func (cache *EndpointDNSCache) remove(value *cachedEndpointDNS) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for i, entry := range cache.entries {
		if entry == value {
			cache.entries[i] = nil
			return
		}
	}
}
