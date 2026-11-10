package control

import (
	"reflect"
	"sync"
)

const contractPlanEntries = 128
const contractPlanBytes = 1 << 20

type contractPlanEntry struct {
	plan  *contractStaticPlan
	bytes int
}

// This cache contains only immutable Go type metadata. Its bounded FIFO can be
// deleted wholesale; a miss follows the same constructor as an uncached type.
type contractPlanCache struct {
	mu    sync.Mutex
	plans map[reflect.Type]contractPlanEntry
	order [contractPlanEntries]reflect.Type
	next  int
	bytes int
}

var contractStaticPlans contractPlanCache

func contractStaticPlanBytes(kind reflect.Type, plan *contractStaticPlan) int {
	// Includes conservative entry, map, slice, reflection and string overhead;
	// the fixed FIFO/map bookkeeping has a separate reserve below.
	size := 512 + 2*len(kind.String())
	for _, field := range plan.fields {
		size += 512 + 2*len(field.name) + len(field.prefix)
	}
	return size
}

func (cache *contractPlanCache) plan(kind reflect.Type) *contractStaticPlan {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if entry, found := cache.plans[kind]; found {
		return entry.plan
	}
	plan := buildContractStaticPlan(kind)
	size := contractStaticPlanBytes(kind, plan)
	if size > contractPlanBytes-4096 {
		return plan
	}
	if cache.plans == nil {
		cache.plans = make(map[reflect.Type]contractPlanEntry)
		cache.bytes = 4096
	}
	// Replacing a FIFO slot and satisfying the byte budget use the same bounded
	// ring. Empty slots are skipped until enough old metadata has been evicted.
	for {
		if old := cache.order[cache.next]; old != nil {
			cache.bytes -= cache.plans[old].bytes
			delete(cache.plans, old)
			cache.order[cache.next] = nil
		}
		if cache.bytes+size <= contractPlanBytes {
			break
		}
		cache.next = (cache.next + 1) % len(cache.order)
	}
	cache.plans[kind] = contractPlanEntry{plan, size}
	cache.order[cache.next] = kind
	cache.bytes += size
	cache.next = (cache.next + 1) % len(cache.order)
	return plan
}
