package control

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
)

type contractMetadataValue struct {
	Value string `json:"value"`
}

func (value contractMetadataValue) Validate() error {
	if value.Value != "demo-valid" {
		return errors.New("invalid demo value")
	}
	return nil
}

func TestContractSharedPlanDoesNotShareQueryProgressOrValueValidation(t *testing.T) {
	kind := reflect.TypeFor[contractMetadataValue]()
	first, second := newContractCodec(), newContractCodec()
	if err := first.inspectType(kind); err != nil {
		t.Fatal(err)
	}
	a, b := first.typePlan(kind), second.typePlan(kind)
	if a == b || a.contractStaticPlan != b.contractStaticPlan || !a.schemaChecked || b.schemaChecked {
		t.Fatal("static metadata and query-owned progress were not separated")
	}
	want := []byte(`{"value":"demo-valid"}`)
	limits := ContractDecodeLimits{MaxBytes: 1024, MaxDepth: 8, MaxItems: 16}
	var calls sync.WaitGroup
	for range 8 {
		calls.Go(func() {
			for range 10 {
				actual, err := CanonicalEncode(contractMetadataValue{"demo-valid"})
				if err != nil || !bytes.Equal(actual, want) {
					t.Error("cached metadata changed canonical output", err)
					return
				}
				if _, err := CanonicalEncode(contractMetadataValue{"demo-invalid"}); err == nil {
					t.Error("a hot type skipped concrete validation")
					return
				}
				for _, raw := range [][]byte{[]byte(`{"value":"demo-invalid"}`), []byte(`{"value":"demo-valid","unknown":true}`), append(bytes.Clone(want), ' ')} {
					out := contractMetadataValue{"demo-unchanged"}
					if err := DecodeCanonical(raw, &out, limits); err == nil || out.Value != "demo-unchanged" {
						t.Error("a hot type accepted invalid bytes or modified output")
						return
					}
				}
			}
		})
	}
	calls.Wait()
}

func TestContractStaticPlanBudgetEvictionAndOversizeRebuild(t *testing.T) {
	var cache contractPlanCache
	kind := reflect.TypeFor[contractMetadataValue]()
	first := cache.plan(kind)
	if cache.plan(kind) != first {
		t.Fatal("immutable plan was not reused")
	}
	for index := range contractPlanEntries + 1 {
		entry := reflect.StructOf([]reflect.StructField{{Name: fmt.Sprintf("DemoField%d", index), Type: reflect.TypeFor[string](), Tag: `json:"value"`}})
		cache.plan(entry)
		if len(cache.plans) > contractPlanEntries || cache.bytes > contractPlanBytes {
			t.Fatal("type metadata retention exceeded its fixed bound")
		}
	}
	if _, found := cache.plans[kind]; found {
		t.Fatal("old FIFO metadata was not evicted")
	}
	rebuilt := cache.plan(kind)
	if rebuilt == first || !reflect.DeepEqual(rebuilt, first) {
		t.Fatal("eviction changed rebuilt static constraints")
	}
	fields := make([]reflect.StructField, 3000)
	for index := range fields {
		fields[index] = reflect.StructField{Name: fmt.Sprintf("DemoField%d", index), Type: reflect.TypeFor[string](), Tag: reflect.StructTag(fmt.Sprintf(`json:"demo_field_%d"`, index))}
	}
	oversize := reflect.StructOf(fields)
	before := cache.bytes
	large := cache.plan(oversize)
	if contractStaticPlanBytes(oversize, large) <= contractPlanBytes || cache.bytes != before || cache.plan(oversize) == large {
		t.Fatal("oversized metadata must remain query-local and rebuildable")
	}
}
