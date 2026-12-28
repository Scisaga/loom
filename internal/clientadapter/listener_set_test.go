package clientadapter

import (
	"slices"
	"strings"
	"testing"
)

func TestListenerDeltaPreservesEverySurvivingFacility(t *testing.T) {
	const capture = `{"type":"mixed","tag":"demo-local"}`
	const first = `{"tag":"resource:demo-first","type":"hysteria2","execution":{},"listen":"192.0.2.1"}`
	other := strings.Replace(first, "demo-first", "demo-second", 1)
	before := `{"inbounds":[` + capture + "," + first + "," + other + `],"route":{"final":"reject"}}`
	one := `{"inbounds":[` + capture + "," + first + `],"route":{"final":"reject"}}`
	aligned, remove, add, err := listenerDelta(before, one)
	if err != nil || !slices.Equal(remove, []string{"resource:demo-second"}) || len(add) != 0 || strings.Contains(aligned, "demo-second") || !strings.Contains(aligned, "demo-first") {
		t.Fatal("did not isolate a removal", err)
	}
	aligned, remove, add, err = listenerDelta(one, before)
	if err != nil || len(remove) != 0 || len(add) != 1 || !strings.Contains(aligned, "demo-second") {
		t.Fatal("did not isolate an addition", err)
	}
	moved := strings.Replace(one, "192.0.2.1", "192.0.2.2", 1)
	aligned, _, _, err = listenerDelta(before, moved)
	if err != nil || !strings.Contains(aligned, "192.0.2.1") {
		t.Fatal("surviving socket change masked before facility comparison")
	}
	changed := strings.Replace(one, "demo-local", "demo-moved", 1)
	aligned, remove, add, err = listenerDelta(before, changed)
	if err != nil || aligned != before || len(remove)+len(add) != 0 {
		t.Fatal("capture edit incorrectly admitted")
	}
	if _, _, _, err := listenerDelta(strings.Replace(before, "demo-second", "demo-first", 1), one); err == nil {
		t.Fatal("ambiguous listener identity accepted")
	}
}
