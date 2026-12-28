package clientadapter

import (
	"encoding/json"
	"loom/internal/control"
	"loom/protocol"
	"slices"
	"testing"
)

func TestScopedServiceSetPreservesAccessFacilities(t *testing.T) {
	view, _, _ := resourceProbeFixture(t)
	if len(view.Policies) != 3 || len(view.Services) != 3 {
		t.Fatal("fixture")
	}
	for i := range view.Services {
		view.Services[i].RestrictToProbeTargets = nil
	}
	projection := func(n int) string {
		t.Helper()
		selected := view
		selected.PolicyIDs = slices.Clone(view.PolicyIDs[:n])
		selected.Policies = slices.Clone(view.Policies[:n])
		for i := range selected.Policies {
			scope := control.PolicyScope{Mode: "only", NodeIDs: []string{"demo-exit"}}
			selected.Policies[i].EntryScope = scope
			selected.Policies[i].ExitScope = &scope
			selected.Policies[i].AllowDirect = new(false)
		}
		selected.Services = slices.Clone(view.Services[:n])
		selected.Nodes = slices.Clone(view.Nodes)
		for i := range selected.Nodes {
			if selected.Nodes[i].ID == view.DeviceID {
				selected.Nodes[i].PolicyIDs = slices.Clone(selected.PolicyIDs)
			}
		}
		refs := []control.InternetRangeReference{}
		manifests := map[string]protocol.InternetRangeManifest{}
		for _, svc := range selected.Services {
			manifest := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{protocol.InternetRule("+." + svc.ID + ".example")}}
			digest, err := control.InternetRangeDigest(manifest)
			if err != nil {
				t.Fatal(err)
			}
			refs = append(refs, control.InternetRangeReference{ServiceID: svc.ID, Digest: digest})
			manifests[digest] = manifest
		}
		selected.InternetRanges = &refs
		src, err := AccessRuntimeSource(selected, "demo-secret", manifests)
		if err != nil {
			t.Fatal(err)
		}
		return src
	}
	a, b := projection(3), projection(2)
	for _, pair := range [][2]string{{a, a}, {a, b}, {b, a}} {
		prev, next := pair[0], pair[1]
		old, err := RuntimePermissionProjections(prev)
		if err != nil {
			t.Fatal(err)
		}
		cur, err := RuntimePermissionProjections(next)
		if err != nil {
			t.Fatal(err)
		}
		var left, right map[string]any
		if json.Unmarshal([]byte(prev), &left) != nil || json.Unmarshal([]byte(next), &right) != nil {
			t.Fatal("invalid")
		}
		changes, hot, err := RuntimePermissionChanges(prev, next)
		if err != nil {
			t.Fatal(err)
		}
		leftTable, err := runtimeRangeTable(prev)
		if err != nil {
			t.Fatal(err)
		}
		rightTable, err := runtimeRangeTable(next)
		if err != nil {
			t.Fatal(err)
		}
		same := sameNativeRangeServices(leftTable, rightTable)
		t.Logf("scopes %d -> %d, same range keys %v, hot %v, changes %d", len(old), len(cur), same, hot, len(changes))
		if same != (prev == next) || !hot {
			t.Fatal("membership-only changes must retain the native box")
		}
		// Isolate the second decision with the same table on both sides.
		if !same {
			right[runtimeRangeTableKey] = left[runtimeRangeTableKey]
			raw, _ := json.Marshal(right)
			_, partial, err := RuntimePermissionChanges(prev, string(raw))
			if partial {
				t.Fatal("recheck handling of remaining facilities", err)
			}
			t.Log("table-only substitution does not permit native replacement")
		}
	}
}
