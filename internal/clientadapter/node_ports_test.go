package clientadapter

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNodePortPermissionRequiresStableDelivery(t *testing.T) {
	const before = `{"outbounds":[],"loom_node_ports":{"demo-one":{"node_id":"demo-target","loopback":"127.0.0.1","tcp_ports":[4321],"udp_ports":[4321]},"demo-two":{"node_id":"demo-target","loopback":"127.0.0.1","tcp_ports":[4322]}}}`
	after := strings.NewReplacer(`"tcp_ports":[4321]`, `"tcp_ports":[4322]`, `"tcp_ports":[4322]`, `"tcp_ports":[4321]`).Replace(before)
	changes, hot, err := RuntimePermissionChanges(before, after)
	if err != nil || !hot || len(changes) != 1 || changes[0].Tag != nodePortsTag {
		t.Fatalf("port handover rejected: %v", err)
	}
	current, err := WithRuntimePermissions(before, changes)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if json.Unmarshal([]byte(current), &got) != nil || json.Unmarshal([]byte(after), &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("wrong projected ports after update")
	}
	for _, next := range []string{
		strings.Replace(before, "demo-target", "demo-other", 1),
		strings.Replace(before, "demo-one", "demo-other", 1),
		strings.Replace(before, "127.0.0.1", "::1", 1),
		`{"outbounds":[]}`,
	} {
		if _, hot, _ := RuntimePermissionChanges(before, next); hot {
			t.Fatal("changed service or delivery reused existing facilities")
		}
		if _, err := WithRuntimePermissions(next, changes); err == nil {
			t.Fatal("port update crossed delivery bindings")
		}
	}
	for _, replacement := range []string{`"tcp_ports":null`, `"tcp_ports":[]`, `"tcp_ports":[0]`, `"tcp_ports":[4322]`, `"tcp_ports":[4321,4321]`, `"tcp_ports":[4321,4320]`, `"tcp_ports":[4321],"extra":true`, `"TCP_PORTS":[4321]`} {
		malformed := strings.Replace(before, `"tcp_ports":[4321]`, replacement, 1)
		if _, err := RuntimePermissionProjections(malformed); err == nil {
			t.Fatalf("accepted malformed port table: %s", replacement)
		}
	}
}
