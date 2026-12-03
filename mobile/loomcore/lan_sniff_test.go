package loomcore

import (
	"encoding/json"
	"reflect"
	"testing"

	"loom/internal/control"
)

func androidLANProfile(t *testing.T, grant bool) ([]byte, string) {
	t.Helper()
	var virtual string
	_, body := androidFixture(t, 7, false, func(p *control.Projection) {
		prefix, err := control.AllocateLocalNetworkPrefix(p.NetworkID, "demo-lan", 0, "192.0.2.0/24", nil)
		if err != nil {
			t.Fatal(err)
		}
		virtual = prefix.String()
		p.DeviceAuthorizations[0].Responsibilities = []string{"access", "forward"}
		p.NetworkIntent.Services = append(p.NetworkIntent.Services, control.Service{
			ID: "demo-lan", Name: "Demo LAN", Kind: "local_network", RestrictToProbeTargets: new(false),
			LocalNetwork: &control.LocalNetwork{GatewayNodeID: "demo-access", LocalPrefix: "192.0.2.0/24", VirtualPrefix: virtual, Enabled: true},
		})
		lan := p.NetworkIntent.Policies[0]
		lan.ID, lan.ServiceID, lan.ExitScope, lan.AllowDirect, lan.LocalEgressDevices = "demo-policy-lan", "demo-lan", nil, nil, nil
		p.NetworkIntent.Policies = append(p.NetworkIntent.Policies, lan)
		if grant {
			p.DeviceAuthorizations[0].PolicyIDs = append(p.DeviceAuthorizations[0].PolicyIDs, lan.ID)
		}
	})
	return body, virtual
}

func TestAndroidSniffsOnlyOutsideLiteralLANAccessTCP(t *testing.T) {
	for _, grant := range []bool{true, false} {
		body, virtual := androidLANProfile(t, grant)
		addresses, _ := json.Marshal([]string{virtual})
		for _, network := range [][]byte{[]byte(`["198.51.100.20/24"]`), addresses} {
			configured, err := PrepareAndroidDeviceProfile(body, network)
			if err != nil {
				t.Fatal(err)
			}
			var profile androidProfile
			var doc struct {
				Route struct{ Rules []map[string]any }
			}
			if json.Unmarshal(configured, &profile) != nil || json.Unmarshal([]byte(profile.Config), &doc) != nil {
				t.Fatal("invalid prepared Android profile")
			}
			expected := []any{map[string]any{"inbound": []any{"tun-in"}},
				map[string]any{"domain_regex": []any{".+"}, "invert": true}, map[string]any{"port": []any{float64(53)}, "invert": true}}
			if grant {
				expected = append(expected, map[string]any{"network": "tcp", "ip_cidr": []any{virtual}, "invert": true})
			}
			var sniff, lan, deny bool
			for _, rule := range doc.Route.Rules {
				if rule["action"] == "sniff" {
					sniff = reflect.DeepEqual(rule["rules"], expected)
				}
				lan = lan || rule["outbound"] == "local_network:demo-lan"
				deny = deny || rule["outbound"] == "reject" && reflect.DeepEqual(rule["ip_cidr"], []any{virtual})
			}
			if !sniff || lan != grant || grant && string(network) == string(addresses) && !deny {
				t.Fatalf("sniff=%v, LAN scope=%v, conflict guard=%v for grant=%v, network=%s", sniff, lan, deny, grant, network)
			}
		}
	}
}
