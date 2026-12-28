package libbox

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"loom/protocol"

	"github.com/sagernet/sing-box/common/execution"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
)

func TestLoomCaptureRangesPreserveExclusionsAndOrder(t *testing.T) {
	p := netip.MustParsePrefix
	options := tun.Options{
		AutoRoute:                true,
		Inet4Address:             []netip.Prefix{p("192.0.2.1/30")},
		Inet4RouteAddress:        []netip.Prefix{p("198.51.100.0/24")},
		Inet4RouteExcludeAddress: []netip.Prefix{p("198.51.100.64/26")},
		Inet6Address:             []netip.Prefix{p("2001:db8::1/126")},
		Inet6RouteAddress:        []netip.Prefix{p("2001:db8:1::/64")},
		Inet6RouteExcludeAddress: []netip.Prefix{p("2001:db8:1::/65")},
	}
	check := func(want string) {
		t.Helper()
		prefixes, err := options.BuildAutoRouteRanges(true)
		if err != nil {
			t.Fatal(err)
		}
		var platform TunOptions = &tunOptions{Options: &options, routeRanges: prefixes}
		if got := platform.GetRouteRanges(); got != want {
			t.Fatalf("captured %q, want %q", got, want)
		}
	}
	const v4 = "198.51.100.0/26\n198.51.100.128/25"
	const v6 = "2001:db8:1:0:8000::/65"
	check(v4 + "\n" + v6)
	options.Inet4RouteExcludeAddress = options.Inet4RouteAddress
	check(v6)
	options.Inet6RouteExcludeAddress = options.Inet6RouteAddress
	check("")
	options.Inet4RouteExcludeAddress = nil
	check("198.51.100.0/24")
}

// Never returns a file descriptor. This exercises the real Box lifecycle,
// including failure after selector confirmation, without capturing traffic.
type deniedCapture struct {
	PlatformInterface
	opens, monitors int
}

func (*deniedCapture) UseProcFS() bool                             { return false }
func (*deniedCapture) UsePlatformAutoDetectInterfaceControl() bool { return false }
func (*deniedCapture) UnderNetworkExtension() bool                 { return false }
func (*deniedCapture) IncludeAllNetworks() bool                    { return false }
func (*deniedCapture) WriteLog(string)                             {}
func (*deniedCapture) ClearDNSCache()                              {}
func (d *deniedCapture) StartDefaultInterfaceMonitor(InterfaceUpdateListener) error {
	d.monitors++
	return nil
}
func (d *deniedCapture) CloseDefaultInterfaceMonitor(InterfaceUpdateListener) error {
	d.monitors--
	return nil
}
func (*deniedCapture) GetInterfaces() (NetworkInterfaceIterator, error) {
	return newIterator([]*NetworkInterface{}), nil
}
func (d *deniedCapture) OpenTun(TunOptions) (int32, error) {
	d.opens++
	return -1, errors.New("demo permission revoked")
}

func TestLoomCaptureRequiresExplicitActivation(t *testing.T) {
	// Use the app's normal setup so the cache belongs to the calling user.
	dir := t.TempDir()
	t.Chdir(dir)
	if err := Setup(&SetupOptions{BasePath: dir, WorkingPath: dir, TempPath: dir}); err != nil {
		t.Fatal(err)
	}
	const config = `{"inbounds":[{"type":"tun","address":["192.0.2.1/30"],"stack":"gvisor"}]}`
	if _, err := NewLoomService(nil, &deniedCapture{}); err == nil {
		t.Fatal("accepted missing profile")
	}
	for _, bad := range []string{`{`, `{"inbounds":[{"type":"demo-invalid"}]}`} {
		if s, err := NewService(bad, &deniedCapture{}); err == nil {
			s.Close()
			t.Fatal("accepted invalid native configuration")
		}
	}
	for _, activate := range []bool{false, true} {
		platform := new(deniedCapture)
		s, err := NewService(config, platform)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartLoom(); err != nil {
			s.Close()
			t.Fatal(err)
		}
		if platform.opens != 0 {
			t.Fatal("captured before readback")
		}
		if err := s.StartLoomTun(); err == nil || platform.opens != 0 {
			t.Fatal("reader started before platform ownership")
		}
		if activate {
			if err := s.OpenLoomTun(); err == nil || platform.opens != 1 {
				t.Fatal("missing platform refusal", err)
			}
			if err := s.StartLoomTun(); err == nil {
				t.Fatal("reader started after platform refusal")
			}
			if err := s.OpenLoomTun(); err == nil || platform.opens != 1 {
				t.Fatal("activation replayed")
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if platform.monitors != 0 {
			t.Fatal("leaked interface monitor")
		}
		if err := s.StartLoomTun(); err == nil || (!activate && platform.opens != 0) {
			t.Fatal("closed Box took ownership")
		}
	}
}

func TestLoomNativeServiceInstallsOnlyTheBoundTable(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := Setup(&SetupOptions{BasePath: dir, WorkingPath: dir, TempPath: dir}); err != nil {
		t.Fatal(err)
	}
	const id = "demo-a&b"
	ranges := map[string]protocol.InternetRangeManifest{
		id: {Schema: protocol.Schema, Rules: []protocol.InternetRule{"+.demo.example"}},
	}
	for _, test := range []struct {
		host  string
		table map[string]protocol.InternetRangeManifest
	}{
		{`{"loom_internet_ranges":{}}`, ranges},
		{`{}`, map[string]protocol.InternetRangeManifest{id: {Schema: protocol.Schema, Rules: []protocol.InternetRule{"Bad RULE"}}}},
	} {
		if s, err := newService(test.host, &deniedCapture{}, test.table); err == nil {
			s.Close()
			t.Fatal("accepted duplicate or invalid range input")
		}
	}
	for _, table := range []map[string]protocol.InternetRangeManifest{nil, {}, ranges} {
		s, err := newService(`{}`, &deniedCapture{}, table)
		if err != nil {
			t.Fatal(err)
		}
		actual := service.FromContext[*execution.RangeTable](s.ctx)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if (actual == nil) != (table == nil) {
			t.Fatal("lost distinction between missing and empty table")
		}
		if table == nil {
			continue
		}
		body, err := json.Marshal(table)
		if err != nil || actual.State().ConfigHash != fmt.Sprintf("sha256:%x", sha256.Sum256(body)) {
			t.Fatal("native table did not preserve its canonical digest")
		}
		match, ok := actual.Index().Match("www.demo.example", 443, nil)
		if ok != (len(table) != 0) || ok && match.ServiceID != id {
			t.Fatal("native routing used a different Service binding")
		}
	}
}

func TestLoomDNSUsesCapturedLinkAndPrioritizesOnlyMappedRoutes(t *testing.T) {
	p := netip.MustParsePrefix
	link4, link6 := p("192.0.2.1/30"), p("2001:db8::1/126")
	options := &tun.Options{Inet4Address: []netip.Prefix{link4}, Inet6Address: []netip.Prefix{link6}}
	platform := &tunOptions{Options: options, routeRanges: []netip.Prefix{link4.Masked(), link6.Masked()}}
	checkDNS := func(want string) {
		t.Helper()
		address, err := platform.GetDNSServerAddress()
		if err != nil || address == nil || address.Value != want {
			t.Fatal("unexpected virtual DNS peer", address, err)
		}
	}
	checkDNS("2001:db8::2")
	platform.routeRanges = []netip.Prefix{link4.Masked()}
	checkDNS("192.0.2.2")
	platform.routeRanges = append(platform.routeRanges, link6.Masked())
	options.Inet6Address = []netip.Prefix{p("2001:db8::1/128")}
	checkDNS("192.0.2.2")
	options.Inet6Address = nil
	checkDNS("192.0.2.2")
	options.Inet4Address = nil
	if _, err := platform.GetDNSServerAddress(); err == nil {
		t.Fatal("accepted a missing DNS peer")
	}

	pool4, pool6 := p("198.51.100.128/25"), p("2001:db8:1::/64")
	mapping := &option.DNSFakeIPOptions{Enabled: true, Inet4Range: &pool4, Inet6Range: &pool6}
	// A positive route can contain a whole pool or be a fragment after
	// exclusions. Never synthesize either original pool to fill a hole.
	routes := []netip.Prefix{link4.Masked(), p("198.51.100.0/24"), link6.Masked(), p("2001:db8:1::/66"), p("2001:db8:1:0:8000::/65")}
	original := slices.Clone(routes)
	want := []netip.Prefix{routes[1], routes[3], routes[4], routes[0], routes[2]}
	if !slices.Equal(mappedRoutesFirst(routes, mapping), want) || !slices.Equal(routes, original) {
		t.Fatal("mapping changed capture membership or relative order")
	}
	mapping.Enabled = false
	if !slices.Equal(mappedRoutesFirst(routes, mapping), original) || !slices.Equal(mappedRoutesFirst(routes, nil), original) {
		t.Fatal("absent mapping changed capture")
	}
}
