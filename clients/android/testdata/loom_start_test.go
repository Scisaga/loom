package libbox

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/common/execution"
	"github.com/sagernet/sing/service"
	"loom/protocol"
	"testing"
)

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
		if activate {
			if err := s.StartLoomTun(); err == nil || platform.opens != 1 {
				t.Fatal("missing platform refusal", err)
			}
			if err := s.StartLoomTun(); err == nil || platform.opens != 1 {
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
