package libbox

import (
	"errors"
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
