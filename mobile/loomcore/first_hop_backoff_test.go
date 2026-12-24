package loomcore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

func TestAndroidBackupFirstHopsProtectCurrentAndNativePaths(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Second)
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"demo.example"},
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key, private)
	if err != nil {
		t.Fatal(err)
	}
	name, trust := "demo.example", []string{base64.RawURLEncoding.EncodeToString(der)}
	state, _ := androidFixture(t, 7, false, func(p *control.Projection) {
		owner := p.DeviceAuthorizations[0]
		owner.ID, owner.Responsibilities, owner.PolicyIDs = "demo-exit", []string{"internet_egress"}, []string{}
		p.DeviceAuthorizations = append(p.DeviceAuthorizations, owner)
		p.NetworkIntent.Policies[0].AllowDirect = new(false)
		p.NetworkIntent.Resources = []control.TransportResource{
			{ID: "demo-primary", Kind: "hysteria2", OwnerNodeID: owner.ID, ListenerID: "demo-primary", DialHost: "192.0.2.1", DialPort: 60443,
				Authentication: control.ResourceAuthentication{ServerName: &name, CACertificates: &trust}},
			{ID: "demo-backup", Kind: "hysteria2", OwnerNodeID: owner.ID, ListenerID: "demo-backup", DialHost: "192.0.2.2", DialPort: 60444,
				Authentication: control.ResourceAuthentication{ServerName: &name, CACertificates: &trust}},
		}
	})
	view := testDeviceExecution(state.LKG.View)
	probes, err := control.CandidateFirstHopProbes(view)
	if err != nil {
		t.Fatal(err)
	}
	var primary, backup control.RouteCandidate
	for _, route := range view.Routes {
		switch route.FirstResourceID {
		case "demo-primary":
			primary = route
		case "demo-backup":
			backup = route
		}
	}
	if primary.ID == "" || backup.ID == "" {
		t.Fatal("test needs a live and a standby candidate")
	}
	sample := func(p control.ResourceProbe, result string) control.Observation {
		return control.Observation{Level: "resource", ResourceID: p.Resource.ID, SpecDigest: p.SpecDigest, Target: p.Target(), Action: p.Action(),
			Result: result, NetworkGeneration: "demo-underlay", ObservedAt: at.Add(-35 * time.Second).UnixMilli(),
			ValidUntil: at.Add(time.Minute).UnixMilli()}
	}
	live := sample(probes[primary.ID], "available")
	failed := sample(probes[backup.ID], "unavailable")
	failed.ValidUntil = at.Add(-5 * time.Second).UnixMilli()
	proof := map[string]clientmodel.Selection{"access": {CandidateID: primary.ID, PolicyID: primary.PolicyID}}
	usage := &protocol.MultipathReadback{ObservedAt: at.UnixMilli(), Paths: []protocol.MultipathPath{}}
	reads := 0
	read := func(context.Context) (*protocol.MultipathReadback, error) { reads++; return usage, nil }
	timing := clientadapter.DefaultMeasurementTiming
	decide := func(required []string, previous []control.Observation, readback func(context.Context) (*protocol.MultipathReadback, error)) map[string]bool {
		return androidBackupFirstHops(context.Background(), view, probes, proof, required, previous, nil, at, timing, readback)
	}
	if got := decide([]string{primary.ID}, []control.Observation{live, failed}, read); len(got) != 1 || !got[failed.SpecDigest] || reads != 1 {
		t.Fatal("failed standby with an available primary did not defer", got, reads)
	}
	if got := decide([]string{primary.ID, backup.ID}, []control.Observation{live, failed}, read); len(got) != 0 || reads != 1 {
		t.Fatal("a required alternative was deferred", got, reads)
	}
	usage.Paths = []protocol.MultipathPath{{ServiceID: backup.ServiceID, PolicyID: backup.PolicyID,
		FinalExit: backup.FinalExit, FirstResource: backup.FirstResourceID, Nodes: []string{backup.FinalExit},
		Download: "0", Upload: "0", Reinjected: "0", Connections: 1, State: "active"}}
	if got := decide([]string{primary.ID}, []control.Observation{live, failed}, read); len(got) != 0 {
		t.Fatal("an active secondary path was deferred", got)
	}
	if got := decide([]string{primary.ID}, []control.Observation{live, failed}, func(context.Context) (*protocol.MultipathReadback, error) {
		return nil, errors.New("demo readback unavailable")
	}); len(got) != 0 {
		t.Fatal("unknown native use was treated as standby", got)
	}
	live.ValidUntil = at.UnixMilli()
	if got := decide([]string{primary.ID}, []control.Observation{live, failed}, read); len(got) != 0 || reads != 2 {
		t.Fatal("expired primary evidence authorized a delay", got, reads)
	}
	live.ValidUntil = at.Add(time.Minute).UnixMilli()
	ready := sample(probes[backup.ID], "available")
	ready.ObservedAt = at.Add(-150 * time.Second).UnixMilli()
	timing.Standby = clientadapter.StandbyWithActive
	if got := decide([]string{primary.ID}, []control.Observation{live, ready}, read); len(got) != 0 {
		t.Fatal("a carrier in actual native use was treated as an idle backup", got)
	}
	usage.Paths = []protocol.MultipathPath{}
	if got := decide([]string{primary.ID}, []control.Observation{live, ready}, read); len(got) != 1 || !got[ready.SpecDigest] {
		t.Fatal("a confirmed unused backup did not reuse its still-current sample", got)
	}
	timing.Standby = clientadapter.StandbyPaused
	ready.ValidUntil = at.UnixMilli()
	if got := decide([]string{primary.ID}, []control.Observation{live, ready}, read); len(got) != 1 || !got[ready.SpecDigest] {
		t.Fatal("expiry of the unused sample forced a performance-only probe", got)
	}
	if got := decide([]string{primary.ID}, []control.Observation{live}, read); len(got) != 1 || !got[ready.SpecDigest] {
		t.Fatal("missing backup evidence forced a performance-only probe", got)
	}
	if got := decide([]string{primary.ID, backup.ID}, []control.Observation{live}, read); len(got) != 0 {
		t.Fatal("a newly required backup lost its first measurement", got)
	}
	live.ValidUntil = at.UnixMilli()
	if got := decide([]string{primary.ID}, []control.Observation{live}, read); len(got) != 0 {
		t.Fatal("quiet standby continued after the selected path lost its evidence", got)
	}
}
