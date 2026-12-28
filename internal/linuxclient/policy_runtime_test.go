package linuxclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/protocol"

	"golang.org/x/net/proxy"
)

// All sockets, processes and workloads stay in the dedicated test namespace.
func TestOfficialLinuxMixedPerServicePolicyChoice(t *testing.T) {
	binary := os.Getenv("LOOM_LINUX_MIXED_EXECUTABLE")
	if binary == "" {
		t.Skip("requires the reviewed data plane in a dedicated user/network namespace")
	}
	first, second := isolatedPublicFixtureAddress(t), isolatedPublicFixtureAddress(t)
	echo := func(address string, accepted *atomic.Uint32) net.Listener {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				if accepted != nil {
					accepted.Add(1)
				}
				go func() { defer connection.Close(); io.Copy(connection, connection) }()
			}
		}()
		return listener
	}
	var accepted atomic.Uint32
	api, domestic := echo(net.JoinHostPort(first.String(), "0"), &accepted), echo(net.JoinHostPort(second.String(), "0"), nil)
	refs := []control.InternetRangeReference{}
	contents := map[string]protocol.InternetRangeManifest{}
	for i, addr := range []string{first.String(), second.String()} {
		manifest := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{protocol.InternetRule(addr + "/32")}}
		digest, err := control.InternetRangeDigest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		contents[digest] = manifest
		refs = append(refs, control.InternetRangeReference{ServiceID: []string{"demo-service", "demo-service-b"}[i], Digest: digest})
	}
	project := func(p *control.Projection) {
		p.InternetRanges = &refs
		for _, ref := range refs {
			p.InternetRangeSummaries = append(p.InternetRangeSummaries, control.InternetRangeSummary{InternetRangeReference: ref, Mode: "group", IPv4: 1, Added: 1})
		}
	}
	certify := func(v *control.DeviceViewEnvelope, config control.ControlConfig, key ed25519.PrivateKey) {
		signFixtureRanges(t, v, config, key, contents)
	}
	store, identityPath, makeView := linuxSignedProjectionFixture(t, project, certify, func(sequence uint64, view *control.DeviceView) {
		view.Services[0].RestrictToProbeTargets = nil
		view.Policies[0].ExitScope = &control.PolicyScope{Mode: "none", NodeIDs: []string{}}
		service := view.Services[0]
		service.ID, service.Name = "demo-service-b", "Demo domestic"
		view.Services = append(view.Services, service)
		alternative, other := view.Policies[0], view.Policies[0]
		alternative.ID, alternative.Name = "demo-policy-alt", "Demo alternate"
		other.ID, other.Name, other.ServiceID = "demo-policy-domestic", "Demo domestic", service.ID
		if sequence == 7 {
			view.Policies = append(view.Policies, alternative)
			view.PolicyIDs = append(view.PolicyIDs, alternative.ID)
		}
		view.Policies = append(view.Policies, other)
		view.PolicyIDs = append(view.PolicyIDs, other.ID)
	})
	view := makeView(7, true)
	for digest, manifest := range contents {
		if err := store.InternetRangeFiles().SaveInternetRange(digest, manifest); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SaveLKG(view); err != nil {
		t.Fatal(err)
	}
	choose := func(id string) {
		t.Helper()
		if _, err := store.Reload(); err != nil {
			t.Fatal(err)
		}
		preference, err := clientmodel.ChoosePolicy(store.Preference(), view.View, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetPreference(preference); err != nil {
			t.Fatal(err)
		}
	}
	choose("demo-policy-domestic")
	root := t.TempDir()
	reload := make(chan os.Signal, 1)
	options := Options{DeviceState: identityPath, LocalState: filepath.Join(root, "runtime.json"), Status: filepath.Join(root, "status.json"),
		Config: filepath.Join(root, "config.json"), SingBox: binary, Capture: "mixed", RefreshPoll: time.Hour, Reload: reload,
		Generation: func() (string, error) { return "demo-network", nil }, Log: io.Discard}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, options) }()
	stopped := false
	defer func() {
		cancel()
		if !stopped {
			<-done
		}
	}()
	wait := func(digest, policy string, count int) {
		t.Helper()
		for {
			status, err := ReadStatus(options.Status)
			if err == nil && status.Runtime == "running" && status.ViewDigest == digest &&
				status.Preference.PolicyForScope("internet:demo-service") == policy &&
				status.Preference.PolicyForScope("internet:demo-service-b") == "demo-policy-domestic" &&
				len(status.Selections) == count {
				expected := map[string]string{"internet:demo-service-b": "demo-policy-domestic"}
				if policy != "" {
					expected["internet:demo-service"] = policy
				}
				for _, applied := range status.Selections {
					if applied.PolicyID == "" || expected[applied.Scope] != applied.PolicyID || applied.CandidateID == "" {
						t.Fatal("runtime and saved choices differ")
					}
					delete(expected, applied.Scope)
				}
				if len(expected) != 0 {
					t.Fatal("missing scope confirmation")
				}
				return
			}
			select {
			case err := <-done:
				stopped = true
				t.Fatal("runtime exited before policy readback", err)
			case <-ctx.Done():
				last, readErr := ReadStatus(options.Status)
				t.Fatalf("policy selection did not reach runtime: wanted %s, runtime=%v selections=%d, read=%v", policy, last.Runtime, len(last.Selections), readErr)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	wait(view.ViewDigest, "", 1)
	dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:1080", nil, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	connect := func(listener net.Listener) net.Conn {
		t.Helper()
		connection, err := dialer.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		return connection
	}
	check := func(connection net.Conn) {
		t.Helper()
		connection.SetDeadline(time.Now().Add(time.Second))
		if _, err := connection.Write([]byte("demo")); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 4)
		if _, err := io.ReadFull(connection, body); err != nil || string(body) != "demo" {
			t.Fatal("unrelated Service connection was interrupted", err)
		}
	}
	assertDenied := func() {
		t.Helper()
		before := accepted.Load()
		if pending, err := dialer.Dial("tcp", api.Addr().String()); err == nil {
			pending.SetDeadline(time.Now().Add(time.Second))
			pending.Write([]byte("demo"))
			_, err = pending.Read(make([]byte, 4))
			pending.Close()
			if err == nil {
				t.Fatal("disabled Service reached its target")
			}
		}
		if accepted.Load() != before {
			t.Fatal("disabled Service opened a target connection")
		}
	}
	assertDenied()
	domesticConnection := connect(domestic)
	check(domesticConnection)
	var original, current net.Conn
	for _, policy := range []string{"demo-policy", "demo-policy-alt"} {
		choose(policy)
		reload <- syscall.SIGHUP
		wait(view.ViewDigest, policy, 2)
		check(domesticConnection)
		if original != nil {
			check(original)
		}
		current = connect(api)
		check(current)
		if original == nil {
			original = current
		}
	}
	// Revocation disables this Service. A remaining grant is not a new choice.
	revoked := makeView(8, true)
	if _, err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveLKG(revoked); err != nil {
		t.Fatal(err)
	}
	reload <- syscall.SIGHUP
	wait(revoked.ViewDigest, "", 1)
	assertDenied()
	check(domesticConnection)
	check(original)
	if err := current.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := current.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked connection stayed open")
	} else if networkError, ok := err.(net.Error); ok && networkError.Timeout() {
		t.Fatal("revocation did not close the connection using the revoked Policy")
	}
	cancel()
	if err := <-done; err != nil {
		stopped = true
		t.Fatal(err)
	}
	stopped = true
	reopened, err := deviceclient.Load(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	pref := reopened.Preference()
	if pref.SavedPolicyID("demo-service") != "" || pref.InternetServiceEnabled("demo-service") || pref.PolicyForScope("internet:demo-service-b") != "demo-policy-domestic" {
		t.Fatal("reopened device lost the independent choice or restored the revoked policy")
	}
}

// The fixture's sole member certifies the actual edits from an empty table.
func signFixtureRanges(t *testing.T, v *control.DeviceViewEnvelope, config control.ControlConfig, key ed25519.PrivateKey, contents map[string]protocol.InternetRangeManifest) {
	t.Helper()
	start := control.EmptyInternetRangeFrontier()
	table, err := control.ConfigID(config)
	if err != nil {
		t.Fatal(err)
	}
	position := control.InternetRangePosition{NetworkID: config.NetworkID, ControlConfigID: table, Sequence: 1, PreviousDigest: start.Digest}
	proposal := control.InternetRangeProposal{Schema: 3, Position: position, RequestID: "demo-two-ranges"}
	empty, err := control.InternetRangeDigest(protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}})
	if err != nil {
		t.Fatal(err)
	}
	edits := control.InternetRangeEdits{Schema: 3}
	for _, ref := range *v.View.InternetRanges {
		proposal.Services = append(proposal.Services, control.InternetRangeServiceChange{ServiceID: ref.ServiceID, ReviewedMaterialIDs: []string{}, AfterDigest: ref.Digest})
		delta := control.InternetRangeDelta{Schema: 3, BaseDigest: empty, ResultDigest: ref.Digest, Additions: contents[ref.Digest].Rules, Removals: []protocol.InternetRule{}}
		edits.Services = append(edits.Services, control.InternetRangeEdit{ServiceID: ref.ServiceID, Definition: &control.InternetRangeDefinition{Additions: delta.Additions, Removals: delta.Removals}, Delta: delta})
	}
	if len(edits.Services) != 2 {
		t.Fatalf("got %d scopes for %d services and %d policies", len(edits.Services), len(v.View.Services), len(v.View.Policies))
	}
	proposal.ChangesDigest, err = edits.Digest()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proposal.Digest()
	if err != nil {
		t.Fatal(err)
	}
	id := config.Members[0].ControlID
	round := control.ControlRound{Counter: 1, ProposerControlID: id}
	body := control.InternetRangeVoteBody{Schema: 3, Position: position, Round: round, ProposalDigest: digest, VoterControlID: id}
	wire, err := control.CanonicalEncode(body)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, append([]byte("loom-internet-range-vote-v3\x00"), wire...))
	proof := control.InternetRangeCertificate{Proposal: proposal, Round: round, Votes: []control.InternetRangeVote{{Body: body, Signature: base64.RawURLEncoding.EncodeToString(sig)}}}
	point, err := control.VerifyInternetRangeCertificate(config, start, proof)
	if err != nil {
		t.Fatal(err)
	}
	v.RangeFrontier, v.RangeProof = &point, &[]control.InternetRangeCertificate{proof}
}
