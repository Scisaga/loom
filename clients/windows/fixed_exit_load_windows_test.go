//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"loom/internal/clientsecret"
	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/protocol"
)

// Run against the installed, connected client and the private, rate-limited
// HTTPS target. Its accept log independently identifies the target sockets.
func TestWindowsFixedExitConnectionsLive(t *testing.T) {
	input := os.Getenv("LOOM_ACCEPT_WINDOWS_FIXED_EXIT")
	if input == "" {
		t.Skip("requires the isolated Windows fixed-exit workload")
	}
	var fixture struct {
		ProfileRoot, DeviceID, ServiceID, PolicyID, FinalExit, Target, TargetSHA string
		Resources                                                                []string
		FastResource                                                             string
	}
	body, err := os.ReadFile(input)
	if err != nil || json.Unmarshal(body, &fixture) != nil || !filepath.IsAbs(fixture.ProfileRoot) ||
		len(fixture.Resources) != 2 || fixture.Resources[0] == fixture.Resources[1] ||
		fixture.FastResource != "" && !slices.Contains(fixture.Resources, fixture.FastResource) ||
		slices.ContainsFunc(fixture.Resources, func(id string) bool { return control.ValidateID(id) != nil }) ||
		control.ValidateDigest(fixture.TargetSHA) != nil {
		t.Fatal("invalid fixed-exit workload")
	}
	target, err := url.Parse(fixture.Target)
	if err != nil || target.Scheme != "https" || target.Hostname() != "demo-fixed-exit.example" ||
		target.User != nil || target.Port() == "" || target.Path != "" || target.RawQuery != "" || target.Fragment != "" {
		t.Fatal("expected the isolated HTTPS target")
	}
	port, err := strconv.ParseUint(target.Port(), 10, 16)
	if err != nil || port == 0 {
		t.Fatal("invalid isolated HTTPS port")
	}
	store, err := deviceclient.LoadProtected(windowsProfileStatePath(fixture.ProfileRoot), clientsecret.MachineProtector{})
	if err != nil || store.LKG() == nil || store.LKG().View.DeviceID != fixture.DeviceID {
		t.Fatal("expected the authenticated test device")
	}
	lkg := store.LKG()
	policy, ok := windowsFixedPolicy(lkg.View, fixture.PolicyID)
	if !ok || policy.ServiceID != fixture.ServiceID || policy.ExitScope.NodeIDs[0] != fixture.FinalExit {
		t.Fatal("the granted test policy does not select the fixed exit")
	}
	initial, err := readWindowsRuntimeStatus(fixture.ProfileRoot)
	valid := func(s windowsRuntimeStatus) bool {
		if s.DeviceID != fixture.DeviceID || !s.Reported || s.RuntimeState != "running" || s.ViewDigest != lkg.ViewDigest ||
			s.NetworkGeneration != initial.NetworkGeneration || !s.Preference.Equal(store.Preference()) {
			return false
		}
		for _, route := range s.Selections {
			if route.PolicyID == fixture.PolicyID && route.FinalExit == fixture.FinalExit && route.CandidateID != "" &&
				s.Preference.PolicyForScope(route.Scope) == fixture.PolicyID {
				return true
			}
		}
		return false
	}
	if err != nil || initial.NetworkGeneration == "" || !valid(initial) {
		t.Fatal("the installed client has no reported execution of the test policy")
	}
	certificate, err := os.ReadFile(filepath.Join(filepath.Dir(input), "demo-tls.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(certificate) {
		t.Fatal("could not load the isolated target's TLS root")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:1080"}
	client := func() *http.Client {
		tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}, IdleConnTimeout: 2 * time.Minute}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	fetch := func(c *http.Client, name string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Target+"/"+name, nil)
		if err != nil {
			return err
		}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 {
			return errors.New("target did not return the expected HTTP/1.1 response")
		}
		if name == "single" || name == "warm" {
			hash := sha256.New()
			n, err := io.Copy(hash, io.LimitReader(resp.Body, (28<<20)+1))
			if err != nil || n != 28<<20 || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != fixture.TargetSHA {
				return errors.New("bulk length or digest mismatch")
			}
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if err != nil || string(data) != "demo-fixed-exit-"+name {
			return errors.New("short response mismatch")
		}
		return nil
	}
	paths := func(s windowsRuntimeStatus) map[string]protocol.MultipathPath {
		if s.Multipath == nil || s.Multipath.Validate() != nil {
			return nil
		}
		out := map[string]protocol.MultipathPath{}
		for _, p := range s.Multipath.Paths {
			if p.ServiceID != fixture.ServiceID || p.PolicyID != fixture.PolicyID {
				continue
			}
			if p.FinalExit != fixture.FinalExit || !slices.Contains(fixture.Resources, p.FirstResource) {
				return nil
			}
			if _, duplicate := out[p.FirstResource]; duplicate {
				return nil
			}
			out[p.FirstResource] = p
		}
		return out
	}
	wait := func(since time.Time, connections uint32, stage string) windowsRuntimeStatus {
		t.Helper()
		for deadline := time.Now().Add(55 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; {
			current, err := readWindowsRuntimeStatus(fixture.ProfileRoot)
			if err == nil && valid(current) && current.Multipath != nil && current.Multipath.ObservedAt >= since.UnixMilli() {
				row := paths(current)
				if fixedExitWorkloadMatches(row, fixture.Resources, fixture.FastResource, connections) {
					return current
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatalf("did not observe both authorized carriers during %s", stage)
		return windowsRuntimeStatus{}
	}
	bulk := func(c *http.Client, name string) <-chan error {
		done := make(chan error, 1)
		go func() { done <- fetch(c, name) }()
		return done
	}
	wait(time.Now(), 0, "quiescent test paths")
	began := time.Now()
	singleClient := client()
	singleDone := bulk(singleClient, "single")
	single := wait(began, 1, "one TCP connection")
	if err := <-singleDone; err != nil {
		t.Fatal(err)
	}
	singleClient.CloseIdleConnections()
	wait(time.Now(), 0, "quiescent paths after the single download")
	began = time.Now()
	warmDone := bulk(client(), "warm")
	wait(began, 1, "warm download")
	if fixture.FastResource != "" {
		// Allow two full sampling intervals even if the join just missed a boundary.
		select {
		case err := <-warmDone:
			t.Fatalf("bulk transfer ended before measuring the two paths: %v", err)
		case <-time.After(3100 * time.Millisecond):
		}
	}
	began = time.Now()
	for _, name := range []string{"flow-a", "flow-b"} {
		if err := fetch(client(), name); err != nil {
			t.Fatal(err)
		}
	}
	multiple := wait(began, 3, "warm download and two independent TCP connections")
	if err := <-warmDone; err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(input), "evidence")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name   string
		status windowsRuntimeStatus
	}{{"single", single}, {"multiple", multiple}} {
		data, err := json.Marshal(item.status.Multipath)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "fixed-exit-"+item.name+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// One target socket may use two carriers. Short requests each need only one.
// A failed trial can release the secondary while the warm socket stays open.
func fixedExitWorkloadMatches(row map[string]protocol.MultipathPath, resources []string, fast string, connections uint32) bool {
	if row == nil {
		return false
	}
	var active uint32
	for _, id := range resources {
		p := row[id]
		if connections == 0 {
			if p.Connections != 0 || p.Download != "" && p.Download != "0" {
				return false
			}
			continue
		}
		if p.Connections == 0 && connections == 3 && fast != "" && id != fast {
			continue
		}
		if p.State != "active" || p.Connections == 0 || p.Connections > connections || p.Download == "" || p.Download == "0" {
			return false
		}
		if id == fast && p.Connections != connections {
			return false
		}
		active += p.Connections
	}
	return connections != 3 || active == 4 || fast != "" && active == 3
}

func TestFixedExitWorkloadMeasuresPlacement(t *testing.T) {
	resources := []string{"demo-a", "demo-b"}
	for _, tc := range []struct {
		a, b uint32
		fast string
		want bool
	}{
		{2, 2, "", true}, {2, 2, "demo-a", false},
		{3, 1, "demo-a", true}, {1, 3, "demo-b", true},
		{3, 1, "demo-b", false}, {3, 0, "demo-a", true}, {2, 1, "demo-a", false},
	} {
		row := map[string]protocol.MultipathPath{
			"demo-a": {State: "active", Connections: tc.a, Download: "1"},
			"demo-b": {State: "active", Connections: tc.b, Download: "1"},
		}
		if fixedExitWorkloadMatches(row, resources, tc.fast, 3) != tc.want {
			t.Fatal(tc)
		}
	}
}
