package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func geographyProjection() Projection {
	return Projection{Schema: 3, NetworkID: "demo-network", Config: ControlConfig{Members: []Member{{ControlID: "demo-control", NodeID: "demo-control-node"}}},
		DeviceAuthorizations: []DeviceAuthorization{{ID: "demo-node-a", Name: "Demo A"}, {ID: "demo-node-b", Name: "Demo B"}},
		NetworkIntent: NetworkIntent{Resources: []TransportResource{
			{ID: "demo-resource-b", OwnerNodeID: "demo-node-a", DialHost: "second.example"},
			{ID: "demo-resource-a", OwnerNodeID: "demo-node-a", DialHost: "ingress.example"},
			{ID: "demo-resource-c", OwnerNodeID: "demo-node-b", DialHost: "ingress.example"},
		}}, EndpointGenerations: []EndpointGeneration{
			{ID: "demo-draft", OwnerControlID: "demo-control", Host: "draft.example", State: "draft"},
			{ID: "demo-serving", OwnerControlID: "demo-control", Host: "control.example", State: "serving"},
		}}
}

func TestWebGeographyUsesOnlyCurrentAuthenticatedIngress(t *testing.T) {
	p := geographyProjection()
	ids, hosts := webGeographyHosts(p)
	if !reflect.DeepEqual(ids, []string{"demo-control-node", "demo-node-a", "demo-node-b"}) || hosts["demo-node-a"] != "ingress.example" || hosts["demo-control-node"] != "control.example" {
		t.Fatal("location source is not stable current ingress", ids, hosts)
	}
	p.NetworkIntent.Resources[0], p.NetworkIntent.Resources[1] = p.NetworkIntent.Resources[1], p.NetworkIntent.Resources[0]
	_, reordered := webGeographyHosts(p)
	if !reflect.DeepEqual(hosts, reordered) {
		t.Fatal("resource iteration changed the representative ingress")
	}
	p.Targets = []TargetState{{TargetKind: "device", TargetID: "demo-node-a", Deleted: true}}
	p.DeviceAuthorizations = p.DeviceAuthorizations[1:]
	ids, hosts = webGeographyHosts(p)
	if len(ids) != 2 || hosts["demo-node-a"] != "" {
		t.Fatal("deleted identity retained a geographic source", ids, hosts)
	}
	for _, address := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Loopback(), netip.IPv6LinkLocalAllNodes(), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")} {
		if publicGeographyAddress(address) {
			t.Fatal("nonpublic address entered the public lookup")
		}
	}
	for _, host := range []string{"", "localhost", "demo-node.loom", "demo-node.local", "192.0.2.1", "https://demo.example/"} {
		if _, err := lookupWebEndpointLocation(context.Background(), host); err == nil {
			t.Fatal("private or invalid host supplied a location")
		}
	}
}

type geographyRoundTripper func(*http.Request) (*http.Response, error)

func (fn geographyRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestWebGeographyChecksProviderResponseAndPreservesZeroCoordinates(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
		valid      bool
	}{
		{"zero", `{"success":true,"ip":"192.0.2.1","latitude":0,"longitude":0,"city":"Demo city"}`, 200, true},
		{"missing", `{"success":true,"ip":"192.0.2.1","longitude":0}`, 200, false},
		{"invalid", `{"success":true,"ip":"192.0.2.1","latitude":91,"longitude":0}`, 200, false},
		{"wrong endpoint", `{"success":true,"ip":"192.0.2.2","latitude":1,"longitude":1}`, 200, false},
		{"unsuccessful", `{"success":false,"ip":"192.0.2.1","latitude":1,"longitude":1}`, 200, false},
		{"extra document", `{"success":true,"ip":"192.0.2.1","latitude":1,"longitude":1} {}`, 200, false},
		{"rate limited", `{}`, 429, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: geographyRoundTripper(func(request *http.Request) (*http.Response, error) {
				if request.URL.Scheme != "https" || request.URL.Host != "ipwho.is" || request.URL.Path != "/192.0.2.1" {
					t.Fatal("location request left the fixed HTTPS provider")
				}
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header)}, nil
			})}
			value, err := queryWebEndpointLocation(context.Background(), client, netip.MustParseAddr("192.0.2.1"))
			if (err == nil) != test.valid {
				t.Fatal("incorrect geography response acceptance", value, err)
			}
			if test.valid && (value.Latitude == nil || *value.Latitude != 0 || value.Longitude == nil || *value.Longitude != 0) {
				t.Fatal("valid zero coordinates were treated as absent")
			}
		})
	}
}

func TestWebGeographyCoalescesQueriesAndCachesSuccessAndFailure(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	var calls atomic.Int64
	started, release := make(chan struct{}), make(chan struct{})
	server := &Server{Now: func() time.Time { return now }, geographyLookup: func(ctx context.Context, host string) (WebEndpointLocation, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		if host == "failed.example" {
			return WebEndpointLocation{}, errors.New("demo provider unavailable")
		}
		latitude, longitude := 1.0, 2.0
		return WebEndpointLocation{Latitude: &latitude, Longitude: &longitude, EndpointIP: "192.0.2.1"}, nil
	}}
	var workers sync.WaitGroup
	values := make([]WebEndpointLocation, 12)
	for index := range values {
		workers.Go(func() { values[index] = server.cachedWebLocation(context.Background(), "ingress.example") })
	}
	<-started
	close(release)
	workers.Wait()
	if calls.Load() != 1 {
		t.Fatal("one ingress triggered duplicate lookups", calls.Load())
	}
	for _, value := range values {
		if value.Status != "estimated" || value.Source != "ipwho.is" || value.EstimatedAt != now.UnixMilli() || value.ExpiresAt != now.Add(24*time.Hour).UnixMilli() {
			t.Fatal("cached estimate lost its source or lifetime", value)
		}
	}
	for range 2 {
		if server.cachedWebLocation(context.Background(), "failed.example").Status != "unknown" {
			t.Fatal("failed lookup manufactured a position")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("negative cache retried immediately")
	}
	now = now.Add(11 * time.Minute)
	server.cachedWebLocation(context.Background(), "failed.example")
	if calls.Load() != 3 {
		t.Fatal("negative cache could not retry after expiry")
	}
}

func TestWebGeographyFormalAPIAuthenticatesAndRejectsStaleIngress(t *testing.T) {
	p := geographyProjection()
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	server := &Server{Runtime: &Runtime{Authority: &Authority{projection: p}}, geographyLookup: func(ctx context.Context, host string) (WebEndpointLocation, error) {
		if host == "ingress.example" {
			once.Do(func() { close(started) })
			<-release
		}
		latitude, longitude := 1.0, 2.0
		return WebEndpointLocation{Latitude: &latitude, Longitude: &longitude, EndpointIP: "192.0.2.1"}, nil
	}}
	read := func(handler http.Handler, path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response
	}
	if response := read(server.Handler(), "/api/control/ui/geography"); response.Code != http.StatusNotFound {
		t.Fatal("unauthenticated geography is readable", response.Code)
	}
	if response := read(server.AdminHandler(), "/api/control/ui/geography?host=demo.example"); response.Code != http.StatusBadRequest {
		t.Fatal("geography accepted an arbitrary query target", response.Code)
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- read(server.AdminHandler(), "/api/control/ui/geography") }()
	<-started
	server.Runtime.Authority.mu.Lock()
	for index := range server.Runtime.Authority.projection.NetworkIntent.Resources {
		resource := &server.Runtime.Authority.projection.NetworkIntent.Resources[index]
		if resource.OwnerNodeID == "demo-node-a" {
			resource.DialHost = "new-ingress.example"
		}
	}
	server.Runtime.Authority.mu.Unlock()
	close(release)
	response := <-result
	var value WebGeography
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &value) != nil || value.NetworkID != p.NetworkID || len(value.Nodes) != 3 {
		t.Fatal("formal geography response is invalid", response.Code)
	}
	for _, node := range value.Nodes {
		if node.NodeID == "demo-node-a" && (node.Status != "unknown" || node.Latitude != nil) {
			t.Fatal("old pending lookup attached to a changed ingress")
		}
		if node.NodeID == "demo-node-b" && node.Status != "estimated" {
			t.Fatal("one changed ingress invalidated an independent current estimate")
		}
	}
}
