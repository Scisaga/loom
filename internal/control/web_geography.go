package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Geography is disposable display evidence about one public endpoint, never a
// device's physical location, authorization, report or routing input.
type WebEndpointLocation struct {
	Status       string   `json:"status"`
	EndpointHost string   `json:"endpoint_host,omitempty"`
	EndpointIP   string   `json:"endpoint_ip,omitempty"`
	Latitude     *float64 `json:"latitude,omitempty"`
	Longitude    *float64 `json:"longitude,omitempty"`
	City         string   `json:"city,omitempty"`
	Country      string   `json:"country,omitempty"`
	Source       string   `json:"source,omitempty"`
	EstimatedAt  int64    `json:"estimated_at,omitempty"`
	ExpiresAt    int64    `json:"expires_at,omitempty"`
}

type WebNodeLocation struct {
	NodeID string `json:"node_id"`
	WebEndpointLocation
}

type WebGeography struct {
	Schema    int               `json:"schema"`
	NetworkID string            `json:"network_id"`
	Nodes     []WebNodeLocation `json:"nodes"`
}

type webGeographyEntry struct {
	ready   chan struct{}
	pending bool
	value   WebEndpointLocation
}

// The first resource in stable identity order is one representative ingress.
// Additional endpoints must not turn an ingress estimate into a physical claim.
func webGeographyHosts(projection Projection) (ids []string, hosts map[string]string) {
	hosts = map[string]string{}
	authorized := map[string]bool{}
	for _, device := range projectWebDevices(projection) {
		if device.Enrollment == "terminated" && !device.Authorized {
			continue
		}
		if device.Deleted {
			target, _ := projection.CurrentTarget("device", device.ID)
			if target.DeviceForReview == nil {
				continue
			}
		}
		ids = append(ids, device.ID)
		authorized[device.ID] = device.Authorized && !device.Conflicted
	}
	sort.Strings(ids)
	resources := append([]TransportResource{}, projection.NetworkIntent.Resources...)
	sort.Slice(resources, func(i, j int) bool { return resources[i].ID < resources[j].ID })
	for _, resource := range resources {
		if authorized[resource.OwnerNodeID] && hosts[resource.OwnerNodeID] == "" {
			hosts[resource.OwnerNodeID] = resource.DialHost
		}
	}
	members := map[string]string{}
	for _, member := range projection.Config.Members {
		members[member.ControlID] = member.NodeID
	}
	endpoints := append([]EndpointGeneration{}, projection.EndpointGenerations...)
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].Preference != endpoints[j].Preference {
			return endpoints[i].Preference < endpoints[j].Preference
		}
		if endpoints[i].ID != endpoints[j].ID {
			return endpoints[i].ID < endpoints[j].ID
		}
		return endpoints[i].Generation > endpoints[j].Generation
	})
	for _, endpoint := range endpoints {
		node := members[endpoint.OwnerControlID]
		if endpoint.State == "serving" && authorized[node] && hosts[node] == "" {
			hosts[node] = endpoint.Host
		}
	}
	return ids, hosts
}

func (server *Server) webGeography(w http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" {
		http.Error(w, "geography accepts no query parameters", http.StatusBadRequest)
		return
	}
	if server.Runtime == nil || server.Runtime.Authority == nil {
		http.Error(w, "control projection unavailable", http.StatusServiceUnavailable)
		return
	}
	projection := server.Runtime.Authority.Snapshot()
	_, hosts := webGeographyHosts(projection)
	unique := map[string]bool{}
	for _, host := range hosts {
		unique[host] = true
	}
	ordered := make([]string, 0, len(unique))
	for host := range unique {
		ordered = append(ordered, host)
	}
	sort.Strings(ordered)
	values := make([]WebEndpointLocation, len(ordered))
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(4, len(ordered)) {
		workers.Go(func() {
			for index := range jobs {
				values[index] = server.cachedWebLocation(request.Context(), ordered[index])
			}
		})
	}
	for index := range ordered {
		select {
		case jobs <- index:
		case <-request.Context().Done():
			close(jobs)
			workers.Wait()
			return
		}
	}
	close(jobs)
	workers.Wait()
	if request.Context().Err() != nil {
		return
	}
	byHost := map[string]WebEndpointLocation{}
	for index, host := range ordered {
		byHost[host] = values[index]
	}
	// A change while DNS/HTTPS was pending cannot attach an old ingress to a new
	// current device, nor revive a node that has been removed in the meantime.
	current := server.Runtime.Authority.Snapshot()
	if current.NetworkID != projection.NetworkID {
		http.Error(w, "network changed during geography lookup", http.StatusConflict)
		return
	}
	ids, currentHosts := webGeographyHosts(current)
	result := WebGeography{Schema: 3, NetworkID: current.NetworkID, Nodes: []WebNodeLocation{}}
	for _, id := range ids {
		location := byHost[currentHosts[id]]
		if location.Status == "" {
			location.Status = "unknown"
		}
		result.Nodes = append(result.Nodes, WebNodeLocation{id, location})
	}
	writeJSON(w, http.StatusOK, result)
}

func (server *Server) cachedWebLocation(ctx context.Context, host string) WebEndpointLocation {
	now := server.now()
	server.geographyMu.Lock()
	if server.geography == nil {
		server.geography = map[string]*webGeographyEntry{}
		server.geographySlots = make(chan struct{}, 4)
	}
	if entry := server.geography[host]; entry != nil && (entry.pending || entry.value.ExpiresAt > now.UnixMilli()) {
		server.geographyMu.Unlock()
		select {
		case <-entry.ready:
			return entry.value
		case <-ctx.Done():
			return WebEndpointLocation{Status: "unknown"}
		}
	}
	for key, entry := range server.geography {
		if !entry.pending && entry.value.ExpiresAt <= now.UnixMilli() {
			delete(server.geography, key)
		}
	}
	// Evict the earliest completed cache entry, never a shared pending lookup.
	if len(server.geography) >= 1024 {
		oldest := ""
		for key, entry := range server.geography {
			if !entry.pending && (oldest == "" || entry.value.ExpiresAt < server.geography[oldest].value.ExpiresAt) {
				oldest = key
			}
		}
		if oldest == "" {
			server.geographyMu.Unlock()
			return WebEndpointLocation{Status: "unknown"}
		}
		delete(server.geography, oldest)
	}
	entry := &webGeographyEntry{ready: make(chan struct{}), pending: true}
	server.geography[host] = entry
	slots := server.geographySlots
	lookup := server.geographyLookup
	server.geographyMu.Unlock()
	if lookup == nil {
		lookup = lookupWebEndpointLocation
	}
	value := WebEndpointLocation{Status: "unknown"}
	lookupContext, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	select {
	case slots <- struct{}{}:
		if result, err := lookup(lookupContext, host); err == nil && validWebCoordinates(result.Latitude, result.Longitude) {
			value = result
			value.Status, value.EndpointHost, value.Source = "estimated", host, "ipwho.is"
			value.EstimatedAt = server.now().UnixMilli()
		}
		<-slots
	case <-lookupContext.Done():
	}
	lifetime := 10 * time.Minute
	if value.Status == "estimated" {
		lifetime = 24 * time.Hour
	}
	value.ExpiresAt = server.now().Add(lifetime).UnixMilli()
	server.geographyMu.Lock()
	entry.value, entry.pending = value, false
	close(entry.ready)
	server.geographyMu.Unlock()
	return value
}

func validWebCoordinates(latitude, longitude *float64) bool {
	return latitude != nil && longitude != nil && !math.IsNaN(*latitude) && !math.IsNaN(*longitude) &&
		!math.IsInf(*latitude, 0) && !math.IsInf(*longitude, 0) && *latitude >= -90 && *latitude <= 90 && *longitude >= -180 && *longitude <= 180
}

var webNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
}

func publicGeographyAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.Zone() != "" {
		return false
	}
	for _, prefix := range webNonPublicPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func lookupWebEndpointLocation(ctx context.Context, host string) (WebEndpointLocation, error) {
	unknown := WebEndpointLocation{Status: "unknown"}
	if !canonicalHost(host) || host == "localhost" || host == "loom" || strings.HasSuffix(host, ".loom") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return unknown, errors.New("endpoint has no public geographic source")
	}
	addresses := []netip.Addr{}
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = append(addresses, address)
	} else {
		var err error
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return unknown, errors.New("public endpoint resolution unavailable")
		}
	}
	sort.Slice(addresses, func(i, j int) bool { return addresses[i].Compare(addresses[j]) < 0 })
	for _, address := range addresses {
		if publicGeographyAddress(address) {
			client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			return queryWebEndpointLocation(ctx, client, address.Unmap())
		}
	}
	return unknown, errors.New("endpoint has no public geographic source")
}

func queryWebEndpointLocation(ctx context.Context, client *http.Client, address netip.Addr) (WebEndpointLocation, error) {
	unknown := WebEndpointLocation{Status: "unknown"}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/"+address.String()+"?fields=success,ip,latitude,longitude,city,country", nil)
	if err != nil {
		return unknown, err
	}
	response, err := client.Do(request)
	if err != nil {
		return unknown, errors.New("public endpoint geography unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return unknown, errors.New("public endpoint geography unavailable")
	}
	var value struct {
		Success   bool     `json:"success"`
		IP        string   `json:"ip"`
		Latitude  *float64 `json:"latitude"`
		Longitude *float64 `json:"longitude"`
		City      string   `json:"city"`
		Country   string   `json:"country"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 65537))
	if err := decoder.Decode(&value); err != nil {
		return unknown, errors.New("public endpoint geography response is invalid")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || !value.Success || !validWebCoordinates(value.Latitude, value.Longitude) || len(value.City) > 256 || len(value.Country) > 256 {
		return unknown, errors.New("public endpoint geography response is invalid")
	}
	resolved, err := netip.ParseAddr(value.IP)
	if err != nil || resolved.Unmap() != address.Unmap() {
		return unknown, errors.New("geography response describes a different endpoint")
	}
	return WebEndpointLocation{Status: "estimated", EndpointIP: address.String(), Latitude: value.Latitude, Longitude: value.Longitude, City: value.City, Country: value.Country}, nil
}
