package control

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The production SPA and query handler consume original signed report fixtures.
// Production enrollment and transport execution are verified during deployment.
func TestWebChromeLinkHistoryScopeRefreshAndNavigation(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for browser history acceptance")
	}
	p := relayProjectionFixture(t)
	p.DeviceAuthorizations[1].Responsibilities = []string{"internet_egress"}
	f := newMaterialFixture(t)
	for i := range p.DeviceAuthorizations {
		if p.DeviceAuthorizations[i].ID == "demo-entry" {
			p.DeviceAuthorizations[i].DevicePublicKey = base64.RawURLEncoding.EncodeToString(f.keys[0].Public().(ed25519.PublicKey))
		}
	}
	view, err := ProjectDeviceView(p, "demo-entry")
	if err != nil {
		t.Fatal(err)
	}
	link := webRelayLink(t, p, "demo-entry", "demo-exit")
	spec, _ := LinkSpecDigest(view, link.ID)
	digest, _ := DeviceViewDigest(view)
	now := time.Now().UTC().Truncate(time.Millisecond)
	resources := []ResourceReadback{}
	for _, resource := range view.Resources {
		if resource.OwnerNodeID != view.DeviceID {
			continue
		}
		acl, err := InboundACLDigest(view, resource.ID)
		if err != nil {
			t.Fatal(err)
		}
		value := ResourceReadback{ResourceID: resource.ID, ListenerID: resource.ListenerID, Listen: net.JoinHostPort(resource.DialHost, strconv.Itoa(resource.DialPort)), ACLDigest: acl, CertificateDigest: "sha256:" + strings.Repeat("0", 64)}
		if resource.Kind == "wireguard" {
			value.CertificateDigest = ""
			value.PublicKey = *resource.Authentication.PublicKey
		}
		resources = append(resources, value)
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].ResourceID < resources[j].ResourceID })
	reports := []DeviceReport{}
	for index, state := range []string{"unavailable", "available", "available"} {
		at := now.Add(-[]time.Duration{time.Hour, 5 * time.Second, 0}[index])
		sample := Observation{Level: "link", LinkID: link.ID, ResourceID: link.ResourceID, SpecDigest: spec, Target: net.JoinHostPort(link.ProbeTarget.Host, "53"), Action: "wireguard_echo",
			NetworkGeneration: "demo-generation", Result: state, ObservedAt: at.UnixMilli(), ValidUntil: at.Add(30 * time.Second).UnixMilli(), DurationMS: new(int64(100))}
		if state == "available" {
			sample.RoundTripMS = new(int64(0))
		}
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: p.NetworkID, DeviceID: view.DeviceID, ViewDigest: digest, ReportSequence: U64(index + 1), ReportedAt: at.UnixMilli(), NetworkGeneration: sample.NetworkGeneration,
			Selections: []ReportSelection{}, Observations: []Observation{sample}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: digest, Resources: &resources}, Components: []ComponentReadback{{ComponentID: "agent", Version: strings.Repeat("a", 40), ArtifactDigest: "sha256:" + strings.Repeat("b", 64), Platform: "linux-amd64"}}}, f.keys[0])
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, report)
	}
	if err := verifyCurrentReport(reports[len(reports)-1], p); err != nil {
		t.Fatal("current fixture must obey the resource execution contract", err)
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	testSetObservationReports(t, root, reports, view.DevicePublicKey)
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{root: root, projection: p}
	var clock atomic.Int64
	clock.Store(now.UnixMilli())
	server := &Server{Runtime: &Runtime{Authority: a, Reports: store}, Now: func() time.Time { return time.UnixMilli(clock.Load()) }}
	var refuse atomic.Bool
	handler := server.AdminHandler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/control/ui/link-history" && refuse.Load() {
			http.Error(w, "demo history unavailable", http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	debug := openCommandChrome(t, httpServer.URL+"/topology")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := debug.call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1600, "height": 1100, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	tableHistory := `.topology-edge-card [data-link-history="` + link.ID + `"]`
	historyRetry := `[data-link-history-retry="` + link.ID + `"]`
	waitChromeEvaluation(t, debug, `document.querySelectorAll('[data-link-history="`+link.ID+`"] .link-hour').length===24`)
	if chromeDo(t, debug, `(()=>{const row=document.querySelector('[data-link-status="`+link.ID+`"]').closest('tr');return row.querySelectorAll('.link-hour.available').length===1&&row.querySelectorAll('.link-hour.unavailable').length===1&&row.querySelectorAll('.link-hour.missing').length===22&&row.textContent.includes('Demo entry → Demo exit')&&row.textContent.includes('not uptime')&&row.querySelector('[data-shared-peer-traffic]').rowSpan===1&&row.querySelector('[data-shared-peer-traffic]').textContent.includes('Unknown')&&row.querySelector('.link-hour.available').title.includes('demo-generation')})()`) != true {
		t.Fatal("Link row confused direction, traffic, absence or original sample state")
	}
	waitChromeEvaluation(t, debug, `document.querySelector('[data-link-rtt="`+link.ID+`"]')?.textContent.includes('WG DNS RTT: 0 ms')&&document.querySelector('[data-link-spread="`+link.ID+`"]')?.textContent.includes('P95−P50: 0 ms')`)
	// A one-way candidate is an inspectable connection, not an implicit reverse
	// measurement. The original LinkID remains its deep-link direction.
	chromeDo(t, debug, `history.pushState({},'','/topology?link=`+link.ID+`');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-missing-reverse]')?.textContent.includes('No relay candidate')&&document.querySelectorAll('.topology-direction').length===1&&document.querySelector('.topology-direction [data-link-rtt]').textContent==='0 ms'`)
	chromeDo(t, debug, `history.pushState({},'','/topology');dispatchEvent(new PopStateEvent('popstate'));true`)
	chromeDo(t, debug, `(()=>{document.querySelector('#topology [data-node="demo-entry"]').dispatchEvent(new MouseEvent('click',{bubbles:true}));return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('`+tableHistory+` .link-hour').length===24&&document.querySelector('#topology').dataset.locked==='demo-entry'`)
	if chromeDo(t, debug, `!document.querySelector('[data-link-history-retry],[data-traffic-retry]')`) != true {
		t.Fatal("successful history retained manual refresh controls")
	}
	refuse.Store(true)
	latest := reports[len(reports)-1]
	latest.ReportSequence++
	latest, err = SignDeviceReport(latest, f.keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(latest, p.DeviceAuthorizations[0].DevicePublicKey); err != nil {
		t.Fatal(err)
	}
	waitChromeEvaluation(t, debug, `document.querySelector('`+tableHistory+`')?.textContent.includes('could not be read')`)
	refuse.Store(false)
	chromeDo(t, debug, `(()=>{document.querySelector('`+historyRetry+`').click();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('`+tableHistory+` .link-hour').length===24&&!document.querySelector('`+historyRetry+`')&&document.querySelector('#topology').dataset.locked==='demo-entry'`)
	chromeDo(t, debug, `(()=>{history.pushState({},'','/devices/demo-entry');dispatchEvent(new PopStateEvent('popstate'));return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('#device-runtime summary')!==null`)
	chromeDo(t, debug, `document.querySelector('#device-runtime summary').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('[data-runtime-history] .runtime-hour').length===24`)
	if chromeDo(t, debug, `(()=>{const cell=document.querySelector('#device-runtime [data-component="agent"] td:nth-child(3)'),version=cell.querySelector('span.mono'),range=document.createRange();range.selectNodeContents(version);return version.textContent==='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'&&[...range.getClientRects()].every(rect=>rect.right<=cell.getBoundingClientRect().right&&rect.left>=cell.getBoundingClientRect().left)})()`) != true {
		t.Fatal("full agent commit escaped its summary column")
	}
	chromeDo(t, debug, `(()=>{history.pushState({},'','/topology');dispatchEvent(new PopStateEvent('popstate'));return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('`+tableHistory+` .link-hour').length===24`)
	// Report sequences change while the device wall-clock timestamp is unchanged.
	// Missing newest RTT cannot retain the older current distribution.
	for _, rtt := range []*int64{nil, new(int64(40))} {
		latest.ReportSequence++
		latest.Observations = append([]Observation{}, latest.Observations...)
		latest.Observations[0].ObservedAt++
		latest.Observations[0].ValidUntil++
		latest.Observations[0].RoundTripMS = rtt
		clock.Store(latest.Observations[0].ObservedAt)
		latest, err = SignDeviceReport(latest, f.keys[0])
		if err != nil || verifyCurrentReport(latest, p) != nil {
			t.Fatal("changed RTT fixture rejected", err)
		}
		if err := store.Put(latest, p.DeviceAuthorizations[0].DevicePublicKey); err != nil {
			t.Fatal(err)
		}
		if rtt == nil {
			waitChromeEvaluation(t, debug, `document.querySelector('[data-link-rtt="`+link.ID+`"]')?.textContent.includes('Unknown')&&document.querySelector('[data-link-spread="`+link.ID+`"]')?.textContent.includes('Unknown')`)
		} else {
			waitChromeEvaluation(t, debug, `document.querySelector('[data-link-rtt="`+link.ID+`"]')?.textContent.includes('40 ms')&&document.querySelector('[data-link-spread="`+link.ID+`"]')?.textContent.includes('40 ms')`)
		}
	}
	// A response may already contain the new report even though its request
	// began under the previous marker. Only its actual scope and report bind it.
	if chromeDo(t, debug, `(async()=>{const m=await import('/assets/link-history.js'),p=await(await fetch('/api/control/ui/snapshot')).json(),link=p.links.find(v=>v.id==='`+link.ID+`'),data=await(await fetch('/api/control/ui/link-history?link=`+link.ID+`')).json(),history={key:m.linkHistoryKey(p,link),version:'demo-older-request-marker',data};if(!m.linkRoundTripMetrics(p,link,history,Date.now())[1].text.includes('40 ms'))return false;data.round_trips.report_sequence='1';history.version=m.linkHistoryVersion(p,link);return m.linkRoundTripMetrics(p,link,history,Date.now())[1].text.includes('Unknown')})()`) != true {
		t.Fatal("request bookkeeping replaced actual report binding")
	}
	componentID, _ := ExpectedComponentID("demo-entry", "agent", "linux-amd64")
	a.mu.Lock()
	a.projection.NetworkIntent.ExpectedComponents = []ExpectedComponent{{ID: componentID, NodeID: "demo-entry", ComponentID: "agent", Platform: "linux-amd64", CatalogDigest: "sha256:" + strings.Repeat("c", 64), ManifestDigest: "sha256:" + strings.Repeat("d", 64)}}
	a.mu.Unlock()
	if _, err := ProjectDeviceView(a.Snapshot(), "demo-entry"); err == nil {
		t.Fatal("component fixture must reject full View generation without its release")
	}
	if chromeDo(t, debug, `(async()=>{const r=await fetch('/api/control/ui/link-history?link=`+link.ID+`');const value=await r.json();return r.status===200&&value.buckets.filter(v=>v.observation).length===2})()`) != true {
		t.Fatal("component expectations erased original Link observations")
	}
	waitChromeEvaluation(t, debug, `document.querySelectorAll('`+tableHistory+` .link-hour').length===24&&document.querySelectorAll('`+tableHistory+` .link-hour.available').length===1`)
	// A successful empty current window remains a normal result on navigation.
	// A read error and an empty authenticated result are different UI inputs.
	clock.Store(now.Add(25 * time.Hour).UnixMilli())
	if chromeDo(t, debug, `(async()=>{const r=await fetch('/api/control/ui/link-history?link=`+link.ID+`'),v=await r.json();return r.status===200&&v.link_id==='`+link.ID+`'&&v.buckets.length===24&&v.buckets.every(bucket=>!bucket.observation&&!bucket.ambiguous)})()`) != true {
		t.Fatal("formal Link history did not return the empty requested window")
	}
	chromeDo(t, debug, `history.pushState({},'','/devices/demo-entry');dispatchEvent(new PopStateEvent('popstate'));true`)
	chromeDo(t, debug, `history.pushState({},'','/topology');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('`+tableHistory+` .link-hour.missing').length===24&&document.querySelectorAll('`+tableHistory+` .link-hour:is(.available,.unavailable)').length===0&&document.querySelector('[data-link-spread="`+link.ID+`"]').textContent.includes('Unknown')&&!document.querySelector('`+historyRetry+`')`)
	a.mu.Lock()
	a.projection.DeviceAuthorizations = slices.DeleteFunc(a.projection.DeviceAuthorizations, func(device DeviceAuthorization) bool { return device.ID == "demo-exit" })
	a.mu.Unlock()
	waitChromeEvaluation(t, debug, `(async()=>{const r=await fetch('/api/control/ui/link-history?link=`+link.ID+`');return r.status===404&&!document.querySelector('[data-link-history="`+link.ID+`"]')})()`)
}
