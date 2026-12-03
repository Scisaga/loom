package control

import (
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebChromeTrafficOriginalCountersUnknownAndRetry(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for actual traffic browser acceptance")
	}
	p := relayProjectionFixture(t)
	key := testKey(t)
	reverseKey := testKey(t)
	for i := range p.DeviceAuthorizations {
		if p.DeviceAuthorizations[i].ID == "demo-entry" {
			p.DeviceAuthorizations[i].Responsibilities = []string{"access", "forward"}
			p.DeviceAuthorizations[i].PolicyIDs = []string{"demo-policy"}
			p.DeviceAuthorizations[i].DevicePublicKey = base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		}
		if p.DeviceAuthorizations[i].ID == "demo-exit" {
			p.DeviceAuthorizations[i].DevicePublicKey = base64.RawURLEncoding.EncodeToString(reverseKey.Public().(ed25519.PublicKey))
		}
	}
	view, err := ProjectDeviceView(p, "demo-entry")
	if err != nil {
		t.Fatal(err)
	}
	link := testDerivedLink(t, p, "demo-entry", "demo-exit")
	reverse := testDerivedLink(t, p, "demo-exit", "demo-entry")
	sharedID := link.ID
	if reverse.ID < sharedID {
		sharedID = reverse.ID
	}
	linkSpec, err := LinkSpecDigest(view, link.ID)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := DeviceViewDigest(view)
	tag, peers, err := WireGuardCounterBindings(view)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	sampleEnd := now
	if sampleEnd.Add(-time.Minute).Truncate(time.Hour) != sampleEnd.Truncate(time.Hour) {
		// Hour boundaries deliberately have no interpolated counter delta.
		// Keep this display fixture in one hour, still within current freshness.
		sampleEnd = sampleEnd.Truncate(time.Hour).Add(-time.Millisecond)
	}
	resourcesFor := func(view DeviceView) []ResourceReadback {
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
		return resources
	}
	resources := resourcesFor(view)
	reports := []DeviceReport{}
	for i := 0; i < 2; i++ {
		at := sampleEnd.Add(time.Duration(i-1) * time.Minute)
		observed := now.Add(time.Duration(i-1) * time.Minute)
		values := append([]WireGuardPeerCounter{}, peers...)
		for j := range values {
			values[j].TXBytes = U64(i) * 1048576
		}
		observations := []Observation{{Level: "link", LinkID: link.ID, ResourceID: link.ResourceID, SpecDigest: linkSpec, Target: net.JoinHostPort(link.ProbeTarget.Host, "53"), Action: "wireguard_echo", NetworkGeneration: "demo-underlay", Result: "unavailable", ObservedAt: observed.UnixMilli(), ValidUntil: observed.Add(30 * time.Second).UnixMilli(), DurationMS: new(int64(3000))}}
		report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: p.NetworkID, DeviceID: view.DeviceID, ReportSequence: U64(i + 1), ViewDigest: digest, NetworkGeneration: "demo-underlay", ReportedAt: observed.UnixMilli(), PolicyID: "demo-policy", Selections: []ReportSelection{}, Observations: observations, Components: []ComponentReadback{}, Runtime: RuntimeReadback{State: "running", AppliedViewDigest: digest, Resources: &resources}, WireGuardCounters: &WireGuardCounters{Interface: tag, Epoch: strings.Repeat("a", 32), ObservedAt: at.UnixMilli(), Peers: values}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if verifyCurrentReport(report, p) != nil {
			t.Fatal("fixture does not match actual counter View")
		}
		reports = append(reports, report)
	}
	reverseView, err := ProjectDeviceView(p, reverse.FromNodeID)
	if err != nil {
		t.Fatal(err)
	}
	reverseSpec, err := LinkSpecDigest(reverseView, reverse.ID)
	if err != nil {
		t.Fatal(err)
	}
	reverseDigest, _ := DeviceViewDigest(reverseView)
	reverseResources := resourcesFor(reverseView)
	reverseReport, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: p.NetworkID, DeviceID: reverseView.DeviceID, ReportSequence: 1, ViewDigest: reverseDigest, NetworkGeneration: "demo-reverse-underlay", ReportedAt: now.UnixMilli(), Selections: []ReportSelection{}, Components: []ComponentReadback{},
		Observations: []Observation{{Level: "link", LinkID: reverse.ID, ResourceID: reverse.ResourceID, SpecDigest: reverseSpec, Target: net.JoinHostPort(reverse.ProbeTarget.Host, "53"), Action: "wireguard_echo", NetworkGeneration: "demo-reverse-underlay", Result: "available", ObservedAt: now.UnixMilli(), ValidUntil: now.Add(30 * time.Second).UnixMilli(), DurationMS: new(int64(100)), RoundTripMS: new(int64(57))}},
		Runtime:      RuntimeReadback{State: "running", AppliedViewDigest: reverseDigest, Resources: &reverseResources}}, reverseKey)
	if err != nil || verifyCurrentReport(reverseReport, p) != nil {
		t.Fatal("reverse fixture must be a separately authenticated direction", err)
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	testSetObservationReports(t, root, []DeviceReport{reports[0], reverseReport}, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), base64.RawURLEncoding.EncodeToString(reverseKey.Public().(ed25519.PublicKey)))
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	authority := &Authority{root: root, projection: p}
	var clock atomic.Int64
	clock.Store(now.UnixMilli())
	server := &Server{Runtime: &Runtime{Authority: authority, Reports: store}, Now: func() time.Time { return time.UnixMilli(clock.Load()) }}
	var refused atomic.Bool
	var nonWGRequests atomic.Int64
	nonWG := map[string]bool{}
	for _, link := range projectWebLinks(p) {
		if link.Transport != "wireguard" {
			nonWG[link.ID] = true
		}
	}
	normal := server.AdminHandler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/control/ui/traffic-history" && nonWG[r.URL.Query().Get("link")] {
			nonWGRequests.Add(1)
		}
		if refused.Load() && r.URL.Path == "/api/control/ui/traffic-history" {
			http.Error(w, "demo read unavailable", http.StatusServiceUnavailable)
			return
		}
		normal.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	debug := openCommandChrome(t, httpServer.URL+"/devices/demo-entry")
	waitChromeEvaluation(t, debug, `document.querySelector('.device-traffic-empty[data-traffic-scope="device:demo-entry"]')&&!document.querySelector('.device-traffic .wg-traffic-hour')`)
	if err := store.Put(reports[1], base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))); err != nil {
		t.Fatal(err)
	}
	waitChromeEvaluation(t, debug, `document.querySelectorAll('[data-traffic-scope="device:demo-entry"] .wg-traffic-hour').length===48`)
	if chromeDo(t, debug, `(()=>{
	 const chart=document.querySelector('[data-traffic-scope="device:demo-entry"]'),legend=chart.querySelectorAll('.wg-paired-legend small');
	 const rx=chart.querySelectorAll('[data-traffic-metric="rx"][data-traffic-value="0"]'),tx=chart.querySelector('[data-traffic-metric="tx"][data-traffic-value="1048576"]');
	 return rx.length===1&&tx&&chart.querySelectorAll('[data-traffic-value="unknown"]').length===46&&chart.textContent.includes('1.0 MiB')
	  &&chart.title.includes('Observed WG portion')&&chart.title.includes('not application usage')
	  &&document.querySelector('.device-traffic-coverage')?.textContent==='1 / 24 hours with valid intervals'
	  &&getComputedStyle(rx[0]).backgroundColor===getComputedStyle(legend[0],'::before').backgroundColor
	  &&getComputedStyle(tx).backgroundColor===getComputedStyle(legend[1],'::before').backgroundColor;
	})()`) != true {
		t.Fatal("measured zero, coverage, exact deltas or traffic colors were lost")
	}
	accessConfigurationChromeScreenshot(t, debug, "demo-device-traffic")
	refused.Store(true)
	chromeDo(t, debug, `history.pushState({},'','/topology');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `(()=>{const group=document.querySelector('[data-link-row="`+sharedID+`"]');return !!group?.querySelector('[data-traffic-retry]')&&group.querySelectorAll('[data-transport=wireguard] .link-hour').length===48})()`)
	alignment := chromeDo(t, debug, `(()=>{
	 const group=document.querySelector('[data-link-row="`+sharedID+`"]'),rows=[...group.querySelectorAll('.connection-direction[data-transport=wireguard]')],traffic=group.querySelector('[data-shared-peer-traffic]');
	 const textTop=node=>{const range=document.createRange();range.selectNodeContents(node);return range.getClientRects()[0].top};
	 const positions=rows.map((row,index)=>{
	  const firstLines=[row.querySelector('a[data-topology-direction]'),row.querySelector('[data-link-rtt]'),row.querySelector('.badge')];
	  if(index===0)firstLines.push(traffic.querySelector('.link-total'));
	  return firstLines.map(textTop);
	 });
	 return {positions,passed:rows.length===2&&traffic.rowSpan===2&&rows[0].contains(traffic)&&positions.every(tops=>Math.max(...tops)-Math.min(...tops)<=1)};
	})()`).(map[string]any)
	if alignment["passed"] != true {
		t.Fatalf("direction labels, measurements, status and shared traffic do not align when history fails: %v", alignment["positions"])
	}
	chromeDo(t, debug, `history.pushState({},'','/devices/demo-entry');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-traffic-scope="device:demo-entry"]').textContent.includes('could not be read')`)
	refused.Store(false)
	chromeDo(t, debug, `document.querySelector('[data-traffic-retry]').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('.wg-traffic-hour').length===48`)
	chromeDo(t, debug, `history.pushState({},'','/topology');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-link-row="`+sharedID+`"] [data-traffic-rate="demo-entry"]')?.textContent.includes('0.139 Mbps')`)
	if chromeDo(t, debug, `document.querySelector('[data-link-row="`+sharedID+`"]').textContent.includes('Shared WG peer')`) != true {
		t.Fatal("shared Link counters look like exclusive service bytes")
	}
	if chromeDo(t, debug, `(()=>{const row=document.querySelector('[data-link-row="`+sharedID+`"]'),ids=JSON.parse(row.dataset.linkIds),matching=[...document.querySelectorAll('[data-connection-row]')].filter(value=>JSON.parse(value.dataset.linkIds).some(id=>id==='`+link.ID+`'||id==='`+reverse.ID+`'));return matching.length===1&&ids.length===4&&ids.includes('`+link.ID+`')&&ids.includes('`+reverse.ID+`')&&row.querySelectorAll('[data-shared-peer-traffic] .link-total').length===1&&row.querySelector('[data-shared-peer-traffic] .link-total').textContent==='1.0 MiB'&&row.querySelectorAll('[data-shared-peer-traffic]').length===1&&row.querySelectorAll('[data-traffic-scope]').length===1&&row.querySelector('[data-shared-peer-traffic]').textContent.includes('counted once')&&row.querySelector('[data-link-status="`+link.ID+`"]').textContent.includes('unavailable')&&row.querySelector('[data-link-status="`+reverse.ID+`"]').textContent.includes('available')&&document.querySelector('.topology-edge-card thead').textContent.includes('WG SENT')&&!document.querySelector('.topology-edge-card thead').textContent.includes('TRANSFER')})()`) != true {
		t.Fatal("relay candidates, failed WG DNS and shared sent packet totals lost their independent scopes")
	}
	chromeDo(t, debug, `document.querySelector('[data-topology-pair] .edge-hit').dispatchEvent(new PointerEvent('pointerover',{bubbles:true}));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('.topology-traffic-card').dataset.selectedLink==='`+sharedID+`'`)
	if chromeDo(t, debug, `!new URLSearchParams(location.search).has('link')`) != true {
		t.Fatal("hover preview changed the pinned selection")
	}
	chromeDo(t, debug, `document.querySelector('[data-topology-pair] .edge-hit').dispatchEvent(new PointerEvent('pointerout',{bubbles:true,relatedTarget:document.querySelector('#topology .globe-scene')}));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('.topology-traffic-card').dataset.selectedLink===''`)
	chromeDo(t, debug, `document.querySelector('[data-topology-pair]').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));document.querySelector('button[data-topology-direction="`+link.ID+`"]').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-selected-link="`+sharedID+`"].topology-traffic-card .wg-endpoint-hours')?.querySelectorAll('[data-traffic-endpoint]').length===48`)
	if chromeDo(t, debug, `(()=>{const card=document.querySelector('.topology-traffic-card'),forward=document.querySelector('[data-link-direction="`+link.ID+`"]'),reverse=document.querySelector('[data-link-direction="`+reverse.ID+`"]');return forward.querySelector('[data-link-probe-scope]').textContent.includes('WG DNS probe failed')&&reverse.querySelector('[data-link-probe-scope]').textContent.includes('WG DNS round trip succeeded')&&forward.querySelector('[data-link-rtt]').textContent==='Unknown'&&reverse.querySelector('[data-link-rtt]').textContent==='57 ms'&&forward.querySelectorAll('.link-hour').length===24&&reverse.querySelectorAll('.link-hour').length===24&&card.querySelector('h2').textContent==='WG sent packets'&&card.textContent.includes('handshakes, keepalives')&&card.textContent.includes('count this peer pair once')&&card.textContent.includes('Sent bytes do not confirm delivery')})()`) != true {
		t.Fatal("a failed WG DNS result was explained as delivered business traffic or an invented failure stage")
	}
	if chromeDo(t, debug, `(()=>{const card=document.querySelector('.topology-traffic-card');return new URLSearchParams(location.search).get('link')==='`+link.ID+`'&&card.querySelectorAll('[data-traffic-endpoint="demo-exit"][data-traffic-value="unknown"]').length===24&&card.querySelectorAll('[data-traffic-endpoint="demo-entry"][data-traffic-value="1048576"]').length===1&&card.querySelector('.metric').textContent==='1.0 MiB'&&document.querySelector('[data-link-measurements="`+reverse.ID+`"] [data-link-rtt]')?.textContent==='WG DNS RTT: 57 ms'})()`) != true {
		t.Fatal("selected Link mixed endpoint scopes or lost exact shared rate")
	}
	if chromeDo(t, debug, `(()=>{const edge=document.querySelector('#topology .topology-edge'),line=edge.querySelector('.edge-stroke');return !edge.querySelector('circle')&&line.dataset.observationPattern==='short-dashed'&&line.dataset.observationColor==='amber'})()`) != true {
		t.Fatal("one confirmed direction and a failed WG probe did not produce an amber short-dashed line")
	}
	topologyDemoScreenshotChrome(t, debug)
	if chromeDo(t, debug, `(()=>{window.demoSharedScope=document.querySelector('.topology-traffic-card [data-traffic-scope]').dataset.trafficScope;document.querySelector('button[data-topology-direction="`+reverse.ID+`"]').click();return document.querySelector('.topology-traffic-card [data-traffic-scope]').dataset.trafficScope===demoSharedScope&&document.querySelector('.topology-traffic-card .metric').textContent==='1.0 MiB'&&new URLSearchParams(location.search).get('link')==='`+reverse.ID+`'})()`) != true {
		t.Fatal("direction switching duplicated or re-scoped the shared peer counters")
	}
	if chromeDo(t, debug, `!document.querySelector('[data-selected-link="`+sharedID+`"] [data-traffic-retry],[data-link-row="`+sharedID+`"] [data-traffic-retry],[data-link-history-retry="`+link.ID+`"],[data-link-history-retry="`+reverse.ID+`"]')`) != true {
		t.Fatal("successful topology history retained manual refresh controls")
	}
	if nonWGRequests.Load() != 0 || chromeDo(t, debug, `(()=>{const rows=[...document.querySelectorAll('[data-connection-row] [data-transport=hysteria2]')];return rows.length===2&&rows[0].querySelector('.link-total')?.textContent==='—'&&rows.every(row=>!row.querySelector('[data-traffic-scope],[data-traffic-retry]'))})()`) != true {
		t.Fatal("a non-WG direction requested WG history or displayed invented zero/retry")
	}
	if chromeDo(t, debug, `(async()=>{const {trafficHistoryRequest,trafficSummary,trafficRates}=await import('/assets/traffic-history.js'),p=await(await fetch('/api/control/ui/snapshot')).json(),scope='link:`+link.ID+`',request=trafficHistoryRequest(p,scope),data=await(await fetch(request.url)).json(),entry={key:request.key,version:request.version,data},initial=trafficSummary(p,scope,entry),device=p.devices.find(d=>d.id==='demo-entry');device.last_report_at=new Date(Date.parse(device.last_report_at)+1).toISOString();const pending=trafficSummary(p,scope,entry);p.links.find(l=>l.id==='`+link.ID+`').spec_digest='sha256:'+ 'f'.repeat(64);return trafficRates(initial,Date.now()).some(v=>v.text.includes('0.139 Mbps'))&&pending.known&&trafficRates(pending,Date.now()).every(v=>v.text.includes('Unknown'))&&trafficSummary(p,scope,entry).data===null})()`) != true {
		t.Fatal("refreshing a report must preserve scoped history without reusing a current rate or a replaced Link")
	}
	if chromeDo(t, debug, `(async()=>{const {routingHTML}=await import('/assets/routing.js'),{trafficRates}=await import('/assets/traffic-history.js');const p=await(await fetch('/api/control/ui/snapshot')).json();const doc=new DOMParser().parseFromString(routingHTML(p,new URLSearchParams({service:'demo-service',device:'demo-entry',candidate:p.paths.find(v=>v.device==='demo-entry'&&v.link_ids.includes('`+link.ID+`')).candidate_id}),Date.now()),'text/html');const hops=[...doc.querySelectorAll('.paths-hop b')].map(v=>v.textContent),first=doc.querySelector('.paths-edge'),at=Date.now();const rate=bytes=>trafficRates({data:{devices:[{device_id:'demo-entry',recent:{tx_bytes:bytes,covered_ms:1000,last_at:at}}]}},at)[0].text;return hops.length===3&&hops[0]===p.devices.find(d=>d.id==='demo-entry').name&&hops[1]===p.devices.find(d=>d.id==='demo-exit').name&&first.querySelector('[data-traffic-scope="link:`+link.ID+`"]')!==null&&rate('1').includes('<0.001 Mbps')&&rate('0').includes('0.000 Mbps')})()`) != true {
		t.Fatal("hybrid route duplicated its source, misplaced the shared Link, or rounded traffic into measured zero")
	}
	// A new original forward report changes its RTT without borrowing the
	// reverse value or changing the peer counter identity.
	current := reports[1]
	current.ReportSequence++
	at := time.Now().UTC().Truncate(time.Millisecond)
	current.ReportedAt = at.UnixMilli()
	current.Observations = append([]Observation{}, current.Observations...)
	current.Observations[0].Result = "available"
	current.Observations[0].ObservedAt = at.UnixMilli()
	current.Observations[0].ValidUntil = at.Add(30 * time.Second).UnixMilli()
	current.Observations[0].DurationMS, current.Observations[0].RoundTripMS = new(int64(100)), new(int64(13))
	current.WireGuardCounters = &WireGuardCounters{Interface: tag, Epoch: strings.Repeat("a", 32), ObservedAt: at.UnixMilli(), Peers: current.WireGuardCounters.Peers}
	current, err = SignDeviceReport(current, key)
	if err != nil || verifyCurrentReport(current, p) != nil {
		t.Fatal("new original forward RTT report rejected", err)
	}
	clock.Store(at.UnixMilli())
	if err := store.Put(current, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))); err != nil {
		t.Fatal(err)
	}
	waitChromeEvaluation(t, debug, `document.querySelector('[data-link-direction="`+link.ID+`"] [data-link-rtt]')?.textContent==='13 ms'&&document.querySelector('[data-link-direction="`+reverse.ID+`"] [data-link-rtt]')?.textContent==='57 ms'`)
	if chromeDo(t, debug, `(()=>{const line=document.querySelector('#topology .edge-stroke');return line.dataset.observationPattern==='solid'&&getComputedStyle(line).strokeDasharray==='none'&&!line.hasAttribute('marker-start')&&!line.hasAttribute('marker-end')})()`) != true {
		t.Fatal("two original successful WG DNS directions were not displayed as a solid line")
	}
	chromeDo(t, debug, `window.demoRealNow=Date.now;Date.now=()=>window.demoRealNow()+181000;document.querySelector('button[data-topology-direction="`+reverse.ID+`"]').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-link-row="`+sharedID+`"] [data-traffic-rate="demo-entry"]')?.textContent.includes('Unknown')&&[...document.querySelectorAll('.topology-direction [data-link-rtt]')].every(value=>value.textContent==='Unknown')`)
	if chromeDo(t, debug, `(()=>{const line=document.querySelector('#topology .edge-stroke');return line.dataset.observationPattern==='long-dashed'&&line.dataset.observationColor==='gray'})()`) != true {
		t.Fatal("expired directions were represented as confirmed success, failure or a one-way observation")
	}
	if chromeDo(t, debug, `document.querySelector('[data-link-row="`+sharedID+`"] [data-traffic-value="1048576"]')!==null`) != true {
		t.Fatal("current rate expiry erased original traffic history")
	}
}
