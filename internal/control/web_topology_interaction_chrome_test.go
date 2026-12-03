package control

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func topologyMouseChrome(t *testing.T, debug *chromeDevTools, kind string, point map[string]any, offset float64) {
	t.Helper()
	params := map[string]any{"type": kind, "x": point["x"].(float64), "y": point["y"].(float64) + offset}
	if kind != "mouseMoved" {
		params["button"], params["clickCount"] = "left", 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := debug.call(ctx, "Input.dispatchMouseEvent", params, nil); err != nil {
		t.Fatal(err)
	}
}

func topologyEscapeChrome(t *testing.T, debug *chromeDevTools) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, kind := range []string{"keyDown", "keyUp"} {
		if err := debug.call(ctx, "Input.dispatchKeyEvent", map[string]any{"type": kind, "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func topologyDemoScreenshotChrome(t *testing.T, debug *chromeDevTools) {
	t.Helper()
	// Screenshot pixels exceed the DevTools library's default text-message cap.
	debug.connection.SetReadLimit(8 << 20)
	defer debug.connection.SetReadLimit(32768)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := debug.call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1600, "height": 1400, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	clip := chromeDo(t, debug, `(async()=>{scrollTo(0,0);await document.fonts.ready;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));const r=document.querySelector('#app').getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height,scale:1}})()`)
	var screenshot struct {
		Data string `json:"data"`
	}
	if err := debug.call(ctx, "Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": true, "clip": clip}, &screenshot); err != nil {
		t.Fatal(err)
	}
	content, err := base64.StdEncoding.DecodeString(screenshot.Data)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "out", "topology-correction", "demo-bidirectional-details.png")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWebChromeTopologyRealPointerPreviewAndPinStayStable(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for real topology pointer acceptance")
	}
	p := relayProjectionFixture(t)
	link := webRelayLink(t, p, "demo-entry", "demo-exit")
	reverse := webRelayLink(t, p, "demo-exit", "demo-entry")
	root, config, genesis := authorityFixture(t)
	authority, err := InitializeAuthority(root, config, genesis)
	if err != nil {
		t.Fatal(err)
	}
	authority.projection = p
	store, err := testOpenObservationStore(t, root)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Runtime: &Runtime{Config: config, Authority: authority, Reports: store}}
	var holdOverviewHistory atomic.Bool
	var refuseLinkHistory atomic.Bool
	refuseLinkHistory.Store(true)
	overviewRequested, resumeOverview := make(chan struct{}), make(chan struct{})
	handler := server.AdminHandler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/control/ui/link-history" && refuseLinkHistory.Load() {
			http.Error(w, "demo history unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/control/ui/traffic-history" && r.URL.Query().Get("device") != "" && holdOverviewHistory.Swap(false) {
			close(overviewRequested)
			select {
			case <-resumeOverview:
			case <-r.Context().Done():
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	defer func() {
		select {
		case <-resumeOverview:
		default:
			close(resumeOverview)
		}
	}()
	debug := openCommandChrome(t, httpServer.URL+"/topology?hy2=0")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := debug.call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1600, "height": 1100, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	waitChromeEvaluation(t, debug, `document.querySelectorAll('#topology [data-topology-pair]').length===1&&document.querySelectorAll('[data-link-history-retry]').length===2`)
	if chromeDo(t, debug, `(()=>{const edge=document.querySelector('#topology [data-topology-links]');return JSON.parse(edge.dataset.topologyLinks).includes('`+link.ID+`')&&JSON.parse(edge.dataset.topologyLinks).includes('`+reverse.ID+`')})()`) != true {
		t.Fatal("one relay connection lost an original direction")
	}
	primary := chromeDo(t, debug, `JSON.parse(document.querySelector('#topology [data-topology-pair]').dataset.topologyLinks)[0]`).(string)
	chromeDo(t, debug, `(async()=>{
	 await document.fonts.ready;
	 await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
	 window.demoTopologySVG=document.querySelector('#topology svg');
	 window.demoTopologyEdges=[...demoTopologySVG.querySelectorAll('[data-topology-pair]')];
	 window.demoTopologyDetached=0;
	 window.demoTopologyObserver=new MutationObserver(records=>{
	  for(const record of records)for(const node of record.removedNodes){
	   if(node===demoTopologySVG||node.contains?.(demoTopologySVG)||demoTopologyEdges.some(edge=>node===edge||node.contains?.(edge)))demoTopologyDetached++;
	  }
	 });
	 demoTopologyObserver.observe(document.querySelector('#app'),{subtree:true,childList:true});
	 return true;
	})()`)
	pointFor := func(id string) map[string]any {
		t.Helper()
		point := chromeDo(t, debug, `(()=>{const edge=[...document.querySelectorAll('#topology [data-topology-links]')].find(edge=>JSON.parse(edge.dataset.topologyLinks).includes('`+id+`')),path=edge.querySelector('.edge-hit');for(const fraction of [.5,.4,.6,.3,.7]){const p=path.getPointAtLength(path.getTotalLength()*fraction).matrixTransform(path.getScreenCTM());if([0,3,-3].every(offset=>document.elementFromPoint(p.x,p.y+offset)?.closest('.topology-edge')===edge))return {x:p.x,y:p.y}}return {error:'No independently hittable section of the current relay curve'}})()`)
		value := point.(map[string]any)
		if value["error"] != nil {
			t.Fatalf("derived relay cannot be selected by a real pointer: %s: %#v", id, point)
		}
		return value
	}
	for _, id := range []string{primary} {
		point := pointFor(id)
		for _, offset := range []float64{0, 3, -3, 0} {
			topologyMouseChrome(t, debug, "mouseMoved", point, offset)
		}
		waitChromeEvaluation(t, debug, `document.querySelector('.topology-traffic-card').dataset.selectedLink==='`+id+`'`)
		result := chromeDo(t, debug, `(async()=>{
		 await new Promise(resolve=>setTimeout(resolve,250));
		 const edge=demoTopologyEdges[0];
		 return {detached:demoTopologyDetached,sameSVG:document.querySelector('#topology svg')===demoTopologySVG,sameEdge:document.querySelector('[data-topology-pair]')===edge,related:edge.classList.contains('is-related'),unpinned:!new URLSearchParams(location.search).has('link')&&!new URLSearchParams(location.search).has('pair')};
		})()`)
		value := result.(map[string]any)
		if value["detached"] != float64(0) || value["sameSVG"] != true || value["sameEdge"] != true || value["related"] != true || value["unpinned"] != true {
			t.Fatalf("real hovering detaches or loses the same LinkID: %#v", result)
		}
	}
	// Keep the real pointer on the edge while a failed history read recovers
	// through the SPA's normal asynchronous redraw path.
	chromeDo(t, debug, `window.demoHoverChanges=0;window.demoHoverObserver=new MutationObserver(records=>{
	 for(const record of records)if(record.target.matches('.topology-edge,.topology-node,.edge-hit,.node-hit')&&record.oldValue!==record.target.getAttribute(record.attributeName))demoHoverChanges++;
	});demoHoverObserver.observe(demoTopologySVG,{subtree:true,attributes:true,attributeFilter:['class','d','cx','cy'],attributeOldValue:true});true`)
	refuseLinkHistory.Store(false)
	chromeDo(t, debug, `document.querySelector('[data-link-history-retry="`+primary+`"]').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-link-history="`+primary+`"] .link-hours')&&!document.querySelector('[data-link-history-retry="`+primary+`"]')`)
	if chromeDo(t, debug, `demoTopologyDetached===0&&document.querySelector('#topology svg')===demoTopologySVG&&demoTopologyEdges.every(edge=>edge.isConnected)&&document.querySelector('.topology-traffic-card').dataset.selectedLink==='`+primary+`'&&document.querySelector('[data-topology-pair]').classList.contains('is-related')`) != true {
		t.Fatal("asynchronous history refresh detached the hovered topology or changed its LinkID")
	}
	if changes := chromeDo(t, debug, `demoHoverObserver.disconnect();demoHoverChanges`); changes != float64(0) {
		t.Fatalf("history refresh rewrote the stationary pointer's geometry or highlighting %v times", changes)
	}
	point := pointFor(primary)
	topologyMouseChrome(t, debug, "mousePressed", point, 0)
	topologyMouseChrome(t, debug, "mouseReleased", point, 0)
	waitChromeEvaluation(t, debug, `new URLSearchParams(location.search).get('pair')===document.querySelector('#topology [data-topology-pair]').dataset.topologyPair&&document.querySelector('.topology-traffic-card').dataset.selectedLink==='`+primary+`'`)
	blank := chromeDo(t, debug, `(()=>{
	 const scene=document.querySelector('#topology .globe-scene'),r=scene.getBoundingClientRect();
	 for(const i of [.25,.5,.75])for(const j of [.3,.5,.7]){
	  const x=r.left+r.width*i,y=r.top+r.height*j;
	  if(document.elementFromPoint(x,y)===scene){window.demoClearCamera=[scene.dataset.yaw,scene.dataset.pitch,scene.dataset.zoom].join();return {x,y}}
	 }
	 return {error:'The scene has no independently hittable background'};
	})()`).(map[string]any)
	if blank["error"] != nil {
		t.Fatal(blank)
	}
	topologyMouseChrome(t, debug, "mouseMoved", blank, 0)
	waitChromeEvaluation(t, debug, `demoTopologySVG.dataset.pinnedPair!==''`)
	topologyMouseChrome(t, debug, "mousePressed", blank, 0)
	topologyMouseChrome(t, debug, "mouseReleased", blank, 0)
	defaultView := `!demoTopologySVG.classList.contains('has-focus')&&document.querySelector('.topology-traffic-card').dataset.selectedLink===''`
	waitChromeEvaluation(t, debug, defaultView+`&&!new URLSearchParams(location.search).has('pair')`)
	if chromeDo(t, debug, `(()=>{
	 const scene=document.querySelector('#topology .globe-scene');
	 return new URLSearchParams(location.search).get('hy2')==='0'&&[scene.dataset.yaw,scene.dataset.pitch,scene.dataset.zoom].join()===demoClearCamera&&demoTopologyDetached===0;
	})()`) != true {
		t.Fatal("clearing the pinned connection replaced the diagram, filters or camera")
	}
	topologyMouseChrome(t, debug, "mouseMoved", point, 0)
	waitChromeEvaluation(t, debug, `document.querySelector('.topology-traffic-card').dataset.selectedLink==='`+primary+`'`)
	topologyMouseChrome(t, debug, "mouseMoved", blank, 0)
	waitChromeEvaluation(t, debug, defaultView)
	topologyMouseChrome(t, debug, "mouseMoved", point, 0)
	topologyMouseChrome(t, debug, "mousePressed", point, 0)
	topologyMouseChrome(t, debug, "mouseReleased", point, 0)
	waitChromeEvaluation(t, debug, `demoTopologySVG.dataset.pinnedPair!==''`)
	// Direction buttons are real controls for the original LinkID, not another
	// curve competing for the same pointer. Their change keeps the group DOM.
	for _, id := range []string{reverse.ID, link.ID} {
		button := chromeDo(t, debug, `(()=>{const button=document.querySelector('button[data-topology-direction="`+id+`"]');button.scrollIntoView({block:'nearest'});const r=button.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`).(map[string]any)
		topologyMouseChrome(t, debug, "mouseMoved", button, 0)
		topologyMouseChrome(t, debug, "mousePressed", button, 0)
		topologyMouseChrome(t, debug, "mouseReleased", button, 0)
		waitChromeEvaluation(t, debug, `new URLSearchParams(location.search).get('link')==='`+id+`'&&document.querySelector('button[data-topology-direction="`+id+`"]').getAttribute('aria-pressed')==='true'&&document.querySelector('.topology-traffic-card').dataset.selectedLink==='`+primary+`'`)
		if chromeDo(t, debug, `demoTopologyDetached===0&&document.querySelector('#topology svg')===demoTopologySVG&&demoTopologyEdges[0]===document.querySelector('#topology [data-topology-pair]')&&demoTopologyEdges[0].classList.contains('is-related')&&document.querySelectorAll('.topology-selected-observation [data-link-direction]').length===2`) != true {
			t.Fatal("direction selection replaced the connection or lost bidirectional detail")
		}
	}
	node := chromeDo(t, debug, `(()=>{const node=document.querySelector('#topology [data-node="demo-entry"] .node');node.scrollIntoView({block:'nearest'});const r=node.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`).(map[string]any)
	topologyMouseChrome(t, debug, "mouseMoved", node, 8)
	if stable := chromeDo(t, debug, `(async()=>{
	 await new Promise(resolve=>setTimeout(resolve,220));
	 const hit=document.querySelector('#topology [data-node="demo-entry"] .node-hit'),r=hit.getBoundingClientRect();
	 return document.elementFromPoint(r.x+r.width/2,r.y+r.height/2+8)===hit;
	})()`); stable != true {
		t.Fatal("animated node ring displaced the fixed pointer hit target")
	}
	topologyMouseChrome(t, debug, "mouseMoved", node, 0)
	topologyMouseChrome(t, debug, "mousePressed", node, 0)
	topologyMouseChrome(t, debug, "mouseReleased", node, 0)
	waitChromeEvaluation(t, debug, `document.querySelector('#topology').dataset.locked==='demo-entry'`)
	button := chromeDo(t, debug, `(()=>{const button=document.querySelector('button[data-topology-direction="`+reverse.ID+`"]');button.scrollIntoView({block:'nearest'});const r=button.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`).(map[string]any)
	topologyMouseChrome(t, debug, "mouseMoved", button, 0)
	topologyMouseChrome(t, debug, "mousePressed", button, 0)
	topologyMouseChrome(t, debug, "mouseReleased", button, 0)
	waitChromeEvaluation(t, debug, `document.querySelector('#topology').dataset.locked===''&&document.querySelector('#topology [data-topology-pair]').classList.contains('is-inspected')&&document.activeElement.dataset.topologyDirection==='`+reverse.ID+`'`)
	topologyEscapeChrome(t, debug)
	waitChromeEvaluation(t, debug, `!new URLSearchParams(location.search).has('link')&&!new URLSearchParams(location.search).has('pair')&&document.querySelector('#topology').dataset.locked===''`)
	chromeDo(t, debug, `history.pushState({},'','/topology?link=`+reverse.ID+`');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('button[data-topology-direction="`+reverse.ID+`"]').getAttribute('aria-pressed')==='true'`)
	chromeDo(t, debug, `history.pushState({},'','/topology?link=`+link.ID+`');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('button[data-topology-direction="`+link.ID+`"]').getAttribute('aria-pressed')==='true'`)
	chromeDo(t, debug, `(async()=>{await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));const select=document.querySelector('[data-globe-transport]');window.demoPinnedArc=demoTopologyEdges[0].querySelector('.edge-stroke').getAttribute('d');window.demoBeforeViewBox=demoTopologySVG.getAttribute('viewBox');select.value='hysteria2';select.dispatchEvent(new Event('change',{bubbles:true}));return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('.topology-selected-observation').textContent.includes('Latest Hy2 echo RTT')`)
	result := chromeDo(t, debug, `(async()=>{await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));const edge=document.querySelector('#topology [data-topology-pair]');return {sameEdge:demoTopologyEdges[0]===edge,pinned:edge.getAttribute('aria-pressed'),before:demoPinnedArc,after:edge.querySelector('.edge-stroke').getAttribute('d'),beforeViewBox:demoBeforeViewBox,viewBox:demoTopologySVG.getAttribute('viewBox')}})()`).(map[string]any)
	if result["sameEdge"] != true || result["pinned"] != "true" || result["before"] != result["after"] {
		t.Fatalf("transport filtering moved or unpinned a surviving pair: %#v", result)
	}
	chromeDo(t, debug, `(()=>{const select=document.querySelector('[data-globe-transport]');select.value='wireguard';select.dispatchEvent(new Event('change',{bubbles:true}));return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('button[data-topology-direction="`+link.ID+`"]')?.getAttribute('aria-pressed')==='true'`)
	chromeDo(t, debug, `demoTopologyObserver.disconnect();document.querySelector('[data-topology-filter] [name=q]').value='demo-absent-connection';document.querySelector('[data-topology-filter] [name=q]').dispatchEvent(new Event('change',{bubbles:true}));true`)
	waitChromeEvaluation(t, debug, `!document.querySelector('#topology [data-topology-pair]')&&document.querySelector('.topology-traffic-card').dataset.selectedLink===''&&!new URLSearchParams(location.search).has('link')`)
	chromeDo(t, debug, `document.querySelector('[data-topology-filter] [name=q]').value='';document.querySelector('[data-topology-filter] [name=q]').dispatchEvent(new Event('change',{bubbles:true}));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('#topology [data-topology-pair]')&&!document.querySelector('#topology svg').dataset.pinnedPair`)
	chromeDo(t, debug, `document.querySelector('[data-topology-pair]').focus();true`)
	topologyEscapeChrome(t, debug)
	waitChromeEvaluation(t, debug, `!new URLSearchParams(location.search).has('link')&&!new URLSearchParams(location.search).has('pair')`)
	holdOverviewHistory.Store(true)
	chromeDo(t, debug, `history.pushState({},'','/');dispatchEvent(new PopStateEvent('popstate'));true`)
	waitChromeEvaluation(t, debug, `document.querySelector('.overview-topology-card svg')!==null`)
	select {
	case <-overviewRequested:
	case <-time.After(5 * time.Second):
		t.Fatal("Overview did not request its original device traffic history")
	}
	chromeDo(t, debug, `window.demoOverviewSVG=document.querySelector('.overview-topology-card svg');window.demoOverviewDetached=0;window.demoOverviewObserver=new MutationObserver(records=>{for(const record of records)for(const node of record.removedNodes)if(node===demoOverviewSVG||node.contains?.(demoOverviewSVG))demoOverviewDetached++});demoOverviewObserver.observe(document.querySelector('#app'),{subtree:true,childList:true});true`)
	close(resumeOverview)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('[data-traffic-scope^="network:"] .wg-traffic-hour').length===24`)
	if chromeDo(t, debug, `demoOverviewObserver.disconnect();demoOverviewDetached===0&&document.querySelector('.overview-topology-card svg')===demoOverviewSVG`) != true {
		t.Fatal("Overview's first asynchronous history read detached the original topology")
	}
	chromeDo(t, debug, `document.querySelector('.overview-topology-card [data-topology-pair]').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));true`)
	waitChromeEvaluation(t, debug, `location.pathname==='/topology'&&!!new URLSearchParams(location.search).get('pair')&&document.querySelectorAll('.topology-direction[data-link-direction]').length>0`)
}

func TestWebChromeTopologyDrawsOneArcPerNodePair(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for native topology acceptance")
	}
	fixture, _, _, _, _, _ := enrollmentAuthorityFixture(t)
	server := httptest.NewServer(fixture.AdminHandler())
	defer server.Close()
	debug := openCommandChrome(t, server.URL+"/")
	waitChromeEvaluation(t, debug, `document.querySelector('#app h1')&&document.querySelector('#connection').title.includes('local writes available')`)
	result := chromeDo(t, debug, `(async()=>{
	 const {bindTopology,projectTopology,topologyHTML,topologyPairKey,topologyConnections,topologyConnectionAppearance}=await import('/assets/topology.js');
	 const now=Date.now(),until=now+30000;
	 const devices=Array.from({length:6},(_,i)=>({id:'demo-node-'+i,authorized:true,runtime_state:'running',
	  evidence:{freshness:'current',current_until:until,network_generation:'demo-entry-network',measurements:[]}}));
	 const locations=new Map(devices.map((d,i)=>[d.id,{status:'estimated',longitude:[60,115,90,140,45,120][i],latitude:[35,-16,58,3,-6,18][i]}]));
	 const [a,b,c]=devices.map(d=>d.id),key=topologyPairKey(a,b);
	 const links=[];
	 for (const from of devices) for (const to of devices) {
	  if(from===to)continue;
	  for(const transport of ['wireguard','hysteria2']){
	   const failed=transport==='hysteria2'&&from.id===b&&to.id===a;
	   links.push({id:[from.id,to.id,transport].join('-'),from:from.id,to:to.id,transport,authorized:true,current_until:until,availability:failed?'unavailable':'available'});
	  }
	 }
	 const snapshot={devices,links,paths:[],services:[{id:'demo-service'}]};
	 const project=(query='',at=now)=>projectTopology(snapshot,devices,new URLSearchParams(query),at,locations);
	 const app=document.querySelector('#app');
	 const render=(view,id='network')=>{
	  app.innerHTML=topologyHTML(view,id,{width:786,height:620});bindTopology(app);
	  return app.querySelector('svg.topology');
	 };
	 const lineFor=(svg,pair)=>[...svg.querySelectorAll('.topology-edge')].find(edge=>edge.dataset.topologyPair===pair)?.querySelector('.edge-stroke');
	 const originalArc=render(project()).querySelector('.topology-edge .edge-stroke').getAttribute('d');
	 for(const [query,color,pattern] of [['','amber','solid'],['hy2=0','green','solid'],['wg=0','amber','short-dashed']]){
	  for(const page of ['overview-topology','network']){
	   const svg=render(project(query),page),edges=[...svg.querySelectorAll('.topology-edge')],line=lineFor(svg,key);
	   if(edges.length!==15||new Set(edges.map(item=>item.dataset.topologyPair)).size!==15||
	      edges.some(item=>item.querySelectorAll('.edge-stroke').length!==1||item.querySelectorAll('.edge-hit').length!==1))
	     return {error:'six nodes did not render exactly one arc and hit area per pair',query,page};
	   if(line.dataset.observationColor!==color||line.dataset.observationPattern!==pattern||
	      getComputedStyle(line).strokeDasharray==='none'!==(pattern==='solid')||line.getAttribute('d')!==originalArc)
	     return {error:'filter changed geometry or lost its observation summary',query,page};
	  }
	 }
	 const reverseID=links.find(link=>link.from===b&&link.to===a&&link.transport==='hysteria2').id;
	 const search=project(new URLSearchParams({q:reverseID,link:reverseID}).toString());
	 if(search.Connections.length!==1||search.Connections[0].links.length!==4||search.PinnedPair!==key)
	  return {error:'exact LinkID search did not retain the rest of its pair'};
	 if(project('wg=0&hy2=0').Connections.length) return {error:'empty transport filter still drew a connection'};
	 const expired=lineFor(render(project('',until)),key);
	 if(expired.dataset.observationColor!=='gray'||expired.dataset.observationPattern!=='long-dashed')
	  return {error:'expired results still color a connection as current'};
	 const states = [
	  [['available'], 'green','short-dashed'],
	  [['available','unknown'], 'green','short-dashed'],
	  [['available','unavailable'], 'amber','short-dashed'],
	  [['unavailable','unknown'], 'amber','long-dashed'],
	  [['unavailable','unavailable'], 'red','dotted'],
	  [['unknown','unknown'], 'gray','long-dashed']
	 ];
	 for(const [results,color,pattern] of states){
	  const observations=results.map((State,i)=>({From:i?b:a,To:i?a:b,ID:'demo-probe-'+i,State}));
	  const pair=topologyConnections(observations)[0];
	  const summary=topologyConnectionAppearance(pair);
	  if(summary.color!==color||summary.pattern!==pattern||pair.key!==key)
	   return {error:'directional records produced the wrong color or line pattern',results,summary};
	 }

	 snapshot.paths=[{service_id:'demo-service',policy_id:'demo-policy',device:a,chain:[b,c],selected:true,first_transport:'hysteria2',
	  first_resource_id:'demo-entry-hy2',first_probe_spec_digest:'demo-current-policy-digest',
	  path_basis:'topology',link_ids:[links.find(link=>link.from===b&&link.to===c).id]}];
	 const evidence=devices[0].evidence;
	 const sample={level:'resource',action:'hysteria2_echo',resource_id:'demo-entry-hy2',network_generation:evidence.network_generation,
	  spec_digest:'demo-other-policy-digest',current_until:until,result:'available'};
	 evidence.measurements=[sample];
	 const firstOf=view=>view.Connections.find(pair=>pair.key===key).links.find(link=>link.Kind==='first_hop');
	 if(firstOf(project()).State!=='unknown') return {error:'another Policy sample painted the selected first hop'};
	 evidence.measurements.push({...sample,spec_digest:'demo-current-policy-digest'});
	 if(firstOf(project()).State!=='available') return {error:'matching evidence did not reach the selected first hop'};
	 const svg=render(project()),line=lineFor(svg,key),selected=getComputedStyle(line),plain=getComputedStyle(lineFor(svg,topologyPairKey(b,c)));
	 const hit=line.parentElement.querySelector('.edge-hit'),hitStyle=getComputedStyle(hit);
	 const selectedStyle={stroke:selected.stroke,dash:selected.strokeDasharray,width:selected.strokeWidth,d:line.getAttribute('d')};
	 if(svg.querySelectorAll('.edge-stroke').length!==15||selectedStyle.width!=='2px'||plain.strokeWidth!=='1px'||
	    hitStyle.strokeWidth!=='18px'||hitStyle.strokeDasharray!=='none'||hitStyle.pointerEvents!=='stroke')
	  return {error:'highlight created a stroke or changed its hit area, or highlighted an estimated relay'};
	 const base=lineFor(render(project('route=0')),key),style=getComputedStyle(base);
	 if(style.strokeWidth!=='1px'||style.stroke!==selectedStyle.stroke||style.strokeDasharray!==selectedStyle.dash||base.getAttribute('d')!==selectedStyle.d)
	  return {error:'turning off the selected first hop changed its observation or geometry'};
	 if(lineFor(render(project('hy2=0')),key).parentElement.classList.contains('has-route'))
	  return {error:'a different visible protocol inherited the first-hop highlight'};
	 return {passed:true};
	})()`)
	if value, ok := result.(map[string]any); !ok || value["passed"] != true {
		t.Fatalf("single arc, probe state or first-hop scope drifted: %#v", result)
	}
}
