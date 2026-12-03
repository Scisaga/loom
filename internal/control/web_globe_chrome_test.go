package control

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebChromeGlobeDragDoesNotSelectTextOrChangePreview(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for globe drag acceptance")
	}
	fixture, _, _, _, _, _ := enrollmentAuthorityFixture(t)
	server := httptest.NewServer(fixture.AdminHandler())
	defer server.Close()
	debug := openCommandChrome(t, server.URL+"/")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := debug.call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1600, "height": 1100, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	waitChromeEvaluation(t, debug, `document.querySelector('#app h1')&&document.querySelector('#connection').title.includes('local writes available')`)
	chromeDo(t, debug, `(async()=>{
	 const {topologyHTML,bindTopology,disposeTopology,topologyConnections}=await import('/assets/topology.js');
	 const app=document.querySelector('#app');disposeTopology(app);
	 const coordinates=[[114,22],[113,23],[120,30],[139,36],[13,53],[-122,37]];
	 const nodes=coordinates.map(([longitude,latitude],i)=>({ID:'demo-node-'+i,Name:'Demo node '+i,Runtime:'running',Geography:{status:'estimated',longitude,latitude}}));
	 const links=nodes.flatMap((from,i)=>nodes.slice(i+1).map(to=>({ID:from.ID+'-'+to.ID,From:from.ID,To:to.ID,Transport:'wireguard',Kind:'tunnel',State:'available'})));
	 app.className='network-page';app.innerHTML='<div id="demo-globe" style="max-width:786px">'+topologyHTML({Nodes:nodes,Connections:topologyConnections(links)})+'</div>';
	 bindTopology(document.querySelector('#demo-globe'));await document.fonts.ready;
	 await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
	 window.demoDragScene=app.querySelector('.globe-scene');window.demoDragSVG=app.querySelector('svg');
	 window.demoDragOriginalNodes=[...demoDragSVG.querySelectorAll('.topology-node')];
	 window.demoDragOriginalEdges=[...demoDragSVG.querySelectorAll('.edge-hit')];
	 window.demoDragPreviewChanges=0;window.demoDragClicks=0;
	 demoDragScene.addEventListener('click',()=>demoDragClicks++);
	 window.demoDragObserver=new MutationObserver(records=>{
	  for(const record of records)if(record.type==='attributes'&&record.attributeName==='class'&&demoDragScene.classList.contains('is-dragging')&&record.target.matches('.topology-node,.topology-edge'))demoDragPreviewChanges++;
	 });demoDragObserver.observe(demoDragSVG,{subtree:true,attributes:true,attributeFilter:['class']});
	 scrollTo(0,0);return true;
	})()`)
	input := func(kind string, x, y float64, pressed bool) {
		t.Helper()
		values := map[string]any{"type": kind, "x": x, "y": y}
		if pressed {
			values["buttons"] = 1
			values["button"] = "left"
		}
		if kind != "mouseMoved" {
			values["button"], values["clickCount"] = "left", 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := debug.call(ctx, "Input.dispatchMouseEvent", values, nil); err != nil {
			t.Fatal(err)
		}
	}
	point := chromeDo(t, debug, `(()=>{const r=demoDragScene.querySelector('.globe-count').getBoundingClientRect();return {x:r.left+5,y:r.top+r.height/2}})()`).(map[string]any)
	x, y := point["x"].(float64), point["y"].(float64)
	input("mouseMoved", x, y, false)
	input("mousePressed", x, y, true)
	yaws := make(map[string]bool)
	for step := 1; step <= 24; step++ {
		input("mouseMoved", x+float64(step)*22, y+float64(step)*14, true)
		frame := chromeDo(t, debug, `new Promise(resolve=>requestAnimationFrame(()=>resolve({yaw:demoDragScene.dataset.yaw,dragging:demoDragScene.classList.contains('is-dragging')})))`).(map[string]any)
		yaws[frame["yaw"].(string)] = true
		if frame["dragging"] != true {
			t.Fatalf("pointer capture ended before the mouse was released at step %d: %#v", step, frame)
		}
	}
	input("mouseReleased", x+528, y+336, false)
	result := chromeDo(t, debug, `(async()=>{await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));return {
	 selection:getSelection().toString(),previewChanges:demoDragPreviewChanges,clicks:demoDragClicks,
	 yaw:demoDragScene.dataset.yaw,dragging:demoDragScene.classList.contains('is-dragging'),
	 identities:demoDragOriginalNodes.every(n=>n.isConnected)&&demoDragOriginalEdges.every(n=>n.isConnected),
	 locked:document.querySelector('#demo-globe').dataset.locked||''
	}})()`).(map[string]any)
	if result["selection"] != "" || result["previewChanges"] != float64(0) || result["clicks"] != float64(0) || result["locked"] != "" || result["dragging"] != false || result["identities"] != true || len(yaws) < 2 {
		t.Errorf("drag selected text, changed hover preview, activated a node or replaced geometry: %#v", result)
	}
	// A plain click must still select a node after pointer capture is released.
	point = chromeDo(t, debug, `(()=>{for(const node of demoDragSVG.querySelectorAll('.topology-node')){const r=node.querySelector('.node-hit').getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;if(document.elementFromPoint(x,y)?.closest('.topology-node')===node)return {x,y,id:node.dataset.node}}return {error:'No hittable node'}})()`).(map[string]any)
	if point["error"] != nil {
		t.Fatal(point)
	}
	x, y = point["x"].(float64), point["y"].(float64)
	input("mouseMoved", x, y, false)
	input("mousePressed", x, y, true)
	input("mouseReleased", x, y, false)
	if chromeDo(t, debug, fmt.Sprintf(`document.querySelector('#demo-globe').dataset.locked===%q`, point["id"])) != true {
		t.Fatal("a normal node click stopped working after drag")
	}
	chromeDo(t, debug, `demoDragObserver.disconnect();true`)
	// Touch starts with implicit capture on the node; transferring capture to the
	// scene must keep rotating, and cancellation must leave the toolbar usable.
	touchContext, stopTouch := context.WithTimeout(context.Background(), 5*time.Second)
	err := debug.call(touchContext, "Emulation.setTouchEmulationEnabled", map[string]any{"enabled": true, "maxTouchPoints": 2}, nil)
	stopTouch()
	if err != nil {
		t.Fatal(err)
	}
	chromeDo(t, debug, `demoDragSVG.querySelector('.topology-node').dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));true`)
	touch := func(kind string, x, y float64) {
		t.Helper()
		points := []map[string]any{}
		if kind != "touchCancel" {
			points = append(points, map[string]any{"x": x, "y": y, "id": 1})
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := debug.call(ctx, "Input.dispatchTouchEvent", map[string]any{"type": kind, "touchPoints": points}, nil); err != nil {
			t.Fatal(err)
		}
	}
	touch("touchStart", x, y)
	for step := 1; step <= 3; step++ {
		touch("touchMove", x+float64(step)*24, y)
		if chromeDo(t, debug, `new Promise(resolve=>requestAnimationFrame(()=>resolve(demoDragScene.classList.contains('is-dragging'))))`) != true {
			t.Fatal("transferring touch capture from a node interrupted rotation")
		}
	}
	touch("touchCancel", x+72, y)
	if chromeDo(t, debug, `!demoDragScene.classList.contains('is-dragging')&&!document.querySelector('#demo-globe').dataset.locked`) != true {
		t.Fatal("touch cancellation left the scene dragging or selected a node")
	}
	point = chromeDo(t, debug, `(()=>{const r=demoDragScene.querySelector('[data-globe-camera=reset]').getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})()`).(map[string]any)
	x, y = point["x"].(float64), point["y"].(float64)
	input("mouseMoved", x, y, false)
	input("mousePressed", x, y, true)
	input("mouseReleased", x, y, false)
	waitChromeEvaluation(t, debug, `demoDragScene.dataset.yaw==='-1.80000'&&demoDragScene.dataset.pitch==='0.32000'`)
}

func TestWebChromeGlobeUsesFormalGeographyAndKeepsBothPageCameras(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for globe integration acceptance")
	}
	p := relayProjectionFixture(t)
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
	var lookups atomic.Int64
	server := &Server{Runtime: &Runtime{Config: config, Authority: authority, Reports: store}, geographyLookup: func(ctx context.Context, host string) (WebEndpointLocation, error) {
		lookups.Add(1)
		latitude, longitude := 35.69, 139.69
		if host == "192.0.2.11" {
			latitude, longitude = 22.28, 114.16
		}
		return WebEndpointLocation{Latitude: &latitude, Longitude: &longitude, EndpointIP: host, City: "Demo city"}, nil
	}}
	var failGeography, holdGeography atomic.Bool
	started, cancelled, release := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{})
	handler := server.AdminHandler()
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/control/ui/geography" {
			if failGeography.Load() {
				http.Error(w, "demo provider unavailable", http.StatusServiceUnavailable)
				return
			}
			if holdGeography.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-r.Context().Done():
					select {
					case cancelled <- struct{}{}:
					default:
					}
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer host.Close()
	defer close(release)
	debug := openCommandChrome(t, host.URL+"/")
	waitChromeEvaluation(t, debug, `document.querySelector('#app h1')&&document.querySelector('.globe-scene')`)
	setViewport := func(width int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := debug.call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 1100, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
			t.Fatal(err)
		}
		chromeDo(t, debug, `(async()=>{scrollTo(0,0);await document.fonts.ready;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));return true})()`)
	}
	setViewport(1600)
	waitChromeEvaluation(t, debug, `document.querySelector('.globe-scene')?.dataset.landPoints==='6925'&&JSON.parse(document.querySelector('.globe-scene svg').dataset.topologyNodes).some(node=>node.Geography?.status==='estimated')`)
	if chromeDo(t, debug, `document.querySelector('.overview-topology-card .panel-heading,.overview-topology-card .topology-footer')===null&&document.querySelectorAll('.globe-corner').length===4&&document.querySelectorAll('.topology-node .node.unknown').length===document.querySelectorAll('.topology-node').length`) != true {
		t.Fatal("globe restored a split panel or manufactured runtime health from geography")
	}
	initialLookups := lookups.Load()
	chromeDo(t, debug, `window.demoEarthScene=document.querySelector('.globe-scene');window.demoEarthSVG=demoEarthScene.querySelector('svg');window.demoEarthCanvas=demoEarthScene.querySelector('canvas');true`)
	point := chromeDo(t, debug, `(()=>{const r=demoEarthScene.getBoundingClientRect();return {x:r.left+r.width*.05,y:r.top+r.height*.5,scroll:scrollY}})()`).(map[string]any)
	input := func(kind string, values map[string]any) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		values["type"] = kind
		if err := debug.call(ctx, "Input.dispatchMouseEvent", values, nil); err != nil {
			t.Fatal(err)
		}
	}
	x, y := point["x"].(float64), point["y"].(float64)
	input("mouseWheel", map[string]any{"x": x, "y": y, "deltaX": 0, "deltaY": -120})
	waitChromeEvaluation(t, debug, `Number(demoEarthScene.dataset.zoom)>1`)
	if chromeDo(t, debug, `scrollY`) != point["scroll"] {
		t.Fatal("wheel zoom also scrolled the management page")
	}
	input("mouseMoved", map[string]any{"x": x, "y": y})
	input("mousePressed", map[string]any{"x": x, "y": y, "button": "left", "clickCount": 1})
	input("mouseMoved", map[string]any{"x": x + 80, "y": y + 15, "buttons": 1})
	input("mouseReleased", map[string]any{"x": x + 80, "y": y + 15, "button": "left", "clickCount": 1})
	waitChromeEvaluation(t, debug, `demoEarthScene.dataset.yaw!=='-1.80000'`)
	chromeDo(t, debug, `window.demoEarthCamera=JSON.stringify([demoEarthScene.dataset.yaw,demoEarthScene.dataset.pitch,demoEarthScene.dataset.zoom]);document.querySelector('[data-globe-transport]').value='wireguard';document.querySelector('[data-globe-transport]').dispatchEvent(new Event('change',{bubbles:true}));true`)
	waitChromeEvaluation(t, debug, `new URLSearchParams(location.search).get('hy2')==='0'&&document.querySelector('.globe-scene')===demoEarthScene&&document.querySelector('.globe-scene svg')===demoEarthSVG&&document.querySelector('.globe-scene canvas')===demoEarthCanvas&&demoEarthCamera===JSON.stringify([demoEarthScene.dataset.yaw,demoEarthScene.dataset.pitch,demoEarthScene.dataset.zoom])`)
	topologyViewportScreenshotChrome(t, debug, "demo-earth-overview.png")
	chromeDo(t, debug, `document.querySelector('a[data-nav][href="/topology"]').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('#topology .globe-scene')?.dataset.zoom==='1.00000'&&JSON.parse(document.querySelector('#topology svg').dataset.topologyNodes).some(node=>node.Geography?.status==='estimated')`)
	if lookups.Load() != initialLookups {
		t.Fatal("page navigation repeated already cached provider lookups")
	}
	for _, width := range []int{1600, 736, 390, 320} {
		setViewport(width)
		result := chromeDo(t, debug, `(()=>{
		 const scene=document.querySelector('.globe-scene'),bounds=scene.getBoundingClientRect(),corners=[...scene.querySelectorAll('.globe-corner')].map(e=>e.getBoundingClientRect()),labels=[...scene.querySelectorAll('.topology-label:not([hidden]) rect')].map(e=>e.getBoundingClientRect()),controls=[...scene.querySelectorAll('button,select')].map(e=>e.getBoundingClientRect());
		 const overlap=(a,b)=>a.left<b.right&&b.left<a.right&&a.top<b.bottom&&b.top<a.bottom;
		 return {corners:corners.length,overlap:corners.some((a,i)=>corners.slice(i+1).some(b=>overlap(a,b))),labelsOverlap:labels.some((a,i)=>labels.slice(i+1).some(b=>overlap(a,b)))||labels.some(a=>corners.some(b=>overlap(a,b))),controlsFit:controls.every(b=>b.left>=bounds.left&&b.right<=bounds.right),overflow:document.documentElement.scrollWidth>innerWidth};
		})()`).(map[string]any)
		if result["corners"] != float64(4) || result["overlap"] != false || result["labelsOverlap"] != false || result["controlsFit"] != true || result["overflow"] != false {
			t.Fatalf("formal globe fails layout at %d px: %#v", width, result)
		}
		topologyViewportScreenshotChrome(t, debug, map[bool]string{true: "demo-earth-topology-desktop.png", false: "demo-earth-topology-mobile.png"}[width == 1600])
	}
	setViewport(1600)
	failGeography.Store(true)
	chromeDo(t, debug, `location.reload();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('.globe-scene')?.dataset.projectedNodes==='5'&&document.querySelectorAll('.topology-node[data-located=true]').length===0`)
	failGeography.Store(false)
	holdGeography.Store(true)
	chromeDo(t, debug, `location.reload();true`)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("normal page did not start its independent geography read")
	}
	chromeDo(t, debug, `document.querySelector('a[data-nav][href="/devices"]').click();true`)
	waitChromeEvaluation(t, debug, `location.pathname==='/devices'&&!document.querySelector('.globe-scene')&&document.querySelector('#app h1')?.textContent==='Devices'`)
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("leaving the globe page did not cancel its pending read")
	}
}
