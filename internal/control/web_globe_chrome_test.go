package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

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
