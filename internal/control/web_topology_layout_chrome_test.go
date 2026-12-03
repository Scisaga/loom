package control

import (
	"net/http/httptest"
	"os"
	"testing"
)

func TestWebChromeTopologyLongNamesReadableAndInteractive(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for native globe layout acceptance")
	}
	fixture, _, _, _, _, _ := enrollmentAuthorityFixture(t)
	server := httptest.NewServer(fixture.AdminHandler())
	defer server.Close()
	debug := openCommandChrome(t, server.URL+"/")
	waitChromeEvaluation(t, debug, `document.querySelector('#app h1')&&document.querySelector('#connection').title.includes('local writes available')`)
	result := chromeDo(t, debug, `(async()=>{
  const {topologyHTML,bindTopology,topologyConnections,topologyViewport}=await import('/assets/topology.js');
  const {globeLayout}=await import('/assets/topology-globe.js');
  const settle=()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
  const overlap=(a,b)=>a.left<b.right&&b.left<a.right&&a.top<b.bottom&&b.top<a.bottom;
  const coordinates=[[139.69,35.69],[103.85,1.29],[114.16,22.28],[151.21,-33.87],[13.4,52.52],[-118.24,34.05]];
  const results=[];
  for(const compact of [true,false])for(const count of [6,17,128])for(const width of [786,320]){
   const nodes=Array.from({length:count},(_,index)=>({ID:'demo-node-'+String(index).padStart(3,'0'),Name:index%2?'demo connection name fills width '+index:'演示节点名称较长时仍保留完整内容 '+index,Roles:['access','forward','internet_egress'],Runtime:index%3?'unknown':'running',Geography:index%7===6?undefined:{status:'estimated',longitude:coordinates[index%6][0],latitude:coordinates[index%6][1],city:'Demo city',source:'ipwho.is'}}));
   const before=globeLayout(nodes).positions,after=globeLayout([...nodes].reverse().map(node=>({...node,Roles:['control'],Runtime:'error'}))).positions;
   if(nodes.some(node=>JSON.stringify(before.get(node.ID))!==JSON.stringify(after.get(node.ID))))return {error:'layout depends on roles, runtime or iteration order'};
   const link={From:nodes[0].ID,To:nodes[1].ID,ResourceID:'demo-resource-b',Transport:'wireguard',Kind:'first_hop',State:'available',Selected:true};
   const app=document.querySelector('#app');app.className='network-page';
   app.innerHTML='<section class="card '+(compact?'overview-topology-card':'topology-stage')+'"><div id="topology">'+topologyHTML({Nodes:nodes,Connections:topologyConnections([link]),ShowRoute:true},compact?'overview-topology':'network')+'</div></section>';
   const container=app.querySelector('#topology');container.style.width=width+'px';bindTopology(container);await document.fonts.ready;await settle();
   const scene=container.querySelector('.globe-scene'),svg=scene.querySelector('svg'),bounds=scene.getBoundingClientRect(),corners=[...scene.querySelectorAll('.globe-corner')].map(e=>e.getBoundingClientRect());
   const labels=[...svg.querySelectorAll('.topology-label:not([hidden]) rect')].map(e=>e.getBoundingClientRect());
   if(svg.querySelectorAll('.topology-node').length!==count||Number(scene.dataset.projectedNodes)!==count)return {error:'node identity disappeared',count,width};
   if(corners.length!==4||scene.querySelector('header,footer,[data-action=in],[data-action=out]'))return {error:'split surface or zoom buttons returned'};
   if(labels.some((a,i)=>labels.slice(i+1).some(b=>overlap(a,b)))||labels.some(a=>corners.some(b=>overlap(a,b))))return {error:'labels overlap labels or corners',count,width};
   if(labels.some(a=>a.left<bounds.left||a.right>bounds.right||a.top<bounds.top||a.bottom>bounds.bottom))return {error:'label escapes its scene',count,width};
   const first=svg.querySelector('.topology-node');first.focus();first.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));await settle();
   if(container.dataset.locked!==nodes[0].ID||first.getAttribute('aria-pressed')!=='true'||!first.querySelector('title').textContent.includes(nodes[0].Name))return {error:'full identity or keyboard selection lost'};
   first.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));if(container.dataset.locked)return {error:'node lock cannot be cleared'};
   let clicked=0;container.addEventListener('click',event=>{if(event.target.closest('[data-topology-pair]')){event.stopPropagation();clicked++}});
   svg.querySelector('[data-topology-pair]').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
   if(clicked!==1||svg.querySelectorAll('.edge-stroke').length!==1||getComputedStyle(svg.querySelector('.edge-stroke')).strokeWidth!=='2px'||svg.querySelector('.edge-stroke').getAttribute('d')!==svg.querySelector('.edge-hit').getAttribute('d'))return {error:'highlight did not reuse the only selectable connection'};
   if(count>6){const cluster=svg.querySelector('[data-globe-cluster]');if(!cluster)return {error:'colocated nodes have no neutral count'};const ids=JSON.parse(cluster.dataset.globeCluster);cluster.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));if(container.dataset.locked!==ids[0])return {error:'colocated node cannot be selected'};cluster.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));if(container.dataset.locked!==ids[1])return {error:'colocated count cannot cycle to each node'};}
   const native=[...svg.querySelectorAll('.topology-node')],edge=svg.querySelector('.topology-edge'),zoom=scene.dataset.zoom;
   container.style.width=(width===786?640:360)+'px';await settle();
   if(scene.querySelector('svg')!==svg||svg.querySelector('.topology-edge')!==edge||native.some(node=>!node.isConnected)||scene.dataset.zoom!==zoom||topologyViewport(container).width<=0)return {error:'resize replaced original identity or camera'};
   results.push({compact,count,width,labels:labels.length});
  }
  return {passed:true,results};
 })()`)
	value, ok := result.(map[string]any)
	if !ok || value["passed"] != true {
		t.Fatalf("globe layout or interaction failed: %#v", result)
	}
}
