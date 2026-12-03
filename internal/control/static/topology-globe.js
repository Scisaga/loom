import './d3-7.9.0.min.js';
import {earthLand as rawLand, earthDots} from './earth-data.js';
import {esc, list} from './model.js';

const d3=globalThis.d3, radians=Math.PI/180, degrees=1/radians;
const clamp=(value,low,high)=>Math.max(low,Math.min(high,value));
const round=value=>Number(value.toFixed(1));
const compare=(a,b)=>a<b?-1:a>b?1:0;
const defaults={yaw:-1.8,pitch:.32,zoom:1};
const cameras=new Map(),bindings=new WeakMap();
const land={type:'FeatureCollection',features:rawLand.features.map(feature=>d3.geoArea(feature)>2*Math.PI?{...feature,geometry:{...feature.geometry,coordinates:feature.geometry.coordinates.map(ring=>[...ring].reverse())}}:feature)};
const vectors=earthDots.map(coordinate=>vector(coordinate));

function vector([longitude,latitude]) {
  const lon=longitude*radians,lat=latitude*radians,c=Math.cos(lat);
  return {x:c*Math.sin(lon),y:Math.sin(lat),z:c*Math.cos(lon)};
}

export function geographicCoordinate(node) {
  const value=node.Geography;
  return value?.status==='estimated'&&Number.isFinite(value.longitude)&&Number.isFinite(value.latitude)&&Math.abs(value.longitude)<=180&&Math.abs(value.latitude)<=90?[value.longitude,value.latitude]:null;
}

export function globeLayout(nodes,viewport={width:960,height:620},camera=defaults) {
  const width=Math.max(240,viewport.width),height=Math.max(240,viewport.height),cx=width/2,cy=height/2;
  const radius=Math.min(width*.414,height*.447)*camera.zoom;
  const projection=d3.geoOrthographic().translate([cx,cy]).scale(radius).rotate([camera.yaw*degrees,-camera.pitch*degrees]);
  const sy=Math.sin(camera.yaw),syc=Math.cos(camera.yaw),sp=Math.sin(camera.pitch),cp=Math.cos(camera.pitch);
  const project=point=>{
    const x=point.x*syc+point.z*sy,z=-point.x*sy+point.z*syc;
    return {x:cx+x*radius,y:cy-(point.y*cp-z*sp)*radius,z:point.y*sp+z*cp};
  };
  const positions=new Map(),labels=new Map(),unknown=[...nodes].filter(node=>!geographicCoordinate(node)).sort((a,b)=>compare(a.ID,b.ID));
  const unknownIndex=new Map(unknown.map((node,index)=>[node.ID,index]));
  for(const node of nodes){
    const coordinate=geographicCoordinate(node),index=unknownIndex.get(node.ID);
    const angle=-Math.PI/2+(index+.35)*Math.PI*2/(unknown.length||1);
    const point=coordinate?project(vector(coordinate)):{x:cx+radius*1.075*Math.cos(angle),y:cy+radius*1.075*Math.sin(angle),z:.2};
    positions.set(node.ID,{...point,coordinate,located:!!coordinate});
    labels.set(node.ID,{x:point.x+19,y:point.y,sub:point.y+15,anchor:'start',name:[node.Name||node.ID],detail:[]});
  }
  return {width,height,cx,cy,radius,projection,project,positions,labels,unknown:unknown.length,adaptive:true};
}

function arcSamples(a,b) {
  const interpolate=d3.geoInterpolate(a,b),angle=d3.geoDistance(a,b),lift=.045+.12*angle/Math.PI;
  return Array.from({length:25},(_,index)=>{
    const t=index/24,point=vector(interpolate(t)),height=1+Math.max(.02,lift)*Math.sin(Math.PI*t);
    return {x:point.x*height,y:point.y*height,z:point.z*height};
  });
}

export function globePath(a,b,diagram,samples) {
  if(a.coordinate&&b.coordinate){
    const points=(samples||arcSamples(a.coordinate,b.coordinate)).map(diagram.project);
    return 'M'+points.map(point=>round(point.x)+' '+round(point.y)).join('L');
  }
  const dx=b.x-a.x,dy=b.y-a.y,distance=Math.hypot(dx,dy)||1,bend=Math.min(40,distance*.12);
  return `M${round(a.x)} ${round(a.y)}Q${round((a.x+b.x)/2-dy/distance*bend)} ${round((a.y+b.y)/2+dx/distance*bend)} ${round(b.x)} ${round(b.y)}`;
}

export function globeHTML(svg,view,id) {
  const nodes=list(view.Nodes),located=nodes.filter(geographicCoordinate).length;
  const count=view.ConnectionCount;
  const protocol=view.ShowWG===false?(view.ShowHy2===false?'none':'hysteria2'):view.ShowHy2===false?'wireguard':'all';
  const option=(value,label)=>`<option value="${value}" ${protocol===value?'selected':''}>${label}</option>`;
  const line=(label,color='gray',pattern='solid',selected=false)=>
    `<span><svg class="globe-line-key" width="20" height="6" aria-hidden="true"><path d="M1 3H19" data-observation-color="${color}" data-observation-pattern="${pattern}" ${selected?'stroke-width="2"':''}/></svg>${label}</span>`;
  return `<div class="globe-scene" data-key="globe:${esc(id)}" data-globe-id="${esc(id)}" role="group" aria-label="Global network overview. Drag to rotate, wheel to zoom; arrow and plus/minus keys work on focused nodes.">
    <canvas data-earth-background aria-label="Natural Earth land, projected as depth shaded spherical dots"></canvas>${svg}
    <div class="globe-corner globe-corner-tl"><div class="globe-heading"><span class="globe-wordmark">loom</span><h2>Network topology</h2></div><span class="globe-count">${nodes.length} nodes · ${count} ${count===1?'connection':'connections'}</span></div>
    <div class="globe-corner globe-corner-tr"><label><span class="globe-sr">Transport</span><select data-globe-transport aria-label="Topology transport">${option('all','All transports')}${option('wireguard','WireGuard')}${option('hysteria2','Hy2')}${option('none','No transport')}</select></label><div class="globe-camera-tools"><button type="button" data-globe-camera="left" aria-label="Rotate left">‹</button><button type="button" data-globe-camera="right" aria-label="Rotate right">›</button><button type="button" data-globe-camera="reset" aria-label="Reset globe view">Reset</button></div></div>
    <div class="globe-corner globe-corner-bl">
      <div class="globe-runtime-legend" aria-label="Current node runtime"><span><i class="globe-dot running"></i>Running</span><span><i class="globe-dot error"></i>Error</span><span><i class="globe-dot stopped"></i>Stopped</span><span><i class="globe-dot unknown"></i>Unknown</span></div>
      <div class="globe-line-legend" role="group" aria-label="Transport probe results">${line('Success', 'green')}${line('Some failed', 'amber')}${line('All failed', 'red', 'dotted')}${line('Unknown', 'gray', 'long-dashed')}</div>
      <div class="globe-line-legend" role="group" aria-label="Confirmed directions and Service selection">${line('Both ways')}${line('One way', 'gray', 'short-dashed')}${line('Unconfirmed', 'gray', 'long-dashed')}${line('Selected first hop', 'gray', 'solid', true)}</div>
      <span class="globe-hint">Drag · Scroll to zoom</span>${id==='overview-topology'?'<a href="/topology" data-nav>Open topology →</a>':''}
    </div>
    <div class="globe-corner globe-corner-br"><span class="globe-view-title">Global overview</span><span data-globe-precision>${located} est. · ${nodes.length-located} unlocated</span><span>IP city estimate</span><span>ipwho.is / Natural Earth</span><span>Counts = colocated</span></div>
    <span class="globe-sr" aria-live="polite" data-globe-live></span>
  </div>`;
}

export function disposeGlobe(container){
  for(const scene of container.querySelectorAll('.globe-scene'))bindings.get(scene)?.dispose();
}

export function bindGlobe(container) {
  const scene=container.querySelector('.globe-scene'),svg=scene?.querySelector('svg');
  if(!scene||!svg)return;
  const prior=bindings.get(scene);
  if(prior){prior.refresh();return;}
  const controller=new AbortController,signal=controller.signal,canvas=scene.querySelector('canvas'),context=canvas.getContext('2d');
  const camera={...(cameras.get(scene.dataset.globeId)||defaults)},reduced=matchMedia('(prefers-reduced-motion: reduce)');
  let nodes=[],width=0,height=0,diagram,pending=false,visible=true,drag=null,animation=0,wheelTimer,theme={},sprite;
  let nodeElements=new Map(),paths=[],arcCache=new Map(),labelWidths=new Map(),cornerBoxes=[],clusters=new Map();
  let topologyNodes='',layoutElements=[];
  const listen=(type,handler,options={})=>scene.addEventListener(type,handler,{...options,signal});
  const remember=()=>cameras.set(scene.dataset.globeId,{...camera});
  const themeColor=name=>{
    const probe=document.createElement('span');probe.style.color=getComputedStyle(scene).getPropertyValue('--globe-'+name);scene.appendChild(probe);const value=getComputedStyle(probe).color;probe.remove();return value;
  };
  function palette(){
    for(const name of ['bg','ink','muted','line','green','land','sphere','label'])theme[name]=themeColor(name);
    sprite=document.createElement('canvas');sprite.width=40;sprite.height=40;
    const ctx=sprite.getContext('2d'),pixels=ctx.createImageData(40,40),color=d3.color(theme.land).rgb();
    for(let y=0;y<40;y++)for(let x=0;x<40;x++){
      const d=Math.min(1,Math.hypot(x+.5-20,y+.5-20)/19),offset=(y*40+x)*4;
      pixels.data[offset]=color.r;pixels.data[offset+1]=color.g;pixels.data[offset+2]=color.b;pixels.data[offset+3]=Math.round((1-d*d*(3-2*d))*255);
    }
    ctx.putImageData(pixels,0,0);
  }
  function schedule(){if(!pending&&visible){pending=true;requestAnimationFrame(()=>{pending=false;if(scene.isConnected)draw();});}}
  function measure(){
    const bounds=scene.getBoundingClientRect();width=bounds.width;height=bounds.height;
    if(!width||!height)return;
    const ratio=Math.min(devicePixelRatio||1,width<500?1.5:2);
    if(canvas.width!==Math.round(width*ratio)||canvas.height!==Math.round(height*ratio)){canvas.width=Math.round(width*ratio);canvas.height=Math.round(height*ratio);}
    svg.setAttribute('viewBox',`0 0 ${width} ${height}`);svg.setAttribute('width',width);svg.setAttribute('height',height);
    cornerBoxes=[...scene.querySelectorAll('.globe-corner')].map(element=>{const b=element.getBoundingClientRect();return {left:b.left-bounds.left,right:b.right-bounds.left,top:b.top-bounds.top,bottom:b.bottom-bounds.top};});
    measureLabels();
    schedule();
  }
  function measureLabels(){
    for(const node of nodes){
      const element=nodeElements.get(node.ID),label=element.querySelector('.topology-label'),text=label.querySelector('text');
      const style=getComputedStyle(text);context.font=style.font||`${style.fontSize} ${style.fontFamily}`;
      const limit=Math.min(194,Math.max(80,width*.58)),lines=[];let line='';
      for(const character of node.Name||node.ID){
        if(line&&context.measureText(line+character).width>limit){lines.push(line);line='';}
        line+=character;
      }
      if(line)lines.push(line);
      text.replaceChildren();
      for(const [index,line]of lines.entries()){
        const span=document.createElementNS('http://www.w3.org/2000/svg','tspan');span.textContent=line;span.setAttribute('dy',index?'15':'0');text.appendChild(span);
      }
      labelWidths.set(node.ID,{width:Math.max(56,...lines.map(line=>context.measureText(line).width+16)),height:Math.max(26,lines.length*15+11)});
    }
  }
  function refresh(){
    scene.classList.toggle('is-dragging',!!drag?.moved);
    const source=svg.dataset.topologyNodes||'[]';
    const elements=[...svg.querySelectorAll('.topology-edge path,.topology-node > circle,.topology-node > rect.node,.route-local-exit')];
    if(diagram&&source===topologyNodes&&elements.length===layoutElements.length&&elements.every((element,index)=>element===layoutElements[index])){
      placeLabels();
      return;
    }
    topologyNodes=source;layoutElements=elements;
    nodes=JSON.parse(source);
    nodeElements=new Map([...svg.querySelectorAll('.topology-node')].map(element=>[element.dataset.node,element]));
    paths=[...svg.querySelectorAll('.topology-edge')];
    arcCache=new Map();labelWidths=new Map();
    measure();if(width&&height)draw();
  }
  function placeLabels(){
    const occupied=[],maximum=width<500?5:width<750?9:14;
    const active=document.activeElement?.closest('.topology-node')?.dataset.node;
    const locked=container.dataset.locked||'',hover=svg.querySelector('.topology-node.is-preview')?.dataset.node||'';
    const priority=node=>(node.ID===active?10000:node.ID===locked?9000:node.ID===hover?8000:0)+(diagram.positions.get(node.ID).z>0?1000:0);
    const candidates=[...nodes].sort((a,b)=>priority(b)-priority(a)||compare(a.ID,b.ID));
    for(const node of candidates){
      const point=diagram.positions.get(node.ID),element=nodeElements.get(node.ID),label=element.querySelector('.topology-label');
      const forced=[active,locked,hover].includes(node.ID),size=labelWidths.get(node.ID)||{width:76,height:26},labelWidth=size.width,labelHeight=size.height;
      if(!forced&&(point.z<.12||occupied.length>=maximum)){
        label.toggleAttribute('hidden',true);
        continue;
      }
      let box=null;
      search:for(const right of [point.x>=diagram.cx,point.x<diagram.cx])for(const dy of [0,-labelHeight-3,labelHeight+3,-labelHeight-31,labelHeight+31]){
        const left=right?point.x+19:point.x-19-labelWidth,top=point.y-labelHeight/2+dy;
        const candidate={left,top,right:left+labelWidth,bottom:top+labelHeight};
        if(left<8||candidate.right>width-8||top<8||candidate.bottom>height-8)continue;
        if([...occupied,...cornerBoxes].some(other=>left<other.right+6&&candidate.right>other.left-6&&top<other.bottom+5&&candidate.bottom>other.top-5))continue;
        if(!forced&&[...diagram.positions].some(([id,p])=>id!==node.ID&&p.z>.1&&p.x>left-6&&p.x<candidate.right+6&&p.y>top-6&&p.y<candidate.bottom+6))continue;
        box=candidate;break search;
      }
      label.toggleAttribute('hidden',!box);
      if(!box)continue;
      occupied.push(box);
      const text=label.querySelector('text'),rect=label.querySelector('rect'),leader=label.querySelector('.node-leader');
      rect.setAttribute('x',box.left);rect.setAttribute('y',box.top);rect.setAttribute('width',labelWidth);rect.setAttribute('height',labelHeight);
      text.setAttribute('x',box.left+8);text.setAttribute('y',box.top+17);text.setAttribute('text-anchor','start');
      for(const span of text.querySelectorAll('tspan'))span.setAttribute('x',String(box.left+8));
      const end={x:point.x<box.left?box.left:box.right,y:clamp(point.y,box.top+5,box.bottom-5)};
      if(leader)leader.setAttribute('d',`M${point.x} ${point.y}L${end.x} ${end.y}`);
      label.style.opacity=point.z<0?'.72':'1';
    }
    scene.dataset.visibleLabels=String(occupied.length);
  }
  function drawColocations(){
    const groups=new Map(),retained=new Set();
    for(const node of nodes){
      const coordinate=geographicCoordinate(node),element=nodeElements.get(node.ID);element.dataset.colocated='false';
      if(coordinate){const key=coordinate.join(','),group=groups.get(key)||[];group.push(node);groups.set(key,group);}
    }
    for(const [key,group]of groups){
      if(group.length<2)continue;retained.add(key);group.sort((a,b)=>compare(a.ID,b.ID));
      let element=clusters.get(key);
      if(!element){
        element=document.createElementNS('http://www.w3.org/2000/svg','g');element.classList.add('globe-colocation');element.setAttribute('role','button');element.setAttribute('tabindex','0');
        for(const name of ['title','circle','circle','text'])element.appendChild(document.createElementNS('http://www.w3.org/2000/svg',name));
        element.querySelector('circle').classList.add('cluster-hit');element.querySelectorAll('circle')[1].setAttribute('r','9');element.querySelector('text').setAttribute('y','4');element.querySelector('text').setAttribute('text-anchor','middle');
        svg.querySelector('[data-key=colocations]').appendChild(element);clusters.set(key,element);
      }
      const point=diagram.positions.get(group[0].ID),ids=group.map(node=>node.ID);
      element.dataset.globeCluster=JSON.stringify(ids);element.setAttribute('transform',`translate(${point.x} ${point.y})`);element.setAttribute('aria-label',group.length+' colocated ingress estimates. Activate to cycle through each node.');
      element.querySelector('title').textContent=group.map(node=>node.Name||node.ID).join('\n');element.querySelector('text').textContent=group.length;
      for(const node of group)nodeElements.get(node.ID).dataset.colocated='true';
    }
    for(const [key,element]of clusters)if(!retained.has(key)){element.remove();clusters.delete(key);}
    scene.dataset.colocations=String(retained.size);
  }
  function chooseColocation(element){
    const ids=JSON.parse(element.dataset.globeCluster),index=ids.indexOf(container.dataset.locked||''),node=nodeElements.get(ids[(index+1)%ids.length]);
    node.focus({preventScroll:true});node.dispatchEvent(new MouseEvent('click',{bubbles:true}));
  }
  function draw(){
    if(!width||!height)return;
    diagram=globeLayout(nodes,{width,height},camera);
    const ratio=canvas.width/width;context.setTransform(ratio,0,0,ratio,0,0);context.clearRect(0,0,width,height);
    const {cx,cy,radius}=diagram;
    context.globalAlpha=1;
    const disk=context.createRadialGradient(cx-radius*.35,cy-radius*.4,radius*.12,cx,cy,radius*1.02);disk.addColorStop(0,theme.bg);disk.addColorStop(1,theme.sphere);
    context.fillStyle=disk;context.beginPath();context.arc(cx,cy,radius,0,Math.PI*2);context.fill();
    context.globalAlpha=.16;context.strokeStyle=theme.land;context.lineWidth=.55;context.beginPath();d3.geoPath(diagram.projection,context)(land);context.stroke();
    for(const point of vectors){
      const screen=diagram.project(point);if(screen.z<0)continue;
      const facing=clamp(screen.z,0,1),major=radius*.008,minor=major*Math.max(.025,facing);
      context.save();context.globalAlpha=Math.min(.96,.025+Math.pow(facing,1.5)*1.05);context.translate(screen.x,screen.y);context.rotate(Math.atan2(screen.y-cy,screen.x-cx));context.scale(minor/20,major/20);context.drawImage(sprite,-20,-20);context.restore();
    }
    if(diagram.unknown){context.globalAlpha=.4;context.strokeStyle=theme.line;context.lineWidth=.8;context.setLineDash([2,5]);context.beginPath();context.arc(cx,cy,radius*1.075,0,Math.PI*2);context.stroke();context.setLineDash([]);}
    context.globalAlpha=1;
    for(const element of paths){
      const a=diagram.positions.get(element.dataset.from),b=diagram.positions.get(element.dataset.to);if(!a||!b)continue;
      const key=element.dataset.topologyPair;
      let samples=arcCache.get(key);if(!samples&&a.coordinate&&b.coordinate){samples=arcSamples(a.coordinate,b.coordinate);arcCache.set(key,samples);}
      const d=globePath(a,b,diagram,samples);
      for(const path of element.querySelectorAll('path'))path.setAttribute('d',d);
      element.dataset.depth=a.z<0&&b.z<0?'back':'front';
    }
    for(const node of nodes){
      const point=diagram.positions.get(node.ID),element=nodeElements.get(node.ID);if(!element)continue;
      element.dataset.located=String(point.located);element.dataset.depth=point.z<0?'back':'front';
      for(const circle of element.querySelectorAll(':scope > circle')){circle.setAttribute('cx',point.x);circle.setAttribute('cy',point.y);}
      const square=element.querySelector(':scope > rect.node');if(square){square.setAttribute('x',point.x-3.5);square.setAttribute('y',point.y-3.5);}
    }
    for(const local of svg.querySelectorAll('.route-local-exit')){
      const point=diagram.positions.get(local.dataset.node);if(point)local.setAttribute('transform',`translate(${point.x+(point.x>cx?-96:14)} ${point.y+10})`);
    }
    drawColocations();placeLabels();
    scene.dataset.yaw=camera.yaw.toFixed(5);scene.dataset.pitch=camera.pitch.toFixed(5);scene.dataset.zoom=camera.zoom.toFixed(5);scene.dataset.globeRadius=radius.toFixed(2);scene.dataset.landPoints=String(vectors.length);scene.dataset.projectedNodes=String(nodes.length);
  }
  function move(yaw,pitch,zoom=camera.zoom){
    const serial=++animation,start={...camera},goal={yaw,pitch:clamp(pitch,-1.4,1.4),zoom:clamp(zoom,.7,1.45)};
    if(reduced.matches){Object.assign(camera,goal);remember();schedule();return;}
    let epoch;
    const step=time=>{
      if(serial!==animation||!scene.isConnected)return;
      if(epoch===undefined)epoch=time;
      const fraction=clamp((time-epoch)/340,0,1),ease=1-(1-fraction)**3;
      for(const key of ['yaw','pitch','zoom'])camera[key]=start[key]+(goal[key]-start[key])*ease;
      schedule();if(fraction<1)requestAnimationFrame(step);else remember();
    };requestAnimationFrame(step);
  }
  listen('wheel',event=>{
    if(event.ctrlKey||event.metaKey||!event.deltaY||event.target.closest('button,select,input'))return;
    event.preventDefault();animation++;
    const unit=event.deltaMode===1?16:event.deltaMode===2?height:1;
    camera.zoom=clamp(camera.zoom*Math.exp(-clamp(event.deltaY*unit,-240,240)*.0015),.7,1.45);schedule();
    clearTimeout(wheelTimer);wheelTimer=setTimeout(()=>{remember();scene.querySelector('[data-globe-live]').textContent='Zoom '+Math.round(camera.zoom*100)+' percent';},160);
  },{passive:false});
  // Moving geometry must not change the hover preview during a drag.
  for(const type of ['pointerover','pointerout','pointerenter','pointerleave'])listen(type,event=>{if(drag)event.stopImmediatePropagation();},{capture:true});
  listen('dragstart',event=>{if(!event.target.closest('.globe-corner'))event.preventDefault();});
  listen('pointerdown',event=>{
    scene.dataset.dragged='false';
    if(event.button!==0||event.isPrimary===false||event.target.closest('.globe-corner'))return;
    animation++;drag={id:event.pointerId,x:event.clientX,y:event.clientY,yaw:camera.yaw,pitch:camera.pitch,touch:event.pointerType==='touch',moved:false};
  });
  listen('pointermove',event=>{
    if(!drag||drag.id!==event.pointerId)return;
    const dx=event.clientX-drag.x,dy=event.clientY-drag.y;
    if(drag.touch&&Math.abs(dy)>Math.abs(dx))return;
    if(Math.hypot(dx,dy)<=5&&!drag.moved)return;
    if(!drag.moved){drag.moved=true;scene.setPointerCapture(event.pointerId);scene.classList.add('is-dragging');}
    camera.yaw=drag.yaw+dx*.006;camera.pitch=clamp(drag.pitch+(drag.touch?0:dy*.004),-1.4,1.4);schedule();
  });
  const stop=event=>{if(!drag||drag.id!==event.pointerId||event.type==='lostpointercapture'&&event.target!==scene)return;const moved=drag.moved;drag=null;scene.classList.remove('is-dragging');if(scene.hasPointerCapture(event.pointerId))scene.releasePointerCapture(event.pointerId);scene.dataset.dragged=String(moved&&event.type==='pointerup');remember();};
  for(const event of ['pointerup','pointercancel','lostpointercapture'])listen(event,stop);
  listen('click',event=>{if(scene.dataset.dragged==='true'){event.preventDefault();event.stopImmediatePropagation();scene.dataset.dragged='false';}},{capture:true});
  listen('click',event=>{const cluster=event.target.closest('[data-globe-cluster]');if(cluster){event.stopPropagation();chooseColocation(cluster);return;}const action=event.target.closest('[data-globe-camera]')?.dataset.globeCamera;if(action==='left')move(camera.yaw-.38,camera.pitch);if(action==='right')move(camera.yaw+.38,camera.pitch);if(action==='reset')move(defaults.yaw,defaults.pitch,defaults.zoom);});
  listen('keydown',event=>{
    if(event.ctrlKey||event.metaKey||event.target.closest('.globe-corner'))return;
    const cluster=event.target.closest('[data-globe-cluster]');if(cluster&&['Enter',' '].includes(event.key)){event.preventDefault();chooseColocation(cluster);return;}
    const key=event.key;
    if(['ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(key)){event.preventDefault();move(camera.yaw+(key==='ArrowLeft'?-.3:key==='ArrowRight'?.3:0),camera.pitch+(key==='ArrowUp'?.22:key==='ArrowDown'?-.22:0));}
    if(['+','=','-','_'].includes(key)){event.preventDefault();move(camera.yaw,camera.pitch,camera.zoom*(key==='+'||key==='='?1.12:1/1.12));}
  });
  listen('focusin',event=>{
    const node=nodes.find(node=>node.ID===event.target.closest('.topology-node')?.dataset.node);
    if(node&&geographicCoordinate(node)&&diagram?.positions.get(node.ID)?.z<.05&&event.target.matches(':focus-visible')&&!drag){const [lon,lat]=geographicCoordinate(node);move(-lon*radians,lat*radians);}
    if(diagram)placeLabels();
  });
  for(const type of ['pointerover','pointerout','focusout','click'])listen(type,()=>{if(diagram)placeLabels();});
  const sizeObserver=new ResizeObserver(measure);sizeObserver.observe(scene);for(const corner of scene.querySelectorAll('.globe-corner'))sizeObserver.observe(corner);
  const intersection=new IntersectionObserver(entries=>{visible=entries[0].isIntersecting;if(!scene.isConnected){dispose();return;}if(visible)schedule();});intersection.observe(scene);
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change',()=>{palette();schedule();},{signal});
  document.addEventListener('visibilitychange',()=>{visible=!document.hidden;if(visible)schedule();},{signal});
  function dispose(){animation++;remember();controller.abort();sizeObserver.disconnect();intersection.disconnect();clearTimeout(wheelTimer);bindings.delete(scene);}
  bindings.set(scene,{refresh,dispose});palette();refresh();
}
