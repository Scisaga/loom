import {esc, list} from './model.js';
import {globeLayout,globePath,globeHTML,bindGlobe} from './topology-globe.js';
export {disposeGlobe as disposeTopology} from './topology-globe.js';

const pair = (a, b) => [a, b].sort().join('\0');
const n = value => Number(value.toFixed(1));
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const linkKey = link => link.ID ? 'link:'+link.ID : 'first-hop:'+JSON.stringify([link.From,link.To,link.ResourceID||'',link.Transport]);

// A connection is a drawing of its original directional values, not a health
// value. Its identity survives selection changes and removal of either direction.
export function topologyConnections(links) {
  const groups = new Map();
  for (const link of list(links)) {
    const kind = link.Kind || 'tunnel', transport = link.Transport;
    const ends = [[link.From,link.FromResourceID||''],[link.To,link.ResourceID||'']].sort((a,b)=>compare(a[0],b[0])||compare(a[1],b[1]));
    const shared = kind !== 'first_hop' && transport === 'wireguard' && link.ID && link.FromResourceID && link.ResourceID;
    const key = shared ? 'connection:'+JSON.stringify([kind,transport,ends]) : linkKey(link);
    let group = groups.get(key);
    if (!group) {
      group = {key,links:[],from:ends[0][0],to:ends[1][0],kind,transport,fromResourceID:ends[0][1],resourceID:ends[1][1]};
      groups.set(key,group);
    }
    group.links.push(link);
  }
  return [...groups.values()].map(group=>({...group,links:group.links.sort((a,b)=>compare(linkKey(a),linkKey(b)))})).sort((a,b)=>compare(a.key,b.key));
}

// Line patterns summarize only the present, original WG DNS directions. A
// missing authorized reverse direction is never an unavailable observation.
export function topologyConnectionAppearance(group) {
  const values = new Map();
  for (const link of group.links) {
    const key=JSON.stringify([link.From,link.To]),direction=values.get(key)||{from:link.From,to:link.To,samples:[]};
    direction.samples.push(['available','unavailable'].includes(link.State)?link.State:'unknown');
    values.set(key,direction);
  }
  const directions=[...values.values()].map(value=>({from:value.from,to:value.to,state:value.samples.length===1?value.samples[0]:'unknown'})).sort((a,b)=>compare(a.from,b.from)||compare(a.to,b.to));
  const singleDirection=directions.length===1;
  let pattern='unknown',direction=null;
  if(directions.length&&directions.every(value=>value.state!=='unknown')){
    const available=directions.filter(value=>value.state==='available');
    if(available.length===directions.length){
      pattern=singleDirection?'dashed':'solid';
      if(singleDirection)direction={from:available[0].from,to:available[0].to};
    }
    else if(!available.length)pattern='dotted';
    else if(directions.length===2){pattern='dashed';direction={from:available[0].from,to:available[0].to}}
  }
  return {pattern,direction,singleDirection,directions};
}

function connectionLink(edge, view) {
  return edge.links.find(link=>link.ID===view.SelectedLink) || edge.links.find(link=>link.ID===view.PinnedLink) ||
    edge.links.find(link=>edge.routeLinks.has(link.ID)) || edge.links[0];
}

const connectionIDs = edge => edge.links.map(link=>link.ID).filter(Boolean);
const includesLink = (edge, id) => !!id && connectionIDs(edge).includes(id);

const layout=(nodes,compact,viewport)=>globeLayout(nodes,viewport||{width:compact?960:786,height:620});

function subtitle(node) {
  const location=node.Geography,place=location?.status==='estimated'?[location.city,location.country].filter(Boolean).join(', ')+' · public ingress IP estimate':'Location unknown';
  const source=location?.status==='estimated'?[location.endpoint_host,location.source].filter(Boolean).join(' · '):'';
  return [place,source,node.Location,list(node.Roles).map(role=>role.replaceAll('_',' ')).join(' · ')].filter(Boolean).join(' · ');
}

// Container size is a browser input; it never changes network authority.
export function topologyViewport(container) {
  const scene=container?.querySelector('.globe-scene');
  if(!scene)return undefined;
  const {width,height}=scene.getBoundingClientRect();
  return width>0&&height>0?{width,height}:undefined;
}

export function topologyHTML(view, routes = [], id = 'network', viewport) {
  const nodes = list(view.Nodes).filter(node => node.ID);
  const compact = id === 'overview-topology', diagram = layout(nodes, compact, viewport), {positions,labels} = diagram;
  const selected = new Set(), direct = new Set(), routeEdges = new Map(), pairs = new Map();
  const edges = topologyConnections(list(view.Links).filter(link => positions.has(link.From) && positions.has(link.To)))
    .map(group => {
      const appearance=group.kind!=='first_hop'&&group.transport==='wireguard'?topologyConnectionAppearance(group):null;
      const edge={...group,appearance,hasRoute:false,routeLinks:new Set()}, peers=pairs.get(pair(group.from,group.to))||[];
      peers.push(edge);pairs.set(pair(group.from,group.to),peers);
      return edge;
    });
  for(const [key,peers] of pairs){
    peers.sort((a,b)=>compare(a.key,b.key));
    for(const [index,edge] of peers.entries()){
      edge.lane=peers.length>1?(index-(peers.length-1)/2)*80:null;
      edge.path={d:globePath(positions.get(edge.from),positions.get(edge.to),diagram,edge.lane),from:edge.from};
    }
  }
  for (const route of routes) {
    const chain = list(route.Chain);
    for (const node of chain) selected.add(node);
    if (chain.length === 1) {
      direct.add(chain[0]);
      continue;
    }
    for (let index = 0; index + 1 < chain.length; index++) {
      if (positions.has(chain[index]) && positions.has(chain[index + 1])) {
        if(index===0&&route.FirstTransport&&(route.FirstTransport==='wireguard'?view.ShowWG===false:view.ShowHy2===false))continue;
        if(index>0&&view.ShowWG===false)continue;
        const from=chain[index],to=chain[index+1],first=index===0&&!!route.FirstTransport;
        const linkID=list(route.LinkIDs)[index-(route.FirstTransport?1:0)];
        const edge=edges.find(group=>group.links.some(link=>link.From===from&&link.To===to&&(first?
          link.Kind==='first_hop'&&link.Transport===route.FirstTransport&&(!route.FirstResourceID||link.ResourceID===route.FirstResourceID):
          link.Kind!=='first_hop'&&(!linkID||link.ID===linkID))));
        if(!edge&&(first?route.FirstResourceID:linkID))continue;
        const key=edge?.key||JSON.stringify([from,to,first?route.FirstResourceID||route.FirstTransport:linkID||'']);
        const actualLink=edge?.links.find(link=>link.From===from&&link.To===to&&(first?link.Kind==='first_hop':!linkID||link.ID===linkID));
        if(edge){edge.hasRoute=true;if(actualLink?.ID)edge.routeLinks.add(actualLink.ID)}
        const path=edge?.path||{d:globePath(positions.get(from),positions.get(to),diagram),from};
        let actual=routeEdges.get(key);
        if(!actual){actual={from:edge?.from||from,to:edge?.to||to,first,path,appearance:edge?.appearance,linkIDs:new Set(),arrows:new Set(),resourceID:first?actualLink?.ResourceID||route.FirstResourceID:'',transport:first?route.FirstTransport:edge?.transport||'wireguard'};routeEdges.set(key,actual)}
        if(actualLink?.ID||linkID)actual.linkIDs.add(actualLink?.ID||linkID);
        actual.arrows.add(path.from===from?'end':'start');
      }
    }
  }
  const arrow = id + '-arrow', observationArrow=id+'-observation-arrow';
  const edgeMarkup = edges.map(edge => {
    const link=connectionLink(edge,view),ids=connectionIDs(edge),inspected=includesLink(edge,view.SelectedLink)||includesLink(edge,view.PinnedLink);
    const title=(edge.appearance?.singleDirection?'Only this relay candidate; no reverse candidate.\n':'')+edge.links.map(value=>`${value.From} → ${value.To} · ${value.Transport} · ${value.Kind==='first_hop'?'First-hop':'WG DNS'}: ${value.State||'unknown'} · ${value.Transport==='wireguard'?'shared WG peer':'resource observation'} · ${list(value.Metrics).join(' · ')||(value.Transport==='wireguard'?'WG TX rate: Unknown':'Hy2 authentication rate: Unknown')}`).join('\n');
    const stroke=edge.kind==='first_hop'?edge.transport==='hysteria2'?'hy2-first-hop':'first-hop':edge.kind;
    const state=edge.kind==='first_hop'?' '+(link.State||'unknown'):'';
    const observation=edge.appearance?` observation-${edge.appearance.pattern}${edge.appearance.singleDirection?' single-direction':''}`:'';
    const attributes=edge.appearance?`data-observation-pattern="${edge.appearance.pattern}" data-single-direction="${edge.appearance.singleDirection}"`:'';
    const measuredDirection=edge.appearance?.direction;
    const marker=measuredDirection?`marker-${edge.path.from===measuredDirection.from?'end':'start'}="url(#${observationArrow})" data-observation-from="${esc(measuredDirection.from)}" data-observation-to="${esc(measuredDirection.to)}"`:'';
    return `<g class="topology-edge ${edge.hasRoute?'has-route':''} ${inspected?'is-inspected':''}" data-key="${esc(edge.key)}" data-connection-key="${esc(edge.key)}" data-kind="${esc(edge.kind)}" data-lane="${edge.lane??''}" data-topology-links="${esc(JSON.stringify(ids))}" ${link.ID?`data-topology-link="${esc(link.ID)}" role="button" tabindex="0" aria-pressed="${inspected}" aria-label="${esc(ids.join(', '))}, inspect directional relay measurements and shared WG sent packets"`:''} data-resource="${esc(link.ResourceID||'')}" data-from-resource="${esc(edge.fromResourceID)}" data-to-resource="${esc(edge.resourceID)}" data-transport="${esc(edge.transport)}" data-from="${esc(edge.from)}" data-to="${esc(edge.to)}"><title>${esc(title)}</title><path class="edge-stroke ${esc(stroke+state+observation)}" ${attributes} ${marker} d="${edge.path.d}"/><path class="edge-hit" d="${edge.path.d}"/></g>`;
  }).join('');
  const height=diagram.height;
  const routeMarkup = [...routeEdges].sort(([a],[b])=>compare(a,b)).map(([key,{from,to,first,path,appearance,linkIDs,arrows,resourceID,transport}]) => {
    const ids=[...linkIDs].sort(),primary=ids.includes(view.SelectedLink)?view.SelectedLink:ids[0]||'';
    const markers=[...arrows].sort().map(end=>`marker-${end}="url(#${arrow})"`).join(' ');
    const observation=appearance?' observation-'+appearance.pattern:'';
    return `<path class="route topology-route ${first?'first-hop':''}${observation}" data-key="route:${esc(key)}" data-connection-key="${esc(key)}" data-kind="${first?'first_hop':'tunnel'}" ${appearance?`data-observation-pattern="${appearance.pattern}"`:''} data-route-links="${esc(JSON.stringify(ids))}" data-route-link="${esc(primary)}" data-route-resource="${esc(resourceID||'')}" data-transport="${esc(transport)}" data-from="${esc(from)}" data-to="${esc(to)}" ${markers} d="${path.d}"/>`;
  }).join('');
  const directMarkup = [...direct].filter(node => positions.has(node)).map(node => {
    const point = positions.get(node);
    return `<g class="route-local-exit" data-key="exit:${esc(node)}" data-node="${esc(node)}" transform="translate(${n(point.x + (point.x>diagram.cx?-96:14))} ${n(point.y + 10)})"><rect width="82" height="19" rx="9.5" fill="#f5f7fc" stroke="#b9c9e9"/><circle cx="10" cy="9.5" r="3" fill="#466fc2"/><text x="18" y="13">LOCAL EXIT</text></g>`;
  }).join('');
  const nodeMarkup=nodes.map(node=>{
    const point=positions.get(node.ID),health=node.Runtime==='error'?'problem':node.Runtime==='stopped'?'stopped':node.Runtime==='running'?'':'unknown';
    return `<g class="topology-node" data-key="node:${esc(node.ID)}" data-node="${esc(node.ID)}" role="button" tabindex="0" aria-pressed="false" aria-label="${esc(node.Name||node.ID)}, ${esc(node.Runtime||'unknown')}, ${esc(subtitle(node))}"><title>${esc(node.Name||node.ID)} · ${esc(node.ID)} · ${esc(subtitle(node))} · Runtime: ${esc(node.Runtime||'unknown')}</title>${selected.has(node.ID)?`<circle class="route-ring" cx="${n(point.x)}" cy="${n(point.y)}" r="8"/>`:''}<circle class="node-hit" cx="${n(point.x)}" cy="${n(point.y)}" r="18"/><circle class="node-focus" cx="${n(point.x)}" cy="${n(point.y)}" r="9"/>${node.Runtime==='error'?`<rect class="node ${health} ${selected.has(node.ID)?'selected':''}" x="${n(point.x-3.5)}" y="${n(point.y-3.5)}" width="7" height="7"/>`:`<circle class="node ${health} ${selected.has(node.ID)?'selected':''}" cx="${n(point.x)}" cy="${n(point.y)}" r="4"/>`}<g class="topology-label" hidden><path class="node-leader"/><rect class="node-label-bg"/><text class="node-label" x="${n(point.x+19)}" y="${n(point.y)}">${esc(node.Name||node.ID)}</text></g></g>`;
  }).join('');
  const drawing=`<svg class="topology topology-earth" data-key="topology:${esc(id)}" data-topology-layout="earth" data-topology-nodes="${esc(JSON.stringify(nodes))}" data-selected-link="${esc(view.SelectedLink||'')}" data-pinned-link="${esc(view.PinnedLink||'')}" viewBox="0 0 ${diagram.width} ${height}" width="${diagram.width}" height="${height}" role="group" aria-label="Interactive global network topology"><defs><marker id="${arrow}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0 0 10 5 0 10z" fill="currentColor"/></marker><marker id="${observationArrow}" class="observation-arrow" pointer-events="none" markerUnits="userSpaceOnUse" viewBox="0 0 10 10" refX="24" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0 10 5 0 10z" fill="currentColor"/></marker></defs><g data-key="edges">${edgeMarkup}</g><g data-key="routes">${routeMarkup}${directMarkup}</g><g data-key="nodes">${nodeMarkup}</g><g data-key="colocations"></g>${nodes.length?'':`<text class="sub globe-empty" text-anchor="middle" x="${diagram.cx}" y="${diagram.cy}">No certified topology</text>`}</svg>`;
  return globeHTML(drawing,{...view,ConnectionCount:edges.length},id);
}

const bindings=new WeakMap;
export function bindTopology(container) {
  const svg = container?.querySelector('svg');
  if (!svg) return;
  bindings.get(container)?.abort();
  const controller=new AbortController;bindings.set(container,controller);
  const listen=(event,handler)=>svg.addEventListener(event,handler,{signal:controller.signal});
  const nodes = [...svg.querySelectorAll('.topology-node')];
  const focused = container.contains(document.activeElement) ? document.activeElement.dataset.node : '';
  const known = new Set(nodes.map(node => node.dataset.node));
  let locked = known.has(container.dataset.locked) ? container.dataset.locked : '';
  const hasLink = (edge,id) => !!id && (edge.dataset.topologyLink===id || JSON.parse(edge.dataset.topologyLinks||'[]').includes(id));
  const selectedEdge = [...svg.querySelectorAll('[data-topology-link]')].find(edge => hasLink(edge,svg.dataset.selectedLink));
  const pinnedEdge = [...svg.querySelectorAll('[data-topology-link]')].find(edge => hasLink(edge,svg.dataset.pinnedLink));
  const apply = (nodeID, edge = null) => {
    if (!nodeID && (!edge || pinnedEdge)) edge = pinnedEdge || selectedEdge;
    const active = !!(nodeID || edge), visible = new Set(nodeID ? [nodeID] : []);
    svg.classList.toggle('has-focus', active);
    for (const item of svg.querySelectorAll('.topology-edge,.topology-route')) {
      const related = edge ? item.dataset.connectionKey===edge.dataset.connectionKey :
        !!nodeID && (item.dataset.from === nodeID || item.dataset.to === nodeID);
      item.classList.toggle('is-related', related);
      item.classList.toggle('is-inspected', !!edge && related);
      item.classList.toggle('is-muted', active && !related);
      if (related) {
        visible.add(item.dataset.from);
        visible.add(item.dataset.to);
      }
    }
    for (const item of nodes) {
      const same = item.dataset.node === nodeID;
      item.classList.toggle('is-selected', same && !!locked);
      item.classList.toggle('is-preview', same && !locked);
      item.classList.toggle('is-muted', active && !visible.has(item.dataset.node));
      item.setAttribute('aria-pressed', String(same && !!locked));
    }
    container.dataset.locked = locked;
  };
  const preview = event => {
    if (locked) return;
    const node = event.target.closest('.topology-node'), edge = event.target.closest('.topology-edge');
    apply(node?.dataset.node || '', edge);
  };
  listen('pointerover', preview);
  listen('focusin', preview);
  listen('pointerleave', () => apply(locked));
  listen('focusout', () => apply(locked));
  listen('click', event => {
    const node = event.target.closest('.topology-node');
    locked = node ? locked === node.dataset.node ? '' : node.dataset.node : '';
    apply(locked);
  });
  listen('keydown', event => {
    const node = event.target.closest('.topology-node'), edge = event.target.closest('[data-topology-link]');
    if (edge && (event.key === 'Enter' || event.key === ' ')) {
      event.preventDefault();
      edge.dispatchEvent(new MouseEvent('click', {bubbles:true}));
    } else if (event.key === 'Escape') {
      locked = '';
      apply('');
    } else if (node && (event.key === 'Enter' || event.key === ' ')) {
      event.preventDefault();
      locked = locked === node.dataset.node ? '' : node.dataset.node;
      apply(locked);
    }
  });
  if (focused) svg.querySelector(`[data-node="${CSS.escape(focused)}"]`)?.focus();
  const hovered=svg.querySelector('.topology-node:hover,.topology-edge:hover'),active=document.activeElement?.closest('.topology-node,.topology-edge');
  const previewed=hovered||(svg.contains(active)?active:null);
  let previewEdge=previewed?.matches('.topology-edge')?previewed:null;
  if(previewEdge?.dataset.topologyLink)previewEdge=selectedEdge||previewEdge;
  apply(locked||previewed?.dataset.node||'',locked?null:previewEdge);
  bindGlobe(container);
}
