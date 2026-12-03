import {esc, list, nodeRuntimeState, reportIsCurrent} from './model.js';
import {globeLayout,globePath,globeHTML,bindGlobe} from './topology-globe.js';
export {disposeGlobe as disposeTopology} from './topology-globe.js';

const n = value => Number(value.toFixed(1));
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;

export const topologyPairKey = (from, to) => JSON.stringify([from, to].sort(compare));
export const topologyMemberKey = link => link.ID || JSON.stringify([link.From, link.To, link.Transport, link.ResourceID, link.PolicyID]);
export const topologyTransportName = transport => transport === 'wireguard' ? 'WireGuard' : 'Hy2';

// Geometry is keyed by the pair. Observations and history retain their own scopes.
export function topologyConnections(links) {
  const groups = new Map();
  for (const link of links) {
    if (!link.From || !link.To || link.From === link.To) continue;
    const [from, to] = [link.From, link.To].sort(compare);
    const key = JSON.stringify([from, to]);
    if (!groups.has(key)) groups.set(key, {key, from, to, links: []});
    groups.get(key).links.push(link);
  }
  for (const group of groups.values()) {
    group.links.sort((a, b) => compare(a.Kind === 'first_hop', b.Kind === 'first_hop') ||
      compare(b.Transport, a.Transport) || compare(topologyMemberKey(a), topologyMemberKey(b)));
  }
  return [...groups.values()].sort((a, b) => compare(a.key, b.key));
}

export function topologyConnectionAppearance(group) {
  const successful = new Set();
  let failed = 0;
  for (const link of group.links) {
    if (link.State === 'available') successful.add(link.From);
    if (link.State === 'unavailable') failed++;
  }
  const allFailed = failed > 0 && failed === group.links.length;
  const color = allFailed ? 'red' : failed ? 'amber' : successful.size ? 'green' : 'gray';
  const pattern = successful.size === 2 ? 'solid' : successful.size === 1 ? 'short-dashed' :
    allFailed ? 'dotted' : 'long-dashed';
  return {color, pattern, failed, confirmed: successful.size};
}

export function projectTopology(snapshot, devices, params, now, locations, previewPair = '') {
  const ShowWG = params.get('wg') !== '0', ShowHy2 = params.get('hy2') !== '0', ShowRoute = params.get('route') !== '0';
  const ServiceID = params.get('service') || list(snapshot.services)[0]?.id || '';
  const byID = new Map(devices.map(device => [device.id, device]));
  const relays = list(snapshot.links).filter(link => link.authorized && byID.has(link.from) && byID.has(link.to));
  const paths = list(snapshot.paths).filter(path => path.service_id === ServiceID);
  const selected = paths.filter(path => path.selected && byID.get(path.device)?.authorized &&
    reportIsCurrent(byID.get(path.device).evidence, now));
  const entryKey = path => JSON.stringify([path.device, list(path.chain)[0], path.policy_id]);
  const entries = new Set(selected.map(entryKey));
  const firstHops = new Map();
  for (const path of paths) {
    const to = list(path.chain)[0];
    if (!path.first_resource_id || path.device === to || !byID.has(to) || !entries.has(entryKey(path))) continue;
    const member = {
      From:path.device, To:to, ResourceID:path.first_resource_id, PolicyID:path.policy_id,
      Transport:path.first_transport, DialPort:path.first_dial_port, Kind:'first_hop'
    };
    const key = topologyMemberKey(member), prior = firstHops.get(key);
    if (prior) {
      prior.Selected ||= !!path.selected;
      continue;
    }
    const evidence = byID.get(path.device).evidence;
    const action = path.first_transport === 'wireguard' ? 'wireguard_echo' : 'hysteria2_echo';
    const samples = path.first_probe_spec_digest ? list(evidence.measurements).filter(sample =>
      sample.level === 'resource' && sample.action === action && sample.resource_id === path.first_resource_id &&
      sample.spec_digest === path.first_probe_spec_digest && sample.network_generation === evidence.network_generation
    ) : [];
    const sample = samples.length === 1 ? samples[0] : null;
    firstHops.set(key, {...member, Sample:sample, Selected:!!path.selected, State:sample?.current_until > now ? sample.result : 'unknown'});
  }

  const candidates = [
    ...relays.map(link => ({
      ID:link.id, From:link.from, To:link.to, FromResourceID:link.from_resource_id, ResourceID:link.resource_id,
      Transport:link.transport, DialPort:link.dial_port, Kind:'relay', State:link.current_until > now ? link.availability : 'unknown', Relay:link
    })),
    ...firstHops.values()
  ].filter(link => link.Transport === 'wireguard' ? ShowWG : link.Transport === 'hysteria2' && ShowHy2);
  const query = (params.get('q') || '').trim().toLowerCase();
  const Connections = topologyConnections(candidates).filter(group => !query || group.links.some(link =>
    [link.ID, link.From, link.To, byID.get(link.From)?.name, byID.get(link.To)?.name].join(' ').toLowerCase().includes(query)
  ));
  const requestedLink = relays.find(link => link.id === params.get('link'));
  const requestedPair = requestedLink ? topologyPairKey(requestedLink.from, requestedLink.to) : params.get('pair');
  const PinnedPair = Connections.find(group => group.key === requestedPair)?.key || '';
  const SelectedPair = PinnedPair || Connections.find(group => group.key === previewPair)?.key || '';
  const LocalExits = ShowRoute ? selected.filter(path => list(path.chain).length === 1 && path.chain[0] === path.device).map(path => path.device) : [];
  const Nodes = devices.map(device => ({
    ID:device.id, Name:device.name, Roles:device.roles, Runtime:nodeRuntimeState(device, now),
    Location:device.location || '', Geography:locations.get(device.id)
  }));
  return {Nodes, Connections, ShowWG, ShowHy2, ShowRoute, ServiceID, LocalExits, PinnedPair, SelectedPair};
}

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

export function topologyHTML(view, id = 'network', viewport) {
  const nodes = list(view.Nodes).filter(node => node.ID);
  const compact = id === 'overview-topology', diagram = layout(nodes, compact, viewport), {positions} = diagram;
  const direct = new Set(list(view.LocalExits));
  const names = new Map(nodes.map(node => [node.ID, node.Name || node.ID]));
  const edges = list(view.Connections).filter(group => positions.has(group.from) && positions.has(group.to));
  const edgeMarkup = edges.map(group => {
    const {key, from, to, links} = group;
    const {color, pattern, failed, confirmed} = topologyConnectionAppearance(group);
    const highlighted = view.ShowRoute && links.some(link => link.Kind === 'first_hop' && link.Selected);
    const originalIDs = links.map(link => link.ID).filter(Boolean);
    const name = names.get(from) + ' ↔ ' + names.get(to);
    const summary = `${confirmed} of 2 directions confirmed · ${failed} of ${links.length} probes failed`;
    const details = links.map(link => {
      const purpose = link.Kind === 'first_hop' ? 'first hop' : 'relay';
      return `${names.get(link.From)} → ${names.get(link.To)} · ${topologyTransportName(link.Transport)} ${purpose} · ${link.State}`;
    });
    if (links.every(link => link.From === links[0].From)) details.push('No candidate in the reverse direction');
    const d = globePath(positions.get(from), positions.get(to), diagram);
    return `<g class="topology-edge${highlighted?' has-route':''}" data-key="${esc(key)}" data-topology-pair="${esc(key)}" data-topology-links="${esc(JSON.stringify(originalIDs))}" data-from="${esc(from)}" data-to="${esc(to)}" role="button" tabindex="0" aria-pressed="${key===view.PinnedPair}" aria-label="${esc(name+', '+summary+', inspect connection')}"><title>${esc([name, summary, ...details].join('\n'))}</title><path class="edge-stroke" data-observation-color="${color}" data-observation-pattern="${pattern}" d="${d}"/><path class="edge-hit" d="${d}" aria-hidden="true"/></g>`;
  }).join('');
  const directMarkup = [...direct].filter(node => positions.has(node)).map(node => {
    const point = positions.get(node);
    return `<g class="route-local-exit" data-key="exit:${esc(node)}" data-node="${esc(node)}" transform="translate(${n(point.x + (point.x>diagram.cx?-96:14))} ${n(point.y + 10)})"><rect width="82" height="19" rx="9.5" fill="#f5f7fc" stroke="#b9c9e9"/><circle cx="10" cy="9.5" r="3" fill="#466fc2"/><text x="18" y="13">LOCAL EXIT</text></g>`;
  }).join('');
  const nodeMarkup=nodes.map(node=>{
    const point=positions.get(node.ID),health=node.Runtime==='error'?'problem':node.Runtime==='stopped'?'stopped':node.Runtime==='running'?'':'unknown';
    return `<g class="topology-node" data-key="node:${esc(node.ID)}" data-node="${esc(node.ID)}" role="button" tabindex="0" aria-pressed="false" aria-label="${esc(node.Name||node.ID)}, ${esc(node.Runtime||'unknown')}, ${esc(subtitle(node))}"><title>${esc(node.Name||node.ID)} · ${esc(node.ID)} · ${esc(subtitle(node))} · Runtime: ${esc(node.Runtime||'unknown')}</title>${direct.has(node.ID)?`<circle class="route-ring" data-key="route-ring" cx="${n(point.x)}" cy="${n(point.y)}" r="8"/>`:''}<circle class="node-hit" data-key="node-hit" cx="${n(point.x)}" cy="${n(point.y)}" r="18"/><circle class="node-focus" data-key="node-focus" cx="${n(point.x)}" cy="${n(point.y)}" r="9"/>${node.Runtime==='error'?`<rect class="node ${health} ${direct.has(node.ID)?'selected':''}" x="${n(point.x-3.5)}" y="${n(point.y-3.5)}" width="7" height="7"/>`:`<circle class="node ${health} ${direct.has(node.ID)?'selected':''}" cx="${n(point.x)}" cy="${n(point.y)}" r="4"/>`}<g class="topology-label" hidden><path class="node-leader"/><rect class="node-label-bg"/><text class="node-label" x="${n(point.x+19)}" y="${n(point.y)}">${esc(node.Name||node.ID)}</text></g></g>`;
  }).join('');
  const drawing=`<svg class="topology topology-earth" data-key="topology:${esc(id)}" data-topology-layout="earth" data-topology-nodes="${esc(JSON.stringify(nodes))}" data-selected-pair="${esc(view.SelectedPair||'')}" data-pinned-pair="${esc(view.PinnedPair||'')}" viewBox="0 0 ${diagram.width} ${diagram.height}" width="${diagram.width}" height="${diagram.height}" role="group" aria-label="Interactive global network topology"><g data-key="edges">${edgeMarkup}</g><g data-key="local-exits">${directMarkup}</g><g data-key="nodes">${nodeMarkup}</g><g data-key="colocations"></g>${nodes.length?'':`<text class="sub globe-empty" text-anchor="middle" x="${diagram.cx}" y="${diagram.cy}">No certified topology</text>`}</svg>`;
  return globeHTML(drawing,{...view,ConnectionCount:edges.length},id);
}

const bindings=new WeakMap;

// The live globe owns coordinates and pointer feedback between page updates.
export function retainTopologyMarkup(current, next) {
  const keep = (...names) => {
    for (const name of names) {
      if (current.hasAttribute(name)) next.setAttribute(name, current.getAttribute(name));
    }
  };
  if (current.matches('.globe-scene')) {
    keep('data-yaw', 'data-pitch', 'data-zoom', 'data-globe-radius', 'data-land-points',
      'data-projected-nodes', 'data-visible-labels', 'data-colocations', 'data-dragged');
    if (current.classList.contains('is-dragging')) next.classList.add('is-dragging');
    return false;
  }
  if (!current.closest('.topology-earth')) return false;
  if (current.matches('.topology-label')) return true;
  if (current.matches('.topology-earth')) keep('viewBox', 'width', 'height');
  if (current.matches('.topology-node')) keep('aria-pressed', 'data-depth', 'data-located', 'data-colocated');
  if (current.matches('.topology-edge')) keep('data-depth');
  if (current.matches('.edge-hit,.edge-stroke')) keep('d');
  if (current.matches('.topology-node > circle')) keep('cx', 'cy');
  if (current.matches('.topology-node > rect.node')) keep('x', 'y');
  if (current.matches('.route-local-exit')) keep('transform');
  if (current.matches('.topology-earth,.topology-node,.topology-edge')) {
    for (const name of ['has-focus', 'is-related', 'is-inspected', 'is-muted', 'is-selected', 'is-preview']) {
      if (current.classList.contains(name)) next.classList.add(name);
    }
  }
  return false;
}

export function bindTopology(container, onPreviewPair) {
  const svg = container?.querySelector('svg');
  if (!svg) return;
  bindings.get(container)?.abort();
  const controller=new AbortController;bindings.set(container,controller);
  const listen=(event,handler)=>svg.addEventListener(event,handler,{signal:controller.signal});
  const nodes = [...svg.querySelectorAll('.topology-node')];
  const focused = container.contains(document.activeElement) ? document.activeElement.dataset.node : '';
  const known = new Set(nodes.map(node => node.dataset.node));
  let locked = known.has(container.dataset.locked) ? container.dataset.locked : '';
  const edges = [...svg.querySelectorAll('[data-topology-pair]')];
  const pinnedEdge = edges.find(edge => edge.dataset.topologyPair === svg.dataset.pinnedPair);
  const apply = (nodeID, edge = null) => {
    if (!nodeID && pinnedEdge) edge = pinnedEdge;
    const active = !!(nodeID || edge), visible = new Set(nodeID ? [nodeID] : []);
    svg.classList.toggle('has-focus', active);
    for (const item of edges) {
      const related = edge ? item === edge :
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
      const pressed = String(same && !!locked);
      if (item.getAttribute('aria-pressed') !== pressed) item.setAttribute('aria-pressed', pressed);
    }
    container.dataset.locked = locked;
  };
  const subject = element => {
    const item = element?.closest?.('.topology-node,.topology-edge');
    return item && svg.contains(item) ? item : null;
  };
  const hovered = () => svg.querySelector('.topology-node:hover,.topology-edge:hover');
  const keyboard = () => subject(svg.querySelector(':focus-visible'));
  const preview = target => {
    const edge = target?.matches('.topology-edge') ? target : null;
    if (!locked) apply(target?.dataset.node || '', edge);
    onPreviewPair?.(edge?.dataset.topologyPair || '');
  };
  listen('pointerover', event => {
    const target = subject(event.target);
    if (target !== subject(event.relatedTarget)) preview(target || keyboard());
  });
  listen('pointerout', event => {
    const target = subject(event.relatedTarget);
    if (target !== subject(event.target)) preview(target || keyboard());
  });
  listen('focusin', event => preview(subject(event.target) || hovered()));
  listen('focusout', event => preview(subject(event.relatedTarget) || hovered()));
  listen('click', event => {
    const node = event.target.closest('.topology-node');
    locked = node ? locked === node.dataset.node ? '' : node.dataset.node : '';
    apply(locked);
  });
  listen('keydown', event => {
    const node = event.target.closest('.topology-node'), edge = event.target.closest('[data-topology-pair]');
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
  const previewed=hovered()||keyboard();
  const previewEdge=previewed?.matches('.topology-edge')?previewed:null;
  apply(locked||previewed?.dataset.node||'',locked?null:previewEdge);
  bindGlobe(container);
}
