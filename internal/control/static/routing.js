import {linkRoundTripText} from './link-history.js';
// Read-only navigation and rendering. Authority and reports enter as projections.
import {reportedServiceDisabled,reportedServicePolicy,reportIsCurrent,nodeRuntimeState} from './model.js';
import {icon,headingIcon} from './icons.js';
import {hy2TransferRateText} from './hy2-transfer.js';
import {trafficSummary,trafficRatesHTML} from './traffic-history.js';
const list=value=>Array.isArray(value)?value:[];
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ordered=values=>[...values].sort((a,b)=>{const left=a.name||a.id,right=b.name||b.id;return left<right?-1:left>right?1:a.id<b.id?-1:a.id>b.id?1:0});
const stamp=value=>value?new Date(value).toISOString().replace('T',' ').replace('Z',' UTC'):'Not reported';
const url=params=>'/routing'+(params.size?'?'+params:'');
function link(params,changes){const result=new URLSearchParams(params);for(const [key,value]of Object.entries(changes)){if(value==null||value==='')result.delete(key);else result.set(key,String(value))}return url(result)}
const table=(headers,rows)=>`<div class="table-wrap"><table><thead><tr>${headers.map(h=>`<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows||`<tr><td colspan="${headers.length}" class="empty">No matching devices.</td></tr>`}</tbody></table></div>`;
const nav=(href,label,attrs='')=>`<a href="${esc(href)}" data-nav ${attrs}>${label}</a>`;

export function routingContext(projection,params,now=Infinity){
 const services=ordered([...list(projection.services),...list(projection.targets).filter(t=>t.target_kind==='service'&&t.conflicted&&!list(projection.services).some(s=>s.id===t.target_id)).map(t=>({id:t.target_id,name:t.target_id,suspended:true}))]),requested=params.get('service');
 const service=requested?services.find(s=>s.id===requested):services[0];
 const allPolicies=list(projection.policies),devices=ordered(list(projection.devices));
 const records=service?devices.flatMap(device=>{
  const policies=allPolicies.filter(p=>list(device.policy_ids).includes(p.id)&&p.service_id===service.id);
  return device.authorized&&policies.length?[record(projection,service,device,policies,now)]:[];
 }):[];
 const device=params.has('device')?devices.find(d=>d.id===params.get('device')):null;
 const detail=device&&service?record(projection,service,device,allPolicies.filter(p=>list(device.policy_ids).includes(p.id)&&p.service_id===service.id),now):null;
 return {services,service,records,detail,requested,unresolved:devices.some(d=>d.authorized&&list(d.policy_ids).some(id=>!allPolicies.some(p=>p.id===id)))};
}
function record(projection,service,device,policies,now){
 const evidence=device.evidence,policyID=reportedServicePolicy(evidence,service),disabled=reportedServiceDisabled(evidence,service);
 const policy=policies.find(p=>p.id===policyID)||null;
 const allowed=device.authorized&&!service.suspended&&list(device.roles).includes('access')&&policies.some(p=>p.action==='allow');
 const paths=allowed?list(projection.paths).filter(p=>p.device===device.id&&p.service_id===service.id):[];
 const selected=paths.find(p=>p.selected);
 const fresh=reportIsCurrent(evidence,now),current=fresh&&!disabled&&policyID===selected?.policy_id&&selected?selected:null;
 const reason=service.suspended?'Service suspended by conflicting changes':!device.authorized?'Device is not authorized':current?'Current selection confirmed':!evidence?(device.last_report_at?'Waiting for device confirmation':'No device report'):!policy?'Waiting for client policy selection':policy.action==='deny'?'Access denied by Policy':!list(device.roles).includes('access')?'Device has no access responsibility':evidence.freshness==='clock_unknown'?'Report time needs checking':!fresh?'Runtime report expired':disabled?'Disabled on device':!paths.length?'No authorized candidate':'No selection reported';
 const values=current?list(evidence?.measurements).filter(v=>v.level==='service'&&v.service_id===service.id&&v.candidate_id===current.candidate_id&&v.spec_digest===current.spec_digest&&v.network_generation===evidence.network_generation&&list(current.targets).includes(v.target)&&v.current_until>now):[];
 const targetState=values.some(v=>v.result==='unavailable')?'unavailable':values.some(v=>v.result==='available')?'available':'unknown';
 return {device,service,policies,policy,allowed,paths,selected,current,evidence,reason,targetState};
}
function routeKey(path,device,projection){
 if(!path)return null;
 if(path.final_exit==='direct')return 'direct';
 const chain=list(path.chain),nodes=chain[0]===device.id?chain.slice(1):chain;
 return JSON.stringify([path.first_transport,path.first_resource_id,nodes,list(path.link_ids).map(id=>[id,list(projection.links).find(l=>l.id===id)?.spec_digest||null]),path.final_exit]);
}
export function routingSummary(records,projection){
 const groups=new Map();
 for(const row of records){if(!row.current)continue;const key=routeKey(row.current,row.device,projection),value=groups.get(key)||{key,path:row.current,count:0};value.count++;groups.set(key,value)}
 return {groups:[...groups.values()].sort((a,b)=>a.key<b.key?-1:a.key>b.key?1:0),unconfirmed:records.filter(r=>r.allowed&&!r.current).length,failed:records.filter(r=>r.targetState==='unavailable').length,unknown:records.filter(r=>r.allowed&&r.targetState==='unknown').length};
}
function preferenceLabel(evidence,projection,service){
 const policyID=reportedServicePolicy(evidence,service);
 if(!policyID)return 'Waiting for selection';
 const policy=list(projection.policies).find(p=>p.id===policyID);
 if(policy?.service_id!==service.id)return 'Another Service selected';
 return (policy.name||policyID)+(reportedServiceDisabled(evidence,service)?' · Disabled':'');
}
function pathLabel(path,projection){
 const name=id=>list(projection.devices).find(d=>d.id===id)?.name||id;
 if(path.final_exit==='direct')return 'Direct';
 if(!list(path.chain).length)return 'Local egress · '+name(path.final_exit);
 return `${path.first_transport==='wireguard'?'WG':path.first_transport==='hysteria2'?'Hy2':path.first_transport} · ${path.chain.map(name).join(' → ')}`;
}
function hidden(params,omit){return [...params].filter(([key])=>!omit.includes(key)).map(([key,value])=>`<input type="hidden" name="${esc(key)}" value="${esc(value)}">`).join('')}
function searchForm(params,key,label,placeholder){return `<form data-page-filter class="paths-search">${hidden(params,[key,'page'])}<label>${icon('search')}<input aria-label="${label}" type="search" name="${key}" value="${esc(params.get(key)||'')}" placeholder="${placeholder}"></label><button type="submit" class="paths-search-submit" aria-label="Search">Search</button></form>`}
function policySummary(row){
 const p=row.policy;
 if(!p)return `<p class="paths-policy dim">${row.allowed?'Waiting for the device to report a selection for this Service.':'No available Policy assigned to this device for this Service.'}</p>`;
 const scope=value=>value?.mode==='any'?'Any eligible node':value?.mode==='none'?'No nodes permitted':value?.mode==='only'?list(value.node_ids).join(', '):'Unknown';
 return `<div class="paths-policy"><span class="${p.action==='allow'?'ok':'bad'}">Access ${p.action==='allow'?'allowed':'denied'}</span><span>${row.service.kind==='internet'?`Direct ${p.allow_direct?'allowed':'not allowed'} · `:''}Entry: ${esc(scope(p.entry_scope))} · Relay: ${esc(scope(p.relay_scope))} · ${row.service.kind==='internet'?`Final exit: ${esc(scope(p.exit_scope))}${list(p.local_egress_devices).length?' · Local egress: '+esc(p.local_egress_devices.join(', ')):''}`:`Fixed LAN gateway: ${esc(row.service.local_network?.gateway_node_id||'Unavailable')} · ${esc(row.service.local_network?.virtual_prefix)} → ${esc(row.service.local_network?.local_prefix)}`}${p.max_hops?' · Managed nodes: '+esc(p.max_hops):''}</span>${nav('/services?service='+encodeURIComponent(row.service.id),'Service details →')}</div>`;
}
function sampleText(sample,now){
 if(!sample)return 'No target sample';
 const result=sample.result==='available'?'Target succeeded':sample.result==='unavailable'?'Target failed':'Target result unknown';
 return `${result} · reported ${stamp(sample.observed_at)}${sample.current_until>now?' · current sample':sample.observed_at>now?' · future sample time':now>=sample.valid_until?' · expired':' · current validity unconfirmed'}`;
}
function samples(row,path){return list(row.evidence?.measurements).filter(v=>v.level==='service'&&v.service_id===row.service.id&&v.candidate_id===path.candidate_id&&v.spec_digest===path.spec_digest&&v.network_generation===row.evidence?.network_generation&&list(path.targets).includes(v.target))}
function sharedRate(linkID,projection,histories,now){
 const scope='link:'+linkID,summary=trafficSummary(projection,scope,histories?.get('traffic:'+scope));
 return `<span data-traffic-scope="${esc(summary.scope||'')}"><small>Shared WG peer · ${esc(linkID)}</small>${trafficRatesHTML(summary,now)}</span>`;
}
function candidateRows(row,projection,params,now,traffic){return row.paths.map(path=>{
 const observations=samples(row,path),chosen=params.has('candidate')?path.candidate_id===params.get('candidate'):path===row.current;
 const selection=path===row.current?'Current selection':path.selected?'Last reported selection':reportIsCurrent(row.evidence,now)?'Unselected':'Selection unknown';
 return `<tr data-candidate="${esc(path.candidate_id)}" ${chosen?'class="selected-path"':''}><td>${nav(link(params,{candidate:path.candidate_id,target:null}),esc(pathLabel(path,projection)))}<small class="mono">${esc(path.first_resource_id||'No shared first hop')}${path.link_ids.length?' · '+esc(path.link_ids.join(' → ')):''}</small><details><summary>Scope and measurements</summary><dl class="device-facts"><dt>Candidate</dt><dd class="mono">${esc(path.candidate_id)}</dd><dt>Specification</dt><dd class="mono">${esc(path.spec_digest)}</dd><dt>First hop RTT</dt><dd>Unknown</dd><dt>Shared link rate</dt><dd>${list(path.link_ids).map(id=>sharedRate(id,projection,traffic,now)).join('')||'No shared relay Link'}</dd></dl>${observations.map(v=>`<p>${esc(v.target)}<br>${esc(sampleText(v,now))}${v.result==='available'&&v.duration_ms!=null?`<br>Complete HTTPS request: ${esc(v.duration_ms)} ms`:''}</p>`).join('')||'<p>No target samples in the current View report.</p>'}</details></td><td>${observations.map(v=>`<p>${esc(v.target)}<small>${esc(sampleText(v,now))}</small></p>`).join('')||'No target report'}</td><td>${selection}<small>${esc(stamp(row.evidence?.reported_at))}</small></td></tr>`;
 }).join('')}
function routeDiagram(row,path,projection,target,now,traffic){
 if(!path)return '<p class="empty">No authorized route preview.</p>';
 const current=path===row.current;
 const device=id=>list(projection.devices).find(d=>d.id===id)?.name||id;
 const startsHere=path.chain[0]===row.device.id,chain=startsHere?path.chain.slice(1):path.chain;
 const nodes=[{name:row.device.name||row.device.id,role:'Source device',icon:row.device.platform?.startsWith('android')?'phone':'devices'}];
 for(const id of chain)nodes.push({name:device(id),role:id===path.final_exit?(row.service.kind==='local_network'?'LAN gateway':'Final exit'):'Relay',icon:id===path.final_exit?'devices':'ssot'});
 if(!chain.length&&path.final_exit!=='direct')nodes[0].role=row.service.kind==='local_network'?'Source · LAN gateway':'Source · local egress';
 let targetName=target||'Service target';try{targetName=new URL(target).hostname||targetName}catch{}
 nodes.push({name:targetName,role:row.service.kind==='internet'?'Business target':'LAN target',icon:'globe'});
 const edge=index=>{
  if(!index)return '';
  const linkIndex=index-(startsHere?1:2),linkID=linkIndex>=0&&index<nodes.length-1?path.link_ids[linkIndex]:null;
  const resource=index===1&&!startsHere&&path.first_resource_id?path.first_transport+' · '+path.first_resource_id:'';
  const label=resource||(linkID?(list(projection.links).find(l=>l.id===linkID)?.transport||'Transport unknown')+' · '+linkID:path.final_exit==='direct'?'Direct':'');
  const check=resource&&reportIsCurrent(row.evidence,now)?list(row.evidence?.measurements).find(v=>v.level==='resource'&&v.resource_id===path.first_resource_id&&v.network_generation===row.evidence.network_generation&&v.current_until>now):null;
  const firstHop=check?`<small title="${esc(stamp(check.observed_at))}">First-hop ${esc(check.result)}${check.duration_ms!=null?' · '+esc(check.duration_ms)+' ms exchange':''}</small>${path.first_transport==='hysteria2'?`<small title="Small UDP authentication exchange; includes QUIC/TLS overhead and retransmissions; not capacity or business usage">${esc(hy2TransferRateText(check,now))}</small>`:''}`:'<small>First-hop timing unknown</small>';
  return `<span class="paths-edge"><span class="paths-edge-metrics">${label?`<small>${esc(label)}</small>`:''}${linkID?`<small>${esc(linkRoundTripText(list(projection.links).find(v=>v.id===linkID),now))}</small>`:resource?firstHop:'<small>Segment timing unknown</small>'}${linkID?sharedRate(linkID,projection,traffic,now):''}</span><span class="paths-arrow" aria-hidden="true"></span></span>`;
 };
 return `<div class="paths-route nodes-${nodes.length} ${current?'current':'preview'}" aria-label="${current?'Current reported route':'Authorized route preview; current route unconfirmed'}">${nodes.map((v,i)=>`${edge(i)}<div class="paths-hop"><span class="paths-node-icon">${icon(v.icon)}</span><b class="mono">${esc(v.name)}</b><small>${esc(v.role)}</small></div>`).join('')}</div><p class="tiny dim">${current?'Current selection':path.selected?'Last reported selection':'Authorized candidate preview'} · ${esc(stamp(row.evidence?.reported_at))}. ${current?'':row.current?'This candidate is not the current selection. ':'Current route remains unconfirmed. '}Shared-link measurements are not this Service’s traffic.</p>`;

}
export function routingHistoryRequest(projection,params){
 if(params.get('tab')!=='history')return null;
 const row=routingContext(projection,params).detail;if(!row?.allowed)return null;
 const path=row.paths.find(p=>p.candidate_id===params.get('candidate'))||(!params.has('candidate')&&(row.selected||row.paths[0]));
 if(!path)return null;
 const target=params.get('target')||path.targets[0];if(!path.targets.includes(target))return null;
 const query=new URLSearchParams({device:row.device.id,service:row.service.id,candidate:path.candidate_id,target});
 return {key:JSON.stringify([query.toString(),path.spec_digest,row.device.last_report_at,list(projection.fact_frontier)]),url:'/api/control/ui/path-history?'+query,spec:path.spec_digest};
}
function historyHTML(value,request,now){
 if(!request)return '<p>No applicable target or authorized candidate for history.</p>';
 if(!value||value.key!==request.key)return '<p role="status">Loading original target samples…</p>';
 if(value.error)return `<p role="status">History unavailable: ${esc(value.error)}</p><button type="button" data-paths-history-retry>Retry history</button>`;
 const data=value.data;if(data.spec_digest!==request.spec)return '<p>Authorization changed. Reload this Service to inspect its current scope.</p>';
 const buckets=list(data.buckets),maximum=Math.max(1,...buckets.map(b=>b.observation?.result==='available'?b.observation.duration_ms||0:0));
 const success=buckets.filter(b=>b.observation?.result==='available').length,failed=buckets.filter(b=>b.observation?.result==='unavailable').length;
 const columns=buckets.map(bucket=>{
  const v=bucket.observation,result=v?.result||'unknown',label=bucket.ambiguous?'Conflicting samples at the same time':sampleText(v,now),duration=v?.result==='available'?v.duration_ms:null;
  const height=duration==null?0:Math.max(1,Math.round(duration/maximum*100));
  return `<div class="paths-hour" title="${esc(stamp(bucket.hour)+' · '+label+(duration!=null?' · '+duration+' ms':'')+(v?' · network '+v.network_generation:''))}"><div class="paths-duration">${height?`<svg viewBox="0 0 10 100" preserveAspectRatio="none" aria-hidden="true"><rect x="0" width="10" y="${100-height}" height="${height}"/></svg>`:''}</div><span class="paths-sample ${esc(result)}" aria-label="${esc(label)}"></span><small>${new Date(bucket.hour).getUTCHours()}</small></div>`;
 }).join('');
 return `<div class="paths-history-summary"><div><b class="mono">${esc(data.target)}</b><small>${esc(stamp(data.from))} — ${esc(stamp(data.until))}</small></div><div class="paths-history-legend"><span class="ok">${success} successful</span><span class="bad">${failed} failed</span><span class="dim">${buckets.length-success-failed} unknown</span></div></div><div class="paths-history"><div class="paths-history-columns">${columns}</div></div><p class="tiny dim">Last distinct sample per UTC hour. Empty hours are unknown. Duration bars show successful requests.</p>`;
}
function detailHTML(context,projection,params,now,history,traffic) {
 const row = context.detail;
 if (!context.service || !row) return `<section class="paths-unavailable"><h2>${headingIcon('routing')}Service or device unavailable</h2><p>This link has no current authorized device / Service context.</p></section>`;
 const candidate = row.paths.find(p=>p.candidate_id===params.get('candidate')) || (!params.has('candidate') && (row.selected||row.paths[0]));
 const requestedTarget = candidate && (params.get('target')||candidate.targets[0]);
 const target = candidate?.targets.includes(requestedTarget) ? requestedTarget : null;
 const tab = params.get('tab')==='history' ? 'history' : 'candidates';
 const route = row.current || row.selected || candidate;
 const routeTarget = route?.targets.includes(target) ? target : route?.targets[0];
 const observed = route && samples(row,route).find(v=>v.target===routeTarget);
 const currentSample = row.current && observed?.current_until>now ? observed : null;
 const runtime = nodeRuntimeState(row.device,now);
 const management = '/devices/'+encodeURIComponent(row.device.id)+'?service='+encodeURIComponent(row.service.id);
 const name = row.service.name||row.service.id, lan = row.service.kind==='local_network';
 const assigned = row.policies.length===1 ? nav('/policies?policy='+encodeURIComponent(row.policies[0].id),esc(row.policies[0].name||row.policies[0].id)+' ↗')
   : row.policies.length ? nav(management+'&section=access',row.policies.length+' policies') : '<span class="unknown">None assigned</span>';
 const fresh = reportIsCurrent(row.evidence, now);
 const report = fresh ? preferenceLabel(row.evidence,projection,row.service) : 'Unknown';
 const gateway = list(projection.devices).find(d=>d.id===row.service.local_network?.gateway_node_id);
 const targetState = currentSample?.result==='available' ? ['ok','Target succeeded'] : currentSample?.result==='unavailable' ? ['bad','Target failed'] : ['unknown','Target unknown'];
 const result = currentSample?.result==='available' && currentSample.duration_ms!=null ? esc(currentSample.duration_ms)+' ms' : currentSample?.result==='unavailable' ? 'Failed' : 'Unknown';
 return `
  <div class="paths-identity">
    <div><span class="label">Device</span><b>${nav(management,esc(row.device.name||row.device.id))}</b></div>
    <div><span class="label">Service</span><b>${esc(name)}</b></div>
    <div><span class="label">Assigned policy</span>${assigned}</div>
    <div><span class="label">${lan?'Fixed LAN gateway':'Policy reported by device'}</span>
      ${lan?`<b>${esc(gateway?.name||row.service.local_network?.gateway_node_id||'Unknown')}</b><small>Device policy · <span data-routing-preference>${esc(report)}</span></small>`:`<b data-routing-preference>${esc(report)}</b>`}
      ${!fresh?`<small>${row.evidence?'No fresh matching report':row.reason==='Waiting for device confirmation'?'Awaiting policy confirmation':'No current report'}</small>`:''}
    </div>
  </div>
  ${policySummary(row)}
  <section class="paths-current">
    <div class="panel-heading"><h2>${headingIcon('routing')}${row.current?'Current route':'Current route unknown'}</h2><span class="dim">${esc(row.reason)} · ${esc(stamp(row.evidence?.reported_at))}</span></div>
    <div class="paths-target-state ${targetState[0]}">${targetState[1]} · <span class="mono">${esc(routeTarget||'No applicable business target')}</span>
      ${route?nav('/topology?device='+encodeURIComponent(row.device.id)+'&service='+encodeURIComponent(row.service.id),'Open topology →'):''}
    </div>
    ${routeDiagram(row,route,projection,routeTarget,now,traffic)}
    ${multipathHTML(row,projection,now)}
    <div class="paths-readbacks">
      <div class="paths-target-readback">
        <div><span class="label">${lan?'Target result':'End-to-end HTTPS'}</span><b data-end-to-end class="${targetState[0]}">${result}</b></div>
        <div><span class="mono">${esc(routeTarget||'No applicable target')}</span><small>${currentSample?esc(sampleText(currentSample,now)):observed?'Last sample · '+esc(sampleText(observed,now)):'No matching target sample'}</small></div>
      </div>
      <div class="paths-runtime-readback">
        <div><span class="label">Device runtime</span><span data-paths-runtime class="${runtime==='running'?'ok':runtime==='error'?'bad':'unknown'}">${esc(runtime)}</span></div>
        <small>${esc(stamp(row.evidence?.reported_at))}</small>
        ${nav(management,'View device →')}
      </div>
    </div>
  </section>
  <nav class="service-tabs paths-tabs" role="tablist" aria-label="Route evidence">
    ${['candidates','history'].map(v=>nav(link(params,{tab:v==='candidates'?null:v}),v==='candidates'?'Candidate routes':'History',`role="tab" aria-selected="${tab===v}" class="${tab===v?'selected':''}"`)).join('')}
    ${tab==='candidates'?`<span>${row.paths.length} authorized candidate${row.paths.length===1?'':'s'}</span>`:''}
  </nav>
  <section class="paths-tab-content">${tab==='candidates'
   ? table(['Route','Target result','Device selection'],candidateRows(row,projection,params,now,traffic))
   : `<div class="paths-history-select">${row.paths.map(p=>nav(link(params,{candidate:p.candidate_id,target:null}),esc(pathLabel(p,projection)),`class="button ${p===candidate?'selected':''}"`)).join('')}${candidate?candidate.targets.map(t=>nav(link(params,{target:t}),esc(t),`class="button ${t===target?'selected':''}"`)).join(''):''}</div>${historyHTML(history,routingHistoryRequest(projection,params),now)}`}
  </section>
  ${tab==='candidates'?'<p class="paths-detail-note tiny dim">Only a fresh device report confirms the current route.</p>':''}`;
}
function serviceDescription(service,projection){
 if(service.suspended)return 'Service suspended';
 if(service.kind==='local_network')return 'LAN · '+(service.local_network?.gateway_node_id||'No gateway');
 const range = list(projection.internet_range_summaries).find(value=>value.service_id===service.id);
 if (range) return range.mode==='default' ? 'Default Internet' : range.mode==='endpoint' ? 'Internet · exact endpoint' : 'Internet · confirmed range';
 return service.restrict_to_probe_targets?'Internet · probe targets only':'Ordinary Internet';
}
function resultHTML(row,now){
 const current=row.current&&samples(row,row.current).filter(v=>v.current_until>now),sample=current?.find(v=>v.result===row.targetState)||null;
 return `<div class="paths-result-head"><span class="${row.targetState==='available'?'ok':row.targetState==='unavailable'?'bad':'unknown'}">${row.policy?.action==='deny'?'Access denied':row.targetState==='unavailable'?'Current target failure':row.targetState==='available'?'Current target success':'Current result unknown'}</span><small>${esc(stamp(row.device.last_report_at))}</small></div><small>${sample?esc(sample.target):esc(row.current?'No current target sample':row.reason)}</small>`;
}

function multipathHTML(row,projection,now){
 const policy=row.policy;
 if(!row.allowed||policy?.action!=='allow'||row.service.kind!=='internet'||policy.allow_direct||
    policy.exit_scope?.mode!=='only'||list(policy.exit_scope.node_ids).length!==1)return '';
 const sample=row.evidence?.multipath;
 const current=reportIsCurrent(row.evidence,now)&&sample?.observed_at<=now?sample:null;
 const paths=list(current?.paths).filter(path=>path.service_id===row.service.id&&path.policy_id===policy.id);
 const state={active:'Active',closed:'Closed',idle:'Released after idle',no_gain:'Released after measurement',path_failed:'Path failed'};
 const rows=paths.map(path=>{
  const names=list(path.nodes).map(id=>esc(list(projection.devices).find(device=>device.id===id)?.name||id));
  return `<tr><td>${names.join(' → ')}<small>${esc(path.first_resource)}</small></td>
   <td>${esc(path.download)}</td><td>${esc(path.upload)}</td><td>${esc(path.reinjected)}</td>
   <td>${esc(path.connections)}</td><td>${esc(state[path.state]||path.state)}</td></tr>`;
 }).join('');
 const heading=`<div class="panel-heading"><h3>Business paths</h3>${current?`<small>${esc(stamp(current.observed_at))}</small>`:''}</div>`;
 const traffic=rows?table(['Path','Download bytes','Upload bytes','Reinjected bytes','Connections','State'],rows)
  :`<div class="panel-heading dim">${current?'No business traffic in the current window.':'Awaiting a current multipath report.'}</div>`;
 return `<section class="paths-multipath">${heading}${traffic}</section>`;
}
export function routingHTML(projection,params,now,history=null,traffic=null){
 const context=routingContext(projection,params,now),isDetail=params.has('device');
 if (isDetail) {
  const back = link(params,{device:null,candidate:null,target:null,tab:null});
  const name = context.service?.name || context.service?.id;
  return `<div class="heading network-heading paths-heading">
    <div><h1>Path detail</h1><p>Device selection, target result and route evidence.</p></div>
    ${nav(back,name?'← '+esc(name)+' devices':'← Back to Service devices','class="paths-back" data-paths-back')}
   </div><section class="paths-detail">${detailHTML(context,projection,params,now,history,traffic)}</section>`;
 }
 const allRecords=context.services.flatMap(service=>routingContext(projection,new URLSearchParams({service:service.id}),now).records),totalDevices=new Set(allRecords.map(r=>r.device.id)).size;
 const title=`<div class="heading network-heading paths-heading"><div><h1>Live paths</h1><p>Choose a service to see its devices. Open a device for path details.</p></div><span class="dim" data-routing-total>${context.services.length} services · ${totalDevices} devices in active services · ${allRecords.length} ${context.unresolved?'known ':''}access records</span></div>`;
 const selected=context.service,base=new URLSearchParams(params);if(selected)base.set('service',selected.id);
 const needle=(params.get('s')||'').toLowerCase(),search=(params.get('q')||'').toLowerCase(),rawFilter=params.get('filter')||'',summary=routingSummary(context.records,projection);
 const permittedFilters=['','failed','unknown','no_route','denied','waiting',...summary.groups.map(g=>'route:'+g.key)],filter=permittedFilters.includes(rawFilter)?rawFilter:'';
 const serviceRows=context.services.filter(s=>(s.name+' '+s.id).toLowerCase().includes(needle)).map(service=>{
  const scoped=routingContext(projection,new URLSearchParams({service:service.id}),now),value=routingSummary(scoped.records,projection);
  return nav(link(new URLSearchParams(params.has('s')?{s:params.get('s')}:{}),{service:service.id}),`<div class="paths-service-title"><b>${esc(service.name||service.id)}</b><span>${service.suspended?'Unknown':scoped.records.length}</span></div><small>${esc(serviceDescription(service,projection))}</small><small class="${value.failed?'bad':value.unknown||service.suspended?'unknown':''}">${service.suspended?'Conflicting changes · projection suspended':scoped.unresolved?'Assignment total unknown · '+scoped.records.length+' known':scoped.records.length?(value.failed+' failed · '+value.unknown+' unknown'):'No devices assigned'}</small><small>${service.suspended?'No current authorized routes':value.groups.map(g=>esc(pathLabel(g.path,projection))+' '+g.count).join(' · ')+(value.unconfirmed?' · Unconfirmed '+value.unconfirmed:'')||'No current confirmed selections'}${!service.suspended?' · '+scoped.records.length+' assigned':''}</small>`,`class="paths-service ${selected?.id===service.id?'selected':''}" data-service="${esc(service.id)}" aria-current="${selected?.id===service.id?'true':'false'}"`);
 }).join('');
 const records=context.records.filter(r=>(r.device.name+' '+r.device.id).toLowerCase().includes(search)&&(!filter||filter==='unknown'&&r.allowed&&r.targetState==='unknown'||filter==='failed'&&r.targetState==='unavailable'||filter==='no_route'&&r.allowed&&!r.current||filter==='denied'&&r.policy?.action==='deny'||filter==='waiting'&&r.allowed&&!r.evidence&&!!r.device.last_report_at||filter.startsWith('route:')&&routeKey(r.current,r.device,projection)===filter.slice(6)));
 const pageSize=20,total=Math.max(1,Math.ceil(records.length/pageSize)),page=Math.min(total,Math.max(1,Number.parseInt(params.get('page'),10)||1));
 const rows=records.slice((page-1)*pageSize,page*pageSize).map(row=>`<tr data-paths-device="${esc(row.device.id)}"><td>${nav(link(base,{device:row.device.id}),`<span class="mono">${esc(row.device.name||row.device.id)}</span>`)}<small class="mono paths-device-id">${esc(row.device.id)}</small></td><td class="mono">${esc(row.policy?.name||row.policy?.id||'Unavailable Policy')}</td><td>${row.current?esc(pathLabel(row.current,projection)):'No confirmed route'}<small>${esc(row.reason)}</small>${row.selected&&!row.current?`<small>Historical: ${esc(pathLabel(row.selected,projection))}</small>`:''}</td><td>${resultHTML(row,now)}</td></tr>`).join('');
 const options=[['','All · '+context.records.length],['failed','Failed · '+summary.failed],['unknown','Unknown · '+summary.unknown],...summary.groups.map(g=>['route:'+g.key,pathLabel(g.path,projection)+' · '+g.count]),['no_route','No confirmed route · '+summary.unconfirmed]];
 if(context.records.some(r=>r.policy?.action==='deny'))options.push(['denied','Denied']);if(context.records.some(r=>r.allowed&&!r.evidence&&r.device.last_report_at))options.push(['waiting','Waiting for device']);
 const filters=options.map(([value,label])=>nav(link(base,{filter:value,page:null}),esc(label),`class="${filter===value?'selected':''}" aria-current="${filter===value?'true':'false'}"`)).join('');
 return title+`<div class="paths-layout"><aside class="paths-services"><div class="sectionhead"><h2>${headingIcon('services')}Services</h2><span class="dim">Devices</span></div>${searchForm(new URLSearchParams(params.has('service')?{service:params.get('service')}:{}),'s','Find a Service','Find a service')}${serviceRows||'<p class="empty">No matching Services.</p>'}${context.unresolved?'<p class="note">Some assigned Policies are unavailable; Service counts may be incomplete.</p>':''}</aside><section class="paths-devices"><div class="paths-device-heading"><div class="sectionhead"><h2>${esc(selected?.name||selected?.id||'Service unavailable')}</h2><span>${context.unresolved?'Assignment total unknown · '+context.records.length+' known devices':context.records.length+' devices · '+new Set(context.records.map(r=>r.policy?.id).filter(Boolean)).size+' policies'}</span></div><p class="dim">${esc(selected?serviceDescription(selected,projection):'No available Service')}</p></div>${selected?`<div class="paths-device-search">${searchForm(base,'q','Find a device','Find a device')}<div class="paths-filters">${filters}</div></div>${table(['Device','Policy','Current route','Target / updated'],rows)}<div class="inventory-foot"><span>${records.length} devices · page ${page} of ${total}</span><div>${page>1?nav(link(base,{page:page-1}),'← Previous','class="button"'):''}${page<total?nav(link(base,{page:page+1}),'Next →','class="button"'):''}</div></div><p class="tiny dim">Target results apply to the observed target only. Missing device reports remain unknown.</p>`:'<p>This Service is unavailable. Choose an existing Service; no old route is retained.</p>'}</section></div>`;
}
