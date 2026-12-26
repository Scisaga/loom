import {canonical,esc,list,reportedServiceDisabled,reportedServicePolicy,reportIsCurrent} from './model.js';

export function fixedPolicyExitLabel(policy,devices){
 const scope=policy.exit_scope;
 if(policy.action!=='allow'||!scope)return '';
 if(scope.mode==='none'&&policy.allow_direct===true)return 'Direct';
 if(scope.mode!=='only'||list(scope.node_ids).length!==1||policy.allow_direct!==false)return '';
 const id=scope.node_ids[0];
 return 'Fixed exit · '+(list(devices).find(device=>device.id===id)?.name||id);
}

export function policyDisplayNames(policies,devices,identify=policy=>policy.id){
 const groups=new Map(),names=new Map();
 for(const policy of policies){
  const name=policy.name||policy.id,key=JSON.stringify([policy.service_id,name]);
  if(!groups.has(key))groups.set(key,[]);
  groups.get(key).push(policy);
  names.set(policy.id,name);
 }
 for(const group of groups.values()){
  if(group.length===1)continue;
  const exits=group.map(policy=>fixedPolicyExitLabel(policy,devices));
  group.forEach((policy,index)=>{
   const exit=exits[index],name=names.get(policy.id);
   const qualifier=exit&&exits.indexOf(exit)===exits.lastIndexOf(exit)?exit:[exit,identify(policy,index)].filter(Boolean).join(' · ');
   names.set(policy.id,`${qualifier} · ${name}`);
  });
 }
 return names;
}

// Disposable groups of existing authorization references, never new grants.
export function devicePolicyGroups(projection,device){
 const policies=new Map(list(projection.policies).map(v=>[v.id,v])),services=new Map(list(projection.services).map(v=>[v.id,v])),groups=new Map;
 const unavailable=new Set(list(projection.targets).filter(v=>v.deleted||v.conflicted).map(v=>v.target_kind+'\0'+v.target_id));
 for(const id of [...new Set(list(device.policy_ids))].sort()){
  const policy=policies.get(id),service=services.get(policy?.service_id),key=service?.id||'';
  if(!groups.has(key))groups.set(key,{service,items:[]});
  groups.get(key).items.push({id,policy,available:!!(service&&policy?.action==='allow'&&!unavailable.has('policy\0'+id)&&!unavailable.has('service\0'+service.id))});
 }
 const compare=(a,b)=>a<b?-1:a>b?1:0,rank=group=>group.service?.kind==='internet'?0:group.service?.kind==='local_network'?1:2;
 for(const group of groups.values())group.items.sort((a,b)=>compare(a.policy?.name||a.id,b.policy?.name||b.id)||compare(a.id,b.id));
 return [...groups.values()].sort((a,b)=>rank(a)-rank(b)||compare(a.service?.name||'',b.service?.name||'')||compare(a.service?.id||'',b.service?.id||''));
}

export function deviceAccessSummaryHTML(projection,device,now){
 if(!list(device.roles).includes('access'))return '<span class="dim">No access role</span>';
 const groups=devicePolicyGroups(projection,device),items=groups.flatMap(v=>v.items),available=items.filter(v=>v.available),serviceCount=groups.filter(v=>v.items.some(item=>item.available)).length,unavailable=items.length-available.length;
 const report=device.evidence;
 let reason='';
 if(!device.authorized||device.conflicted)reason='Not currently authorized';
 else if(!report)reason='No device report';
 else if(report.freshness==='clock_unknown'||Date.parse(report.reported_at)>now+5000)reason='Report time unconfirmed';
 else if(!reportIsCurrent(report,now))reason='Report expired';
 else if(!report.view_digest||report.runtime?.applied_view_digest!==report.view_digest)reason='Configuration not applied';
 const choices=reason?[]:groups.flatMap(({service,items})=>{
  if(service?.kind!=='internet'||reportedServiceDisabled(report,service))return [];
  const item=items.find(v=>v.available&&v.id===reportedServicePolicy(report,service));
  return item?[{policy:item.policy,service}]:[];
 });
 if(!reason&&!choices.length)reason=!report.service_policy_ids&&report.policy_id?'Policy reference unavailable':'Not selected';
 const label=device.authorized&&!device.conflicted?'Authorized':['open','bound'].includes(device.enrollment)?'Planned':'Previous';
 const context=choices.length===1?choices[0].service.name||choices[0].service.id:choices.length?`${choices.length} enabled Internet services`:reason==='Not selected'?'Awaiting client selection':reason;
 const current=choices.map(({policy,service})=>`<a class="device-internet-policy" href="/policies?policy=${encodeURIComponent(policy.id)}" data-nav title="${esc(service.name||service.id)}">${esc(policy.name||policy.id)}</a>`).join(' · ');
 return `<div class="device-access-summary" data-device-access-summary="${esc(device.id)}"><div class="device-internet-choice" data-internet-policy="${esc(choices.map(v=>v.policy.id).join(' '))}"><span class="dim">Current Internet</span>${current?`<span>${current}</span>`:`<b>${reason==='Not selected'?'Not selected':'Unknown'}</b>`}</div><span class="device-access-context" title="${esc(context)}">${esc(context)}</span><span class="device-access-count" data-device-policy-count>${label}: ${serviceCount} ${serviceCount===1?'service':'services'} · ${available.length} ${available.length===1?'policy':'policies'}</span>${unavailable?`<span class="device-access-unavailable">${unavailable} unavailable reference${unavailable===1?'':'s'}</span>`:''}<a class="device-access-details" href="/devices/${encodeURIComponent(device.id)}?section=access" data-nav>View access</a></div>`;
}

// Per-device business-path observations, never a shared Policy health flag.
export function policyPathOptions(projection,deviceID,policy,now,reviewedTargets){
 let href='';const unknown=reason=>({state:'unknown',reason,href});
 const device=list(projection?.devices).find(v=>v.id===deviceID);
 if(!device)return unknown('No joined device runtime yet.');
 if(!device.authorized||device.conflicted)return unknown('Device is not currently authorized.');
 const current=list(projection.policies).find(v=>v.id===policy.id),service=list(projection.services).find(v=>v.id===current?.service_id);
 if(!current||!service||list(projection.targets).some(v=>(v.target_kind==='policy'&&v.target_id===policy.id||v.target_kind==='service'&&v.target_id===current.service_id)&&(v.deleted||v.conflicted)))return unknown('Policy or Service reference is unavailable.');
 if(canonical(current)!==canonical(policy))return unknown('Policy changed since this draft was opened.');
 if(reviewedTargets&&[['policy',policy.id],['service',current.service_id]].some(([kind,id])=>{
  const reviewed=reviewedTargets.find(v=>v.target_kind===kind&&v.target_id===id),latest=list(projection.targets).find(v=>v.target_kind===kind&&v.target_id===id);
  return !reviewed||!latest||canonical(list(reviewed.material_ids))!==canonical(list(latest.material_ids));
 }))return unknown('Policy or Service changed since this draft was opened.');
 if(!list(device.policy_ids).includes(policy.id))return unknown('This Policy is not applied to this device.');
 href='/routing?'+new URLSearchParams({service:current.service_id,device:deviceID});
 if(current.action!=='allow')return unknown('Access is denied by this Policy.');
 const report=device.evidence;
 if(!report)return unknown('No current device report.');
 if(report.freshness==='clock_unknown'||Date.parse(report.reported_at)>now+5000)return unknown('Device report time needs checking.');
 if(!reportIsCurrent(report,now))return unknown('Device report has expired.');
 if(report.runtime?.state!=='running'||!report.view_digest||report.runtime.applied_view_digest!==report.view_digest)return unknown('No running, applied configuration report.');
 if(reportedServiceDisabled(report,service))return unknown('This Service is disabled by the client.');
 const selectedPolicy=reportedServicePolicy(report,service);
 if(!selectedPolicy)return unknown('Waiting for the client to select a Policy.');
 if(selectedPolicy!==policy.id)return unknown('This Policy is available but is not selected by this client.');
 const mode=current.name||current.id;
 const paths=list(projection.paths).filter(v=>v.device===deviceID&&v.service_id===current.service_id&&v.policy_id===policy.id);
 if(!paths.length)return unknown(mode+': no candidate in the current projection.');
 if(paths.every(v=>!list(v.targets).length))return unknown(mode+': no matching business probe targets.');
 const counts={available:0,unavailable:0,unknown:0};
 for(const path of paths)counts[list(path.targets).length&&path.current_until>now&&['available','unavailable'].includes(path.availability)?path.availability:'unknown']++;
 const state=counts.available?'available':counts.unavailable===paths.length?'unavailable':'unknown';
 return {state,counts,href,reason:`${mode}: ${counts.available} available · ${counts.unavailable} failed · ${counts.unknown} unknown paths.`};
}

function runtimeContents(value,details,inDraft){
 const label=value.state==='available'?'Available':value.state==='unavailable'?'Unavailable':'Unknown';
 return `<span class="badge ${value.state}" title="Path options: ${label}">${details?'Path options: ':''}${label}</span><small title="${esc(value.reason)}">${esc(value.reason)}</small>${details&&value.href?`<a href="${esc(value.href)}" ${inDraft?'target="_blank" rel="noopener"':'data-nav=""'}>View live paths ${inDraft?'↗':'→'}</a>`:''}`;
}
export function policyRuntimeHTML(policy,context={},details=true,inDraft=false){
 const {projection,deviceID='',now=0,reviewedTargets}=context,value=policyPathOptions(projection,deviceID,policy,now,reviewedTargets);
 return `<span class="policy-runtime" data-policy-runtime="${esc(policy.id)}" data-policy-device="${esc(deviceID)}" data-policy-details="${details}" data-policy-state="${value.state}" role="status">${runtimeContents(value,details,inDraft)}</span>`;
}

// Read-only hints inside retained drafts must not replace their reviewed inputs.
export function refreshPolicyRuntime(root,projection,now){
 for(const node of root.querySelectorAll('[data-policy-runtime]')){
  const form=node.closest('form[data-policies]'),policies=form?JSON.parse(form.dataset.policies):list(projection.policies),policy=policies.find(v=>v.id===node.dataset.policyRuntime)||{id:node.dataset.policyRuntime};
  const value=policyPathOptions(projection,node.dataset.policyDevice,policy,now,form?JSON.parse(form.dataset.targets):undefined),contents=runtimeContents(value,node.dataset.policyDetails==='true',!!form);
  node.dataset.policyState=value.state;
  if(node.innerHTML!==contents)node.innerHTML=contents;
 }
}

const policyLabel=(policy,service,name)=>`${name} · ${service?.name||policy.service_id}`;
const selectedTag=(id,label)=>`<span class="selected-node-tag">${esc(label)}<button type="button" data-policy-remove="${esc(id)}" aria-label="Remove ${esc(label)}">×</button></span>`;
export function policyChoicesHTML(selected,policies,services,targets,context={}){
 const values=[...policies].sort((a,b)=>(a.name||a.id).localeCompare(b.name||b.id));
 for(const id of selected)if(!values.some(p=>p.id===id))values.push({id,name:id,service_id:'',unavailable:true});
 const names=policyDisplayNames(values,context.projection?.devices);
 const rows=values.map(p=>{
  const service=services.find(s=>s.id===p.service_id),unavailable=p.unavailable||p.action!=='allow'||!service||targets.some(t=>((t.target_kind==='policy'&&t.target_id===p.id)||(t.target_kind==='service'&&t.target_id===p.service_id))&&(t.deleted||t.conflicted)),name=names.get(p.id),label=policyLabel(p,service,name),description=[service?.name||p.service_id,service?(service.kind==='local_network'?'Shared LAN':'Internet'):''].filter(Boolean).join(' · ');
  return `<label data-policy-option="${esc([label,service?.local_network?.gateway_node_id||'',p.id].join(' '))}" data-policy-label="${esc(label)}"><input type="checkbox" name="policy_id" value="${esc(p.id)}" ${selected.includes(p.id)?'checked':''} ${unavailable?'disabled data-policy-unavailable':''}><span class="policy-option-identity"><span title="${esc(name)}">${esc(name)}</span><small title="${esc(description)}">${esc(description)}</small></span>${unavailable?'<span class="policy-option-unavailable"><span title="Unavailable reference">Unavailable reference</span><small title="Remove the selected tag explicitly.">Remove the selected tag explicitly.</small></span>':policyRuntimeHTML(p,context,false,true)}</label>`;
 }).join('');
 return `<div class="policy-picker"><div class="policy-tags">${selected.map(id=>{const p=values.find(p=>p.id===id);return selectedTag(id,policyLabel(p,services.find(s=>s.id===p.service_id),names.get(id)))}).join('')}</div><details><summary><span data-policy-picker-label aria-live="polite">Find a policy…</span><span aria-hidden="true">⌄</span></summary><div class="node-picker-popup"><div class="policy-picker-toolbar"><input type="search" data-policy-search aria-label="Find a policy or service" placeholder="Policy, service or gateway"><button type="button" data-policy-select-all disabled>Select all policies</button></div>${rows||'<p>No policies. Joining without business access is allowed.</p>'}</div></details></div><p class="tiny dim">Authorize the policies this device may choose. The client chooses one Policy per enabled Service.</p><div data-selected-policy-summary></div>`;
}
export function syncPolicyChoices(form,services,canCopy=false,context={}){
 const picker=form.querySelector('.policy-picker');if(!picker)return;
 context={...context,reviewedTargets:form.dataset.targets?JSON.parse(form.dataset.targets):undefined};
 const policies=JSON.parse(form.dataset.policies),selected=[...picker.querySelectorAll('[name=policy_id]:checked')];
 const names=policyDisplayNames(policies,context.projection?.devices);
 const eligible=[...picker.querySelectorAll('[name=policy_id]:enabled')],remaining=eligible.some(input=>!input.checked),all=eligible.length>0&&!remaining,button=picker.querySelector('[data-policy-select-all]');
 button.disabled=!remaining;button.textContent=all?'All '+eligible.length+' selected':'Select all policies';
 picker.querySelector('[data-policy-picker-label]').textContent=all&&selected.length===eligible.length?'All '+selected.length+' policies selected':selected.length?selected.length+' policies selected':'Find a policy…';
 picker.querySelector('.policy-tags').innerHTML=selected.map(input=>selectedTag(input.value,input.closest('label').dataset.policyLabel)).join('');
 const summary=form.querySelector('[data-selected-policy-summary]'),summaries=selected.map(input=>{
  const p=policies.find(p=>p.id===input.value),s=services.find(s=>s.id===p?.service_id);
  if(!p||!s||input.hasAttribute('data-policy-unavailable'))return `<section class="selected-policy-summary bad">${esc(input.closest('label').dataset.policyLabel)} · unavailable. Remove or review this reference before submitting.</section>`;
  const scope=v=>v?.mode==='any'?'unrestricted':v?.mode==='none'?'none':list(v?.node_ids).join(', ');
  const path=`entry ${scope(p.entry_scope)} · transit ${scope(p.relay_scope)}`;
  let rule=p.allow_direct?'Direct, or '+path:path;
  if(s.kind==='local_network')rule=`Fixed LAN gateway ${s.local_network.gateway_node_id} · ${path}`;
  else if(p.exit_scope?.mode==='none')rule=p.allow_direct?'Direct':'No exit allowed';
  else rule+=` · exit ${scope(p.exit_scope)}`;
  const targets=s.kind==='local_network'?s.local_network.virtual_prefix+' → '+s.local_network.local_prefix:list(s.matchers).map(v=>(v.kind==='dns_suffix'?'.':'')+v.value).join(' + ');
  return `<section class="selected-policy-summary"><div class="sectionhead"><span class="mono">${esc(names.get(p.id))}</span><span>${esc(s.name||s.id)} · ${s.kind==='local_network'?'Shared LAN':'Internet'}</span><a href="/policies?policy=${encodeURIComponent(p.id)}" data-nav>View rules →</a></div><p>${esc(rule)}</p><small class="mono">${esc(targets)}</small>${policyRuntimeHTML(p,context,true,true)}${canCopy?`<button type="button" data-copy-policy="${esc(p.id)}">Copy for this device</button>`:''}</section>`;
 }).join('');
 summary.innerHTML=summaries?`<div class="policy-summary-heading"><h3>Selected policy details</h3><span class="tiny dim" data-policy-summary-range></span></div><div class="policy-summary-list" data-policy-summary-list role="region" aria-label="Selected policy details" tabindex="0">${summaries}</div><nav class="policy-summary-pagination" aria-label="Selected policy pages"><button type="button" data-policy-summary-page="-1">Previous</button><span data-policy-summary-page-status role="status" aria-live="polite"></span><button type="button" data-policy-summary-page="1">Next</button></nav>`:'<p class="dim policy-empty">Join only · no business access.</p>';
 showPolicySummaryPage(summary,Number(summary.dataset.page)||0);
 const count=form.querySelector('[data-device-selection-count]');if(count){const roles=[...form.querySelectorAll('[name=responsibility]:checked')].length,serviceIDs=new Set(selected.map(input=>policies.find(p=>p.id===input.value)?.service_id).filter(Boolean));count.textContent=roles+' roles · '+selected.length+' policies · '+serviceIDs.size+' services'}
}
function showPolicySummaryPage(summary,page){
 const rows=[...summary.querySelectorAll('.selected-policy-summary')],pages=Math.max(1,Math.ceil(rows.length/3)),current=Math.max(0,Math.min(Math.floor(page)||0,pages-1));
 summary.dataset.page=String(current);if(!rows.length)return;
 const start=current*3,end=Math.min(start+3,rows.length);
 rows.forEach((row,index)=>row.hidden=index<start||index>=end);
 summary.querySelector('[data-policy-summary-range]').textContent=`${start+1}–${end} of ${rows.length}`;
 summary.querySelector('[data-policy-summary-page-status]').textContent=`Page ${current+1} of ${pages}`;
 summary.querySelector('[data-policy-summary-page="-1"]').disabled=current===0;
 summary.querySelector('[data-policy-summary-page="1"]').disabled=current===pages-1;
 summary.querySelector('.policy-summary-pagination').hidden=pages===1;
 summary.querySelector('[data-policy-summary-list]').scrollTop=0;
}
export function policyPickerInput(event){const input=event.target.closest('[data-policy-search]');if(!input)return;for(const row of input.closest('.policy-picker').querySelectorAll('[data-policy-option]'))row.hidden=!row.dataset.policyOption.toLowerCase().includes(input.value.toLowerCase())}
export function policyPickerClick(event){
 const button=event.target.closest('[data-policy-remove],[data-policy-select-all],[data-policy-summary-page]');if(!button)return false;
 if(button.hasAttribute('data-policy-summary-page')){const summary=button.closest('[data-selected-policy-summary]');showPolicySummaryPage(summary,Number(summary.dataset.page)+Number(button.dataset.policySummaryPage));return true}
 const picker=button.closest('.policy-picker');
 if(button.hasAttribute('data-policy-select-all')){
  const inputs=[...picker.querySelectorAll('[name=policy_id]:enabled:not(:checked)')];
  for(const input of inputs)input.checked=true;
  inputs[0]?.dispatchEvent(new Event('change',{bubbles:true}));
 }else{
  const input=[...picker.querySelectorAll('[name=policy_id]')].find(input=>input.value===button.dataset.policyRemove);input.checked=false;input.dispatchEvent(new Event('change',{bubbles:true}));
 }
 return true;
}
export function policyPickerKey(event) {
 if (event.key !== 'Enter' || event.isComposing || !event.target.matches('[data-policy-search]')) return;
 event.preventDefault();
 event.target.closest('.policy-picker').querySelector('[data-policy-option]:not([hidden]) input:enabled:not(:checked)')?.click();
}
