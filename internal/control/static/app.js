import{applyLive}from'./live.js';
import {nodePickerHTML,pickerInput,pickerChange,pickerClick,pickerKey,pickerOutsideClick} from './selection.js';
import {devicePolicyGroups,deviceAccessSummaryHTML,fixedPolicyExitLabel,policyDisplayNames,policyChoicesHTML,syncPolicyChoices,policyRuntimeHTML,refreshPolicyRuntime,policyPickerInput,policyPickerClick,policyPickerKey} from './policy-selection.js';
import {releasesHTML,deviceVersionsHTML} from './releases.js';
import {createConfigurationReview} from './configuration.js';
import {hy2TransferHTML,hy2TransferRateText,hy2FirstHopRows} from './hy2-transfer.js';
import{trafficBytes,trafficSummary,networkTrafficSummary,validateTrafficHistory,trafficHistoryHTML,trafficRatesHTML,trafficHistoryRequest,trafficNextExpiry}from'./traffic-history.js';
import{canonical,currentDevices,nodeRuntimeState,nodeRuntimeCounts,appliedReadback,targetDependencies,componentComparisons,expectedComponentID,reportIsCurrent,expireEvidence,nextEvidenceExpiry}from'./model.js';
import{icon,headingIcon}from'./icons.js';
import{routingHTML,routingHistoryRequest}from'./routing.js';
import{projectTopology,topologyHTML,bindTopology,disposeTopology,retainTopologyMarkup,topologyMemberKey,topologyTransportName,topologyViewport}from'./topology.js';
import{runtimeHistoryKey,runtimeHistoryVersion,runtimeHistoryHTML}from'./runtime-history.js';
import{linkHistoryKey,linkHistoryVersion,linkHistoryHTML,linkProbeName,linkRoundTripMetrics,linkRoundTripsHTML}from'./link-history.js';
import{eventsView}from'./events.js';
import{websiteManagementHTML,submitWebsiteForm,clickWebsiteAction}from'./website.js';
import{nodeSetupFields,updateNodeSetup,nodeSetupValue,nodeSetupCheckHTML,nodeCertificateDelivery,wgIngressForm,wgIngressEdit}from'./node-setup.js';
function draftAttributes(){return `data-request-id="${crypto.randomUUID()}" data-targets="${esc(JSON.stringify(list(projection.targets)))}" data-device-dependencies="${esc(JSON.stringify(list(projection.devices).map(d=>({id:d.id,dependencies:list(d.dependencies)}))))}" data-policies="${esc(JSON.stringify(list(projection.policies)))}"`}
function controlName(id){const node=list(projection.members).find(m=>m.control_id===id)?.node_id;return list(projection.devices).find(d=>d.id===node)?.name||node||id}
function policyChoices(selected=[],policies=list(projection.policies),deviceID=''){return policyChoicesHTML(selected,policies,list(projection.services),list(projection.targets),{projection,deviceID,now:evidenceNow()})}
function syncDevicePolicyChoices(form){syncPolicyChoices(form,list(projection.services),canOperate('policy.put'),{projection,deviceID:form.dataset.deviceId||'',now:evidenceNow()})}
function policyCreateButton(){return canOperate('policy.put')?'<button type="button" data-new-device-policy>New Policy</button>':''}
function policyExitSummary(policy){
 if(policy.action==='deny')return 'Access denied';
 if(!policy.exit_scope)return list(projection.services).find(service=>service.id===policy.service_id)?.kind==='node'?'Automatic node gateway':'Fixed LAN gateway';
 return fixedPolicyExitLabel(policy,projection.devices)||(policy.exit_scope.mode==='none'?'No exit allowed':policy.allow_direct?'Direct or managed paths':'Managed paths only');
}
function intentTabs(selected){return `<nav class="service-tabs intent-tabs" aria-label="Access configuration">${[['services','Services','/services'],['policies','Policies','/policies'],['dns','Private DNS','/services?tab=dns']].map(([id,label,href])=>`<a class="${id===selected?'selected':''}" href="${href}" data-nav aria-current="${id===selected?'page':'false'}">${label}</a>`).join('')}</nav>`}
function suggestPolicyIdentity(service,targets){
 if(!service)return {id:'',name:''};
 const occupied=new Set(list(targets).filter(value=>value.target_kind==='policy').map(value=>value.target_id)),encoder=new TextEncoder();
 const fit=(prefix,suffix,limit)=>{let result='',remaining=limit-encoder.encode(suffix).length;for(const character of prefix){const size=encoder.encode(character).length;if(size>remaining)break;result+=character;remaining-=size}return result.trimEnd()+suffix};
 for(let number=1;;number++){
  const id=fit(service.id,number===1?'-default':'-default-'+number,128);
  if(!occupied.has(id))return {id,name:fit(service.name,number===1?'-Default':'-Default '+number,256)};
 }
}
function updatePolicyIdentity(form){
 if(form.dataset.creating!=='true')return;
 const service=list(projection.services).find(value=>value.id===form.elements.service_id.value);if(!service)return;
 const next=suggestPolicyIdentity(service,JSON.parse(form.dataset.targets)),previous=JSON.parse(form.dataset.policyIdentitySuggestion||'null');
 for(const name of ['id','name']){const input=form.elements[name];if(!input.value||previous&&input.value===previous[name])input.value=next[name]}
 form.dataset.policyIdentitySuggestion=JSON.stringify(next);
}
function intentLink(path,changes){const params=new URLSearchParams(location.search);for(const name of ['new','copy','policy','service','record','target'])params.delete(name);for(const [name,value]of Object.entries(changes))value?params.set(name,value):params.delete(name);return path+(params.size?'?'+params:'')}
function filterIntentCatalog(){const catalog=document.querySelector('.intent-catalog');if(!catalog)return;const search=catalog.querySelector('[data-catalog-search]')?.value.toLowerCase()||'',service=catalog.querySelector('[data-policy-service-filter]')?.value||'';for(const row of catalog.querySelectorAll('.service-item'))row.hidden=!(row.dataset.catalogSearch||row.textContent).toLowerCase().includes(search)||!!service&&row.dataset.catalogService!==service}
const authorizedDeviceCount=n=>`${n} authorized ${n===1?'device':'devices'}`;
const policyCountLabel=n=>`${n} ${n===1?'policy':'policies'}`;
function authorizedDevices(ids){
 return list(projection.devices).filter(device=>device.authorized&&list(device.policy_ids).some(id=>ids.has(id)));
}
function servicePolicyNames(policies){
 return policyDisplayNames(policies,projection.devices,(_,index)=>`#${index+1}`);
}
function policyImpact(policyIDs,{service=false}={}){
 const ids=new Set(policyIDs),devices=authorizedDevices(ids);
 const invites=list(projection.policy_invites).filter(invite=>list(invite.policy_ids).some(id=>ids.has(id)));
 const policies=list(projection.policies).filter(policy=>ids.has(policy.id));
 const names=servicePolicyNames(policies);
 function policyRow(id){
  const name=names.get(id);
  return `<details class="impact-policy" data-key="${esc(id)}">
   <summary>${name?`<a href="/policies?policy=${encodeURIComponent(id)}" data-nav>${esc(name)}</a>`:'<span>Unavailable policy</span>'}<span>Policy ID</span></summary>
   <div class="impact-id"><code>${esc(id)}</code><button type="button" data-copy-policy-id>Copy ID</button></div>
  </details>`;
 }
 function row(item,invitation){
  const target=invitation?'invites/':'',name=invitation?item.device_id:item.name||item.id;
  const state=invitation?`<small>${item.state==='bound'?'Bound · enrollment can resume':`Open until ${esc(when(item.expires_at))}`}</small>`:'';
  const link=`<span><a href="/devices/${target}${encodeURIComponent(item.id)}" data-nav>${esc(name)}</a>${state}</span>`;
  if(!service&&ids.size===1)return `<div class="impact-row">${link}</div>`;
  const assigned=list(item.policy_ids).filter(id=>ids.has(id));
  let count=policyCountLabel(assigned.length);
  if(service&&ids.size>1)count=(assigned.length===ids.size?'All':assigned.length+' of')+' '+policyCountLabel(ids.size);
  return `<details class="impact-row" data-key="${target}${esc(item.id)}">
   <summary>${link}<span>${count}</span></summary>
   <div class="impact-policies">${assigned.map(policyRow).join('')}</div>
  </details>`;
 }
 return `<section data-policy-impact aria-label="Assignments known to this control">
  <h3>Authorized devices (${devices.length})</h3>
  ${devices.map(device=>row(device,false)).join('')}
  ${invites.length?`<h3>Active invitations (${invites.length})</h3>${invites.map(invite=>row(invite,true)).join('')}`:''}
 </section>`;
}
// A detached parent form is disposable browser input, not saved authorization.
let policyParent=null;
function openPolicyDraft(button){
 const form=button.closest('#device-policy-form,#enrollment-form');if(form?.submitting)return;
 if(form)policyParent={url:location.pathname+location.search,form};
 history.pushState({},'',button.hasAttribute('data-copy-policy')?`/policies?copy=${encodeURIComponent(button.dataset.copyPolicy)}`:'/policies?new=1');render();
}
function restorePolicyParent(){
 if(!policyParent)return;
 if(location.pathname+location.search===policyParent.url){const parent=policyParent,placeholder=document.getElementById(parent.form.id);if(placeholder){policyParent=null;placeholder.replaceWith(parent.form)}else{const retained=document.createElement('section');retained.className='card';retained.dataset.unappliedPolicyDraft='';retained.innerHTML=`<h2>${headingIcon('ssot')}Unapplied device draft</h2><p>This device can no longer accept this assignment. The unsaved fields remain here for review.</p>`;for(const field of parent.form.elements)field.disabled=true;for(const button of parent.form.querySelectorAll('button'))button.hidden=true;retained.append(parent.form);app.append(retained)}}
 else if(location.pathname!=='/policies')policyParent=null;
}
function returnFromPolicy(value,accepted,reviewedTargets){
 if(!policyParent)return false;
 if(value){
  const form=policyParent.form,policies=JSON.parse(form.dataset.policies).filter(p=>p.id!==value.id),targets=JSON.parse(form.dataset.targets),selected=[...form.querySelectorAll('[name=policy_id]:checked')].map(e=>e.value);
  policies.push(value);policies.sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
  for(const [kind,id]of [['policy',value.id],['service',value.service_id]]){const target=list(kind==='policy'?[accepted.target]:reviewedTargets).find(t=>t.target_kind===kind&&t.target_id===id);if(!target||target.deleted||target.conflicted||kind==='policy'&&(target.material_ids.length!==1||target.material_ids[0]!==accepted.material_id))throw Error('Policy saved, but its current rules are unavailable or changed. Review it before assigning.');const index=targets.findIndex(t=>t.target_kind===kind&&t.target_id===id);if(index<0)targets.push(target);else targets[index]=target}
  form.dataset.policies=JSON.stringify(policies);form.dataset.targets=JSON.stringify(targets);
  form.querySelector('[data-policy-choices]').innerHTML=policyChoices([...selected,value.id],policies,form.dataset.deviceId||'');
  syncDevicePolicyChoices(form);
  const access=!!form.querySelector('[name=responsibility][value=access]:checked');for(const choice of form.querySelectorAll('[name=policy_id]'))choice.disabled=!access;
  form.querySelector('[role=alert]').textContent='Policy saved. Review and submit this device assignment separately.';
 }
 history.pushState({},'',policyParent.url);render();return true;
}

function policiesPage(){
 const all=list(projection.policies).sort((a,b)=>(a.name||a.id).localeCompare(b.name||b.id)),services=list(projection.services),params=new URLSearchParams(location.search),copyID=params.get('copy'),source=all.find(v=>v.id===copyID),creating=params.get('new')==='1'||params.has('copy'),any={mode:'any',node_ids:[]},value=params.has('copy')?(source?{...source,id:'',name:source.name+' copy'}:null):creating?{id:'',name:'',service_id:params.get('service')||services[0]?.id||'',action:'allow',entry_scope:any,relay_scope:any,exit_scope:any,allow_direct:true,local_egress_devices:[]}:params.has('policy')?all.find(v=>v.id===params.get('policy')):all[0];
 app.className='network-page page-services page-policies';
 const service=list(projection.services).find(v=>v.id===value?.service_id),nodeChoices=role=>list(projection.devices).filter(d=>d.authorized&&(role==='entry'?list(d.roles).some(r=>['forward','internet_egress'].includes(r)):role==='local'?list(d.roles).includes('access')&&list(d.roles).includes('internet_egress'):list(d.roles).includes(role))).map(d=>({id:d.id,name:d.name||d.id}));
 const names=policyDisplayNames(all,projection.devices);
 const scope=(name,label)=>{const mode=value[name]?.mode||'any';return `<div class="policy-scope" data-policy-scope="${name}"><span>${label}</span><div><div class="scope-modes">${[['any','Unrestricted'],['only','Selected nodes'],['none','None']].map(([v,title])=>`<label><input type="radio" name="${name}_mode" value="${v}" ${mode===v?'checked':''}>${title}</label>`).join('')}</div><div data-scope-nodes ${mode==='only'?'':'hidden'}>${nodePickerHTML(name+'_ids',list(value[name]?.node_ids),nodeChoices(name==='entry_scope'?'entry':name==='relay_scope'?'forward':'internet_egress'))}</div><small>${mode==='any'?'All current and future eligible nodes.':mode==='none'?(name==='relay_scope'?'No intermediate nodes; a one-hop path may still be allowed.':'No nodes permitted for this part of the path.'):'Select at least one node. Order does not define a route.'}</small></div></div>`};
 const editor=value?.action==='deny'?`<section class="service-editor intent-editor"><h2>${esc(names.get(value.id))}</h2><p>Historical deny Policy · read only. Withdraw its references, then delete it.</p><p>${esc(service?.name||value.service_id)}</p>${policyImpact([value.id])}${value.id&&canOperate('policy.delete')?`<button type="button" class="danger" data-delete-kind="policy" data-delete-id="${esc(value.id)}" ${draftAttributes()}>Delete policy</button>`:''}${policyParent?'<button type="button" data-return-policy>Return to device</button>':''}</section>`:value?`<section class="service-editor intent-editor"><div class="sectionhead"><h2>${headingIcon('ssot')}${copyID?'Copy policy':creating?'New policy':esc(names.get(value.id))}</h2><span class="tiny dim">${value.id?'Policy ID · '+esc(value.id):'New draft'}</span></div>${copyID?`<p>Copying ${esc(names.get(source.id))}. Save a new Policy ID; the source and its assignments stay unchanged.</p>`:''}<form id="policy-form" data-creating="${creating}" ${draftAttributes()}>
 <div class="field ${value.id||copyID?'policy-fixed-service':''}"><label>Service</label><select name="service_id" required ${value.id||copyID?'disabled':''}>${services.map(v=>`<option value="${esc(v.id)}" ${value.service_id===v.id?'selected':''}>${esc(v.name||v.id)}</option>`).join('')}${!services.some(v=>v.id===value.service_id)&&value.service_id?`<option selected value="${esc(value.service_id)}">${esc(value.service_id)} · unavailable</option>`:''}</select>${value.id&&service?`<a href="/services?service=${encodeURIComponent(service.id)}" data-nav>View service →</a>`:''}<small>${value.id||copyID?'Service is fixed for this policy.':'The service is fixed after creation.'}</small></div>
 <div class="service-identity" ${value.id?'data-existing-identity':''}>${value.id?`<input type="hidden" name="id" value="${esc(value.id)}">`:`<div class="field"><label>Policy ID</label><input name="id" required></div>`}<div class="field"><label>Display name</label><input name="name" required value="${esc(value.name)}"></div></div>
 <section class="intent-section"><div class="policy-access"><h3>${headingIcon('ssot')}Allow this service</h3><input type="hidden" name="action" value="allow"></div><section data-policy-internet class="policy-direct"><label class="choice"><input name="allow_direct" type="checkbox" ${value.allow_direct?'checked':''}>Allow Direct · device connects to the destination itself</label></section><p data-policy-lan hidden></p></section>
 <section class="intent-section policy-exit" data-policy-internet>
  <div class="sectionhead"><h3>${headingIcon('routing')}Internet exit</h3></div>
  ${scope('exit_scope','Final managed node')}
 </section><section class="intent-section policy-paths"><div class="sectionhead"><h3>${headingIcon('routing')}Paths through Loom</h3><small class="dim" data-policy-internet>To require a managed exit, turn off Direct.</small></div>${scope('entry_scope','Entry · first managed node')}${scope('relay_scope','Intermediate forwarding nodes')}</section>
 <details class="policy-advanced" ${value.max_hops||list(value.local_egress_devices).length?'open':''}><summary>Advanced restrictions <small data-policy-advanced-summary></small></summary><div class="field"><label>Maximum managed nodes</label><input name="max_hops" type="number" min="1" step="1" placeholder="Any" value="${esc(value.max_hops||'')}"><small>Leave empty for no additional path length limit.</small></div><div class="field" data-policy-internet><label>Local egress devices</label>${nodePickerHTML('local_egress_devices',list(value.local_egress_devices),nodeChoices('local'))}<small>Only selected hybrid devices may use their own Internet egress.</small></div></details>
 <section class="intent-section policy-allowed"><h3>${headingIcon('ssot')}Access summary · draft</h3><p data-policy-summary class="mono"></p><small>Actual availability is shown in Live paths. Saving updates the shared policy.</small></section>${!creating?policyImpact([value.id]):'<p class="dim">Creating a policy does not assign it to any device.</p>'}
 <div class="intent-actions service-save"><span id="operation-status" role="alert"></span>${policyParent?'<button type="button" data-return-policy>Cancel and return to device</button>':`<a href="${value.id?'/policies?policy='+encodeURIComponent(value.id):'/policies'}" data-nav>${creating?'Cancel':'Discard'}</a>`}<button class="primary" type="submit" ${canOperate('policy.put')?'':'disabled'}>${creating?'Create policy':'Save shared policy'}</button></div></form>
 ${value.id?`<div class="intent-section"><small class="dim">To change one device, assign another policy or save a copy.</small>${canOperate('policy.put')?`<button type="button" data-copy-policy="${esc(value.id)}">Copy policy</button>`:''}</div>`:''}${value.id&&canOperate('policy.delete')?`<div class="intent-danger"><button type="button" class="danger" data-delete-kind="policy" data-delete-id="${esc(value.id)}" ${draftAttributes()}>Delete policy</button><small>Withdraws its access. Devices do not switch to another policy.</small></div>`:''}</section>`:`<section class="service-editor intent-editor"><p class="empty">${params.has('policy')||params.has('copy')?'This Policy is unavailable. Choose an existing Policy or create a new one.':'Create a Service, then add its Policy.'}</p>${policyParent?'<button type="button" data-return-policy>Return to device</button>':''}</section>`;
 const catalog=all.map(policy=>{
  const service=services.find(value=>value.id===policy.service_id),name=names.get(policy.id),exit=policyExitSummary(policy);
  const search=[policy.id,name,policy.service_id,service?.name,exit].join(' ');
  return `<a class="service-item ${policy.id===value?.id?'selected':''}" data-catalog-search="${esc(search)}" data-catalog-service="${esc(policy.service_id)}" href="${esc(intentLink('/policies',{policy:policy.id}))}" data-nav aria-current="${policy.id===value?.id?'page':'false'}"><b>${esc(name)}</b><small>${esc(service?.name||policy.service_id)} · ${esc(policy.action)}</small>${name===exit||name.startsWith(exit+' · ')?'':`<small>${esc(exit)}</small>`}</a>`;
 }).join('');
 app.innerHTML=heading('Access policies','Choose how a service may be accessed. Devices select a policy to receive access.',canOperate('policy.put')?'<a class="button primary" href="/policies?new=1" data-nav>＋ New policy</a>':'')+intentTabs('policies')+`<div class="services-layout policy-layout"><aside class="service-catalog intent-catalog"><div class="sectionhead"><h2>${headingIcon('ssot')}Policies</h2><span>${all.length}</span></div><input type="search" data-catalog-search aria-label="Search policy or service" placeholder="Search policy or service" value="${esc(params.get('q')||'')}"><select class="policy-service-filter" data-policy-service-filter aria-label="Filter policies by service"><option value="">All services</option>${services.map(v=>`<option value="${esc(v.id)}" ${params.get('service_filter')===v.id?'selected':''}>${esc(v.name||v.id)}</option>`).join('')}</select>${catalog||'<p class="empty">No policies.</p>'}${list(projection.targets).filter(t=>t.target_kind==='policy'&&t.conflicted).map(t=>`<a class="service-item" data-catalog-search="${esc(t.target_id)}" href="/ssot?section=configuration&target=${encodeURIComponent(t.target_id)}" data-nav><b>${esc(t.target_id)}</b><small>Suspended · review conflict →</small></a>`).join('')}</aside>${editor}</div>`;
 filterIntentCatalog();const form=document.querySelector('#policy-form');if(form){updatePolicyKind(form);updatePolicySummary(form)}
}
function fixedInternetExit(service){
 return service?.kind==='internet'&&!!projection.scoped_internet&&rangeSummary(service.id)?.mode!=='endpoint';
}
function updatePolicyKind(form){
 updatePolicyIdentity(form);
 const service=list(projection.services).find(v=>v.id===form.elements.service_id.value);
 const lan=service?.kind==='local_network',node=service?.kind==='node',privateService=lan||node;
 for(const field of form.querySelectorAll('[data-policy-internet]')){
  field.hidden=privateService;
  for(const input of field.querySelectorAll('input,select'))input.disabled=privateService;
 }
 const info=form.querySelector('[data-policy-lan]');
 info.hidden=!privateService;
 info.textContent=lan?'LAN gateway: '+service.local_network.gateway_node_id+' · '+service.local_network.virtual_prefix+' → '+service.local_network.local_prefix:node?'Automatic gateway for the target device':'';
 const fixed=fixedInternetExit(service),exit=form.querySelector('[data-policy-scope="exit_scope"]');
 const unrestricted=exit.querySelector('[value="any"]');
 unrestricted.disabled=privateService||fixed;
 if(fixed&&unrestricted.checked)exit.querySelector('[value="none"]').checked=true;
 if(fixed)form.elements.allow_direct.checked=form.elements.exit_scope_mode.value==='none';
 form.elements.allow_direct.disabled=privateService||fixed;
 const hint=exit.querySelector('small'),nodes=form.elements.exit_scope_mode.value==='only';
 exit.querySelector('[data-scope-nodes]').hidden=!nodes;
 if(fixed)hint.textContent=nodes?'Select one fixed exit.':'Direct is the fixed exit.';
 else hint.textContent=nodes?'Select at least one node. Order does not define a route.':form.elements.exit_scope_mode.value==='any'?'All current and future eligible nodes.':'No nodes permitted for this part of the path.';
}
function updatePolicySummary(form){
 const service=list(projection.services).find(value=>value.id===form.elements.service_id.value),lan=service?.kind==='local_network';
 const advanced=form.querySelector('[data-policy-advanced-summary]');
 if(advanced){
  const count=String(form.elements.local_egress_devices?.value||'').split(',').filter(value=>value.trim()).length;
  advanced.textContent=(form.elements.max_hops.value?'At most '+form.elements.max_hops.value+' managed nodes':'No additional node limit')+(lan?'':' · '+count+' local egress devices');
 }
 const output=form.querySelector('[data-policy-summary]');if(!output)return;
 const scope=name=>{const mode=form.elements[name+'_mode'].value;return mode==='any'?'unrestricted':mode==='none'?'none':form.elements[name+'_ids'].value||'no nodes selected · saving is rejected'};
 const path='entry '+scope('entry_scope')+' → transit '+scope('relay_scope');
 const direct=form.elements.allow_direct.checked;
 if(lan)output.textContent=path+' → fixed LAN gateway '+service.local_network.gateway_node_id;
 else if(service?.kind==='node')output.textContent=path+' → automatic gateway → '+service.node_service.node_id;
 else if(form.elements.exit_scope_mode.value==='none')output.textContent=direct?'Direct':'No exit allowed';
 else output.textContent=(direct?'Direct, or ':'')+path+' → Internet exit '+scope('exit_scope');
}
function appendDeviceEditor(id){
 const container=document.querySelector('#device-access-editor');if(!container)return;
 const device=list(projection.devices).find(v=>v.id===id),target=list(projection.targets).find(v=>v.target_kind==='device'&&v.target_id===id),review=target?.deleted&&!target.conflicted?target.device_for_review:null;
 if(!device||!canOperate('device.put')||!review&&(!device.authorized||device.enrollment!=='completed'))return;
 const value=review?{...review,roles:review.responsibilities}:device,editing=new URLSearchParams(location.search).has('edit');
 container.innerHTML=`<details id="device-authorization-draft" ${editing||review?'open':''}><summary>${review?'Review revoked authorization':'Edit device authorization'}</summary>${review?`<p class="note">Not authorized · ordinary authorization is revoked.${device.roles.includes('control')?' Control membership remains active.':''} Review these previous settings before granting access again.</p>`:''}<form id="device-policy-form" ${draftAttributes()} data-device-id="${esc(id)}"><section data-device-access><div class="sectionhead"><h2>${headingIcon('ssot')}Available policies</h2>${policyCreateButton()}</div><div data-policy-choices>${policyChoices(value.policy_ids,list(projection.policies),id)}</div></section><details class="invitation-settings" ${new URLSearchParams(location.search).get('edit')==='identity'?'open':''}><summary>Name, roles and delivery inputs</summary><div class="field"><label>Display name</label><input name="name" required value="${esc(value.name)}" ${device.domain_name?'readonly':''}></div><fieldset class="field device-roles"><legend>Ordinary responsibilities</legend>${['access','forward','internet_egress'].map(role=>`<label class="choice"><input name="responsibility" type="checkbox" value="${role}" ${value.roles.includes(role)?'checked':''}>${role}</label>`).join('')}</fieldset><div class="field"><label>Public distribution URLs</label><textarea name="distribution_urls" rows="3">${esc(value.distribution_urls.join('\n'))}</textarea></div><div class="field"><label>DNS resolvers (HTTPS URLs or IP addresses)</label><textarea name="dns_servers" rows="2">${esc(list(value.dns_servers).join('\n'))}</textarea></div></details><div class="device-form-footer"><small data-device-selection-count></small><span id="operation-status" role="alert"></span>${editing?`<a href="/devices/${encodeURIComponent(id)}?section=${new URLSearchParams(location.search).get('edit')==='identity'?'identity':'access'}" data-nav>Cancel</a>`:''}<button class="primary" type="submit">${review?'Grant ordinary authorization':'Save device access'}</button>${review?'':`<button type="button" class="danger" data-revoke-device="${esc(id)}">Revoke ordinary authorization</button>`}</div></form></details>`;
 const form=container.querySelector('form');form.querySelector('[data-device-access]').hidden=!value.roles.includes('access');for(const choice of form.querySelectorAll('[name=policy_id]'))choice.disabled=!value.roles.includes('access')||choice.hasAttribute('data-policy-unavailable');syncDevicePolicyChoices(form);
}

function appendComponentEditor(id){
 const device=list(projection.devices).find(v=>v.id===id);if(!device?.authorized||!canOperate('expected_component.put'))return;
 const choices=list(projection.releases).filter(v=>v.platform===device.platform).flatMap(release=>list(release.components).map(component=>({label:`${release.variant} · ${component.component_id} · ${component.platform} · ${component.version}`,value:{node_id:id,component_id:component.component_id,platform:component.platform,catalog_digest:release.catalog_digest,manifest_digest:release.manifest_digest}})));
 const refs=list(device.expected_component_references),clears=refs.map(ref=>`<div class="actions"><span>${esc(ref.component_id)} · ${esc(ref.platform)}<small class="mono">catalog ${esc(ref.catalog_digest)}<br>manifest ${esc(ref.manifest_digest)}</small></span><button type="button" class="danger" data-delete-kind="expected_component" data-delete-id="${esc(ref.id)}">Clear expectation</button></div>`).join('');
 document.querySelector('#device-component-editor')?.insertAdjacentHTML('beforeend',`<section class="device-open-section"><h2>${headingIcon('releases')}Expected components</h2><form id="expected-component-form" ${draftAttributes()} data-device-id="${esc(id)}"><div class="field"><label>Verified release component</label><select name="component" required>${choices.map(v=>`<option value="${esc(JSON.stringify(v.value))}">${esc(v.label)}</option>`).join('')}</select></div><p class="tiny dim">Sets the expected program for this device. Installation and the device’s actual report are separate.</p><span role="alert"></span><button class="primary" type="submit" ${choices.length?'':'disabled'}>Set expectation</button>${choices.length?'':'<p>No verified component is available for this platform.</p>'}${clears}</form></section>`);
}

function commandDependencies(form,kind,id,policyIDs=[],serviceID='',nodeIDs=[]){
 const targets=JSON.parse(form.dataset.targets),policies=JSON.parse(form.dataset.policies),result=[...targetDependencies(targets,kind,id)];
 if(serviceID)result.push(...targetDependencies(targets,'service',serviceID,true));
 for(const policyID of policyIDs){const policy=policies.find(v=>v.id===policyID);if(!policy)throw Error('Policy was not in the reviewed draft.');result.push(...targetDependencies(targets,'policy',policyID,true),...targetDependencies(targets,'service',policy.service_id,true))}
 const deviceDependencies=id=>{const row=JSON.parse(form.dataset.deviceDependencies||'[]').find(d=>d.id===id);if(!row?.dependencies?.length)throw Error('The reviewed node binding is unavailable.');return row.dependencies};
 if(kind==='device'&&!targets.some(t=>t.target_kind==='device'&&t.target_id===id))result.push(...deviceDependencies(id));
 for(const nodeID of nodeIDs)result.push(...(targets.some(t=>t.target_kind==='device'&&t.target_id===nodeID)?targetDependencies(targets,'device',nodeID,true):deviceDependencies(nodeID)));
 return [...new Set(result)].sort();
}

const app=document.querySelector('#app'),connection=document.querySelector('#connection'),notice=document.querySelector('#notice'),warningBox=document.querySelector('#evidence-warning');
let projection={ui_state:{warnings:[]},devices:[],links:[],paths:[],policies:[],services:[],releases:[],},reports=[],admin=false,operations=new Set,lastSnapshot='',enrollmentOptions=null,deferredRender=false,snapshotSerial=0;
let geography={key:'',nodes:new Map(),until:0},geographyLoading=null;
const inviteCache=new Map,inviteLoads=new Set;
const histories=new Map,historyLoads=new Map;
let historyStartTimer=0;
let evidenceTimer=0,evidenceUTC=Date.now(),evidenceMonotonic=performance.now();
function evidenceNow(){const tick=performance.now();evidenceUTC=Math.max(Date.now(),evidenceUTC+tick-evidenceMonotonic);evidenceMonotonic=tick;return evidenceUTC}
function updateDisplayedEvidence(){projection=expireEvidence(projection,evidenceNow());reports=list(projection.devices).filter(v=>v.evidence).map(v=>({device_id:v.id,...v.evidence,observations:list(v.evidence.measurements)}))}
function scheduleEvidenceExpiry(){clearTimeout(evidenceTimer);const now=evidenceNow(),times=[nextEvidenceExpiry(projection,now),trafficNextExpiry(histories,now)].filter(v=>v>now),until=times.length?Math.min(...times):0;if(!until)return;evidenceTimer=setTimeout(()=>{updateDisplayedEvidence();stableRender();scheduleEvidenceExpiry()},Math.max(1,Math.min(2147483647,until-now+1)))}
const list=v=>Array.isArray(v)?v:[],esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),short=v=>String(v||'').replace(/^sha256:/,'').slice(0,12)||'—',validState=v=>['available','unavailable','unknown'].includes(v)?v:'unknown',badge=v=>`<span class="badge ${esc(validState(v))}">${esc(v||'unknown')}</span>`,when=v=>v?new Date(v).toLocaleString():'—';
const heading=(title,lead,actions='',eyebrow='')=>`<div class="heading network-heading"><div>${eyebrow?`<span class="eyebrow">${esc(eyebrow)}</span>`:''}<h1>${esc(title)}</h1><p>${esc(lead)}</p></div>${actions}</div>`;
const table=(headers,rows)=>`<div class="table-wrap"><table><thead><tr>${headers.map(v=>`<th>${esc(v)}</th>`).join('')}</tr></thead><tbody>${rows||`<tr><td colspan="${headers.length}" class="empty">No projected records.</td></tr>`}</tbody></table></div>`;
async function api(path,options={}){const response=await fetch(path,{headers:{Accept:'application/json',...(options.headers||{})},...options});if(!response.ok)throw Error((await response.text()).trim()||`HTTP ${response.status}`);return response.json()}
const historyReadTimeoutMS=30000;
function readHistory(path,signal){
 const controller=new AbortController;let timer,cancel;
 const deadline=new Promise((resolve,reject)=>{
  cancel=()=>{reject(new DOMException('History read cancelled.','AbortError'));controller.abort()};
  if(signal.aborted)cancel();else signal.addEventListener('abort',cancel,{once:true});
  timer=setTimeout(()=>{reject(Error('History read timed out. Retry this range.'));controller.abort()},historyReadTimeoutMS);
 });
 return Promise.race([api(path,{signal:controller.signal}),deadline]).finally(()=>{clearTimeout(timer);signal.removeEventListener('abort',cancel)});
}
function toast(message,error=false){notice.textContent=message;notice.className=error?'error':'';notice.hidden=false;setTimeout(()=>notice.hidden=true,5000)}
function accept(payload,redraw=true){
 if(payload?.schema!==3)throw Error('Unsupported control snapshot.');
 snapshotSerial++;
 projection={...payload,ui_state:{...payload.ui_state,writable:!!payload.ui_state?.local_writable,warnings:list(payload.ui_state?.warnings).map(v=>v.message)}};
 // A new server-qualified projection can recover after the local clock is
 // corrected. Between projections, monotonic elapsed time still prevents renewal.
 evidenceUTC=Date.now();evidenceMonotonic=performance.now();
 updateDisplayedEvidence();scheduleEvidenceExpiry();
 admin=!!payload.capabilities?.admin;operations=new Set(list(payload.capabilities?.operations));
 const messages=list(projection.ui_state.warnings);warningBox.hidden=!messages.length;warningBox.textContent=messages.join(' ');
 const credential=payload.capabilities?.credential;connection.textContent=projection.ui_state.writable?(credential==='local_admin'?'Local admin view':'Admin view'):'Admin · read only';connection.title=`${projection.ui_state.writable?'local writes available':'read only'} · config ${payload.control_config_id}`;document.querySelector('#current-control').textContent=list(payload.devices).find(v=>v.id===payload.local_node_id)?.name||payload.local_node_id||'';
 connection.className='ok';deferredRender=!redraw;if(redraw)stableRender();else refreshPolicyRuntime(app,projection,evidenceNow());
}
// Only coordinate in-flight UI requests; this counter does not order authority facts.
async function refresh(redraw=true){const started=snapshotSerial,payload=await api('/api/control/ui/snapshot');if(started!==snapshotSerial)return;const encoded=JSON.stringify(payload);if(encoded!==lastSnapshot){lastSnapshot=encoded;accept(payload,redraw)}}
const warnings=()=>'';
const canOperate=kind=>admin&&operations.has(kind);
const domKey=node=>node.nodeType===1&&(node.getAttribute('id')||node.dataset?.key||node.dataset?.eventId||node.getAttribute('name')||'');
function beginIntentSubmission(form){
 if(!form.matches('#service-form,#policy-form'))return ()=>{};
 const panel=form.closest('.intent-editor'),button=form.querySelector('[type=submit]'),active=document.activeElement,label=form.getAttribute('id')==='service-form'?'Saving service…':form.dataset.creating==='true'?'Adding policy…':'Saving policy…';
 const controls=[...panel.querySelectorAll('input,select,textarea,button')].map(node=>({node,disabled:node.disabled})),content=[...panel.children].map(node=>({node,inert:node.inert})),buttonContent=[...button.childNodes];
 form.querySelector('[role=alert]').textContent='';form.setAttribute('aria-busy','true');panel.classList.add('is-submitting');
 for(const {node} of controls)node.disabled=true;
 for(const {node} of content)node.inert=true;
 button.innerHTML=`<span class="request-spinner" aria-hidden="true"></span>${esc(label)}`;
 const overlay=document.createElement('div');overlay.className='submission-overlay';overlay.setAttribute('role','status');overlay.setAttribute('aria-live','polite');overlay.setAttribute('aria-atomic','true');overlay.innerHTML=`<div class="submission-message"><span class="request-spinner" aria-hidden="true"></span><span>${esc(label)}</span></div>`;panel.append(overlay);
 return ()=>{
  overlay.remove();panel.classList.remove('is-submitting');form.removeAttribute('aria-busy');button.replaceChildren(...buttonContent);
  for(const {node,disabled} of controls)node.disabled=disabled;
  for(const {node,inert} of content)node.inert=inert;
  if(form.isConnected&&active?.isConnected&&panel.contains(active)&&document.activeElement===document.body&&!active.disabled)active.focus({preventScroll:true});
 };
}
function morphNode(current,next){
 if(current.nodeType!==next.nodeType||current.nodeName!==next.nodeName){current.replaceWith(next.cloneNode(true));return}
 if(current.nodeType===Node.TEXT_NODE){if(current.data!==next.data)current.data=next.data;return}
 if(current.matches?.('canvas[data-earth-background],[data-key=colocations]'))return;
 if(current.matches?.('[data-wg-ingress-device]')&&current.dataset.wgIngressDevice===next.dataset.wgIngressDevice)return;
 if((current.namespaceURI==='http://www.w3.org/2000/svg'||current.matches?.('.globe-scene'))&&retainTopologyMarkup(current,next))return;
 if(current.matches?.('.intent-editor')&&current.querySelector('form')?.submitting)return;
 if(current.matches?.('form[data-request-id]')){
  const probeSupportChanged=current.matches('#service-form')&&current.dataset.probesSupported!==next.dataset.probesSupported;
  if(!probeSupportChanged&&current.dataset.deviceId===next.dataset.deviceId&&current.dataset.replaceId===next.dataset.replaceId)return;
  const replacement=next.cloneNode(true);
  if(probeSupportChanged&&current.elements.name.defaultValue===next.elements.name.defaultValue){
   replacement.elements.name.value=current.elements.name.value;
  }
  current.replaceWith(replacement);
  return;
 }
 const keepOpen=current.matches?.('details[open]');
 for(const attribute of [...current.attributes])if(!next.hasAttribute(attribute.name))current.removeAttribute(attribute.name);
 for(const attribute of [...next.attributes])if(current.getAttribute(attribute.name)!==attribute.value)current.setAttribute(attribute.name,attribute.value);
 if(keepOpen)current.open=true;
 morphChildren(current,next);
}
function morphChildren(current,next){const keyed=new Map([...current.childNodes].map(node=>[domKey(node),node]).filter(([key])=>key)),used=new Set;let cursor=current.firstChild;for(const wanted of [...next.childNodes]){const key=domKey(wanted);let node=key&&keyed.get(key);if(node&&used.has(node))node=null;if(!node&&cursor&&!used.has(cursor)&&!domKey(cursor)&&cursor.nodeType===wanted.nodeType&&cursor.nodeName===wanted.nodeName)node=cursor;if(!node){node=wanted.cloneNode(true);current.insertBefore(node,cursor)}else{used.add(node);if(node!==cursor)current.insertBefore(node,cursor);morphNode(node,wanted)}cursor=node.nextSibling}while(cursor){const following=cursor.nextSibling;current.removeChild(cursor);cursor=following}}
function stableRender(){
 updateDisplayedEvidence();
 const root=document.scrollingElement,scroll=[root.scrollLeft,root.scrollTop],active=document.activeElement&&document.activeElement!==document.body?{node:document.activeElement,start:document.activeElement.selectionStart,end:document.activeElement.selectionEnd}:null,locks=[...document.querySelectorAll('#topology,.overview-topology-card')].map(v=>v.dataset.locked||'');
 const policyScroll=[...app.querySelectorAll('.policy-picker>details[open]>.node-picker-popup')].map(popup=>[popup,popup.scrollTop]);
 let next;
 if(location.pathname==='/'||location.pathname==='/topology'){
  next=app.cloneNode(false);render(next);
 }else{
  const oldChildren=[...app.childNodes],oldClass=app.className;
  render();next=app.cloneNode(true);app.replaceChildren(...oldChildren);app.className=oldClass;
 }
 morphChildren(app,next);app.className=next.className;
 refreshPolicyRuntime(app,projection,evidenceNow());
 document.querySelectorAll('#topology,.overview-topology-card').forEach((v,i)=>v.dataset.locked=locks[i]||'');
 queueMicrotask(()=>{
  if(active?.node?.isConnected){active.node.focus({preventScroll:true});if(typeof active.node.setSelectionRange==='function'&&active.start!=null)active.node.setSelectionRange(active.start,active.end)}
  for(const [popup,top] of policyScroll){if(popup.isConnected&&popup.parentElement.open)popup.scrollTop=top;}
  scrollTo(scroll[0],scroll[1]);
 });
}

function pathLabel(path){if(path.final_exit==='direct')return `${path.device} → target (Direct)`;if(!list(path.chain).length)return `${path.device} (local egress: ${path.final_exit}) → target`;return [path.device,...list(path.chain),'target'].join(' → ')}
function currentSelection(path){return path.selected&&reportIsCurrent(list(projection.devices).find(v=>v.id===path.device)?.evidence,evidenceNow())}
const runtimeBadge=state=>`<span class="badge ${state==='running'?'available':state==='error'?'unavailable':'unknown'}">${esc(state)}</span>`;
const runtimeSummary=counts=>[`${counts.running} running`,...['error','stopped','unknown'].filter(state=>counts[state]).map(state=>`${counts[state]} ${state}`)].join(' · ');
const runtimeIndicator=counts=>`<span class="status-check ${counts.error?'bad':counts.running?'':'unknown'}">${counts.error?'!':counts.running?'✓':'?'}</span>`;
function nodeServiceReadbacks(device){
 const paths=list(projection.paths).filter(path=>path.device===device.id),ids=[...new Set(paths.map(path=>path.service_id))].sort();
 return ids.map(id=>{const selected=paths.filter(path=>path.service_id===id&&currentSelection(path)),service=list(projection.services).find(value=>value.id===id),query=new URLSearchParams({service:id,device:device.id});return `<small data-node-service="${esc(id)}"><a href="/routing?${esc(query)}" data-nav>${esc(service?.name||id)}</a>: ${badge(selected.length===1?selected[0].availability:'unknown')}</small>`}).join('');
}

function geographyKey(){return JSON.stringify([projection.network_id,currentDevices(projection).map(device=>device.id).sort(),projection.fact_frontier])}
async function loadGeography(){
 if(!['/','/topology'].includes(location.pathname)){geographyLoading?.controller.abort();geographyLoading=null;return;}
 const key=geographyKey(),now=evidenceNow();
 if(!projection.network_id||geography.key===key&&geography.until>now||geographyLoading?.key===key)return;
 geographyLoading?.controller.abort();
 const request={key,controller:new AbortController};geographyLoading=request;
 const timer=setTimeout(()=>request.controller.abort(),15000);
 try{
  const value=await api('/api/control/ui/geography',{signal:request.controller.signal});
  if(request!==geographyLoading||key!==geographyKey()||!['/','/topology'].includes(location.pathname))return;
  if(value.schema!==3||value.network_id!==projection.network_id||!Array.isArray(value.nodes))throw Error('Invalid geographic readback');
  const ids=new Set(currentDevices(projection).map(device=>device.id)),nodes=new Map(),ends=[];
  for(const node of value.nodes){
   if(!ids.has(node.node_id)||nodes.has(node.node_id))continue;
   if(node.status==='estimated'&&node.source==='ipwho.is'&&Number.isFinite(node.latitude)&&Number.isFinite(node.longitude)&&Math.abs(node.latitude)<=90&&Math.abs(node.longitude)<=180&&node.expires_at>now){nodes.set(node.node_id,node);ends.push(node.expires_at);}
  }
  geography={key,nodes,until:Math.min(now+5*60000,...ends)};
 }catch{
  if(request!==geographyLoading||key!==geographyKey()||!['/','/topology'].includes(location.pathname))return;
  geography={key,nodes:new Map(),until:evidenceNow()+60000};
 }finally{
  clearTimeout(timer);
  if(request===geographyLoading){geographyLoading=null;if(key===geographyKey()&&['/','/topology'].includes(location.pathname))stableRender();}
 }
}
function topologyView(params, devices, now) {
 const locations = geography.key === geographyKey() && geography.until > now ? geography.nodes : new Map();
 return projectTopology(projection, devices, params, now, locations, topologyPreviewPair);
}

function topologyURL(params, key, value) {
 const query = new URLSearchParams(params);
 query.delete('pair');
 query.delete('link');
 if (key) query.set(key, value);
 return '/topology' + (query.size ? '?' + query : '');
}

const byteSize=trafficBytes;
const age=value=>{if(!value)return'—';const seconds=Math.max(0,Math.floor((Date.now()-new Date(value).getTime())/1000));if(seconds<60)return`${seconds}s`;if(seconds<3600)return`${Math.floor(seconds/60)}m`;if(seconds<86400)return`${Math.floor(seconds/3600)}h`;return`${Math.floor(seconds/86400)}d`};
function latestReport(device){return list(reports).filter(v=>v.device_id===device).sort((a,b)=>String(b.reported_at).localeCompare(String(a.reported_at)))[0]}
function trafficScope(scope){return scope==='network:'+projection.network_id?networkTrafficSummary(projection,histories):trafficSummary(projection,scope,histories.get('traffic:'+scope))}
function trafficFor(device=''){return trafficScope(device?'device:'+device:'network:'+projection.network_id)}
function trafficBars(summary,both=false,compact=false,endpoints=false){return trafficHistoryHTML(summary,both,compact,endpoints)}
function componentRows(device,report){
 const coordinate=value=>value?`<span class="mono">${esc(value.version)}</span><small class="mono">${esc(value.artifact_digest||'Digest unavailable')}</small>`:'—';
 const label={unavailable:'Expectation unavailable',unconfigured:'No expectation set',missing:'No component readback',unknown:'Digest unavailable',reported_match:'Reported coordinates match',reported_mismatch:'Reported coordinates differ'};
 return componentComparisons(device,report).map(row=>`<tr data-component="${esc(row.component_id)}" data-platform="${esc(row.platform)}"><td>${esc(row.component_id)}<small>${esc(row.platform)}</small></td><td>${row.expected?coordinate(row.expected):'Not set'}</td><td>${coordinate(row.actual)}</td><td><span class="${row.result==='reported_mismatch'?'bad':'dim'}">${label[row.result]}</span><small>${reportIsCurrent(report,evidenceNow())?'Current report':'Historical report'} · ${esc(when(report?.reported_at))}</small></td></tr>`).join('');
}
function deploymentFor(device){return list(projection.deployments).find(v=>v.device===device)}

let overviewEvents=null,overviewEventsLoading=null;
function overviewEventKey(){return projection.network_id+'\0'+projection.control_config_id}
async function loadOverviewEvents(){
 if(location.pathname!=='/'||overviewEventsLoading||overviewEvents?.key===overviewEventKey())return;
 const key=overviewEventKey(),controller=new AbortController;overviewEventsLoading=controller;
 const until=evidenceNow(),query=new URLSearchParams({from:new Date(until-3600000).toISOString(),until:new Date(until).toISOString()});
 try{const data=await api('/api/control/ui/events?'+query,{signal:controller.signal});if(location.pathname==='/'&&key===overviewEventKey())overviewEvents={key,data}}
 catch(error){if(error.name!=='AbortError'&&location.pathname==='/'&&key===overviewEventKey())overviewEvents={key,error:error.message}}
 finally{if(overviewEventsLoading===controller){overviewEventsLoading=null;if(location.pathname==='/')stableRender()}}
}
function overview(target=app){
 const devices=currentDevices(projection),now=evidenceNow(),members=list(projection.members),paths=list(projection.paths),selected=paths.filter(currentSelection),traffic=trafficFor();
 const runtime=nodeRuntimeCounts(devices,now),configured=devices.filter(device=>device.authorized&&list(device.expected_components).length),matched=configured.filter(device=>appliedReadback(device,now)==='reported_match'),readback=configured.length?`${matched.length} / ${configured.length}`:'Unknown';
 const probes=selected.filter(path=>list(path.targets).length),available=probes.filter(path=>path.availability==='available').length,unavailable=probes.filter(path=>path.availability==='unavailable').length,unknown=probes.length-available-unavailable;
 const focused=devices.find(device=>device.id===projection.local_node_id&&paths.some(path=>path.device===device.id))||devices.find(device=>selected.some(path=>path.device===device.id))||devices.find(device=>device.roles.includes('access'));
 const deviceRows=devices.map(device=>{const usage=trafficFor(device.id),state=nodeRuntimeState(device,now);return `<tr data-node-row="${esc(device.id)}"><td><a class="mono" href="/devices/${encodeURIComponent(device.id)}" data-nav><span class="runtime-dot ${state}"></span>${esc(device.name||device.id)}</a></td><td>${device.conflicted?'conflicted':device.authorized?'effective':esc(device.enrollment||'pending')}</td><td class="mono" data-traffic-scope="${esc(usage.scope||'')}">${byteSize(usage.rx)} / ${byteSize(usage.tx)}</td><td>${runtimeBadge(state)}</td></tr>`}).join('');
 const pathRows=list(projection.services).map(service=>{const chosen=selected.filter(path=>path.device===focused?.id&&path.service_id===service.id),value=chosen.length===1?chosen[0]:null,target=list(projection.targets).find(target=>target.target_kind==='service'&&target.target_id===service.id),query=new URLSearchParams({service:service.id,...(focused?{device:focused.id}:{})});return `<tr><td><a class="mono" href="/routing?${esc(query)}" data-nav>${esc(service.name||service.id)}</a></td><td title="${esc(value?pathLabel(value):'No current signed selection')}">${value?value.final_exit==='direct'?'Direct':`via ${esc(devices.find(device=>device.id===value.final_exit)?.name||value.final_exit)}`:paths.some(path=>path.device===focused?.id&&path.service_id===service.id)?'none · no current selection':'none · no grant'}</td><td>${badge(value?.availability||'unknown')}</td><td>${target?.conflicted?'conflict':target?.deleted?'removed':'effective'}</td></tr>`}).join('');
 const catalog = list(projection.releases), facts = list(projection.fact_frontier);
 const eventData = overviewEvents?.key === overviewEventKey() ? overviewEvents : null;
 const cutoff = eventData?.data?.query?.until;
 const eventRows = list(eventData?.data?.events).slice(0,3).map(event => `
  <a class="overview-event-item" href="/events?object=${encodeURIComponent(event.subject)}" data-nav title="Received ${esc(event.at)} · ${esc(event.source)}">
    <i class="event-dot ${event.kind==='conflict'?'problem':event.kind==='runtime'?'pending':''}"></i>
    <time class="mono" datetime="${esc(event.at)}">${esc(new Date(event.at).toISOString().slice(11,19))}</time>
    <span>${esc(event.detail||event.subject)}</span>
  </a>`).join('');
 target.className = 'network-page page-overview';
 target.innerHTML = `
  <div class="heading overview-heading network-heading">
    <div><h1>Network overview</h1><p>Current device reports, service paths and deployments.</p></div>
    <div class="overview-health">${runtimeIndicator(runtime)}<span>${runtimeSummary(runtime)}</span></div>
  </div>
  <div class="steps">
    <div class="step"><span class="label">Devices</span><b>${devices.length}</b><span class="tiny dim">Registered identities</span></div>
    <div class="step"><span class="label">Control members</span><b>${members.length}</b><span class="tiny dim">Verified member chain</span></div>
    <div class="step"><span class="label">Business probes</span><b>${probes.length?`${available} available`:'Unknown'}</b><span class="tiny dim">${unavailable?`${unavailable} unavailable · `:''}${probes.length?`${unknown} unknown · selected Service paths`:'No current selected probe scope'}</span></div>
    <div class="step"><span class="label">Applied readback</span><b>${readback}</b><span class="tiny dim">Matching current reports</span></div>
  </div>
  <div class="overview-panels">
    <div class="overview-main">
      <section class="card overview-topology-card"><div class="overview-graph">${topologyHTML(topologyView(new URLSearchParams(location.search),devices,now),'overview-topology')}</div></section>
      <section class="card overview-list-card overview-devices">
        <div class="panel-heading"><h2>${headingIcon('devices')}Devices</h2><span class="tiny dim">Observed interface counters · 24h</span></div>
        ${table(['Device','Authorization','WG RX / TX','Runtime'],deviceRows)}
      </section>
    </div>
    <div class="overview-side">
      <section class="card overview-compact-card">
        <div class="panel-heading"><h2>${headingIcon('traffic')}WG sent packets</h2><span class="tiny dim">Peer TX deltas · 24h</span></div>
        <div class="traffic-compact-body">
          <div><span class="label">Observed WG TX</span><div class="metric">${byteSize(traffic.tx)}</div><p class="tiny dim">${traffic.covered} / 24 h with deltas</p><small class="dim">Unobserved intervals: unknown</small></div>
          ${trafficBars(traffic,false,true)}
        </div>
      </section>
      <section class="card overview-compact-card">
        <div class="panel-heading"><h2>${headingIcon('releases')}Release and application</h2><a class="tiny" href="/deployments" data-nav>Device versions</a></div>
        <dl class="overview-release-body">
          <div><dt>Signed catalog</dt><dd class="${catalog.length?'ok':'unknown'}">${catalog.length?'Verified':'Unknown'}</dd></div>
          <div><dt>Expected components applied</dt><dd>${configured.length?`${matched.length} of ${configured.length} devices`:'No expectation set'}</dd></div>
        </dl>
      </section>
      <section class="card overview-frontiers">
        <div class="panel-heading"><h2>${headingIcon('sync')}Known issuer frontiers</h2><span class="tiny dim">Local verified sequences</span></div>
        <div class="overview-frontier-list">${facts.map(value=>`<span class="mono" title="${esc(value.key_id)} · ${esc(value.tip_material_id)}">${esc(short(value.key_id))} · ${esc(value.sequence)}</span>`).join('')||'<span class="dim">No ordinary fact frontier</span>'}<span class="dim">Peer delivery: unknown</span></div>
      </section>
      <section class="card overview-list-card">
        <div class="panel-heading"><h2>${headingIcon('routing')}Service paths</h2><span class="tiny dim">${focused?'Device · '+esc(focused.name||focused.id):'No access device selected'}</span></div>
        ${table(['Service','Selection','Business','Intent'],pathRows)}
      </section>
      <section class="card overview-events">
        <div class="panel-heading"><h2>${headingIcon('events')}Recent events</h2>
          <small class="tiny dim" data-overview-event-window title="${esc(cutoff||'Query pending')}">past hour${cutoff?' · as of '+esc(new Date(cutoff).toISOString().slice(11,16))+' UTC':''}</small>
          <a class="tiny" href="/events" data-nav>View all events</a>
        </div>
        <div class="overview-event-list">${eventRows||`<span class="dim">${eventData?.error?'Recent reception history unavailable.':eventData?'No events in this reception window.':'Loading recent reception history…'}</span>`}</div>
      </section>
    </div>
  </div>`;
 queueMicrotask(loadOverviewEvents);
}

function devicesPage(){
 if(new URLSearchParams(location.search).get('new')==='1'){addDevicePage();return}
 const params=new URLSearchParams(location.search),all=currentDevices(projection),now=evidenceNow(),runtime=nodeRuntimeCounts(all,now),search=(params.get('q')||'').toLowerCase(),role=params.get('role')||'',platform=params.get('platform')||'',state=params.get('runtime')||'',group=params.get('group')||'';
 const filtered=all.filter(device=>{
  const policies=list(device.policy_ids).map(id=>list(projection.policies).find(p=>p.id===id)).filter(Boolean);
  const text=[device.id,device.name,device.platform,...list(device.roles),...list(device.policy_ids),...policies.flatMap(p=>[p.name,p.service_id,list(projection.services).find(s=>s.id===p.service_id)?.name])].join(' ').toLowerCase();
  return (!search||text.includes(search))&&(!role||device.roles.includes(role))&&(!platform||device.platform===platform)&&(!state||nodeRuntimeState(device,now)===state)&&(group!=='control'||device.roles.includes('control'))&&(group!=='attention'||device.conflicted||device.component_error||nodeRuntimeState(device,now)==='error');
 });
 const href=changes=>{const next=new URLSearchParams(params);for(const [key,value] of Object.entries(changes))value?next.set(key,value):next.delete(key);return '/devices'+(next.size?'?'+next:'')};
 const rows=filtered.map(device=>{
  const state=nodeRuntimeState(device,now),carrier=list(projection.links).filter(link=>link.from===device.id||link.to===device.id),observed=carrier.filter(link=>link.availability!=='unknown').length;
  const authorization=device.conflicted?'conflicted':device.authorized?'effective':device.enrollment||'pending';
  const policies=deviceAccessSummaryHTML(projection,device,now);
  const report=device.evidence,current=reportIsCurrent(report,now),reason=current?'runtime fresh':report?.freshness==='clock_unknown'?'report time needs checking':device.last_report_at?'runtime stale':'runtime missing';
  return `<tr data-node-row="${esc(device.id)}"><td><a href="/devices/${encodeURIComponent(device.id)}" data-nav><span class="runtime-dot ${state}"></span><b class="mono">${esc(device.name||device.id)}</b></a><small>${esc(device.platform||'Platform not reported')}${device.roles.includes('control')?' · member':''}</small></td><td>${device.roles.map(role=>`<div>${esc(role.replaceAll('_',' '))}</div>`).join('')}<small class="${device.authorized?'ok':'dim'}">Authorization · ${esc(authorization)}</small></td><td>${policies}</td><td><span class="${state==='running'?'ok':state==='error'?'bad':'dim'}">Runtime: ${state}</span><small>${reason}</small><small>${observed} / ${carrier.length} links observed</small>${nodeServiceReadbacks(device)}</td><td>${runtimeHistoryHTML(projection,device,histories.get('runtime:'+device.id),false)}</td><td>${trafficBars(trafficFor(device.id),true,true)}</td><td><a href="/devices/${encodeURIComponent(device.id)}" data-nav aria-label="Open ${esc(device.name||device.id)}">›</a></td></tr>`;
 }).join('');
 app.className='network-page page-devices';
 app.innerHTML=`<div class="heading network-heading">
  <div><h1>Devices</h1><p>Device status, service access and traffic trends in one place.</p></div>
  ${admin?'<a class="button primary" href="/devices?new=1" data-nav>＋ Add device</a>':''}
 </div><div class="steps node-steps"><div class="step"><span class="label">Device identities</span><b>${all.length}</b><small>same ID across roles</small></div><div class="step"><span class="label">Control members</span><b>${list(projection.members).length}</b><small>verified member chain</small></div><div class="step"><span class="label">Observed running</span><b>${runtime.running}</b><small>fresh runtime reports</small></div><div class="step"><span class="label">Runtime unknown</span><b>${runtime.unknown}</b><small>no inferred process state</small></div></div><div class="service-tabs inventory-tabs">${[['','All devices'],['control','Control members'],['attention','Needs attention']].map(([id,label])=>`<a href="${esc(href({group:id}))}" data-nav class="${group===id?'selected':''}">${label}</a>`).join('')}</div><section class="card node-inventory"><div class="panel-heading"><h2>${headingIcon('devices')}Device inventory</h2><span class="tiny dim">24h history · hourly samples</span></div><form class="inventory-filters" data-page-filter><input type="search" name="q" value="${esc(params.get('q')||'')}" placeholder="Search device, service or policy" aria-label="Search devices">${group?`<input type="hidden" name="group" value="${esc(group)}">`:''}<select name="role" aria-label="Role"><option value="">All roles</option>${['access','control','forward','internet_egress'].map(v=>`<option value="${v}" ${role===v?'selected':''}>${v.replaceAll('_',' ')}</option>`).join('')}</select><select name="platform" aria-label="Platform"><option value="">All platforms</option>${['android','linux','windows'].map(v=>`<option ${platform===v?'selected':''}>${v}</option>`).join('')}</select><select name="runtime" aria-label="Runtime"><option value="">All states</option>${['running','error','stopped','unknown'].map(v=>`<option ${state===v?'selected':''}>${v}</option>`).join('')}</select><button type="submit">Apply</button></form>${table(['DEVICE / PLATFORM','ROLES / AUTHORIZATION','ACCESS POLICIES','RUNTIME / EVIDENCE','STATUS · 24H','TRANSFER · 24H',''],rows)}<div class="inventory-foot"><span>
   <span class="inventory-key"><i class="runtime-dot running" aria-hidden="true"></i>Running sample</span> ·
   <span class="inventory-key"><i class="runtime-dot error" aria-hidden="true"></i>Reported failure</span> ·
   <span class="inventory-key"><i class="runtime-dot unknown" aria-hidden="true"></i>Unknown</span>
 </span><span>Status: last valid sample each hour, not continuous uptime.</span><span>Traffic: per-device scale · gaps are unknown</span></div></section>`;
}

// Only the visible page owns these disposable query results. Pending reads are
// bounded and cancelled when their identity/authorization or page is replaced.
function visibleHistories(){
 const wanted=new Map(),visible=selector=>[...app.querySelectorAll(selector)].filter(node=>!node.closest('[hidden],details:not([open])')&&node.getClientRects().length>0);
 const traffic=node=>{const scope=node.dataset.trafficScope,scopes=scope==='network:'+projection.network_id?list(projection.devices).filter(device=>device.authorized).map(device=>'device:'+device.id):[scope];for(const value of scopes){const request=trafficHistoryRequest(projection,value);if(request)wanted.set('traffic:'+value,request)}};
 const link=id=>{const value=list(projection.links).find(v=>v.id===id);if(value?.authorized&&value.spec_digest)wanted.set('link:'+id,{key:linkHistoryKey(projection,value),version:linkHistoryVersion(projection,value),url:'/api/control/ui/link-history?'+new URLSearchParams({link:id})})};
 for(const node of visible('[data-selected-link] [data-traffic-scope]'))traffic(node);
 for(const node of visible('[data-selected-link]'))link(node.dataset.selectedLink);
 for(const node of visible('[data-runtime-history]')){const device=list(projection.devices).find(v=>v.id===node.dataset.runtimeHistory);if(device?.authorized)wanted.set('runtime:'+device.id,{key:runtimeHistoryKey(projection,device),version:runtimeHistoryVersion(device),url:'/api/control/ui/runtime-history?'+new URLSearchParams({device:device.id})})}
 for(const node of visible('[data-link-history]'))link(node.dataset.linkHistory);
 for(const node of visible('[data-traffic-scope]'))traffic(node);
 return wanted;
}
function loadHistories(){
 clearTimeout(historyStartTimer);historyStartTimer=0;
 const wanted=visibleHistories();
 for(const [id,value]of histories)if(wanted.get(id)?.key!==value.key)histories.delete(id);
 for(const [id,value]of historyLoads)if(wanted.get(id)?.key!==value.key)value.controller.abort();
 // Missing scopes precede refreshes; completed reads move to the end. A new
 // report requests another read without cancelling the same authorized query.
 const order=new Map([...histories.keys()].map((id,index)=>[id,index]));
 const pending=[...wanted].filter(([id,value])=>!historyLoads.has(id)&&(!histories.has(id)||histories.get(id).version!==value.version));
 pending.sort(([a],[b])=>(order.get(a)??-1)-(order.get(b)??-1));
 const selected=new Set([...app.querySelectorAll('[data-selected-link]')].flatMap(node=>['link:'+node.dataset.selectedLink,'traffic:link:'+node.dataset.selectedLink]));
 // Give the first Overview read the remaining navigation budget, then let
 // another scope progress even if that first read is still pending.
 const firstBudget=location.pathname==='/'&&histories.size===0&&wanted.size>0?3000-performance.now():0,limit=firstBudget>0?1:2;
 if(firstBudget>0&&(pending.length||historyLoads.size))historyStartTimer=setTimeout(()=>{historyStartTimer=0;loadHistories()},Math.max(1,Math.ceil(firstBudget)));
 // Prefer the selected metrics in one slot; let the other continue the round.
 while(historyLoads.size<limit&&pending.length){
  const index=[...historyLoads.keys()].some(id=>selected.has(id))?0:Math.max(0,pending.findIndex(([id])=>selected.has(id)));
  const [id,{key,version,url}]=pending.splice(index,1)[0];
  const request={key,controller:new AbortController()};historyLoads.set(id,request);
  const current=()=>historyLoads.get(id)===request&&!request.controller.signal.aborted&&visibleHistories().get(id)?.key===key;
  const save=value=>{if(current()){histories.delete(id);histories.set(id,{key,version,...value})}};
  readHistory(url,request.controller.signal).then(data=>{if(id.startsWith('traffic:'))validateTrafficHistory(data,id.slice('traffic:'.length));save({data})}).catch(error=>save({error:error.message})).finally(()=>{const display=current();if(historyLoads.get(id)===request)historyLoads.delete(id);if(display){stableRender();scheduleEvidenceExpiry()}else queueMicrotask(loadHistories)});
 }
}
function retryHistory(id){const request=historyLoads.get(id);if(request){historyLoads.delete(id);request.controller.abort()}histories.delete(id)}
async function loadEnrollmentOptions(){try{enrollmentOptions=await api('/api/control/ui/enrollment-options')}catch{enrollmentOptions=null}if(location.pathname==='/devices'&&new URLSearchParams(location.search).get('new')==='1')render()}
function addDevicePage(){
 app.className='network-page page-enrollment';
 const options=enrollmentOptions;if(!options||projection.schema!==3){app.innerHTML=heading('Add Device','Authenticated enrollment options are not ready.')+'<button id="retry-enrollment" type="button">Retry</button>';return}
 const oldID=new URLSearchParams(location.search).get('replace'),old=list(projection.devices).find(d=>d.id===oldID),target=list(projection.targets).find(t=>t.target_kind==='device'&&t.target_id===oldID),review=target?.device_for_review,roles=old?list(old.roles):list(review?.responsibilities),eligible=roles.length===1&&roles[0]==='access'&&!old?.conflicted;
 if(oldID&&!eligible){app.innerHTML=heading('Replacement unavailable','Only a pure access identity can be replaced here. Use the ordinary delete and add operations for combined responsibilities.');return}
 const endpoints=list(options.endpoints),name=old?.name||review?.name||'',selected=old?.policy_ids||review?.policy_ids||[];
 app.innerHTML=heading(oldID?'Re-add access device':'Add device',oldID?'Replace the lost identity with a new access invitation. If the identity is still present, reconnect or resume its original join.':'Choose roles, then set up how the device joins.','','Devices › '+(oldID?'Re-add':'Add'))+`<form id="enrollment-form" ${draftAttributes()} data-options="${esc(JSON.stringify(options))}" data-transaction-id="${crypto.randomUUID()}" ${oldID?`data-replace-id="${esc(oldID)}"`:''}>${oldID?`<section class="replacement-review"><b>Old identity · ${esc(name||oldID)}</b><p class="mono">${esc(oldID)}</p><p>${target?.deleted&&!review?'This identity is permanently deleted locally. The new invitation and peer propagation must be read back separately.':'Nothing has changed yet. The old identity will be permanently deleted before the new invitation is issued.'}</p></section>`:''}<section class="enrollment-section enrollment-identity" aria-labelledby="enrollment-device-heading"><div class="enrollment-section-heading"><h2 id="enrollment-device-heading">${headingIcon('devices')}Device and roles</h2><p>Name the device and choose what it will do.</p></div><div class="field"><div class="sectionhead"><label for="enrollment-device-name">Device name</label><small class="dim">Unsaved · no invitation issued</small></div><input id="enrollment-device-name" name="name" required value="${esc(name)}"></div><fieldset class="field device-roles"><legend>Roles <small>Select one or more</small></legend>${[['access','Access','Use network services'],['forward','Forward','Relay traffic'],['internet_egress','Internet egress','Provide internet access'],['control','Control','Coordinate this network']].map(([role,label,description])=>`<label class="choice enrollment-role" ${oldID&&role!=='access'?'hidden':''}><input name="responsibility" type="checkbox" value="${role}" ${role==='access'?'checked':''} ${oldID?'disabled':''}><span><b>${label}</b><small>${description}</small></span></label>`).join('')}${oldID?'<input type="hidden" name="responsibility" value="access">':''}</fieldset></section>${nodeSetupFields(options)}<section class="enrollment-section enrollment-installation" aria-labelledby="enrollment-installation-heading"><div class="enrollment-section-heading"><h2 id="enrollment-installation-heading">${headingIcon('releases')}Installation</h2><p>Choose how this device joins the network.</p></div><div class="field"><label>Add using</label><select name="medium" class="sr-only" aria-hidden="true" tabindex="-1"><option value="qr">QR</option><option value="ssh">SSH</option><option value="sh">sh script</option></select><span data-qr-medium>QR invitation · access only</span><div class="delivery-modes" data-delivery-modes hidden>${['ssh','sh'].map(m=>`<button type="button" data-delivery-medium="${m}" aria-pressed="false">${m==='ssh'?'SSH':'sh script'}</button>`).join('')}</div><small class="dim" data-delivery-description>Generate an invitation to scan or import in Loom.</small><small data-control-join hidden>Control membership waits for the existing members’ automatic majority certificate.</small></div><section data-ssh-target hidden><div class="ssh-target-row"><div class="field"><label for="ssh-host">SSH IP address</label><input id="ssh-host" name="ssh_host" placeholder="192.0.2.10" autocomplete="off" required></div><div class="field"><label for="ssh-port">Port</label><input id="ssh-port" name="ssh_port" type="number" min="1" max="65535" value="22" required></div><div class="field"><label for="ssh-user">SSH user</label><input id="ssh-user" name="ssh_user" value="root" autocomplete="off" pattern="[A-Za-z_][A-Za-z0-9_.-]{0,63}" required></div><button type="button" data-ssh-check ${options.ssh?.available?'':'disabled'}>Check connection</button></div><div class="ssh-install-key"><div class="sectionhead"><label for="ssh-public-key">Control SSH public key</label><button type="button" data-copy-ssh-key ${options.ssh?.available?'':'disabled'}>Copy public key</button></div><textarea id="ssh-public-key" class="mono" readonly rows="2">${esc(options.ssh?.public_key||'')}</textarea><small>Connects from ${esc(controlName(options.issuer_control_id))}. Add this public key to the target user’s authorized_keys.</small><small class="mono">${esc(options.ssh?.fingerprint||'Installation key unavailable on this control.')}</small></div><div data-ssh-check-result role="status">${options.ssh?.available?'Enter the target address, then check the connection.':esc(sshReason(options.ssh?.error_code))}</div></section></section><section class="enrollment-section" data-device-access><div class="sectionhead"><h2>${headingIcon('ssot')}Available policies</h2>${policyCreateButton()}</div><div data-policy-choices>${policyChoices(selected)}</div></section><details class="invitation-settings"><summary>Invitation settings <small data-invitation-summary>15 minutes · ${esc(controlName(options.issuer_control_id))}</small></summary><div class="field"><label>New device ID</label><input name="device_id" required value="${crypto.randomUUID()}"><small>${oldID?'A new ID and device key. The old ID cannot be reused.':'Use an existing Node ID only for that control member’s first binding.'}</small></div><div class="field"><label>Invitation lifetime · hours</label><input name="lifetime_hours" type="number" min="0.25" step="0.25" required value="0.25"></div><div class="field"><label>Private bootstrap endpoint</label><select name="endpoint" required>${endpoints.map((v,i)=>`<option value="${i}">${esc(v.id)} · ${esc(v.host)} · generation ${esc(v.generation)}</option>`).join('')}</select></div><div class="field"><label>DNS resolvers (HTTPS URLs or IP addresses)</label><textarea name="dns_servers" rows="2">${esc(list(old?.dns_servers||review?.dns_servers||options.default_dns_servers).join('\n'))}</textarea></div></details>${oldID?'<section class="replacement-review"><b>The old identity will be permanently deleted</b><p>Deletion is accepted locally first. If issuing the invitation fails, the old identity stays deleted; retry this same request. Peer revocation, new joining and runtime are separate results.</p><label class="choice"><input type="checkbox" name="confirm_replace" required>I have lost the old identity and approve its permanent deletion.</label></section>':''}<div class="device-form-footer"><small data-device-selection-count></small><span id="enrollment-status" role="alert"></span><div class="enrollment-form-actions"><a href="${oldID?'/devices/'+encodeURIComponent(oldID):'/devices'}" data-nav>Cancel</a><button class="${oldID?'danger':'primary'}" type="submit" ${endpoints.length&&canOperate('invite.issue')&&(!oldID||canOperate('device.delete'))?'':'disabled'}>${oldID?'Delete old identity and issue QR':'Generate QR code'}</button></div></div></form>`;
 const form=document.querySelector('#enrollment-form');updateSSHForm(form);syncDevicePolicyChoices(form);form.addEventListener('invalid',event=>{for(let details=event.target.closest('details');details;details=details.parentElement?.closest('details'))details.open=true},true);
}

function sshAddress(form){return {host:form.elements.namedItem('ssh_host').value.trim(),port:Number(form.elements.namedItem('ssh_port').value),user:form.elements.namedItem('ssh_user').value.trim()}}
function sshDraft(form){const options=JSON.parse(form.dataset.options),setup=nodeSetupValue(form);return {target:{...sshAddress(form),host_key:form.sshHostKey?.key.public_key||'',client_key:options.ssh?.public_key||''},responsibilities:[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value).sort(),...(setup?{node_setup:setup}:{})}}
function sshAddressLabel(target){return target?`${target.user}@${target.host.includes(':')?'['+target.host+']':target.host}:${target.port}`:''}
function updateSSHForm(form){
 updateNodeSetup(form);
 const roles=[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value),pure=roles.length===1&&roles[0]==='access',medium=form.elements.namedItem('medium');
 for(const option of medium.options)option.disabled=pure?option.value!=='qr':option.value==='qr';
 if(pure)medium.value='qr';else if(medium.value==='qr')medium.value='ssh';
 form.querySelector('[data-ssh-target]').hidden=medium.value!=='ssh';
 for(const input of form.querySelectorAll('[name=ssh_host],[name=ssh_port],[name=ssh_user]'))input.disabled=medium.value!=='ssh';
 if(form.sshHostKey&&form.sshHostKey.address!==canonical(sshAddress(form))){form.sshHostKey=null;form.querySelector('[data-ssh-check-result]').textContent='Connection changed. Check the new host key and connection.'}
 form.querySelector('[data-qr-medium]').hidden=!pure;form.querySelector('[data-delivery-modes]').hidden=pure;
 for(const button of form.querySelectorAll('[data-delivery-medium]'))button.setAttribute('aria-pressed',button.dataset.deliveryMedium===medium.value?'true':'false');
 form.querySelector('[data-control-join]').hidden=!roles.includes('control');
 form.querySelector('[data-delivery-description]').textContent=pure?'Generate an invitation to scan or import in Loom.':medium.value==='ssh'?'Check the target, then install Loom.':'Copy a verified install command and run it on the target Linux device.';
 form.querySelector('[data-device-access]').hidden=!roles.includes('access');
 if(!form.submitting)form.querySelector('[type=submit]').textContent=form.dataset.replaceId?'Delete old identity and issue QR':medium.value==='ssh'?'Install via SSH':medium.value==='sh'?'Generate install command':'Generate QR code';
 let sameCheck=false;try{sameCheck=form.sshCheck?.key===canonical(sshDraft(form))}catch{}
 if(form.sshCheck&&!sameCheck){form.sshCheck=null;form.querySelector('[data-ssh-check-result]').textContent='Connection, roles or service settings changed. Check again.'}
}
function beginEnrollmentSubmission(form){
 const button=form.querySelector('[type=submit]'),disabled=button.disabled;
 const pending=({qr:'Generating QR code…',ssh:'Preparing SSH installation…',sh:'Generating install command…'})[form.elements.medium.value];
 form.setAttribute('aria-busy','true');
 button.disabled=true;
 button.innerHTML=`<span class="request-spinner" aria-hidden="true"></span>${esc(pending)}`;
 return ()=>{
  form.removeAttribute('aria-busy');
  button.disabled=disabled;
  updateSSHForm(form);
 };
}
function sshReason(code){return ({ssh_executor_unavailable:'SSH installation is unavailable on this control.',ssh_install_key_unavailable:'The SSH installation key is unavailable on this control.',ssh_install_key_changed:'The control SSH public key has changed. Reload this page and review the current key.',host_key_changed:'The target SSH host key has changed. Verify the new fingerprint before trying again.',host_key_unsupported:'This target did not provide a supported raw SSH host key.',authentication_failed:'The target rejected the control SSH key. Add the displayed public key to this user’s authorized_keys.',privilege_required:'This user needs root access or passwordless sudo.',remote_command_failed:'The remote command reported failure.',verified_installer_unavailable:'A verified public installer could not be read.',target_inspection_invalid:'The target did not return a valid installation inspection.',existing_device_identity:'The target already has a device identity.',existing_installation_unverified:'The existing installation requires a verified forward migration.',enrollment_identity_differs:'The target identity belongs to another invitation or network.',enrollment_identity_missing:'The original bound identity is missing; it cannot be recreated.',enrollment_not_executable:'This invitation is not available for execution on this control.',enrollment_binding_differs:'The target key or original request differs from the accepted binding.',device_no_longer_authorized:'This device is no longer authorized.',connection_interrupted:'The SSH connection was interrupted. The remote result is unknown.',connection_unconfirmed:'SSH could not confirm the remote result. Check connectivity, credentials and the pinned host key.',readback_exceeds_limit:'The target output exceeded the inspection limit; the result is unknown.',executor_unavailable:'The local SSH command could not start.',target_requires_linux:'The target reported an unsupported operating system; Linux is required.',target_architecture_unsupported:'The target reported an unsupported CPU architecture.',target_package_unavailable:'The target could not obtain a verified package for its architecture.',target_tool_missing:'The target is missing a required installation tool.',target_privilege_required:'The target requires root or passwordless sudo.',target_installer_unavailable:'The target could not download and verify the installer.',target_installation_running:'Another installation is still running on the target.',target_enrollment_incomplete:'Joining is incomplete; runtime activation was withheld.',target_runtime_unconfirmed:'The installer could not confirm the exact running service.',target_command_failed:'The remote command reported failure.',existing_trust_differs:'The existing installation trust differs from the selected package.',existing_trust_unavailable:'The existing installation trust cannot be read safely.',existing_package_unverified:'The existing accepted package could not be verified.',package_would_rollback_or_equivocate:'This package would roll back or replace different bytes in the accepted generation.'})[code]||'The target could not be checked. The current invitation and identity are preserved.'}
function sshInspectionHTML(result){
 const target=result.target,value=result.installation,identity=value.identity;
 const coordinates=sshAddressLabel(target);
 const existing=identity&&!identity.device_id?`<p>Saved enrollment identity: <span class="mono">${esc(identity.transaction_id)}</span>.</p><p>Network binding has not completed. Continue the original invitation to recover this identity; a new invitation cannot overwrite it.</p>`:identity?`<p>Existing device: <span class="mono">${esc(identity.device_id)}</span>. ${identity.joined?'A certified configuration is saved.':'The original identity is saved; joining is incomplete.'}</p>${identity.network_id===projection.network_id?`<a class="button" href="/devices/${encodeURIComponent(identity.device_id)}" data-nav>Manage existing device</a><a class="button" href="/devices/invites/${encodeURIComponent(identity.transaction_id)}" data-nav>Continue original enrollment</a>`:'<p>This identity belongs to another network. A new installation cannot overwrite it.</p>'}`:'<p>No existing device identity was found.</p>';
 return `<p>${esc(value.platform)} / ${esc(value.architecture)} · ${esc(coordinates)}</p>${existing}<p>${value.can_install?'Verified installation conditions passed.':`Installation unavailable: ${esc(sshReason(value.error_code))}`}</p>${nodeSetupCheckHTML(result.node_setup)}`;
}
async function checkSSHForm(form,button,confirmHost=false){
 const address=canonical(sshAddress(form)),output=form.querySelector('[data-ssh-check-result]');form.sshCheck=null;button.disabled=true;
 const current=()=>form.isConnected&&canonical(sshAddress(form))===address;
 if(confirmHost&&(!form.sshHostKey||form.sshHostKey.address!==address)){output.textContent='Connection changed. Check the new host key first.';button.disabled=false;return}
 try{
  if(!form.sshHostKey||form.sshHostKey.address!==address){
   output.textContent='Reading the target SSH host key…';
   const key=await api('/api/control/ui/ssh/host-key',{method:'POST',headers:{'Content-Type':'application/json'},body:address});if(!current())return;
   form.sshHostKey={address,key,trusted:false};
  }
  const host=form.sshHostKey;
  if(!host.trusted&&!confirmHost){output.innerHTML=`<p>Verify this host fingerprint with the target administrator before connecting.</p><p class="mono">${esc(host.key.fingerprint)}</p><button type="button" data-ssh-trust>Trust this host key and check</button>`;return}
  host.trusted=true;
  const request=sshDraft(form),key=canonical(request);output.textContent='Checking SSH access and the existing device identity…';
  const result=await api('/api/control/ui/ssh/check',{method:'POST',headers:{'Content-Type':'application/json'},body:key});
  if(!current())return;if(canonical(sshDraft(form))!==key){output.textContent='Connection or roles changed. Check the connection again.';return}
  form.sshCheck={key,result};output.innerHTML=sshInspectionHTML(result);
 }catch(error){if(current()){const code=error.message.trim();if(code==='host_key_changed')form.sshHostKey=null;output.textContent=code.startsWith('setup: ')?code.slice(7):sshReason(code)}}finally{if(form.isConnected)form.querySelector('[data-ssh-check]').disabled=!JSON.parse(form.dataset.options).ssh?.available;button.disabled=false}
}
async function startSSH(transaction){return api('/api/control/ui/invites/'+encodeURIComponent(transaction)+'/ssh',{method:'POST'})}
function sshDelivery(value){
 const observation=value.ssh_execution||{state:'unknown'},transaction=value.transaction;
 const action=value.ssh_executable&&observation.state!=='running'?`<button class="primary" data-ssh-execute="${esc(transaction.id)}">Check target and continue this invitation</button>`:'';
 return `<h3>SSH installation</h3><p>Target: <span class="mono">${esc(sshAddressLabel(transaction.ssh_connection)||(transaction.ssh_target?'Historical deployment alias: '+transaction.ssh_target:'No connection recorded for this invitation'))}</span></p><p>Execution: <strong data-ssh-state>${esc(observation.state)}</strong></p>${observation.error_code?`<p class="note" role="status">${esc(sshReason(observation.error_code))}${observation.exit_code?` · exit ${esc(observation.exit_code)}`:''}</p>`:''}${observation.state==='running'?'<p>The control is checking and installing on the target. You can close this page; execution continues.</p>':observation.state==='succeeded'?'<p>The installer and target identity were read back. Device authorization and runtime reports are shown separately.</p>':'<p>An absent execution result does not prove failure. Continuing first checks the target and preserves this invitation and its device identity.</p>'}${observation.inspection?'<h4>Last target inspection</h4>'+sshInspectionHTML(observation.inspection):''}${action}`;
}
// Keep whole QR modules intact when the delivery card or viewport changes.
// The PNG endpoint emits five source pixels per module, including its quiet zone.
function sizeInviteQR(frame){
 const image=frame.querySelector('img.qr'),note=frame.querySelector('.qr-size-note');if(!image?.naturalWidth)return;
 const modules=image.naturalWidth/5,scale=Math.min(5,Math.floor(frame.clientWidth/modules)),fits=scale>=2;
 image.style.display=fits?'block':'none';if(fits)image.style.width=(modules*scale)+'px';note.hidden=fits;
}
const inviteQRObserver=new ResizeObserver(entries=>{for(const entry of entries)sizeInviteQR(entry.target)});
document.addEventListener('load',event=>{if(event.target.matches?.('img.qr'))sizeInviteQR(event.target.closest('.qr-frame'))},true);
function observeInviteQR(){inviteQRObserver.disconnect();for(const frame of document.querySelectorAll('.qr-frame')){inviteQRObserver.observe(frame);sizeInviteQR(frame)}}
function inviteProjectionKey(id,value,source=projection){
 const device=list(source.devices).find(v=>v.enrollment_id===id);
 const target=list(source.targets).find(v=>v.target_kind==='invite'&&v.target_id===id);
 return canonical({enrollment:device?.enrollment||'',facts:list(target?.material_ids),conflicted:!!target?.conflicted,deleted:!!target?.deleted,
  report:value?.transaction.node_setup?String(device?.evidence?.report_sequence||''):''});
}
// A newly issued QR may reach its page before the network snapshot includes it.
// Once that projection names the same open original, both reads describe one invitation.
function matchesOpenInvite(value){
 if(value.state!=='open'||value.transaction.medium!=='qr')return false;
 const {id,device_id}=value.transaction;
 const device=list(projection.devices).find(v=>v.enrollment_id===id);
 const target=list(projection.targets).find(v=>v.target_kind==='invite'&&v.target_id===id);
 return device?.id===device_id&&device.enrollment==='open'&&target&&!target.conflicted&&!target.deleted&&
  target.material_ids.length===1&&target.material_ids[0]===value.material_id;
}
function cachedInvite(id){
 const cached=inviteCache.get(id);
 if(!cached)return null;
 const key=inviteProjectionKey(id,cached.value);
 if(cached.key===key)return cached.value;
 if(matchesOpenInvite(cached.value)){
  inviteCache.set(id,{key,value:cached.value});
  return cached.value;
 }
 return null;
}
function loadInvite(id,onError){
 if(inviteLoads.has(id))return;
 const source=projection;
 inviteLoads.add(id);
 api('/api/control/ui/invites/'+encodeURIComponent(id)).then(value=>{
  inviteLoads.delete(id);
  const key=inviteProjectionKey(id,value);
  if(key===inviteProjectionKey(id,value,source)||matchesOpenInvite(value))inviteCache.set(id,{key,value});
  if(location.pathname==='/devices/invites/'+encodeURIComponent(id)||location.pathname==='/devices/'+encodeURIComponent(value.transaction.device_id))stableRender();
 }).catch(error=>{inviteLoads.delete(id);onError(error)});
}
function completedInviteRecord(body,medium='',actions=''){
 return `<section id="device-enrollment">
  <details class="device-disclosure" id="device-joining-record">
   <summary>Joining record <small><span data-enrollment-state>completed</span>${medium?' · '+esc(medium):''}</small></summary>
   <div class="device-disclosure-body">${body}</div>
  </details>
  ${actions}
 </section>`;
}
function deviceInvite(device,showDelivery=false){
 const id=device.enrollment_id;if(!id)return '';
 const value=cachedInvite(id);
 if(!value){
  loadInvite(id,error=>toast(error.message,true));
  const loading=`<p class="dim">Loading authenticated transaction…</p><button data-invite-refresh="${esc(id)}">Refresh transaction</button>`;
  if(!showDelivery&&device.enrollment==='completed')return completedInviteRecord(loading);
  return `<section id="device-enrollment"><h2>${headingIcon('devices')}Invitation and joining</h2><p data-enrollment-state>${esc(device.enrollment||'unknown')}</p>${loading}</section>`;
 }
 return inviteDetails(value,showDelivery);
}
function inviteDetails(value,showDelivery=true){
 const transaction=value.transaction,id=transaction.id,delivery=(value.state==='open'&&value.invite&&Date.now()<value.expires_at)||(transaction.medium==='sh'&&value.shell_continuation&&value.shell_command),policies=list(transaction.policy_ids).map(id=>list(projection.policies).find(p=>p.id===id)?.name||id);
 const content=transaction.medium==='ssh'?sshDelivery(value):delivery&&showDelivery?`${transaction.medium==='qr'?(value.qr_available&&value.qr_png?`<div class="qr-frame"><img class="qr" src="data:image/png;base64,${esc(value.qr_png)}" alt="One-time enrollment QR"><p class="note qr-size-note" hidden>Open the full-size QR to scan.</p><a class="button" href="/api/control/ui/invites/${encodeURIComponent(id)}/qr.png" target="_blank" rel="noopener">Open full-size QR</a></div>`:`<p class="note" role="status">${esc(value.delivery_error||'The enrollment QR could not be rendered. Refresh the invitation to retry.')}</p>`):''}${transaction.medium==='sh'?(value.shell_command?`<div class="sectionhead"><h3>Install command</h3><button class="primary" data-copy-install-command>Copy command</button></div><textarea id="invite-command" class="mono" readonly rows="16" aria-label="Complete install command">${esc(value.shell_command)}</textarea><p class="note">This command contains the invitation and may be saved in terminal history. Paste the complete block once into a root shell on the target Linux machine.</p>`:`<p class="note" role="status">${esc(value.delivery_error||'A verified public installer is unavailable.')}</p>`):''}${value.state==='open'?`<details class="invitation-file" ${transaction.medium==='qr'&&!value.qr_available?'open':''}><summary>Copy or download the invitation link</summary><div class="field"><label>Invitation link</label><input id="invite-uri" readonly value="${esc(value.invite)}"></div><button data-copy-invite>Copy invite</button><a class="button" href="/api/control/ui/invites/${encodeURIComponent(id)}/download" download>Download invite</a></details>`:''}`:delivery?`<a href="/devices/invites/${encodeURIComponent(id)}" data-nav>Open ${transaction.medium==='qr'?'QR invitation':'install command'} →</a>`:'<p class="dim">This transaction cannot issue another fresh invitation.</p>';
 const record=!showDelivery&&value.state==='completed';
 const medium=({qr:'QR',ssh:'SSH',sh:'Shell script'})[transaction.medium]||transaction.medium;
 const addedUsing=sshAddressLabel(transaction.ssh_connection)||transaction.ssh_target||controlName(transaction.issuer_control_id);
 const requestedPolicies=(record||showDelivery)&&policies.length?
  `<ul class="${record?'device-joining-policies':'invitation-policies'}">${policies.map(name=>`<li>${esc(name)}</li>`).join('')}</ul>`:
  esc(policies.join(', ')||'None');
 const facts=`<dl class="device-facts">
  ${record?'':`<dt>Device ID</dt><dd class="mono">${esc(transaction.device_id)}</dd>`}
  <dt>Requested roles</dt><dd>${esc(transaction.responsibilities.join(' + '))}</dd>
  <dt>${record?'Requested policies':'Policies'}</dt><dd>${requestedPolicies}</dd>
  <dt>Added using</dt><dd>${esc((record?medium:transaction.medium)+' · '+addedUsing)}</dd>
  <dt>Device key</dt><dd>${['bound','completed'].includes(value.state)?'Bound · accepted by the issuer':'Not bound'}</dd>
  ${record?'':`<dt>Joining</dt><dd>${esc(value.state)}${value.state==='bound'&&value.member_enrollment?' · waiting for the member majority certificate':''}</dd>`}
  <dt>${record?'Invitation expiry':'Expires'}</dt><dd>${esc(when(value.expires_at))}</dd>
 </dl>`;
 const conflict=value.identity_conflicted?'<p class="note">Conflicting identities have paused access. A bound control invitation needs a member majority to cancel.</p>':'';
 const refresh=`<button data-invite-refresh="${esc(id)}">Refresh transaction</button>`;
 const services=nodeCertificateDelivery(value,list(projection.devices).find(v=>v.id===transaction.device_id),list(projection.links));
 const termination=invitationTermination(value);
 if(record){
  const execution=transaction.medium==='ssh'?`<div class="device-ssh-record">${content}</div>`:'';
  return completedInviteRecord(conflict+facts+execution+refresh,medium,services+termination);
 }
 return `<section id="device-enrollment">
  <div class="sectionhead"><h2>${headingIcon('devices')}${showDelivery?'This addition':'Joining & execution'}</h2><span class="badge" data-enrollment-state>${esc(value.state)}</span></div>
  ${conflict}${facts}
  <div class="device-open-section ${transaction.medium==='qr'&&showDelivery?'qr-delivery':''}">${content}${services}</div>
  <div class="invitation-actions">
   <p class="dim">${value.state==='open'?'No join request has reached this control. The device is not authorized.':value.state==='completed'?'Joining stays completed. Configuration, runtime and Service business each need their own readback.':'The original transaction and identity are preserved.'}</p>
   ${refresh}
  </div>
  ${termination}
 </section>`;
}

function invitePage(id){
 const device=list(projection.devices).find(v=>v.enrollment_id===id);
 app.className='network-page page-enrollment';
 const value=cachedInvite(id);
 const title=device?.name||device?.id||value?.transaction.name||value?.transaction.device_id;
 const link=device?`<a class="button primary" href="/devices/${encodeURIComponent(device.id)}" data-nav>Continue in device details</a>`:
  '<a class="button" href="/devices" data-nav>Back to nodes</a>';
 if(value){
  app.innerHTML=heading('Device invitation',esc(title))+inviteDetails(value)+`<div class="device-form-footer">${link}</div>`;
  return;
 }
 app.innerHTML=heading('Device invitation',title?esc(title):'Loading authenticated transaction…')+
  '<section id="device-enrollment"><p class="dim" role="status">Loading authenticated transaction…</p></section>';
 const onPage=()=>location.pathname==='/devices/invites/'+encodeURIComponent(id);
 loadInvite(id,error=>{
  if(onPage())app.innerHTML=heading('Invitation unavailable',esc(error.message))+`<button data-invite-refresh="${esc(id)}">Retry</button>`;
 });
}
function deviceJoiningState(device){
 const cached=cachedInvite(device.enrollment_id);if(cached)return cached.state;
 return ['open','bound','completed','expired','cancelled'].includes(device.enrollment)?device.enrollment:'unknown';
}
function deviceTrafficHTML(traffic){
 const empty=traffic.data&&!traffic.known&&!traffic.error;
 const chart=traffic.known&&!traffic.error;
 return `<section class="device-open-section device-traffic">
  <div class="sectionhead"><h2>${headingIcon('traffic')}WG interface traffic</h2><small class="dim">Last 24 hours</small></div>
  ${empty?`<p class="device-traffic-empty dim" data-traffic-scope="${esc(traffic.scope)}">No valid WG counter intervals in this period.</p>`:trafficBars(traffic,true,true)}
  ${chart?`<div class="device-traffic-axis" title="As of ${esc(when(traffic.data.until))}"><span>24h ago</span><span>12h</span><span>now</span></div>
   <p class="device-traffic-coverage dim">${traffic.covered} / 24 hours with valid intervals</p>`:''}
 </section>`;
}
function deviceAccessResult(device,saved,url){
 const target=list(projection.targets).find(value=>value.target_kind==='device'&&value.target_id===device.id);
 const effective=!target?.deleted&&!target?.conflicted&&target?.material_ids.length===1&&target.material_ids[0]===saved.material;
 const now=evidenceNow(),report=device.evidence,current=effective&&reportIsCurrent(report,now);
 const applied=current&&report.runtime?.applied_view_digest===report.view_digest;
 const paths=applied?list(projection.paths).filter(path=>path.device===device.id&&path.selected&&path.current_until>now&&path.availability!=='unknown'):[];
 const knownPolicies=list(projection.policies);
 const before=new Set(saved.before),after=new Set(saved.after);
 const removed=saved.before.filter(id=>!after.has(id)),added=saved.after.filter(id=>!before.has(id));
 const grants=(ids,empty)=>ids.map(id=>{
  const policy=knownPolicies.find(value=>value.id===id),service=list(projection.services).find(value=>value.id===policy?.service_id);
  return `<li>${policy?`<a href="/policies?policy=${encodeURIComponent(id)}" data-nav>${esc(policy.name||id)}</a>`:`<span class="mono">${esc(id)}</span>`}${service?`<small>${esc(service.name||service.id)}</small>`:''}</li>`;
 }).join('')||`<li class="dim">${empty}</li>`;
 const readback=[
  ['Device authorization',effective?'Saved grant is current on this control':target?.conflicted?'Conflicting device changes':'Current authorization has changed',effective?'Effective':'Review current grant',effective?'ok':'warn'],
  ['Other controls',list(projection.members).length>1?'Peer receipt for this grant is unconfirmed':'Single control',list(projection.members).length>1?'Unknown':'—','dim'],
  ['Device configuration',applied?'Verified view · '+short(report.view_digest):'Awaiting application of the current configuration',applied?'Reported applied':'Unknown',applied?'ok':'warn'],
  ['Runtime',current?'Signed device report · '+when(report.reported_at):'Awaiting a fresh report for this configuration',current?nodeRuntimeState(device,now):'Unknown',current?'':'warn'],
  ['Service targets',paths.length?paths.map(path=>{const service=list(projection.services).find(value=>value.id===path.service_id);return (service?.name||path.service_id)+' · '+path.availability}).join(' · '):'Awaiting target results for the current configuration',paths.length?'Reported':'Unknown',paths.length?'':'warn']
 ];
 app.innerHTML=`<div class="network-heading access-result-heading"><a class="tiny" href="/devices" data-nav>Devices</a> <span class="tiny dim">› ${esc(device.name||device.id)} › Save result</span><h1>Device access saved</h1><p>${esc(device.name||device.id)}</p></div>
 <section class="card access-result">
  <div class="panel-heading"><h2>${headingIcon('ssot')}Save status</h2></div>
  <dl class="access-result-columns"><div><dt>Local acceptance</dt><dd class="ok">Saved on ${esc(saved.control)}</dd></div><div><dt>Device application</dt><dd class="${applied?'ok':'warn'}">${applied?'Reported applied':'Unknown'}</dd></div></dl>
  <div class="panel-heading access-result-section"><h2>${headingIcon('routing')}Grant change</h2><span class="tiny dim">${before.size} → ${after.size} policies</span></div>
  <div class="access-result-columns"><div><span class="label">Removed from grant</span><ul>${grants(removed,'No policies removed')}</ul></div><div><span class="label">Added to grant</span><ul>${grants(added,'No policies added')}</ul></div></div>
  <div class="panel-heading access-result-section"><h2>${headingIcon('events')}Save and application readback</h2></div>
  ${table(['Readback','Evidence','Result'],readback.map(([name,evidence,result,tone])=>`<tr><td>${name}</td><td>${esc(evidence)}</td><td class="${tone}">${esc(result)}</td></tr>`).join(''))}
  <div class="access-result-actions"><a class="button primary" href="${url}?section=access" data-nav>Back to device</a></div>
 </section>`;
}
function devicePage(id){
 const device=list(projection.devices).find(value=>value.id===id);
 if(!device){
  app.innerHTML=heading('Device not found','The certified projection has no such identity.');
  return;
 }
 const url='/devices/'+encodeURIComponent(id),params=new URLSearchParams(location.search),edit=params.get('edit');
 const saved=history.state?.deviceAccessResult;
 if(params.get('result')==='access'&&saved?.device===id){
  app.className='network-page page-enrollment';
  deviceAccessResult(device,saved,url);
  return;
 }
 app.className='network-page '+(edit?'page-enrollment':'page-device');
 if(edit){
  app.innerHTML=heading(edit==='identity'?'Edit device authorization':'Edit access policies',(device.name||id)+' · configure the Policies this device may choose.','','DEVICES / ACCESS')+'<div id="device-access-editor"></div>';
  return;
 }

 const now=evidenceNow(),roles=list(device.roles),platform=device.platform||'Platform not identified';
 const hasAccess=roles.includes('access'),hasForwarding=roles.some(role=>['forward','internet_egress'].includes(role)),isControl=roles.includes('control');
 const policyGroups=devicePolicyGroups(projection,device);
 const policyCount=list(device.policy_ids).length,serviceCount=policyGroups.filter(group=>group.service).length;
 const sections=[['overview','Overview']];
 if(hasAccess)sections.push(['access','可选策略集合',`${policyCount} ${policyCount===1?'policy':'policies'} · ${serviceCount} ${serviceCount===1?'service':'services'}`]);
 if(hasForwarding)sections.push(['forward','Forwarding & LAN']);
 sections.push(['identity','Identity & actions']);
 const section=sections.some(([part])=>part===params.get('section'))?params.get('section'):'overview';
 const href=part=>url+'?section='+part;
 const paths=list(projection.paths).filter(value=>value.device===id),report=latestReport(id);
 const current=reportIsCurrent(report,now),runtime=report?.runtime?{...report.runtime,state:device.runtime_state}:null;
 const configApplied=current&&runtime?.applied_view_digest&&runtime.applied_view_digest===report.view_digest;
 const runtimeState=nodeRuntimeState(device,now);
 const authorization=device.conflicted?'Conflicted':device.authorized?'Effective':'Not authorized';
 const authorizationTone=device.conflicted?'bad':device.authorized?'ok':'dim';
 const joining=deviceJoiningState(device);
 const joiningLabel=({open:'Pending join',bound:'Identity bound',completed:'Joined',expired:'Invitation expired',cancelled:'Invitation cancelled'})[joining]||'Joining status unknown';
 const waiting=list(device.waiting_for).join(', ');
 const joiningProgress=({open:'Waiting for the device to claim this invitation.',bound:waiting||'Waiting for joining authorization.'})[joining];
 const inviteRecord=deviceInvite(device);

 const accessGroups=policyGroups.map(group=>{
  const service=group.service;
  const rows=group.items.map(({id:pid,policy:p,available})=>{
   const selected=paths.filter(path=>path.service_id===service?.id&&path.policy_id===pid&&currentSelection(path));
   return `<tr data-policy-access-row="${esc(pid)}"><td><a href="/policies?policy=${encodeURIComponent(pid)}" data-nav>${esc(p?.name||pid)}</a><small>${p?.action==='deny'?'Deny this Service':available?'Existing shared Policy':'Unavailable reference'}</small></td><td data-policy-current-business>${device.authorized?badge(selected.length===1?selected[0].availability:'unknown'):'Not currently authorized'}</td><td>${policyRuntimeHTML(p||{id:pid},{projection,deviceID:id,now})}</td></tr>`;
  }).join('');
  const description=!service?'Review these references before assigning access.':service.kind==='local_network'?'Shared LAN · '+service.local_network.virtual_prefix:service.restrict_to_probe_targets?'Internet · probe targets only':'Ordinary Internet';
  return `<section class="device-policy-group" data-device-policy-service="${esc(service?.id||'')}" data-policy-group-kind="${esc(service?.kind||'unavailable')}"><div class="device-policy-group-heading"><div><h3>${service?`<a href="/services?service=${encodeURIComponent(service.id)}" data-nav>${esc(service.name||service.id)}</a>`:'Unavailable references'}</h3><small>${esc(description)}</small></div><span class="dim">${group.items.length} ${group.items.length===1?'policy':'policies'}</span></div>${table(['POLICY','CURRENT BUSINESS','PATH OPTIONS'],rows)}</section>`;
 }).join('')||'<p class="dim">No policies assigned.</p>';
 const servicePaths=policyGroups.filter(group=>group.service).map(({service,items})=>{
  const chosen=paths.filter(value=>value.service_id===service.id&&items.some(item=>item.available&&item.id===value.policy_id)&&currentSelection(value));
  return `<section class="device-service-path" data-device-service-path="${esc(service.id)}"><div class="sectionhead"><div><b>${esc(service.name||service.id)}</b><small>${service.kind==='local_network'?'Shared LAN':service.kind==='node'?'Node service':'Internet'}</small></div><a href="/routing?${new URLSearchParams({device:id,service:service.id})}" data-nav>View live paths →</a></div><p>${chosen.length===1?esc(pathLabel(chosen[0])):'Unknown · no current selected path'}</p><small>${chosen.length===1?badge(chosen[0].availability):'Awaiting path and business results for the current configuration.'}</small></section>`;
 }).join('');
 const resources=list(runtime?.resources).map(resource=>`<tr><td>${resource.public_key?'WG listener':'TLS listener'}</td><td class="mono">${esc(resource.resource_id)}<small>${esc(resource.listener_id)}</small></td><td>${current?'Current signed listener readback':'Historical listener readback'}</td><td>${current?esc(runtime.state):'Unknown'}<small>A listener report is not transport availability</small></td></tr>`).join('');
 const links=list(projection.links).filter(link=>link.from===id||link.to===id).map(link=>`<tr><td>Relay link</td><td><a href="/topology?link=${encodeURIComponent(link.id)}" data-nav>${esc(link.id)}</a><small>${esc(link.from+' → '+link.to)}</small></td><td>${esc(link.transport)} · ${esc(short(link.spec_digest))}</td><td>${badge(link.availability)}${linkHistoryHTML(projection,link,histories.get('link:'+link.id))}</td></tr>`).join('');
 const linkRows=list(report?.links).map(value=>`<tr><td class="mono">${esc(value.interface)}</td><td class="mono">${esc(value.peer)}</td><td>${badge(value.result)}</td><td>${value.latency_ms?`${esc(value.latency_ms)} ms`:'—'}</td><td>${byteSize(value.rx_bytes)}</td><td>${byteSize(value.tx_bytes)}</td></tr>`).join('');
 const measurementRows=list(report?.observations).map(value=>`<tr data-observation-link="${esc(value.link_id)}">
  <td>${esc(value.action)}<small class="mono">${esc(value.link_id||value.service_id||value.resource_id)}</small></td>
  <td class="mono">${esc(value.target)}</td>
  <td>${badge(value.current_until>now?value.result:'unknown')}<small>Reported result: ${esc(value.result)}</small><small>Sample: ${esc(when(value.observed_at))}</small><small>${value.current_until>now?'Current sample':value.observed_at>now?'Future sample time':now>=value.valid_until?'Expired sample':'Current validity unconfirmed'}</small></td>
  <td>${esc(value.duration_ms!=null?`${value.duration_ms} ms`:'—')}${value.round_trip_ms!=null?`<small>WG DNS RTT: ${esc(value.round_trip_ms)} ms (reported)</small>`:''}${value.level==='resource'&&value.action==='hysteria2_echo'?hy2TransferHTML(value,now):''}<small>${value.action==='hysteria2_echo'?'Authenticated Hy2 echo':value.action==='wireguard_dns'?'Complete WG DNS probe':'Complete HTTPS request'}</small></td>
 </tr>`).join('');

 const readd=roles.length===1&&hasAccess&&!device.conflicted;
 const deleteAction=isControl?'<a class="button" href="/ssot?section=controls" data-nav>Review member or node removal</a>':
  device.authorized&&canOperate('device.delete')?`<button type="button" class="danger" data-delete-device="${esc(id)}" ${draftAttributes()}>Review deletion</button>`:'';
 app.innerHTML=`<div class="heading network-heading device-heading">
  <div>
   <a href="/devices" class="device-list-back" data-nav>← All devices</a>
   <div class="device-title"><h1>${esc(device.name||id)}</h1>${device.enrollment_id||joining==='completed'?`<span class="device-joining-status" data-device-joining="${esc(joining)}">${esc(joiningLabel)}</span>`:''}</div>
   <p>${esc([platform,roles.join(' + ')].filter(Boolean).join(' · '))}</p>
  </div>
  <a href="/topology" class="device-topology-link" data-nav>View in topology →</a>
 </div>
 <div class="device-layout">
  <nav class="device-sidebar" aria-label="Device sections">
   ${sections.map(([part,label,count])=>`<a class="device-section-link ${part===section?'selected':''}" href="${href(part)}" data-device-section="${part}" aria-current="${part===section?'page':'false'}"><b>${label}</b>${count?`<small>${esc(count)}</small>`:''}</a>`).join('')}
  </nav>
  <div class="device-content">
   <section id="device-overview-panel" data-device-panel="overview" ${section==='overview'?'':'hidden'}>
    <div class="sectionhead"><h2>${headingIcon('overview')}Overview</h2></div>
    ${inviteRecord&&joining!=='completed'?`<div class="device-joining-progress">
     <p data-current-joining="${esc(joining)}">${esc(joiningProgress||joiningLabel)}</p>
     <a href="${href('identity')}" data-device-section="identity">View joining & execution →</a>
    </div>`:''}
    <dl class="device-summary-metrics" aria-label="Current device status">
     <div><dt title="Current local authorization">Authorization</dt><dd class="${authorizationTone}" data-device-authorization>${authorization}</dd></div>
     <div><dt>Configuration</dt><dd class="${configApplied?'ok':'dim'}">${configApplied?'Reported applied':'Unknown'}</dd></div>
     <div><dt>Runtime</dt><dd class="${runtimeState==='running'?'ok':runtimeState==='error'?'bad':'dim'}">${esc(runtimeState[0].toUpperCase()+runtimeState.slice(1))}</dd></div>
    </dl>
    ${deviceTrafficHTML(trafficFor(id))}
    ${platform==='linux'&&hasForwarding&&device.authorized&&!device.conflicted&&admin?`<details class="device-disclosure" id="device-wg-ingress" data-wg-ingress-device="${esc(id)}"><summary>UDP port mappings</summary><div class="device-disclosure-body"><button type="button" data-wg-ingress-load>Read current settings</button> <span role="alert"></span></div></details>`:''}
    <details class="device-disclosure" id="device-runtime" ${location.hash==='#device-runtime'?'open':''}>
     <summary>Runtime report and components</summary>
     <div class="device-disclosure-body">
      <span class="tiny dim" data-report-freshness>${current?'Current signed execution readback':runtime?'Historical signed execution readback':'No signed execution report'}</span>
      <dl class="device-facts"><dt>State</dt><dd data-runtime-state>${esc(runtime?.state||'unknown')}</dd><dt>Applied view</dt><dd class="mono">${esc(runtime?.applied_view_digest||'—')}</dd><dt>Error code</dt><dd>${esc(runtime?runtime.error_code||'None reported':'Unknown')}</dd></dl>
      ${runtimeHistoryHTML(projection,device,histories.get('runtime:'+device.id))}
      <h3>Reported components</h3>
      ${device.component_error?`<p class="bad">${esc(device.component_error)}</p>`:''}
      ${table(['Component / platform','Expected','Reported','Comparison'],componentRows(device,report))}
      <div id="device-component-editor"></div>
     </div>
    </details>
    <details class="device-disclosure" id="device-measurements" ${location.hash==='#device-measurements'?'open':''}>
     <summary>Original reported samples · this device</summary>
     <div class="device-disclosure-body">
      <p class="tiny dim">Resource/Link authentication and Service requests are separate; samples do not establish current availability.</p>
      ${table(['Type','Target','Observation','Metric'],measurementRows)}
     </div>
    </details>
   </section>
   ${hasAccess?`<section data-device-panel="access" ${section==='access'?'':'hidden'}>
    <div class="sectionhead"><h2>${headingIcon('ssot')}Available policies</h2><a href="${url}?edit=access" data-nav>Edit access policies</a></div>
    <p class="dim">Policies this device may choose, grouped by service. LAN access is independent.</p>
    ${accessGroups}
    <section class="device-open-section">
     <div class="sectionhead"><h2>${headingIcon('routing')}Current Service paths</h2><small class="dim">${current&&(report?.policy_id||Object.keys(report?.service_policy_ids||report?.lan_policy_ids||{}).length)?'Current choices reported':'Current selection unconfirmed'}</small></div>
     ${servicePaths}
     <a href="/routing?device=${encodeURIComponent(id)}" data-nav>View live paths →</a>
    </section>
    <div id="device-access-editor"></div>
   </section>`:''}
   ${hasForwarding?`<section data-device-panel="forward" ${section==='forward'?'':'hidden'}>
    <div class="sectionhead"><h2>${headingIcon('topology')}Forwarding & LAN</h2></div>
    <section class="device-open-section"><h3>Resources and relay links</h3>
     ${table(['TYPE','RESOURCE / LINKID','EVIDENCE','RESULT'],resources+links)}
     <p class="tiny dim">Each resource and link has its own observation; Service access is checked separately.</p>
    </section>
    <div id="device-lan-container"></div>
    <details class="device-disclosure"><summary>Original transport measurements</summary>${table(['Interface','Peer','State','Latency','RX total','TX total'],linkRows)}</details>
   </section>`:''}
   <section data-device-panel="identity" ${section==='identity'?'':'hidden'}>
    <div class="sectionhead"><h2>${headingIcon('users')}Identity & actions</h2><a href="${url}?edit=identity" data-nav>Edit roles →</a></div>
    <dl class="device-facts">
     <dt>Device ID</dt><dd class="mono">${esc(id)}</dd>
     ${device.domain_name?`<dt>Loom name</dt><dd class="mono">${esc(device.domain_name)}</dd>`:''}
     <dt>Roles</dt><dd>${esc(roles.join(' + '))}</dd>
     <dt>Authorization</dt><dd class="${authorizationTone}">${authorization}</dd>
     <dt>WG public key</dt><dd class="mono">${esc(device.wireguard_public_key||'Not registered')}</dd>
    </dl>
    ${device.authorized&&canOperate('node_name.put')?`<form data-node-name-form data-node-id="${esc(id)}" class="intent-actions">
     <label>Device name <input name="name" value="${esc(device.name)}" required></label>
     <button type="submit">Rename device</button><span role="status"></span>
    </form>`:''}
    ${inviteRecord?`<div class="device-identity-joining">${inviteRecord}</div>`:''}
    ${!hasAccess?'<div id="device-access-editor"></div>':''}
    ${readd||deleteAction?`<section class="device-open-section device-actions">
     <h3>Device actions</h3>
     ${readd?`<div class="device-action"><div><h4>Re-add after identity loss</h4><p>The old identity is removed before the new invitation is issued.</p></div><a class="button" href="/devices?new=1&amp;replace=${encodeURIComponent(id)}" data-nav>Review replacement</a></div>`:''}
     ${deleteAction?`<div class="device-action"><div><h4>Delete device identity</h4><p>Removing this identity and its authorization is permanent.</p></div>${deleteAction}</div>`:''}
    </section>`:''}
   </section>
  </div>
 </div>`;
}
let topologyPreviewPair = '';

// Peer scopes here are solely for the original measurements and WG counters.
function topologyMeasurementGroups(pair) {
 const groups = new Map();
 for (const member of pair.links) {
  let key = member.Kind + ':' + member.Transport;
  if (member.Relay && member.Transport === 'wireguard') {
   const ends = [member.FromResourceID, member.ResourceID];
   if (member.From !== pair.from) ends.reverse();
   key = member.FromResourceID && member.ResourceID ? JSON.stringify(ends) : member.ID;
  }
  if (!groups.has(key)) groups.set(key, []);
  groups.get(key).push(member);
 }
 return [...groups.values()];
}

function topologyPage(target=app){
 const now = evidenceNow(), params = new URLSearchParams(location.search), devices = currentDevices(projection);
 const view = topologyView(params, devices, now);
 const names = new Map(devices.map(device => [device.id, device.name || device.id]));
 const name = id => names.get(id) || id;
 const visibleLinks = view.Connections.flatMap(group => group.links);
 const count = view.Connections.length;
 const summary = `${count} ${count===1?'connection':'connections'} · ${visibleLinks.length} directional candidates`;
 const available = visibleLinks.filter(link => link.State === 'available').length;
 const failed = visibleLinks.filter(link => link.State === 'unavailable').length;
 const unknown = visibleLinks.length - available - failed;
 const selectedConnection = view.Connections.find(connection => connection.key === view.SelectedPair);
 const scopes = selectedConnection ? topologyMeasurementGroups(selectedConnection) : [];
 const requestedLink = params.get('link');
 const activeScope = scopes.find(scope => scope.some(member => member.ID === requestedLink)) || scopes[0] || [];
 const selectedLink = activeScope.find(member => member.ID === requestedLink) || activeScope[0];
 const share = activeScope[0]?.Relay?.transport === 'wireguard' ? activeScope[0].Relay : null;
 const traffic = share ? trafficScope('link:'+share.id) : null;

 const directionLabel = member => name(member.From) + ' → ' + name(member.To);
 const transportLabel = member => topologyTransportName(member.Transport) + (member.Relay ? ' relay' : ' first hop');
 const dialPortPrefix = member => Number.isInteger(member.DialPort) && member.DialPort > 0 && member.DialPort <= 65535
  ? `<span class="mono" title="Destination UDP port">UDP ${member.DialPort}</span> · ` : '';
 const observedTime = member => member.Relay?.observed_at || member.Sample?.observed_at;
 const firstHopMetrics = member => {
  const sample = member.State === 'available' ? member.Sample : null;
  const exchange = Number.isSafeInteger(sample?.duration_ms) ? sample.duration_ms + ' ms' : 'Unknown';
  const rate = member.Transport === 'hysteria2' ? `<small>${esc(hy2TransferRateText(sample, now))}</small>` : '';
  return `<small>Admission exchange: ${exchange}</small>${rate}`;
 };
 const directionButton = (member, label) => `<button type="button" class="topology-direction-button" data-topology-direction="${esc(member.ID)}" aria-pressed="${member===selectedLink}" title="${esc(member.ID)}">${esc(label)}</button>`;
 const firstHopDetails = member => `<small>${esc(member.PolicyID)}${member.Selected?' · Reported first hop':''}</small>${firstHopMetrics(member)}`;
 const directionDetails = member => {
  const link = member.Relay, sampled = observedTime(member);
  if (!link) {
   return `<section class="topology-direction" data-key="${esc(topologyMemberKey(member))}"><div class="sectionhead"><b>${esc(directionLabel(member))}</b>${badge(member.State)}</div>
    <p class="tiny dim">${dialPortPrefix(member)}Sampled ${esc(sampled?when(sampled):'Unknown')}</p>${firstHopDetails(member)}</section>`;
  }
  const history = histories.get('link:'+link.id);
  const [latency, variation] = linkRoundTripMetrics(projection, link, history, now);
  const rtt = latency.text.split(': ')[1], spread = variation.text.split(': ')[1], probe = linkProbeName(link);
  const result = {available:probe+' round trip succeeded.',unavailable:probe+' probe failed.',unknown:'No current '+probe+' result.'};
  return `<section class="topology-direction ${member===selectedLink?'is-current-direction':''}" data-key="${esc(link.id)}" data-link-direction="${esc(link.id)}" data-selected-link="${esc(link.id)}">
    <div class="sectionhead">${directionButton(member,directionLabel(member))}${badge(member.State)}</div>
    <div class="topology-metric-grid direction-metrics"><div><span class="label">Latency</span><b data-link-rtt="${esc(link.id)}" title="${esc(latency.title)}">${esc(rtt)}</b><small>Latest ${probe} RTT</small></div><div><span class="label">Variation</span><b data-link-spread="${esc(link.id)}" title="${esc(variation.title)}">${esc(spread)}</b><small>P95 − P50 · 15m</small></div></div>
    <p class="tiny dim" data-link-sample-time="${esc(link.id)}">${dialPortPrefix(member)}Sampled ${esc(sampled?when(sampled):'Unknown')}</p>
    <p class="tiny dim" data-link-probe-scope>${result[member.State]}</p>
    ${linkHistoryHTML(projection,link,history)}
   </section>`;
 };
 const otherScopes = scopes.filter(scope => scope !== activeScope).flat();
 const alternateDetails = otherScopes.map(member => `<div class="topology-alternate-probe" data-key="${esc(topologyMemberKey(member))}">
   <div>${member.Relay ? directionButton(member,transportLabel(member)+' · '+directionLabel(member)) : esc(transportLabel(member)+' · '+directionLabel(member))}
    <small>${dialPortPrefix(member)}${observedTime(member)?'Sampled '+esc(when(observedTime(member))):'No sample'}</small>${member.Relay?'':firstHopDetails(member)}</div>${badge(member.State)}</div>`).join('');
 let pairedObservation = '<p class="dim">Point to a connection to inspect its transport probes. Click to pin.</p>';
 if (selectedConnection) {
  const columns = [selectedConnection.from, selectedConnection.to]
   .map(id => activeScope.filter(member => member.From === id)).filter(column => column.length);
  pairedObservation = `<div class="topology-connection-heading"><b>${esc(name(selectedConnection.from))} ↔ ${esc(name(selectedConnection.to))}</b><small>${esc(transportLabel(selectedLink))}</small></div>
   <div class="topology-directions">${columns.map(column => `<div class="topology-direction-column">${column.map(directionDetails).join('')}</div>`).join('')}</div>
   ${columns.length===1?`<p class="tiny dim" data-missing-reverse>No ${selectedLink.Relay?'relay':'first-hop'} candidate in the reverse direction for this scope.</p>`:''}
   ${alternateDetails?`<div class="topology-alternate-probes">${alternateDetails}</div>`:''}`;
 }

 const connectionGroups = view.Connections.map(group => {
  const ids = group.links.map(link => link.ID).filter(Boolean);
  const rows = topologyMeasurementGroups(group).map(scope => {
   const first = scope[0];
   const usage = first.Relay?.transport === 'wireguard' ? trafficScope('link:'+first.ID) : null;
   const sharedTraffic = `<td rowspan="${scope.length}" ${usage?'data-shared-peer-traffic':''}>
    <div class="link-traffic-header"><span class="link-total">${usage?byteSize(usage.tx):'—'}</span>
     <small>${usage?'Shared WG peer · counted once':'WG counters not applicable'}</small></div>
    ${usage?trafficBars(usage,false,true)+`<div class="link-traffic-rates">${trafficRatesHTML(usage,now)}</div>`:''}
   </td>`;
   return scope.map((member,index) => {
    const link = member.Relay, id = topologyMemberKey(member), history = link && histories.get('link:'+link.id);
    const title = link ? `<a href="${esc(topologyURL(params,'link',link.id))}" data-topology-direction="${esc(link.id)}" title="${esc(link.id)}">${esc(directionLabel(member))}</a>` : esc(directionLabel(member));
    return `<tr class="connection-direction" data-key="${esc(id)}" data-transport="${esc(member.Transport)}" data-purpose="${esc(member.Kind)}">
     <th scope="row">${title}<small>${esc(transportLabel(member))} · ${dialPortPrefix(member)}<span class="mono">${esc(short(link?.id||member.ResourceID))}</span></small></th>
     <td data-link-measurements="${esc(id)}">${link?linkRoundTripsHTML(projection,link,history,now):firstHopDetails(member)}</td>
     <td data-link-status="${esc(id)}">${badge(member.State)}${link?linkHistoryHTML(projection,link,history):`<small>Sampled ${esc(observedTime(member)?when(observedTime(member)):'Unknown')}</small>`}</td>
     ${index===0?sharedTraffic:''}
    </tr>`;
   }).join('');
  }).join('');
  return `<tbody data-key="${esc(group.key)}" data-connection-row="${esc(group.key)}" data-link-row="${esc(ids[0]||'')}" data-link-ids="${esc(JSON.stringify(ids))}" class="${group===selectedConnection?'selected-link':''}">${rows}</tbody>`;
 }).join('');

 const hy2Rows = view.ShowHy2 ? hy2FirstHopRows(projection,now) : '';
 target.className='network-page page-topology';
 target.innerHTML=`<div class="network-heading topology-heading"><div><h1>Network topology</h1><p class="dim">Inspect transport probes and the reported Service first hop.</p></div><div class="topology-observation-summary" aria-label="Current directional transport observations"><span>${summary}</span><span class="ok">${available} available</span>${failed?`<span class="bad">${failed} unavailable</span>`:''}<span class="dim">${unknown} unknown</span></div></div>
 <form class="topology-toolbar" data-topology-filter>
   <input name="q" type="search" value="${esc(params.get('q')||'')}" placeholder="Find a device or LinkID" aria-label="Find a device or LinkID">
   <select name="service" aria-label="Service">${list(projection.services).map(service=>`<option value="${esc(service.id)}" ${service.id===view.ServiceID?'selected':''}>Service: ${esc(service.name||service.id)}</option>`).join('')}</select>
   <label class="topology-route-toggle"><input name="route" type="checkbox" ${view.ShowRoute?'checked':''}>Selected path</label>
 </form>
 <div class="topology-layout"><section class="card topology-stage"><div id="topology" data-topology-layout="earth">${topologyHTML(view,'network',topologyViewport(document.getElementById('topology'))||{width:786,height:488})}</div></section>
 <aside class="card topology-side"><section class="topology-status-card"><div class="panel-heading"><h2>${headingIcon('dns')}Connection details</h2><span class="tiny dim">directional · current spec</span></div>
 <div class="topology-selected-observation">${pairedObservation}</div></section>
 <section class="topology-traffic-card" data-selected-link="${esc(share?.id||'')}"><div class="panel-heading"><h2>${headingIcon('traffic')}WG sent packets</h2><span class="tiny dim">shared peer · both endpoints</span></div><div class="link-traffic-body">${traffic?`<div class="topology-traffic-summary"><div><span class="label">OBSERVED WG TX</span><div class="metric">${byteSize(traffic.tx)}</div></div><div class="topology-shared-rates">${trafficRatesHTML(traffic,now)}</div></div>${trafficBars(traffic,false,false,true)}`:selectedConnection?'<p class="dim">WG peer counters are available for WG relay candidates.</p>':'<p class="dim">Select a connection to inspect both endpoints’ WG sent packet counts.</p>'}</div><p class="tiny dim wg-packet-scope">Shared by both directions; count this peer pair once. Includes WG handshakes, keepalives and encrypted transport overhead. Sent bytes do not confirm delivery.</p></section></aside></div>
 <section class="card topology-edge-card"><div class="panel-heading"><h2>${headingIcon('topology')}Connections</h2><span class="tiny dim">${summary}</span></div>
 ${connectionGroups?`<div class="table-wrap"><table>
  <thead><tr><th scope="col">CONNECTION / DIRECTIONS</th><th scope="col">CURRENT MEASUREMENTS</th><th scope="col">PROBES · 24H</th><th scope="col">SHARED WG SENT · 24H</th></tr></thead>
  ${connectionGroups}
 </table></div>`:'<p class="empty">No projected records.</p>'}</section>
 ${hy2Rows?`<section class="card" id="hy2-first-hop-probes"><div class="panel-heading"><h2>${headingIcon('globe')}Public Hy2 first-hop probes</h2></div><p class="tiny dim">Signed authentication samples; observed rate, not capacity.</p>${table(['DEVICE / RESOURCE','AUTHENTICATION','PROBE RATE','TARGET / SCOPE / TIME'],hy2Rows)}</section>`:''}`;
}

let routingHistory=null,routingHistoryLoad=null;
function routingPage(){
 app.className='network-page page-routing';
 app.innerHTML=routingHTML(projection,new URLSearchParams(location.search),evidenceNow(),routingHistory,histories);
 queueMicrotask(loadRoutingHistory);
}
async function loadRoutingHistory(){
 if(location.pathname!=='/routing')return;
 const request=routingHistoryRequest(projection,new URLSearchParams(location.search));
 if(!request||routingHistory?.key===request.key||routingHistoryLoad===request.key)return;
 routingHistoryLoad=request.key;
 const current=()=>location.pathname==='/routing'&&routingHistoryRequest(projection,new URLSearchParams(location.search))?.key===request.key;
 try{const data=await api(request.url);if(current()){routingHistory={key:request.key,data};stableRender()}}
 catch(error){if(current()){routingHistory={key:request.key,error:error.message};stableRender()}}
 finally{if(routingHistoryLoad===request.key)routingHistoryLoad=null}
}
function lanState(service){return !service.local_network?.enabled?'Disabled':list(projection.local_network_conflicts).includes(service.id)?'Address conflict · routing stopped':'Enabled · business reachability unconfirmed'}
function serviceIdentityPrefix(form,name){
 if(form.elements.kind.value!=='local_network')return '';
 if(form.dataset.creating==='true')return name==='id'?'local-':'Local-';
 return name==='name'&&JSON.parse(form.dataset.service).name.startsWith('Local-')?'Local-':'';
}
function serviceIdentity(form){
 const value=name=>serviceIdentityPrefix(form,name)+form.elements[name].value;
 return {id:value('id'),name:value('name')};
}
function updateServiceIdentity(form,changed){
 for(const name of ['id','name']){
  const input=form.elements[name],prefix=serviceIdentityPrefix(form,name),label=form.querySelector('[data-service-prefix="'+name+'"]');
  input.disabled=!form.elements.kind.value;
  if(label){label.textContent=prefix;label.hidden=!prefix}
  if((changed===name||changed==='kind')&&prefix&&input.value.startsWith(prefix)){const start=input.selectionStart,end=input.selectionEnd;input.value=input.value.slice(prefix.length);if(start!==null)input.setSelectionRange(Math.max(0,start-prefix.length),Math.max(0,end-prefix.length))}
 }
}
function lanServiceFields(value,creating,gateway){
 const mapping=value.local_network||{gateway_node_id:gateway||'',local_prefix:'',virtual_prefix:'',enabled:true,allocation_attempt:0},gateways=list(projection.devices).filter(d=>d.authorized&&list(d.roles).includes('forward'));
 if(mapping.gateway_node_id&&!gateways.some(d=>d.id===mapping.gateway_node_id))gateways.push({id:mapping.gateway_node_id,name:mapping.gateway_node_id+' · unavailable'});
 return `<section class="lan-fields" data-lan-fields ${value.kind==='local_network'?'':'hidden'}><div class="lan-network-fields"><div class="field"><label for="lan-gateway">Fixed LAN gateway</label><select id="lan-gateway" name="gateway_node_id"><option value="">Select a forward node</option>${gateways.map(d=>`<option value="${esc(d.id)}" ${d.id===mapping.gateway_node_id?'selected':''}>${esc(d.name||d.id)}</option>`).join('')}</select></div><div class="field"><label for="lan-prefix">Local network</label><select id="lan-prefix" name="local_prefix" aria-describedby="lan-report"></select></div></div><small id="lan-report" class="lan-report dim" data-lan-report></small><div class="lan-mapping-card"><div class="lan-mapping-head"><h3>Address mapping</h3><label class="lan-enable" ${creating?'hidden':''}><input type="checkbox" name="lan_enabled" ${mapping.enabled?'checked':''}>Enabled</label></div><div class="lan-mapping-labels"><span>Virtual prefix</span><span>Local network</span></div><output class="lan-mapping mono" data-lan-mapping aria-live="polite"><span data-lan-virtual>—</span><span class="lan-mapping-arrow" aria-hidden="true"> → </span><span data-lan-local>—</span></output><p class="lan-mapping-summary dim" data-lan-summary></p><div class="lan-mapping-foot"><small data-lan-state role="status"></small><button type="button" data-lan-allocate hidden>Retry allocation</button></div></div><small class="lan-service-note dim">Only devices assigned a policy can access this LAN through its fixed gateway.</small></section>`;
}
function reviewedLANMapping(form){
 const original=JSON.parse(form.dataset.service||'{}').local_network,prepared=form.lanAllocation,gateway=form.elements.gateway_node_id.value,prefix=form.elements.local_prefix.value;
 if(prepared&&prepared.payload.id===serviceIdentity(form).id&&prepared.payload.local_network.gateway_node_id===gateway&&prepared.payload.local_network.local_prefix===prefix)return {mapping:prepared.payload.local_network,dependencies:prepared.dependencies};
 if(original&&original.gateway_node_id===gateway&&original.local_prefix===prefix&&(!form.elements.lan_enabled.checked||original.enabled))return {mapping:original};
 return null;
}
function updateLANForm(form,changed=''){
 const kind=form.elements.kind.value,lan=kind==='local_network',node=kind==='node',original=JSON.parse(form.dataset.service||'{}');
 const nodeFields=form.querySelector('[data-node-service-fields]');
 if(nodeFields){
  nodeFields.hidden=!node;
  for(const input of nodeFields.querySelectorAll('input,select'))input.disabled=!node;
 }
 updateServiceIdentity(form,changed);
 form.querySelector('[data-internet-fields]').hidden=kind!=='internet';
 const probeFields=form.querySelector('[data-service-probe-fields]');
 if(probeFields){
  const enabled=serviceAllowsProbes(kind,rangeSummary(original.id));
  probeFields.hidden=!enabled;
  if(form.elements.restrict_to_probe_targets)form.elements.restrict_to_probe_targets.disabled=!enabled;
  form.elements.probe_urls.disabled=!enabled;
  form.elements.probe_urls.required=enabled&&Boolean(form.elements.restrict_to_probe_targets?.checked);
 }
 form.querySelector('[data-lan-fields]').hidden=!lan;
 form.elements.gateway_node_id.required=lan;form.elements.local_prefix.required=lan;
 if(changed==='gateway_node_id'||!form.elements.local_prefix.options.length){
  const gateway=form.elements.gateway_node_id.value,device=list(projection.devices).find(d=>d.id===gateway),values=list(device?.evidence?.local_networks).filter(v=>v.lan).map(v=>v.prefix),retained=original.local_network?.gateway_node_id===gateway?original.local_network.local_prefix:'';
  form.elements.local_prefix.innerHTML='<option value="">Select a reported prefix</option>'+values.map(v=>`<option value="${esc(v)}" ${v===retained?'selected':''}>${esc(v)}</option>`).join('')+(retained&&!values.includes(retained)?`<option selected value="${esc(retained)}">${esc(retained)} · not in current report</option>`:'');
  form.querySelector('[data-lan-report]').textContent=device?.evidence?.local_networks?`Interface report · ${when(device.evidence.reported_at)} · Business reachability unknown`:'No local network report is available for this gateway.';
 }
 const identity=serviceIdentity(form),key=lan?canonical({id:identity.id,gateway:form.elements.gateway_node_id.value,prefix:form.elements.local_prefix.value,enabled:form.elements.lan_enabled.checked}):'';
 if(form.lanSelection!==key){
  clearTimeout(form.lanTimer);form.lanTimer=null;form.lanRequest?.controller.abort();form.lanRequest=null;
  form.lanSelection=key;form.lanAllocation=null;form.lanError='';
 }
 if(changed==='name'&&form.lanError)form.lanError='';
 const reviewed=lan?reviewedLANMapping(form):null,ready=lan&&form.checkValidity()&&canOperate('service.put'),needsAllocation=lan&&!reviewed;
 if(ready&&form.elements.lan_enabled.checked&&needsAllocation&&!form.lanRequest&&!form.lanTimer&&!form.lanError)form.lanTimer=setTimeout(()=>{form.lanTimer=null;if(form.isConnected)allocateLAN(form)},changed==='id'||changed==='name'?250:0);
 const allocating=!!form.lanRequest||!!form.lanTimer,mapping=reviewed?.mapping,button=form.querySelector('[data-lan-allocate]'),status=form.querySelector('[data-lan-state]'),hint=form.querySelector('#lan-save-hint');
 form.querySelector('[data-lan-mapping]').setAttribute('aria-busy',String(allocating));
 form.querySelector('.lan-mapping-card').classList.toggle('is-loading',allocating);
 form.querySelector('[data-lan-virtual]').textContent=mapping?.virtual_prefix||'—';form.querySelector('[data-lan-local]').textContent=form.elements.local_prefix.value||'—';
 const preferred=form.elements.local_prefix.value.replace(/^[0-9]+\./,'10.');
 form.querySelector('[data-lan-summary]').textContent=mapping?mapping.virtual_prefix===mapping.local_prefix?'Addresses stay the same.':form.lanAllocation?mapping.virtual_prefix===preferred?'Only the first octet changes to 10.':'A different 10.x prefix avoids an address conflict.':'Devices use the virtual prefix through this gateway.':'A 10.x virtual prefix is generated automatically for the selected network.';
 status.textContent=form.lanError|| (allocating?'Checking address conflicts…':mapping?form.lanAllocation?'Ready to save':form.elements.lan_enabled.checked?lanState(original):'Disabled':!form.elements.lan_enabled.checked?'Enable the service to change its network.':!form.elements.gateway_node_id.value||!form.elements.local_prefix.value?'Choose a gateway and local network.':'Enter a Service ID and display name to preview the mapping.');status.className=form.lanError?'bad':'dim';
 button.hidden=!form.lanError&&(form.dataset.creating==='true'||!mapping);button.disabled=allocating||!ready||!form.elements.lan_enabled.checked;button.textContent=form.lanError?'Retry allocation':'Recalculate';
 hint.hidden=!lan||!allocating&&!needsAllocation;hint.textContent=allocating?'Preparing address mapping…':form.lanError?'Resolve the allocation error before saving.':!form.elements.lan_enabled.checked?'Enable the service to change its network.':!form.elements.gateway_node_id.value||!form.elements.local_prefix.value?'Choose a gateway and local network.':'Complete the service details to generate its mapping.';
 form.querySelector('[type=submit]').disabled=!kind||!canOperate('service.put')||lan&&(!ready||allocating||needsAllocation);
}
async function allocateLAN(form){
 if(!form.isConnected||form.elements.kind.value!=='local_network'||!form.elements.lan_enabled.checked||!form.checkValidity()||form.lanRequest)return;
 clearTimeout(form.lanTimer);form.lanTimer=null;
 const pending={key:form.lanSelection,controller:new AbortController()};form.lanRequest=pending;form.lanError='';updateLANForm(form);
 try{
  const request={schema:3,request_id:form.dataset.requestId,...serviceIdentity(form),gateway_node_id:form.elements.gateway_node_id.value,local_prefix:form.elements.local_prefix.value,allocation_attempt:0};
  const operation=await api('/api/control/services/local-network-allocation',{method:'POST',headers:{'Content-Type':'application/json'},body:canonical(request),signal:pending.controller.signal});
  if(!form.isConnected||form.lanRequest!==pending||form.lanSelection!==pending.key)return;
  form.lanAllocation=operation;
 }catch(error){if(form.isConnected&&form.lanRequest===pending&&error.name!=='AbortError')form.lanError=error.message}finally{if(form.isConnected&&form.lanRequest===pending){form.lanRequest=null;updateLANForm(form)}}
}
function appendDeviceLAN(id){
 const device=list(projection.devices).find(d=>d.id===id),services=list(projection.services).filter(s=>s.local_network?.gateway_node_id===id);
 if(!device||!services.length&&!list(device.roles).includes('forward'))return;
 const report=latestReport(id),prefixes=list(report?.local_networks).filter(v=>v.lan).map(v=>v.prefix);
 document.querySelector('#device-lan-container')?.insertAdjacentHTML('beforeend',`<section class="device-open-section" data-device-lan><div class="sectionhead"><h2>${headingIcon('globe')}Shared LAN Services</h2>${device.authorized&&list(device.roles).includes('forward')&&canOperate('service.put')?`<a class="button" href="/services?new=1&kind=local_network&gateway=${encodeURIComponent(id)}" data-nav>Add LAN Service</a>`:''}</div><p>${prefixes.length?`Reported networks: ${esc(prefixes.join(', '))} · ${esc(when(report.reported_at))}`:'No connected LAN prefix in the current device report.'}</p>${services.map(v=>`<p><a href="/services?service=${encodeURIComponent(v.id)}" data-nav>${esc(v.name||v.id)}</a> · ${esc(v.local_network.virtual_prefix)} → ${esc(v.local_network.local_prefix)}<small>${esc(lanState(v))}</small></p>`).join('')||'<p class="empty">No LAN Service uses this gateway.</p>'}</section>`);
}
const rangeDrafts=new Map();
function rangeDraft(service){
 if(!rangeDrafts.has(service))rangeDrafts.set(service,{q:'',family:'',source:'',rule:'',cursor:'',data:null,busy:false,error:''});
 return rangeDrafts.get(service);
}
function rangeSummary(id){return list(projection.internet_range_summaries).find(value=>value.service_id===id)}
function rangeLabel(summary){return summary.mode==='default'?'Default Internet':summary.mode==='endpoint'?'Exact endpoint':'Internet range'}
function serviceAllowsProbes(kind,summary){
 return kind==='internet'&&(summary?['endpoint','group'].includes(summary.mode):!projection.scoped_internet);
}
function serviceRangeSection(summary,tabPanel){
 if(!summary)return '';
 const root='/api/control/services/'+encodeURIComponent(summary.service_id)+'/range';
 return `<section class="service-detail-panel" data-service-range="${esc(summary.service_id)}" ${tabPanel}>
  <div class="sectionhead"><span data-range-summary><b>${rangeLabel(summary)}</b> · ${summary.domains} domains · ${summary.ipv4} IPv4 · ${summary.ipv6} IPv6</span><a href="${esc(root+'/export')}" download>Export rules</a></div>
  ${summary.preset?`<p>MetaCubeX <span class="mono" title="${esc(summary.preset.revision)}">${esc(summary.preset.revision.slice(0,12))}</span> · ${list(summary.preset.sources).length} input groups</p>`:''}
  <small data-range-edits>${summary.added} manual additions · ${summary.removed} removals</small>
  <div data-range-content></div>
  ${summary.preset&&canOperate('service.put')?`<details data-range-preset><summary>Update MetaCubeX preset</summary>
  <form data-range-preset-form class="intent-actions"><input name="revision" aria-label="MetaCubeX commit" value="${esc(rangeDraft(summary.service_id).presetRevision||'')}" placeholder="Full Git commit" pattern="[0-9a-f]{40}" maxlength="40" required><button type="submit">Review update</button></form><div data-range-preset-result></div></details>`:''}
  <details><summary>Look up a device target</summary><form data-range-match class="intent-actions">
  <select name="device" aria-label="Device" required><option value="">Choose an access device</option>${list(projection.devices).filter(d=>d.authorized&&list(d.roles).includes('access')).map(d=>`<option value="${esc(d.id)}">${esc(d.name||d.id)}</option>`).join('')}</select>
  <input name="host" aria-label="Domain or IP address" placeholder="api.example" required><input name="port" type="number" aria-label="Port" min="1" max="65535" value="443" required><button type="submit">Look up</button>
  <p role="status"></p></form></details></section>`;
}
function renderRangeRows(section){
 const id=section.dataset.serviceRange, draft=rangeDraft(id), data=draft.data;
 if(data?.counts){
  const counts=data.counts;
  section.querySelector('[data-range-summary]').innerHTML=`<b>${rangeLabel(counts)}</b> · ${counts.domains} domains · ${counts.ipv4} IPv4 · ${counts.ipv6} IPv6`;
  section.querySelector('[data-range-edits]').textContent=`${counts.added} manual additions · ${counts.removed} removals`;
 }
 const option=(value,label,active)=>`<option value="${value}" ${value===active?'selected':''}>${label}</option>`;
 const rows=list(data?.rows).map(row=>{
  const removed=row.source==='removed';
  return `<tr><td class="mono">${esc(row.rule)}</td><td>${esc(row.family)}</td><td>${esc(row.source)}</td><td>${canOperate('service.put')?`<button type="button" ${removed?'':'class="danger"'} data-range-change="${removed?'restore':'remove'}" data-range-rule="${esc(row.rule)}" ${draft.busy?'disabled':''}>${removed?'Restore':'Remove'}</button>`:''}</td></tr>`;
 }).join('');
 section.querySelector('[data-range-content]').innerHTML=`
  <form data-range-filter class="intent-actions"><input type="search" name="q" aria-label="Search rules" placeholder="Domain or netblock" value="${esc(draft.q)}">
  <select name="family" aria-label="Rule family">${option('','All families',draft.family)}${option('domain','Domain',draft.family)}${option('ipv4','IPv4',draft.family)}${option('ipv6','IPv6',draft.family)}</select>
  <select name="source" aria-label="Rule source">${option('','All effective rules',draft.source)}${option('preset','Preset',draft.source)}${option('manual','Manual',draft.source)}${option('removed','Removed',draft.source)}</select>
  <button type="submit">Search</button></form>
  ${canOperate('service.put')?`<form data-range-add class="intent-actions"><input name="rule" aria-label="New rule" placeholder="api.example:443" value="${esc(draft.rule)}" required><button type="submit" ${draft.busy||!data?'disabled':''}>Add rule</button></form>`:''}
  <p role="status">${esc(draft.error||(!data&&draft.busy?'Loading range…':''))}</p>
  ${list(draft.incompatiblePolicyIDs).length?policyImpact(draft.incompatiblePolicyIDs):''}
  ${rows?table(['Rule','Family','Source','Actions'],rows):data?'<p>No matching rules.</p>':''}
  ${draft.cursor?'<button type="button" data-range-next="first">First page</button>':''}${data?.next?'<button type="button" data-range-next="next">Next page</button>':''}`;
}
async function loadServiceRange(id,cursor=''){
 const draft=rangeDraft(id), section=app.querySelector('[data-service-range]');
 if(!section||section.dataset.serviceRange!==id||draft.busy)return;
 draft.busy=true;draft.error='';draft.incompatiblePolicyIDs=[];renderRangeRows(section);
 try{
  const query=new URLSearchParams({q:draft.q,family:draft.family,source:draft.source,...(cursor?{cursor}:{})});
  draft.data=await api('/api/control/services/'+encodeURIComponent(id)+'/range?'+query);
  draft.cursor=cursor;
 }catch(error){draft.error=error.message}
 finally{draft.busy=false;const current=app.querySelector('[data-service-range]');if(current?.dataset.serviceRange===id)renderRangeRows(current)}
}
function initServiceRange(){
 const section=app.querySelector('[data-service-range]');if(!section)return;
 const id=section.dataset.serviceRange,draft=rangeDraft(id);
 if(!section.querySelector('[data-range-filter]')){
  renderRangeRows(section);
  renderRangePreset(section);
 }
 const digestChanged=draft.data?.digest!==rangeSummary(id)?.digest;
 const target=list(projection.targets).find(value=>value.target_kind==='service'&&value.target_id===id);
 const metadataChanged=JSON.stringify(draft.data?.reviewed_material_ids)!==JSON.stringify(target?.material_ids);
 if(!section.hidden&&!draft.busy&&(digestChanged||metadataChanged))void loadServiceRange(id,digestChanged?'':draft.cursor);
}
function renderRangePreset(section){
 const result=section.querySelector('[data-range-preset-result]');if(!result)return;
 const draft=rangeDraft(section.dataset.serviceRange), review=draft.presetReview;
 if(review||draft.presetBusy||draft.presetError) section.querySelector('[data-range-preset]').open=true;
 const rows=list(review?.conflicts).map(item=>`<tr><td class="mono">${esc(item.rule)}</td><td>${esc(list(projection.services).find(s=>s.id===item.owner_service_id)?.name||item.owner_service_id)}</td></tr>`).join('');
 result.innerHTML=`<p role="status">${esc(draft.presetError||(draft.presetBusy?'Checking reviewed sources…':''))}</p>${review?`
 <p><span class="mono">${esc(review.previous_revision)}</span> → <span class="mono">${esc(review.preset.revision)}</span></p>
 <p>${review.additions} new rules · ${review.removals} removed rules · ${review.manual_additions} manual additions and ${review.manual_removals} manual removals retained</p>
 ${review.clears_probe_urls?'<p>This update makes the service Default Internet and clears its probe URLs.</p>':''}
 ${!review.additions&&!review.removals?'<p>This commit has the same effective rules.</p>':''}
 ${review.conflict_count?`<p>${review.conflict_count} rules already belong to other services.</p>${table(['Rule','Owning Service'],rows)}`:''}
 ${list(review.incompatible_policy_ids).length?`<p>Replace the incompatible policies before applying · ${esc(review.incompatible_policy_ids.join(', '))}</p>${policyImpact(review.incompatible_policy_ids)}`:''}
 ${draft.presetOffset?`<button type="button" data-range-preset-page="0" ${draft.presetBusy?'disabled':''}>First conflicts page</button>`:''}
 ${review.next?`<button type="button" data-range-preset-page="${review.next}" ${draft.presetBusy?'disabled':''}>Next conflicts page</button>`:''}
 ${!review.conflict_count&&!list(review.incompatible_policy_ids).length&&review.additions+review.removals?`<button type="button" class="primary" data-range-preset-confirm ${draft.presetBusy?'disabled':''}>Apply reviewed update</button>`:''}`:''}`;
}
async function requestRangePreset(id,action,offset=0){
 const draft=rangeDraft(id), section=app.querySelector('[data-service-range]');
 if(draft.presetBusy||!draft.data||section?.dataset.serviceRange!==id)return;
 if(action==='review'){
  draft.presetRequest={request_id:crypto.randomUUID(),revision:draft.presetRevision,digest:draft.data.digest,reviewed_material_ids:draft.data.reviewed_material_ids};
  draft.presetReview=null;
 }
 const request={...draft.presetRequest,...(action==='review'?{}:{review:draft.presetReview.review}),...(offset?{offset}:{}),...(action==='confirm'?{confirm:true}:{})};
 draft.presetBusy=true;draft.presetError='';renderRangePreset(section);
 try{
  const response=await api('/api/control/services/'+encodeURIComponent(id)+'/range/preset',{method:'POST',headers:{'Content-Type':'application/json'},body:canonical(request)});
  if(action==='confirm'){
   draft.presetReview=null;draft.presetRequest=null;draft.presetRevision='';draft.presetOffset=0;
   await refresh(false);stableRender();await loadServiceRange(id);
  }else{draft.presetReview=response;draft.presetOffset=offset}
 }catch(error){draft.presetError=error.message}
 finally{draft.presetBusy=false;const current=app.querySelector('[data-service-range]');if(current?.dataset.serviceRange===id)renderRangePreset(current)}
}
async function changeServiceRange(id,action,rule){
 const draft=rangeDraft(id),section=app.querySelector('[data-service-range]');
 if(draft.busy||!draft.data||section?.dataset.serviceRange!==id)return;
 draft.busy=true;draft.error='';draft.incompatiblePolicyIDs=[];renderRangeRows(section);
 const path='/api/control/services/'+encodeURIComponent(id)+'/range/edit-preview',headers={'Content-Type':'application/json'};
 try{
  const review=await api(path,{method:'POST',headers,body:canonical({request_id:crypto.randomUUID(),digest:draft.data.digest,reviewed_material_ids:draft.data.reviewed_material_ids,action,rule})});
  if(list(review.incompatible_policy_ids).length){draft.incompatiblePolicyIDs=review.incompatible_policy_ids;throw Error('Review incompatible Auto policies: '+review.incompatible_policy_ids.join(', '))}
  if(review.clears_probe_urls&&!confirm('Remove the last rule? This makes the service Default Internet and clears its probe URLs.')){
   draft.busy=false;
   if(section.isConnected)renderRangeRows(section);
   return;
  }
  await api('/api/control/operations',{method:'POST',headers,body:canonical(review.operation)});
  if(action==='add')draft.rule='';draft.busy=false;await refresh(false);stableRender();await loadServiceRange(id);
 }catch(error){draft.error=error.message;draft.busy=false;const current=app.querySelector('[data-service-range]');if(current?.dataset.serviceRange===id)renderRangeRows(current)}
}
document.addEventListener('input',event=>{
 const add=event.target.closest('[data-range-add]');if(add)rangeDraft(add.closest('[data-service-range]').dataset.serviceRange).rule=add.elements.rule.value;
 const preset=event.target.closest('[data-range-preset-form]');if(preset)rangeDraft(preset.closest('[data-service-range]').dataset.serviceRange).presetRevision=preset.elements.revision.value;
});
document.addEventListener('submit',event=>{
 const preset=event.target.closest('[data-range-preset-form]');
 if(preset){
  event.preventDefault();
  const id=preset.closest('[data-service-range]').dataset.serviceRange;
  rangeDraft(id).presetRevision=preset.elements.revision.value;void requestRangePreset(id,'review');return;
 }
 const match=event.target.closest('[data-range-match]');
 if(match){
  event.preventDefault();
  const status=match.querySelector('[role=status]'),query=new URLSearchParams(new FormData(match));
  status.textContent='Reading device report…';
  void api('/api/control/services/range-match?'+query).then(value=>{
   if(value.status==='outside_internet'){status.textContent='This target is outside ordinary Internet access.';return}
   if(value.status==='unreported'){status.textContent='Waiting for a report for the current configuration.';return}
   const at=new Date(value.reported_at).toLocaleString();
   if(value.status==='missing_default'){status.textContent='No default Internet exit · reported '+at;return}
   const service=list(projection.services).find(v=>v.id===value.service_id),policy=list(projection.policies).find(v=>v.id===value.policy_id);
   status.textContent=[value.rule||'Default Internet',service?.name||value.service_id,policy?.name||value.policy_id,value.applied_final_exit?'Applied exit '+value.applied_final_exit:'', 'Reported '+at].filter(Boolean).join(' · ');
  }).catch(error=>{status.textContent=error.message});
  return;
 }
 const filter=event.target.closest('[data-range-filter]'), add=event.target.closest('[data-range-add]');
 const form=filter||add;if(!form)return;event.preventDefault();
 const id=form.closest('[data-service-range]').dataset.serviceRange,draft=rangeDraft(id);
 if(add){void changeServiceRange(id,'add',form.elements.rule.value);return}
 draft.q=form.elements.q.value;draft.family=form.elements.family.value;draft.source=form.elements.source.value;void loadServiceRange(id);
});
document.addEventListener('click',event=>{
 const preset=event.target.closest('[data-range-preset-page],[data-range-preset-confirm]');
 if(preset){
  const id=preset.closest('[data-service-range]').dataset.serviceRange;
  if(preset.hasAttribute('data-range-preset-confirm'))void requestRangePreset(id,'confirm');
  else void requestRangePreset(id,'page',Number(preset.dataset.rangePresetPage));
  return;
 }
 const button=event.target.closest('[data-range-next],[data-range-change]');if(!button)return;
 const id=button.closest('[data-service-range]').dataset.serviceRange;
 if(button.dataset.rangeChange){void changeServiceRange(id,button.dataset.rangeChange,button.dataset.rangeRule);return}
 void loadServiceRange(id,button.dataset.rangeNext==='next'?rangeDraft(id).data.next:'');
});

function serviceDetails(service,summary,related,requested){
 const hasProbes=serviceAllowsProbes(service.kind,summary);
 const tabs=[...(summary?[['range','Traffic range','routing']]:[]),['policies','Related policies','ssot']];
 if(hasProbes)tabs.push(['probes','Saved probe URLs','search']);
 const active=tabs.some(([id])=>id===requested)?requested:tabs[0][0];
 const panel=id=>`id="service-panel-${id}" role="tabpanel" aria-labelledby="service-tab-${id}" tabindex="0" ${active===id?'':'hidden'}`;
 const names=servicePolicyNames(related);
 const rows=related.map(policy=>{
  const used=authorizedDevices(new Set([policy.id]));
  const name=names.get(policy.id),fixed=fixedPolicyExitLabel(policy,projection.devices);
  const showExit=!fixed||name===(policy.name||policy.id)&&name!==fixed;
  return `<p><a href="/policies?policy=${encodeURIComponent(policy.id)}" data-nav>${esc(name)} →</a>${showExit?`<span class="dim">${esc(policyExitSummary(policy))}</span>`:''}<small>${authorizedDeviceCount(used.length)}</small></p>`;
 }).join('');
 const probes=list(service.probe_urls).map(url=>`<p class="mono">${esc(url)}</p>`).join('');
 return `<div class="service-tabs service-detail-tabs" role="tablist" aria-label="Service details">
  ${tabs.map(([id,label,glyph])=>`<button type="button" id="service-tab-${id}" role="tab" aria-controls="service-panel-${id}" aria-selected="${active===id}" tabindex="${active===id?0:-1}">${headingIcon(glyph)}${label}</button>`).join('')}
 </div>
 ${serviceRangeSection(summary,panel('range'))}
 <section class="service-detail-panel service-related" ${panel('policies')}>
  ${canOperate('policy.put')?`<div class="sectionhead"><a href="/policies?new=1&service=${encodeURIComponent(service.id)}" data-nav>＋ New policy</a></div>`:''}
  ${rows||'<p class="dim">No policies for this service.</p>'}
 </section>
 ${hasProbes?`<section class="service-detail-panel service-probes" data-service-saved-readback ${panel('probes')}>
  ${probes||'<p class="dim">No probe URL configured.</p>'}
  <small>Saved Service configuration. Probe results do not grant access.</small>
 </section>`:''}`;
}
function selectServiceTab(tab){
 if(tab.getAttribute('aria-selected')==='true')return;
 for(const item of tab.parentElement.querySelectorAll('[role=tab]')){
  const selected=item===tab;
  item.setAttribute('aria-selected',String(selected));
  item.tabIndex=selected?0:-1;
  document.getElementById(item.getAttribute('aria-controls')).hidden=!selected;
 }
 const url=new URL(location.href);
 url.searchParams.set('section',tab.id.slice('service-tab-'.length));
 history.replaceState(history.state,'',url);
 initServiceRange();
}
function nodeServiceFields(value){
 const service=value.node_service||{};
 const devices=list(projection.devices).filter(device=>device.authorized&&list(device.roles).includes('access')&&device.domain_name);
 return `<section data-node-service-fields ${value.kind==='node'?'':'hidden'}>
  <div class="field"><label>Target device
   <select name="node_target" required><option value="">Select a device</option>${devices.map(device=>
    `<option value="${esc(device.id)}" ${device.id===service.node_id?'selected':''}>${esc(device.domain_name)}</option>`
   ).join('')}</select></label></div>
  <div class="field"><label>Local service address
   <select name="node_loopback">
    <option value="127.0.0.1">127.0.0.1</option>
    <option value="::1" ${service.loopback==='::1'?'selected':''}>::1</option>
   </select></label></div>
  <div class="field"><label>TCP ports <input name="node_tcp_ports" value="${esc(list(service.tcp_ports).join(', '))}"></label></div>
  <div class="field"><label>UDP ports <input name="node_udp_ports" value="${esc(list(service.udp_ports).join(', '))}"></label></div>
 </section>`;
}
function nodeServicePorts(input){
 const values=String(input||'').split(/[,\s]+/).filter(Boolean);
 if(values.some(value=>!/^[1-9][0-9]*$/.test(value)||Number(value)>65535))throw Error('Enter ports from 1 through 65535.');
 return [...new Set(values.map(Number))].sort((left,right)=>left-right);
}
function servicesPage(){
 const params=new URLSearchParams(location.search);if(params.get('tab')==='dns'){dnsPage();return}if(params.get('tab')==='probes'){notFoundPage();return}
 const all=list(projection.services).sort((a,b)=>(a.name||a.id).localeCompare(b.name||b.id)),creating=params.get('new')==='1',value=creating?{id:'',name:'',kind:['internet','local_network','node'].includes(params.get('kind'))?params.get('kind'):'',restrict_to_probe_targets:false}:params.has('service')?all.find(v=>v.id===params.get('service')):all[0];
 app.className='network-page page-services';
 const catalog=all.map(v=>{const related=list(projection.policies).filter(p=>p.service_id===v.id),used=authorizedDevices(new Set(related.map(p=>p.id))),search=[v.id,v.name,...list(v.probe_urls),v.local_network?.virtual_prefix,v.local_network?.local_prefix,v.local_network?.gateway_node_id].join(' ');return `<a class="service-item ${v.id===value?.id?'selected':''}" href="${esc(intentLink('/services',{service:v.id}))}" data-nav aria-current="${v.id===value?.id?'page':'false'}" data-catalog-search="${esc(search)}"><b>${esc(v.name||v.id)}</b><small>${v.kind==='local_network'?`Shared LAN · ${esc(v.local_network.virtual_prefix)}`:v.kind==='node'?'Node service':rangeSummary(v.id)?rangeLabel(rangeSummary(v.id)):typeof v.restrict_to_probe_targets!=='boolean'?'Historical definition':v.restrict_to_probe_targets?`Internet · ${list(v.probe_urls).length} probe URLs only`:'Ordinary Internet'}</small><small>${authorizedDeviceCount(used.length)} · ${policyCountLabel(related.length)}</small></a>`}).join('');
 const related=list(projection.policies).filter(v=>v.service_id===value?.id);
 const summary=rangeSummary(value?.id),mapping=value?.local_network;
 const nodeRoute=list(projection.node_service_routes).find(route=>route.node_id===value?.node_service?.node_id);
 const allowsProbes=serviceAllowsProbes(value?.kind,summary);
 const scope=summary?`<div class="service-scope internet-scope" role="group" aria-label="Saved traffic range">
   <b>${rangeLabel(summary)}</b>
   <ul class="service-range-counts">
    <li><b>${esc(summary.domains.toLocaleString('en-US'))}</b> domains</li>
    <li><b>${esc(summary.ipv4.toLocaleString('en-US'))}</b> IPv4 rules</li>
    <li><b>${esc(summary.ipv6.toLocaleString('en-US'))}</b> IPv6 rules</li>
   </ul>
  </div>`:mapping?`<div class="service-scope lan-scope" aria-label="Saved LAN mapping">
   <div><span class="label">Virtual prefix</span><b class="mono">${esc(mapping.virtual_prefix)}</b></div>
   <div><span class="label">Local prefix</span><b class="mono">${esc(mapping.local_prefix)}</b></div>
   <div><span class="label">Fixed gateway</span><b>${esc(list(projection.devices).find(device=>device.id===mapping.gateway_node_id)?.name||mapping.gateway_node_id)}</b></div>
  </div>`:value?.kind==='node'&&!creating?`<div class="service-scope lan-scope" aria-label="Node service route">
    <div><span class="label">Node name</span><b class="mono">${esc(nodeRoute?.name||'Unavailable')}</b></div>
    <div><span class="label">Gateway</span><b>${esc(list(projection.devices).find(device=>device.id===nodeRoute?.gateway_node_id)?.name||nodeRoute?.gateway_node_id||'Unavailable')}</b></div>
    <div><span class="label">Receive channel</span><b>${esc(({available:nodeRoute?.transport==='wireguard'?'Connected over WireGuard':'Connected over Hy2',unavailable:'Disconnected',local:'Local to gateway'})[nodeRoute?.channel]||'Unknown')}</b></div>
   </div>`:'';
 const editor=value?`<section class="service-editor intent-editor"><div class="sectionhead"><h2>${headingIcon('services')}${creating?'New service':esc(value.name||value.id)}</h2><span class="tiny dim">${value.id?'Service ID · '+esc(value.id):'New draft'}</span></div>${scope}<form id="service-form" data-service="${esc(JSON.stringify(value))}" data-creating="${creating}" data-probes-supported="${allowsProbes}" ${draftAttributes()}>
 <div class="field service-kind" ${creating?'':'hidden'}><label for="service-kind">Service kind</label><select id="service-kind" name="kind" required ${creating?'':'disabled'}><option value="" disabled ${value.kind?'':'selected'}>Select a service kind</option><option value="internet" ${value.kind==='internet'?'selected':''}>Internet</option><option value="local_network" ${value.kind==='local_network'?'selected':''}>Local network</option>${canOperate('node_name.put')||value.kind==='node'?`<option value="node" ${value.kind==='node'?'selected':''}>Node service</option>`:''}</select></div>
 <div class="service-basics">
  <div class="service-identity">${value.id?`<input type="hidden" name="id" value="${esc(value.id)}">`:`<div class="field"><label for="service-id">Service ID</label><div class="service-prefixed-input"><span id="service-id-prefix" data-service-prefix="id" hidden></span><input id="service-id" name="id" required aria-describedby="service-id-prefix" ${value.kind?'':'disabled'}></div></div>`}
   <div class="field"><label for="service-name">Display name</label><div class="service-prefixed-input"><span id="service-name-prefix" data-service-prefix="name" hidden></span><input id="service-name" name="name" required aria-describedby="service-name-prefix" ${value.kind?'':'disabled'} value="${esc(value.kind==='local_network'&&value.name.startsWith('Local-')?value.name.slice(6):value.name)}"></div></div>
  </div>
  ${allowsProbes||creating&&!projection.scoped_internet?`<section data-service-probe-fields ${allowsProbes?'':'hidden'}>
   <div class="field"><div class="service-probe-label"><label for="service-probe-urls">Probe URLs (optional)</label><small id="service-probe-hint">HTTPS, space-separated</small></div>
    <input id="service-probe-urls" name="probe_urls" type="text" aria-describedby="service-probe-hint" placeholder="https://service.example/health" value="${esc(list(value.probe_urls).join(' '))}" ${allowsProbes?'':'disabled'}>
   </div>${projection.scoped_internet?'':`<label class="check"><input type="checkbox" name="restrict_to_probe_targets" ${value.restrict_to_probe_targets?'checked':''}> Only allow these probe targets</label><small>When enabled, access is limited to each URL’s exact domain/IP and port.</small>`}
  </section>`:''}
 </div>
 <section data-internet-fields ${value.kind==='internet'?'':'hidden'}>${projection.scoped_internet?'':'<p class="dim">Ordinary Internet is allowed unless restricted below. LAN, Loom infrastructure and management access retain their separate authorization.</p>'}</section>${lanServiceFields(value,creating,params.get('gateway'))}${nodeServiceFields(value)}
 <div class="intent-actions service-save">
  <span id="operation-status" role="alert"></span>
  <div class="service-save-context">${creating?'<small>Creates this service and its default access policy.</small>':'<small>Changes affect all assignments listed below.</small>'}<small id="lan-save-hint" hidden></small></div>
  <div class="service-save-actions"><a href="${value.id?'/services?service='+encodeURIComponent(value.id):'/services'}" data-nav>${creating?'Cancel':'Discard'}</a><button class="primary" type="submit" aria-describedby="lan-save-hint" ${canOperate('service.put')&&value.kind==='internet'?'':'disabled'}>Save service</button></div>
 </div></form>
 ${creating?'':policyImpact(related.map(p=>p.id),{service:true})}
 ${creating?'':serviceDetails(value,summary,related,params.get('section'))}
 ${value.id&&canOperate('service.delete')?`<div class="intent-danger"><button type="button" class="danger" data-delete-kind="service" data-delete-id="${esc(value.id)}" ${draftAttributes()}>Delete service</button><small>Withdraws access through its policies. Devices do not switch services.</small></div>`:''}</section>`:`<section class="service-editor intent-editor"><p class="empty">${params.has('service')?'This Service is unavailable. No other Service has been opened.':'No Service has been created.'}</p>${list(projection.targets).some(t=>t.target_kind==='service'&&t.target_id===params.get('service')&&t.conflicted)?'<a href="/ssot?section=configuration" data-nav>Review the current conflict →</a>':''}</section>`;
 app.innerHTML=heading('Services','Define what devices may access. Policies provide the access rules.',canOperate('service.put')?'<a class="button primary" href="/services?new=1" data-nav>＋ Add service</a>':'')+intentTabs('services')+`<div class="services-layout"><aside class="service-catalog intent-catalog"><div class="sectionhead"><h2>${headingIcon('services')}Services</h2><span>${all.length}</span></div><input type="search" data-catalog-search aria-label="Search service or probe URL" placeholder="Search name or probe URL" value="${esc(params.get('q')||'')}">${catalog||'<p class="empty">No services.</p>'}${list(projection.targets).filter(t=>t.target_kind==='service'&&t.conflicted).map(t=>`<a class="service-item" data-catalog-search="${esc(t.target_id)}" href="/ssot?section=configuration&target=${encodeURIComponent(t.target_id)}" data-nav><b>${esc(t.target_id)}</b><small class="warn">Suspended · review conflict →</small></a>`).join('')}<div class="catalog-help"><p>Create a policy, then assign it to the devices that need this service.</p><a href="/policies" data-nav>Manage policies →</a></div></aside>${editor}</div>`;
 filterIntentCatalog();const form=document.querySelector('#service-form');if(form)updateLANForm(form);initServiceRange()
}

function releasesPage(){app.className='network-page page-releases';app.innerHTML=releasesHTML(projection,new URLSearchParams(location.search),evidenceNow())}
function deploymentsPage(){app.className='network-page page-deployments';app.innerHTML=deviceVersionsHTML(projection,new URLSearchParams(location.search),evidenceNow())}
const eventHistory=eventsView({api,redraw:()=>stableRender()});
function eventsPage(){app.className='network-page page-events';app.innerHTML=eventHistory.html(projection)}
function dnsPage(){
 app.className='network-page page-services page-dns';
 const params=new URLSearchParams(location.search),all=list(projection.dns_records),query=(params.get('q')||'').toLowerCase(),records=all.filter(v=>(v.name+' '+v.addresses.join(' ')).toLowerCase().includes(query)),counts=new Map();for(const record of all)counts.set(record.name,(counts.get(record.name)||0)+1);
 const entries=list(projection.web_endpoints),systemMatches=('control.loom '+entries.map(v=>v.host).join(' ')).toLowerCase().includes(query),selected=params.get('record'),creating=params.get('new')==='1',closeQuery=new URLSearchParams({tab:'dns',...(query?{q:params.get('q')}: {})}),close='/services?'+closeQuery;
 const editor=value=>`<div class="dns-editor"><div class="sectionhead"><h3>${value.id?'Edit custom record':'Add custom record'}</h3><span class="tiny dim">Unsaved draft</span></div><form id="dns-record-form" ${draftAttributes()} data-creating="${!value.id}">${value.id?`<p class="tiny dim">Current answers · <span class="mono">${esc(value.addresses.join(', '))}</span></p>`:''}<div class="dns-editor-fields"><div>${value.id?`<input type="hidden" name="id" value="${esc(value.id)}">`:`<div class="field"><label>Record ID</label><input name="id" required></div>`}<div class="field"><label>Exact private name</label><input name="name" required value="${esc(value.name)}" placeholder="demo-service.loom"></div><div class="field"><label>Related LAN service</label><select name="dns_service_id"><option value="">Independent record</option>${list(projection.services).filter(v=>v.kind==='local_network').map(v=>`<option value="${esc(v.id)}" ${value.service_id===v.id?'selected':''}>${esc(v.name||v.id)} · ${esc(v.local_network.virtual_prefix)}</option>`).join('')}${value.service_id&&!list(projection.services).some(v=>v.id===value.service_id)?`<option selected value="${esc(value.service_id)}">${esc(value.service_id)} · unavailable</option>`:''}</select><small>A LAN record contains virtual addresses from this service and is withdrawn with its authorization.</small></div></div><div class="field"><label>Addresses</label><textarea name="addresses" required rows="3" placeholder="192.0.2.10&#10;2001:db8::10">${esc(value.addresses.join('\n'))}</textarea><small>One IPv4 or IPv6 address per line. Exact .loom names only; control.loom is reserved.</small></div></div><div class="intent-actions service-save"><small>Changes name resolution</small><span role="alert"></span><a href="${esc(close)}" data-nav>Discard</a><button class="primary" type="submit" ${canOperate('dns_record.put')?'':'disabled'}>Save record</button></div><section class="intent-section"><p>Resolution observation · <span class="dim">Unknown · no current measurement</span></p><small>Resolving a name does not grant service access.</small></section></form>${value.id&&canOperate('dns_record.delete')?`<div class="intent-danger"><button class="danger" type="button" data-delete-kind="dns_record" data-delete-id="${esc(value.id)}" ${draftAttributes()}>Delete custom record</button></div>`:''}</div>`;
 const rows=records.map(value=>`<tr data-key="dns-record:${esc(value.id)}" data-dns-record="${esc(value.id)}" ${selected===value.id?'class="selected" aria-selected="true"':''}><td><a href="/services?${esc(new URLSearchParams({tab:'dns',record:value.id,...(query?{q:params.get('q')}: {})}))}" data-nav><b>${esc(value.name)}</b></a><small class="mono">${esc(value.id)}</small></td><td>${value.addresses.map(address=>`<div class="mono">${esc(address)}</div>`).join('')}</td><td>Custom record<small>${counts.get(value.name)>1?'Name conflict · no device DNS answer':'Signed value · device consumption unconfirmed'}</small>${value.service_id?`<a href="/services?service=${encodeURIComponent(value.service_id)}" data-nav>View LAN service →</a>`:''}</td><td><a class="button" href="/services?${esc(new URLSearchParams({tab:'dns',record:value.id,...(query?{q:params.get('q')}: {})}))}" data-nav>${selected===value.id?'Editing':canOperate('dns_record.put')?'Edit':'Inspect'}</a></td></tr>${selected===value.id?`<tr class="dns-expanded" data-key="dns-editor:${esc(value.id)}"><td colspan="4">${editor(value)}</td></tr>`:''}`).join('');
 const systemRow=systemMatches?`<tr data-key="dns-system:control.loom" data-dns-system="control.loom"><td><b>control.loom</b><small>Serving private Web entries</small></td><td>${entries.length?entries.map(v=>`<div class="mono">${esc(v.host)}<small>${esc(controlName(v.control_id))} · port ${v.port}</small></div>`).join(''):'<span class="dim">No publishable entry answers</span>'}</td><td>System generated<small>Reserved · read only</small></td><td><a href="/ssot?section=certificates" data-nav>View Web entries →</a>${entries.length?`<a href="https://control.loom:${entries[0].port}/" target="_blank" rel="noreferrer">Open control.loom</a>`:''}</td></tr>`:'';
 const nameCount=new Set(['control.loom',...all.map(v=>v.name)]).size,answers=all.reduce((total,v)=>total+v.addresses.length,0)+new Set(entries.map(v=>v.host)).size,unknown=selected&&!all.some(v=>v.id===selected);
 const names=list(projection.devices).filter(device=>device.authorized&&device.domain_name);
 const nodeNames=names.map(device=>`<li><a href="/devices/${encodeURIComponent(device.id)}?section=identity" data-nav>${esc(device.domain_name)}</a></li>`).join('');
 const naming=nodeNames?`<section><h2>Node names</h2><ul>${nodeNames}</ul></section>`:'';
 app.innerHTML=heading('Private DNS','Manage private names and their addresses. Service access is granted separately.',canOperate('dns_record.put')?'<a class="button primary" href="/services?tab=dns&new=1" data-nav>＋ Add record</a>':'')+intentTabs('dns')+`${unknown?'<p class="note">This DNS record is unavailable. No other record has been opened.</p>':''}<section class="card dns-records"><div class="panel-heading"><h2>${headingIcon('dns')}Private names</h2><span class="tiny dim">${nameCount} names · ${answers} answers</span></div><form class="dns-filters" data-page-filter><input type="hidden" name="tab" value="dns"><label><input aria-label="Search a private name or address" type="search" name="q" value="${esc(params.get('q')||'')}" placeholder="Search a private name or address"></label><button type="submit">Search</button><span class="tiny dim">1 system · ${all.length} custom records</span></form>${table(['NAME','ADDRESSES','SOURCE','ACTION'],systemRow+rows+(creating?`<tr class="dns-expanded" data-key="dns-editor:new"><td colspan="4">${editor({id:'',name:'',addresses:[]})}</td></tr>`:''))}</section>`;
 app.insertAdjacentHTML('beforeend',naming);
}
const configurationReview=createConfigurationReview({api,esc,table,canonical,canOperate,redraw:stableRender,refresh,toast});
function administrationSidebar(section){
 const node=list(projection.devices).find(device=>device.id===projection.local_node_id);
 return `<aside class="administration-sidebar"><nav aria-label="Administration sections">${[['controls','Control nodes','Membership and sync'],['administrators','Administrators','Browser access'],['certificates','Endpoint certificates','TLS identity'],['configuration','Configuration state','Effective values and conflicts']].map(([id,name,description])=>`<a href="/ssot?section=${id}" data-nav aria-current="${section===id?'page':'false'}"><span>${name}</span><small>${description}</small></a>`).join('')}</nav><div class="administration-connection"><span class="label">CURRENT CONNECTION</span><p class="mono">${esc(node?.name||projection.local_node_id)}</p><small>Local authenticated view</small><p class="dim">Other controls may have received different changes.</p></div></aside>`;
}
function administratorSection(){
 const admins=list(projection.administrators),selected=new URLSearchParams(location.search).get('administrator');
 const rows=admins.map(value=>`<tr data-key="${esc(value.id)}"><td><a href="/ssot?${esc(new URLSearchParams({section:'administrators',administrator:value.id}))}" data-nav class="mono">${esc(value.subject||value.id)}</a><small>${esc(value.id)}</small></td><td>${esc(when(value.not_after))}</td><td><span class="ok">Trusted here</span><a class="administration-row-action" href="/ssot?${esc(new URLSearchParams({section:'administrators',administrator:value.id}))}" data-nav>Details</a></td></tr>${selected===value.id?`<tr class="administration-expanded"><td colspan="3"><h3>${headingIcon('users')}${esc(value.subject||value.id)}</h3><p>Trusted for full administration on this control.</p><p class="mono dim">Fingerprint · ${esc(value.fingerprint)}</p><div class="actions"><button type="button" data-admin-replacement>Replacement instructions</button>${canOperate('admin_certificate.delete')?`<button class="danger" type="button" data-delete-kind="admin_certificate" data-delete-id="${esc(value.id)}" ${draftAttributes()}>Revoke certificate</button>`:''}</div><p data-admin-replacement-help hidden>Generate a replacement administrator package using the protected local control command, retrieve the P12 and its password, then install them on the administrator device. The public authorization file is submitted separately.</p></td></tr>`:''}`).join('');
 return `<section id="administrators"><div class="administration-section-head"><div><h2>${headingIcon('users')}Administrators</h2><p class="dim">Manage the browser certificates allowed to administer this network.</p></div>${canOperate('admin_certificate.put')?'<button class="primary" type="button" data-admin-add>＋ Add certificate</button>':''}</div><div class="administration-summary"><span>Browser identity is separate from website HTTPS identity.</span><span class="dim">${admins.length} trusted certificate identities here</span></div>${table(['ADMINISTRATOR','EXPIRES','ACCESS ON THIS CONTROL'],rows)}${canOperate('admin_certificate.put')?`<details class="administration-add" ${new URLSearchParams(location.search).get('add')==='1'?'open':''}><summary>Add administrator certificate</summary><form id="admin-certificate-form" ${draftAttributes()}><div class="field"><label>Public administrator file</label><input type="file" name="certificate" accept="application/json,.json" required><small>Select admin.json from the control delivery directory. Keep the P12, password and private key on your device.</small></div><div class="service-save"><span role="alert"></span><button class="primary" type="submit">Grant administrator access</button></div></form></details>`:''}<div class="administration-help"><p>Need to install an administrator identity on another computer?</p><p class="dim">Retrieve the protected P12 and password from the control, then import them on the administrator device.</p><p class="dim">Public website certificates are available separately under Web certificates.</p><a href="/ssot?section=certificates" data-nav>View website certificates →</a></div></section>`;
}
function configurationSources(){return `<details id="configuration-sources"><summary>Configuration sources · signed fact frontier</summary>${table(['KEY','SEQUENCE','TIP'],list(projection.fact_frontier).map(value=>`<tr><td class="mono">${esc(short(value.key_id))}</td><td>${esc(value.sequence)}</td><td class="mono">${esc(short(value.tip_material_id))}</td></tr>`).join(''))}<p>Verified sequences on this control; peer delivery has its own readback.</p></details>`}
function ssotPage(){
 const params=new URLSearchParams(location.search),anchors={'#configuration-state':'configuration','#configuration-sources':'configuration','#website-trust':'certificates','#website-management':'certificates','#administrators':'administrators','#control-members':'controls'},requested=params.get('section')||anchors[location.hash]||'controls',section=['controls','administrators','certificates','configuration'].includes(requested)?requested:'controls';
 app.className='network-page page-administration';
 const content=section==='controls'?memberSection()+configurationSources():section==='administrators'?administratorSection():section==='certificates'?endpointCertificateSection()+websiteManagementHTML(projection,{esc,table,draftAttributes,canOperate}):configurationReview.html(projection)+configurationSources();
 app.innerHTML=`<div class="network-heading"><h1>Administration</h1><p class="dim">Manage control nodes, administrator access, certificates and configuration.</p></div><div class="administration-layout">${administrationSidebar(section)}<div class="administration-content" data-administration-section="${section}">${content}</div></div>`;
}

function endpointCertificateSection(){
 const roots=list(projection.public_trust),certificates=list(projection.endpoint_certificates),status={valid:'Valid',renewal_due:'Renew soon',expired:'Expired',not_yet_valid:'Not yet valid',unknown:'Needs fresh readback'},reason={inspect_owning_control:'Inspect the owning control for its local certificate.',root_not_authorized:'Website root authorization was removed.',material_unavailable:'Local certificate material is unavailable.',certificate_invalid:'Local certificate verification failed.'};
 const rows=list(projection.members).flatMap(member=>{
  const node=list(projection.devices).find(device=>device.id===member.node_id),entries=certificates.filter(value=>value.owner_control_id===member.control_id);
  return (entries.length?entries:[null]).map(value=>`<tr data-key="certificate:${esc(value?.endpoint_id||member.control_id)}:${esc(value?.generation||'')}" data-certificate-control="${esc(member.control_id)}" data-certificate-endpoint="${esc(value?.endpoint_id||'')}" data-certificate-status="${esc(value?.status||'unknown')}"><td><span class="mono">${esc(node?.name||member.node_id)}</span><small>${value?esc(value.endpoint_id)+' · generation '+esc(value.generation):'No authenticated serving entry'}</small>${value?`<small>${esc(list(value.modes).join(' · '))}</small>`:''}</td><td>${esc(value?.leaf_not_after||'Unknown')}<small>${value?.remaining_seconds==null?'':Math.max(0,Math.floor(value.remaining_seconds/86400))+' days remaining'}</small>${value?.root_not_after?`<small>Website root: ${esc(value.root_not_after)}</small>`:''}</td><td><span class="badge ${value?.status==='renewal_due'?'warn':value?.status==='expired'||value?.status==='not_yet_valid'?'bad':''}">${esc(value?status[value.status]||'Unknown':'Unknown')}</span><small>${esc(value?reason[value.reason]||'Verified certificate dates; reachability is separate.':'Certificate expiry cannot be inferred')}</small></td></tr>`);
 }).join('');
 return `<section id="website-trust"><div class="administration-section-head"><div><h2>${headingIcon('certificate')}Endpoint certificates</h2><p class="dim">Bootstrap, device and Web TLS identities · administrator login is managed separately.</p></div>${roots.map(value=>`<a class="button" href="/api/control/public-trust/${encodeURIComponent(value.id)}/certificate" download>Download trust root</a>`).join('')}</div><div class="administration-summary"><b>${certificates.length} serving entries · ${list(projection.members).length} control nodes</b><span class="dim">Only verified certificate material supplies expiry</span></div>${table(['CONTROL / ENTRY','EXPIRES (UTC)','CERTIFICATE VALIDITY'],rows)}<details class="administration-add"><summary>Website roots · ${roots.length} trusted here</summary>${roots.map(value=>`<div data-website-root="${esc(value.id)}" class="administration-help"><span class="mono">${esc(value.id)}</span><p>Restricted to .loom website certificates</p><div class="actions"><a class="button" href="/api/control/public-trust/${encodeURIComponent(value.id)}/certificate" download>Export root certificate</a>${canOperate('public_trust.delete')?`<button class="danger" type="button" data-delete-kind="public_trust" data-delete-id="${esc(value.id)}" ${draftAttributes()}>Remove trust</button>`:''}</div></div>`).join('')}${canOperate('public_trust.put')?`<form id="public-trust-form" ${draftAttributes()}><div class="field"><label>Public website root certificate</label><input type="file" name="certificate" accept=".pem,.crt" required><small>Select one PEM root certificate. Keep the signing private key in the offline signing environment.</small></div><div class="service-save"><span role="alert"></span><button class="primary" type="submit">Publish website root</button></div></form>`:''}</details><div class="administration-help"><p>Renew each certificate before expiry through its authorized issuer. Website roots use the existing offline signing request.</p><p class="dim">Keep the current entry until its replacement certificate and authenticated access have been verified. Browser trust installation is separate.</p></div></section>`;
}
function notFoundPage(){app.className='network-page page-not-found';app.innerHTML=heading('Page not found','This route is not part of the authenticated control interface.')+'<p><a class="button" href="/" data-nav>Return to overview</a></p>'}
function render(diagramTarget){if(!diagramTarget)disposeTopology(app);const path=location.pathname;if(path!=='/topology')topologyPreviewPair='';if(path!=='/'){overviewEventsLoading?.abort();overviewEventsLoading=null;overviewEvents=null;}document.querySelectorAll('header nav a').forEach(v=>v.setAttribute('aria-current',v.pathname===path||v.pathname==='/services'&&path==='/policies'||v.pathname==='/devices'&&path.startsWith('/devices/')||v.pathname==='/releases'&&path==='/deployments'?'page':'false'));if(path==='/')overview(diagramTarget);else if(path==='/devices')devicesPage();else if(path.startsWith('/devices/invites/'))invitePage(decodeURIComponent(path.slice('/devices/invites/'.length)));else if(path.startsWith('/devices/')){devicePage(decodeURIComponent(path.slice(9)));appendDeviceEditor(decodeURIComponent(path.slice(9)));appendComponentEditor(decodeURIComponent(path.slice(9)));appendDeviceLAN(decodeURIComponent(path.slice(9)));}else if(path==='/topology')topologyPage(diagramTarget);else if(path==='/routing')routingPage();else if(path==='/services')servicesPage();else if(path==='/policies')policiesPage();else if(path==='/releases')releasesPage();else if(path==='/deployments')deploymentsPage();else if(path==='/events')eventsPage();else if(path==='/ssot')ssotPage();else notFoundPage();restorePolicyParent();queueMicrotask(()=>{reconcileTopologySelection();refreshPolicyRuntime(app,projection,evidenceNow());loadHistories();observeInviteQR();eventHistory.observe();for(const container of document.querySelectorAll('#topology,.overview-topology-card'))bindTopology(container,container.id==='topology'?setTopologyPreviewPair:undefined);loadGeography();if(!canOperate('invite.issue'))document.querySelectorAll('a[href="/devices?new=1"]').forEach(v=>v.remove());if(!canOperate('service.delete'))document.querySelectorAll('[data-service-delete]').forEach(v=>v.remove());if(!canOperate('service.put'))document.querySelectorAll('#service-form,a[href="/services?new=1"]').forEach(v=>v.remove())})}
function operationBody(operation,payload,requestId,dependencies){
 const target_kind=operation.split('.')[0],target_id=payload.id||payload.transaction_id;
 return canonical({schema:3,request_id:requestId,operation,target_kind,target_id,dependencies:[...new Set(dependencies)].sort(),payload});
}
async function submitOperation(operation,body){
 if(!canOperate(operation))throw Error(`Operation ${operation} is unavailable for this credential.`);
 const result=await api('/api/control/operations',{method:'POST',headers:{'Content-Type':'application/json'},body});
 if(operation==='invite.issue')void refresh().catch(error=>toast('Invitation saved; network view refresh failed: '+error.message,true));
 else await refresh(false);
 return result;
}
async function operate(operation,payload,requestId=crypto.randomUUID(),dependencies=[]){return submitOperation(operation,operationBody(operation,payload,requestId,dependencies))}
async function saveDefaultServicePolicy(form,service,accepted){
 if(!form.submission.defaultPolicy){
  const target=accepted.target;
  if(!target||target.target_kind!=='service'||target.target_id!==service.id||target.deleted||target.conflicted||target.material_ids.length!==1||target.material_ids[0]!==accepted.material_id)throw Error('Service saved, but its current definition changed. Reopen the service to review its policy.');
  const policy={...suggestPolicyIdentity(service,JSON.parse(form.dataset.targets)),service_id:service.id,action:'allow',entry_scope:{mode:'any',node_ids:[]},relay_scope:{mode:'any',node_ids:[]}};
  if(service.kind==='internet')Object.assign(policy,{exit_scope:{mode:projection.scoped_internet?'none':'any',node_ids:[]},allow_direct:true,local_egress_devices:[]});
  form.submission.defaultPolicy=operationBody('policy.put',policy,JSON.parse(form.submission.body).request_id+'-default-policy',[accepted.material_id]);
 }
 const label='Adding default policy…';form.querySelector('[type=submit]').lastChild.textContent=label;form.closest('.intent-editor').querySelector('.submission-message>span:last-child').textContent=label;
 await submitOperation('policy.put',form.submission.defaultPolicy);
}
function reconcileTopologySelection(){
 if(location.pathname !== '/topology' || !projection.network_id || document.querySelector('#topology svg')?.dataset.pinnedPair) return;
 const params = new URLSearchParams(location.search);
 if(params.has('pair') || params.has('link')) history.replaceState({},'',topologyURL(params));
}

function setTopologyPreviewPair(pair){
 if(location.pathname !== '/topology' || document.querySelector('#topology svg')?.dataset.pinnedPair || topologyPreviewPair === pair) return;
 topologyPreviewPair = pair;
 stableRender();
}
function clearTopologySelection(){
 const diagram=document.getElementById('topology');
 const params=new URLSearchParams(location.search);
 if(!diagram||!(diagram.dataset.locked||topologyPreviewPair||params.has('pair')||params.has('link')))return;
 diagram.dataset.locked='';
 topologyPreviewPair='';
 history.replaceState({},'',topologyURL(params));
 stableRender();
}
document.addEventListener('keydown',event=>{
 if(event.key==='Escape'&&location.pathname==='/topology')clearTopologySelection();
});
document.addEventListener('click',async event=>{
 if(location.pathname==='/topology'&&event.target.matches('.topology-stage,#topology,#topology .globe-scene')){
  clearTopologySelection();
  return;
 }
 const direction=event.target.closest('[data-topology-direction]');
 if(direction&&location.pathname==='/topology'){
  event.preventDefault();
  topologyPreviewPair='';
  document.getElementById('topology').dataset.locked='';
  history.pushState({},'',topologyURL(location.search,'link',direction.dataset.topologyDirection));
  stableRender();
  return;
 }
 const deviceSection=event.target.closest('[data-device-section]');if(deviceSection){event.preventDefault();history.pushState({},'',deviceSection.href);stableRender();return}
 const serviceTab=event.target.closest('.service-detail-tabs [role=tab]');if(serviceTab){selectServiceTab(serviceTab);return}
 const medium=event.target.closest('[data-delivery-medium]');if(medium){const form=medium.closest('form');form.elements.medium.value=medium.dataset.deliveryMedium;updateSSHForm(form);return}
 if(policyPickerClick(event))return;
 const deletion=event.target.closest('[data-delete-device]');if(deletion){if(!confirm('Permanently delete this device identity and its authorization? It cannot join again.'))return;deletion.disabled=true;try{await operate('device.delete',{id:deletion.dataset.deleteDevice},crypto.randomUUID(),commandDependencies(deletion,'device',deletion.dataset.deleteDevice));history.pushState({},'','/devices');render();toast('Identity permanently deleted locally. Peer propagation is separate.')}catch(error){deletion.disabled=false;toast(error.message,true)}return}
 const addAdmin=event.target.closest('[data-admin-add]');if(addAdmin){const details=document.querySelector('.administration-add');details.open=true;details.querySelector('input')?.focus();return}
 const replacement=event.target.closest('[data-admin-replacement]');if(replacement){const help=replacement.closest('td').querySelector('[data-admin-replacement-help]');help.hidden=!help.hidden;return}
 const configurationAction=configurationReview.click(event);if(configurationAction){await configurationAction;return}
 const websiteButton=event.target.closest('[data-website-action]');if(websiteButton){await clickWebsiteAction(websiteButton,{api,operate,refresh:async()=>{await refresh(false);render()},toast,operationBody});return}
 if(event.target.closest('[data-paths-history-retry]')){routingHistory=null;render();return}
 const runtimeRetry=event.target.closest('[data-runtime-history-retry]');if(runtimeRetry){retryHistory('runtime:'+runtimeRetry.dataset.runtimeHistoryRetry);stableRender();return}
 const trafficRetry=event.target.closest('[data-traffic-retry]');if(trafficRetry){const scope=trafficRetry.dataset.trafficRetry,scopes=scope==='network:'+projection.network_id?list(projection.devices).filter(device=>device.authorized).map(device=>'device:'+device.id):[scope];for(const value of scopes)retryHistory('traffic:'+value);stableRender();return}
 const linkRetry=event.target.closest('[data-link-history-retry]');if(linkRetry){retryHistory('link:'+linkRetry.dataset.linkHistoryRetry);stableRender();return}
 const createPolicy=event.target.closest('[data-copy-policy],[data-new-device-policy]');if(createPolicy){openPolicyDraft(createPolicy);return}
 if(event.target.closest('[data-return-policy]')){returnFromPolicy();return}
 const remove=event.target.closest('[data-delete-kind]');
 if(remove){
  const kind=remove.dataset.deleteKind,id=remove.dataset.deleteId,scope=kind==='service'?rangeSummary(id):null;
  const rangeDeletion=scope&&scope.mode!=='default';
  const message=remove.dataset.deleteMessage||(kind==='public_trust'?'Remove this website root from future device configurations? Certificates already installed in browsers remain installed.':kind==='expected_component'?'Clear this component expectation?':kind==='admin_certificate'?'Revoke this administrator certificate? Existing management sessions will lose access.':`Delete ${kind} ${id}?`);
  if(!confirm(message))return;
  remove.disabled=true;
  try{
   const form=remove.closest('form')||remove, operation=kind+'.delete', dependencies=commandDependencies(form,kind,id);
   if(rangeDeletion){
    if(!remove.submission)remove.submission=canonical({request_id:crypto.randomUUID(),digest:scope.digest,reviewed_material_ids:dependencies});
    await api('/api/control/services/'+encodeURIComponent(id)+'/range/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:remove.submission});
    await refresh(false);
    if(!list(projection.targets).some(value=>value.target_kind==='service'&&value.target_id===id&&value.deleted))throw Error('Waiting for confirmed Service deletion.');
    stableRender();toast('Service deleted and range released.');return;
   }
   if(!remove.submission)remove.submission=operationBody(operation,{id},crypto.randomUUID(),dependencies);
   await submitOperation(operation,remove.submission);
   if(kind==='expected_component'&&form.isConnected){const selected=form.elements.component.value;form.remove();stableRender();const next=document.querySelector('#expected-component-form [name=component]');if(next&&[...next.options].some(v=>v.value===selected))next.value=selected}else stableRender();
   toast('Deletion accepted locally.');
  }catch(error){remove.disabled=false;toast(error.message,true)}
  return;
 }
 const revoke=event.target.closest('[data-revoke-device]');if(revoke){if(!confirm('Revoke this device’s ordinary authorization?'))return;try{await operate('device.revoke',{id:revoke.dataset.revokeDevice},crypto.randomUUID(),commandDependencies(revoke.closest('form'),'device',revoke.dataset.revokeDevice));render();toast('Revocation accepted locally.')}catch(error){toast(error.message,true)}return}
 if(event.target.closest('#retry-enrollment')){await loadEnrollmentOptions();return}
 const sshTrust=event.target.closest('[data-ssh-trust]');if(sshTrust){await checkSSHForm(sshTrust.closest('form'),sshTrust,true);return}
 const copyPolicyID=event.target.closest('[data-copy-policy-id]');
 if(copyPolicyID){
  try{await navigator.clipboard.writeText(copyPolicyID.closest('.impact-policy').dataset.key);toast('Policy ID copied.')}
  catch{toast('Select the policy ID and copy it manually.',true)}
  return;
 }
 const sshCopy=event.target.closest('[data-copy-ssh-key]');if(sshCopy){try{await navigator.clipboard.writeText(sshCopy.closest('form').querySelector('#ssh-public-key').value);toast('Control SSH public key copied.')}catch{toast('Select the public key and copy it manually.',true)}return}
 const sshCheck=event.target.closest('[data-ssh-check]');if(sshCheck){await checkSSHForm(sshCheck.closest('form'),sshCheck);return}
 const sshExecute=event.target.closest('[data-ssh-execute]');if(sshExecute){sshExecute.disabled=true;try{await startSSH(sshExecute.dataset.sshExecute);inviteCache.delete(sshExecute.dataset.sshExecute);stableRender()}catch(error){sshExecute.disabled=false;toast(error.message,true)}return}
 const reload=event.target.closest('[data-invite-refresh]');if(reload){inviteCache.delete(reload.dataset.inviteRefresh);stableRender();return}
 const releaseCopy=event.target.closest('[data-copy-release-link]');if(releaseCopy){await navigator.clipboard.writeText(new URL(releaseCopy.dataset.copyReleaseLink,location.origin).href);toast('Exact file link copied.');return}
 if(event.target.closest('[data-copy-install-command]')){await navigator.clipboard.writeText(document.querySelector('#invite-command').value);toast('Complete install command copied.');return}
 if(event.target.closest('[data-copy-invite]')){await navigator.clipboard.writeText(document.querySelector('#invite-uri').value);toast('Invitation link copied.');return}
 if(event.target.closest('[data-refresh-events]')){eventHistory.refresh();return}
 if(event.target.closest('[data-export-events]')){eventHistory.exportCSV();return}
 if(event.target.closest('[data-events-retry]')){eventHistory.retry();return}
 if(event.target.closest('[data-events-clear]')){event.preventDefault();eventHistory.clear();return}
 const edge=event.target.closest('[data-topology-pair]');
 if(edge){
  const samePage=location.pathname==='/topology';
  topologyPreviewPair='';
  history.pushState({},'',topologyURL(location.search,'pair',edge.dataset.topologyPair));
  if(samePage)stableRender();else render();
  return;
 }
 const link=event.target.closest('[data-nav]');if(!link)return;event.preventDefault();history.pushState({},'',link.href);render();
});addEventListener('popstate',()=>{if(location.pathname==='/topology'&&app.classList.contains('page-topology')){topologyPreviewPair='';stableRender();return}const id=document.querySelector('#device-policy-form')?.dataset.deviceId;if(id&&location.pathname==='/devices/'+encodeURIComponent(id)&&app.classList.contains('page-device'))stableRender();else render()});
document.addEventListener('keydown',event=>{
 if(event.key==='Enter'&&!event.isComposing&&event.target.matches?.('#enrollment-form input[name="name"]'))event.preventDefault();
});
document.addEventListener('input',event=>{const form=event.target.closest('#enrollment-form');if(form&&(event.target.matches('[name=ssh_host],[name=ssh_port],[name=ssh_user]')||event.target.closest('[data-node-setup]')))updateSSHForm(form)});
document.addEventListener('change',event=>{
 const form=event.target.closest('#enrollment-form,#device-policy-form');if(!form)return;
 if(event.target.matches('[name=responsibility][value=access]')&&!event.target.checked){const selected=[...form.querySelectorAll('[name=policy_id]:checked')];if(selected.length&&!confirm('Remove access and these '+selected.length+' Policy assignments from this draft?'))event.target.checked=true;else for(const choice of selected)choice.checked=false}
 const roles=[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value),access=roles.includes('access');
 for(const choice of form.querySelectorAll('[name=policy_id]'))choice.disabled=!access||choice.hasAttribute('data-policy-unavailable');
 form.querySelector('[data-device-access]').hidden=!access;
 syncDevicePolicyChoices(form);
 if(form.getAttribute('id')==='enrollment-form'){
  updateSSHForm(form);
 }
});
document.addEventListener('submit',async event=>{
 if(event.target.matches('[data-wg-ingress-form]')){
  event.preventDefault();const form=event.target,panel=form.closest('[data-wg-ingress-device]');
  await requestWGIngress(panel,form);return;
 }
 if(event.target.matches('[data-node-certificate-import]')){event.preventDefault();const form=event.target,output=form.querySelector('[role=alert]');try{const file=new FormData(form).get('certificates');if(!(file instanceof File)||!file.size||file.size>8*1024*1024)throw Error('Select the public signed certificate result bundle.');const raw=await file.text();let value;try{value=JSON.parse(raw)}catch{throw Error('Select the public signed certificate result bundle.')}if(canonical(value)!==raw)throw Error('Select the original canonical result bundle.');await api('/api/control/ui/node-certificates',{method:'POST',headers:{'Content-Type':'application/json'},body:raw});output.textContent='Certificates imported. The target will apply them through its authenticated connection.';inviteCache.clear();stableRender()}catch(error){output.textContent=error.message}return}

 if(event.target.matches('[data-configuration-form]')){event.preventDefault();await configurationReview.submit(event.target);return}
 if(event.target.matches('[data-website-form]')){event.preventDefault();await submitWebsiteForm(event.target,{api,operate,refresh:async()=>{await refresh(false);render()},toast,projection});return}
 if(event.target.matches('#member-change-form,#invite-termination-form')){event.preventDefault();await handleMemberForm(event.target);return}

 if(event.target.matches('[data-events-filter]')){event.preventDefault();eventHistory.submit(event.target);return}
 if(event.target.matches('[data-page-filter]')){event.preventDefault();const query=new URLSearchParams(new FormData(event.target));for(const [key,value]of [...query])if(!value)query.delete(key);history.pushState({},'',`${location.pathname}${query.size?'?'+query:''}`);render();return}
 if(event.target.matches('[data-node-name-form]')){
  event.preventDefault();
  const form=event.target,status=form.querySelector('[role=status]'),button=form.querySelector('button');
  if(button.disabled)return;
  button.disabled=true;
  try{
   const request={operation:'node_name.put',node_id:form.dataset.nodeId,name:form.elements.name.value};
   const draft=canonical(request);
   if(form.scopeDraft!==draft){form.scopeDraft=draft;form.scopeRequest=crypto.randomUUID()}
   await api('/api/control/operations',{method:'POST',body:canonical({...request,schema:3,request_id:form.scopeRequest})});
   await refresh();
   render();
  }catch(error){status.textContent=error.message}
  finally{button.disabled=false}
  return;
 }
 const element=event.target;if(!element.matches('#dns-record-form,#service-form,#policy-form,#device-policy-form,#expected-component-form,#enrollment-form,#admin-certificate-form,#public-trust-form'))return;
 event.preventDefault();if(element.submitting)return;element.submitting=true;const form=new FormData(element),output=element.querySelector('[role=alert]'),ids=name=>String(form.get(name)||'').split(',').map(v=>v.trim()).filter(Boolean).sort();const enrolling=element.id==='enrollment-form';output.textContent=enrolling?'':'Submitting…';
 const finishSubmission=enrolling?beginEnrollmentSubmission(element):beginIntentSubmission(element);
 try{
  let operation,payload,dependencies;
  if(element.matches('#enrollment-form,#device-policy-form')&&element.querySelector('[name=policy_id]:checked[data-policy-unavailable]'))throw Error('A selected Policy or Service is unavailable. Review or remove that reference before submitting.');
  if(element.getAttribute('id')==='public-trust-form'){
   const file=form.get('certificate');if(!(file instanceof File)||!file.size||file.size>65536)throw Error('Select one public PEM root certificate.');
   const raw=(await file.text()).trim(),match=raw.match(/^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----$/);if(!match)throw Error('Select one public PEM root certificate.');
   const binary=atob(match[1].replace(/\s/g,'')),der=Uint8Array.from(binary,v=>v.charCodeAt(0)),digest=await crypto.subtle.digest('SHA-256',der);
   payload={id:'website-'+[...new Uint8Array(digest)].map(v=>v.toString(16).padStart(2,'0')).join(''),purpose:'website',certificate_der:btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
   operation='public_trust.put';dependencies=commandDependencies(element,'public_trust',payload.id);
  }else if(element.getAttribute('id')==='admin-certificate-form'){
   const file=form.get('certificate');if(!(file instanceof File)||!file.size||file.size>65536)throw Error('Select the public admin.json file.');
   const raw=await file.text();payload=JSON.parse(raw);if(canonical(payload)!==raw||Object.keys(payload).sort().join(',')!=='certificate_der,id'||typeof payload.id!=='string'||typeof payload.certificate_der!=='string')throw Error('Select the original canonical public admin.json file.');
   operation='admin_certificate.put';dependencies=commandDependencies(element,'admin_certificate',payload.id);
  }else if(element.getAttribute('id')==='dns-record-form'){
   operation='dns_record.put';payload={id:String(form.get('id')),name:String(form.get('name')),addresses:String(form.get('addresses')).split('\n').map(v=>v.trim()).filter(Boolean).sort()};
   if(element.dataset.creating==='true'&&JSON.parse(element.dataset.targets).some(t=>t.target_kind==='dns_record'&&t.target_id===payload.id))throw Error('A new record needs an unused ID.');
   const serviceID=String(form.get('dns_service_id')||'');if(serviceID)payload.service_id=serviceID;
   dependencies=commandDependencies(element,'dns_record',payload.id,[],serviceID);
  }else if(element.getAttribute('id')==='service-form'){
   operation='service.put';payload={...serviceIdentity(element),kind:element.elements.kind.value};
   if(payload.kind==='local_network')payload.restrict_to_probe_targets=false;
   if(payload.kind==='internet'&&!projection.scoped_internet)payload.restrict_to_probe_targets=form.has('restrict_to_probe_targets');
   if(serviceAllowsProbes(payload.kind,rangeSummary(payload.id))){
    const probeURLs=[...new Set(String(form.get('probe_urls')||'').split(/\s+/).filter(Boolean))].sort();
    if(probeURLs.length)payload.probe_urls=probeURLs;
    if(payload.restrict_to_probe_targets&&!probeURLs.length)throw Error('Add a probe URL before restricting access.');
   }
   if(element.dataset.creating==='true'&&!canOperate('policy.put'))throw Error('Creating a service requires access to create its default policy.');
   if(!['internet','local_network','node'].includes(payload.kind))throw Error('Choose a service kind before entering its ID and name.');
   if(element.dataset.creating==='true'&&JSON.parse(element.dataset.targets).some(t=>t.target_kind==='service'&&t.target_id===payload.id))throw Error('A new Service needs an unused ID.');
   if(payload.kind==='internet'){
    dependencies=commandDependencies(element,'service',payload.id);
   }else if(payload.kind==='node'){
    const tcp=nodeServicePorts(form.get('node_tcp_ports')),udp=nodeServicePorts(form.get('node_udp_ports'));
    if(!tcp.length&&!udp.length)throw Error('Enter at least one TCP or UDP port.');
    payload.node_service={node_id:String(form.get('node_target')),loopback:String(form.get('node_loopback'))};
    if(tcp.length)payload.node_service.tcp_ports=tcp;
    if(udp.length)payload.node_service.udp_ports=udp;
    dependencies=commandDependencies(element,'service',payload.id,[],undefined,[payload.node_service.node_id]);
   }else{
    const reviewed=reviewedLANMapping(element);
    if(!reviewed||element.lanRequest||element.lanTimer)throw Error('Wait for the address mapping before saving this LAN service.');
    payload.local_network={...reviewed.mapping,enabled:form.has('lan_enabled')};dependencies=reviewed.dependencies||commandDependencies(element,'service',payload.id,[],undefined,[reviewed.mapping.gateway_node_id]);
   }
  }else if(element.getAttribute('id')==='policy-form'){
   const scope=name=>{const mode=String(form.get(name+'_mode'));return {mode,node_ids:mode==='only'?ids(name+'_ids'):[]}};
   operation='policy.put';payload={id:String(form.get('id')),name:String(form.get('name')),service_id:element.elements.namedItem('service_id').value,action:'allow',entry_scope:scope('entry_scope'),relay_scope:scope('relay_scope')};
   const service=list(projection.services).find(v=>v.id===payload.service_id);
   if(!service)throw Error('The reviewed Service is unavailable.');
   if(service.kind==='internet'){
    const exit=scope('exit_scope'),fixed=fixedInternetExit(service);
    if(fixed&&exit.mode==='only'&&exit.node_ids.length!==1)throw Error('Select one fixed exit for this Service.');
    Object.assign(payload,{exit_scope:exit,allow_direct:fixed?exit.mode==='none':form.has('allow_direct'),local_egress_devices:ids('local_egress_devices')});
   }
   if(element.dataset.creating==='true'&&JSON.parse(element.dataset.targets).some(t=>t.target_kind==='policy'&&t.target_id===payload.id))throw Error('A new Policy needs an unused ID. The existing Policy was not changed.');
   const maxHops=String(form.get('max_hops')||'').trim();if(maxHops){if(!/^[1-9][0-9]*$/.test(maxHops)||!Number.isSafeInteger(Number(maxHops)))throw new Error('Maximum managed nodes must be a positive integer.');payload.max_hops=Number(maxHops);}
   dependencies=commandDependencies(element,'policy',payload.id,[],payload.service_id,[...payload.entry_scope.node_ids,...payload.relay_scope.node_ids,...list(payload.exit_scope?.node_ids),...list(payload.local_egress_devices)]);
  }else if(element.getAttribute('id')==='expected-component-form'){
   operation='expected_component.put';payload=JSON.parse(String(form.get('component')));payload.id=await expectedComponentID(payload);dependencies=commandDependencies(element,'expected_component',payload.id,[],undefined,[payload.node_id]);
  }else if(element.getAttribute('id')==='device-policy-form'){
   operation='device.put';payload={id:element.dataset.deviceId,name:String(form.get('name')),responsibilities:form.getAll('responsibility').map(String).sort(),policy_ids:form.getAll('policy_id').map(String).sort(),distribution_urls:String(form.get('distribution_urls')).split('\n').map(v=>v.trim()).filter(Boolean).sort()};const dns=String(form.get('dns_servers')||'').split('\n').map(v=>v.trim()).filter(Boolean).sort();if(dns.length)payload.dns_servers=dns;dependencies=commandDependencies(element,'device',payload.id,payload.policy_ids);
  }else{
   const options=JSON.parse(element.dataset.options),endpoint=options.endpoints[Number(form.get('endpoint'))];if(!endpoint)throw Error('No authenticated serving endpoint is available.');
   operation='invite.issue';payload={id:element.dataset.transactionId,genesis_digest:options.genesis_digest,issuer_control_id:options.issuer_control_id,device_id:String(form.get('device_id')),name:String(form.get('name')),responsibilities:form.getAll('responsibility').map(String).sort(),policy_ids:form.getAll('policy_id').map(String).sort(),medium:String(form.get('medium')),endpoint};const dns=String(form.get('dns_servers')||'').split('\n').map(v=>v.trim()).filter(Boolean).sort();if(dns.length)payload.dns_servers=dns;
   const nodeSetup=nodeSetupValue(element);if(nodeSetup)payload.node_setup=nodeSetup;
   if(payload.medium==='ssh'){payload.ssh_connection=sshDraft(element).target;const checked=element.sshCheck;if(!checked||checked.key!==canonical(sshDraft(element)))throw Error('Check the SSH connection and roles first.');if(checked.result.installation.identity)throw Error('Manage the existing device or continue its original invitation.');if(!checked.result.installation.can_install)throw Error('The target installation conditions have not passed.');if(checked.result.node_setup?.conflicts?.length)throw Error('Resolve the node service port conflicts before installing.');}
   dependencies=commandDependencies(element,'invite',payload.id,payload.policy_ids);dependencies.push(...targetDependencies(JSON.parse(element.dataset.targets),'endpoint',endpoint.id,true));
   const hours=Number(form.get('lifetime_hours'));if(!Number.isFinite(hours)||hours<=0||!Number.isSafeInteger(hours*3600000))throw Error('Review the invitation lifetime before submitting.');
   if(element.dataset.replaceId){
    if(!form.has('confirm_replace')||payload.responsibilities.join(',')!=='access'||payload.medium!=='qr'||payload.device_id===element.dataset.replaceId)throw Error('Confirm deletion and select a new pure access identity.');
    if(!element.replaceDeleteBody)element.replaceDeleteBody=operationBody('device.delete',{id:element.dataset.replaceId},element.dataset.requestId+'-delete',commandDependencies(element,'device',element.dataset.replaceId));
    const prior=list(projection.targets).find(t=>t.target_kind==='device'&&t.target_id===element.dataset.replaceId);
    if(!prior?.deleted||prior.device_for_review||prior.conflicted)await submitOperation('device.delete',element.replaceDeleteBody);
    const deleted=list(projection.targets).find(t=>t.target_kind==='device'&&t.target_id===element.dataset.replaceId);
    if(!deleted?.deleted||deleted.device_for_review||deleted.conflicted)throw Error('Old identity deletion has not been verified. No replacement invitation was issued.');
    dependencies.push(...deleted.material_ids);output.textContent='Old identity permanently deleted locally. Issuing the reviewed new invitation…';
   }
  }
  // Keep the exact submitted bytes with this disposable draft. A new edit
  // gets a new request ID, while its reviewed object/dependency IDs stay put.
  const draft=canonical({operation,payload,dependencies:[...new Set(dependencies)].sort(),...(operation==='invite.issue'?{lifetime_ms:Number(form.get('lifetime_hours'))*3600000}:{})});
  if(element.submission?.defaultPolicy&&element.submission.draft!==draft)throw Error('Retry the unchanged draft to finish its default policy, or reopen the saved service before editing.');
  if(!element.submission||element.submission.draft!==draft){
   if(element.submission)element.dataset.requestId=crypto.randomUUID();
   if(operation==='invite.issue'){const hours=Number(form.get('lifetime_hours'));if(!Number.isFinite(hours)||hours<=0||!Number.isSafeInteger(hours*3600000)||!Number.isSafeInteger(Date.now()+hours*3600000))throw Error('Invitation lifetime must be a positive number of hours.');payload.expires_at=Date.now()+hours*3600000;}
   element.submission={draft,body:operationBody(operation,payload,element.dataset.requestId,dependencies)};
   if(operation==='device.put'&&new URLSearchParams(location.search).get('edit')==='access') {
    element.submission.previousPolicies=list(projection.devices.find(device=>device.id===payload.id)?.policy_ids);
   }
  }
  const accepted=await submitOperation(operation,element.submission.body);
  if(operation==='service.put'&&element.dataset.creating==='true')await saveDefaultServicePolicy(element,payload,accepted);
  // A completed request may update readback, but cannot reclaim a page the user left.
  if(element.isConnected){
   if(operation==='service.put'){
    const section=new URLSearchParams(location.search).get('section'),params=new URLSearchParams({service:payload.id});
    if(section)params.set('section',section);
    history.pushState({},'',`/services?${params}`);
   }
   if(operation==='dns_record.put')history.pushState({},'',`/services?tab=dns&record=${encodeURIComponent(payload.id)}`);
   if(operation==='policy.put'){if(returnFromPolicy(payload,accepted,JSON.parse(element.dataset.targets))){toast('Policy saved. Device assignment is still a draft.');return}history.pushState({},'',`/policies?policy=${encodeURIComponent(payload.id)}`)}
   if(operation==='invite.issue')history.pushState({},'',`/devices/invites/${encodeURIComponent(payload.id)}`);
   if(operation==='admin_certificate.put')history.pushState({},'',`/ssot?section=administrators&administrator=${encodeURIComponent(payload.id)}`);
   if(operation==='expected_component.put')history.replaceState({},'',location.pathname+location.search+'#device-runtime');
   if(operation==='device.put'&&new URLSearchParams(location.search).has('edit')){
    const url='/devices/'+encodeURIComponent(payload.id);
    if(element.submission.previousPolicies){
     const control=list(projection.devices).find(device=>device.id===projection.local_node_id)?.name||projection.local_node_id||'this control';
     history.pushState({deviceAccessResult:{device:payload.id,material:accepted.material_id,control,before:element.submission.previousPolicies,after:payload.policy_ids}},'',url+'?result=access');
     render();return;
    }else history.pushState({},'',url+'?section=identity');
   }
   render();
  }else stableRender();
  if(operation==='invite.issue'&&payload.medium==='ssh'){try{await startSSH(payload.id);inviteCache.delete(payload.id);stableRender();toast('Invitation accepted. SSH execution started.')}catch(error){toast('Invitation accepted; SSH execution not confirmed: '+error.message,true)}}
  else if(operation==='service.put'){
   const saved=element.dataset.creating==='true'?'Service and default access policy saved.':'Service saved on this control.';
   toast(`${saved} Other controls sync automatically. Online devices apply updates when they refresh their configuration.`);
  }else toast('Accepted locally. Device propagation is separate.');
 }catch(error){if(element.id==='enrollment-form'&&error.message.includes('dns_servers:')){const field=element.elements.namedItem('dns_servers');field.closest('details').open=true;field.focus()}output.textContent=(element.submission?.defaultPolicy?'Service saved; default policy is not confirmed. ':element.dataset.replaceId&&list(projection.targets).some(t=>t.target_kind==='device'&&t.target_id===element.dataset.replaceId&&t.deleted&&!t.device_for_review&&!t.conflicted)?'Old identity permanently deleted locally; new invitation is not confirmed. Retry this same request. ':'')+error.message;if(element.submission?.defaultPolicy)output.insertAdjacentHTML('beforeend',` <a href="/services?service=${encodeURIComponent(JSON.parse(element.submission.body).target_id)}" data-nav>Open saved service →</a>`);if(!element.isConnected&&element.matches('#service-form,#policy-form'))toast(output.textContent,true)}finally{element.submitting=false;finishSubmission();if(element.isConnected&&element.matches('#service-form,#policy-form'))stableRender()}
});
async function requestWGIngress(panel,form=null){
 if(panel.dataset.loading)return;
 panel.dataset.loading='true';
 const body=panel.querySelector('.device-disclosure-body'),output=body.querySelector('[role=alert]');
 const button=body.querySelector(form?'[type=submit]':'[data-wg-ingress-load]');
 button.disabled=true;output.textContent=form?'Saving mapping…':'Reading device settings…';
 try{
  const url='/api/control/ui/devices/'+encodeURIComponent(panel.dataset.wgIngressDevice)+'/wg-ingress';
  const result=await api(url,form?{method:'PUT',headers:{'Content-Type':'application/json'},body:canonical(wgIngressEdit(form))}:{});
  body.innerHTML=wgIngressForm(result);
  if(form)body.querySelector('[role=alert]').textContent=result.listen_port===result.configured_port?
   'Mapping saved. The local listener is applied.':'Mapping saved. Read current settings to check the listener after reload.';
 }catch(error){output.textContent=error.message}
 finally{button.disabled=false;delete panel.dataset.loading}
}
document.addEventListener('click',event=>{
 const button=event.target.closest('[data-wg-ingress-load]');
 if(button)void requestWGIngress(button.closest('[data-wg-ingress-device]'));
});
document.addEventListener('input',event=>{policyPickerInput(event);if(event.target.matches('[name=lifetime_hours]')){const form=event.target.closest('#enrollment-form');form.querySelector('[data-invitation-summary]').textContent=event.target.value+' hours · '+controlName(JSON.parse(form.dataset.options).issuer_control_id)}});
document.addEventListener('keydown',policyPickerKey);
document.addEventListener('keydown',pickerKey);
document.addEventListener('click',pickerOutsideClick,true);
let reconnectDelay=1000;
function connectLive(){
 const scheme=location.protocol==='https:'?'wss:':'ws:',socket=new WebSocket(`${scheme}//${location.host}/api/control/ui/live`,'loom.control.ui');let base=null;
 socket.onopen=()=>{if(socket.protocol!=='loom.control.ui'){socket.close();return}reconnectDelay=1000;connection.className='ok'};
 socket.onmessage=event=>{try{base=applyLive(base,JSON.parse(event.data));const encoded=JSON.stringify(base);if(encoded!==lastSnapshot){lastSnapshot=encoded;const editing=document.activeElement&&/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);accept(structuredClone(base),!editing)}}catch{base=null;socket.close()}};
 socket.onclose=()=>{base=null;connection.textContent='Reconnecting…';connection.className='bad';const delay=reconnectDelay;reconnectDelay=Math.min(30000,reconnectDelay*2);setTimeout(connectLive,delay)};
 socket.onerror=()=>socket.close();
}
const navIcons=['overview','devices','topology','routing','services','releases','events','ssot'];document.querySelectorAll('header nav a').forEach((link,index)=>link.insertAdjacentHTML('afterbegin',icon(navIcons[index])));
document.addEventListener('focusout',()=>queueMicrotask(()=>{const editing=document.activeElement&&/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);if(deferredRender&&!editing){deferredRender=false;stableRender()}}));
document.addEventListener('keydown',event=>{const tab=event.target.closest?.(':is(.release-tabs,.service-detail-tabs) [role=tab]');if(!tab||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;const tabs=[...tab.parentElement.querySelectorAll('[role=tab]')],index=tabs.indexOf(tab);const next=event.key==='Home'?0:event.key==='End'?tabs.length-1:event.key==='ArrowLeft'?(index-1+tabs.length)%tabs.length:(index+1)%tabs.length;event.preventDefault();tabs[next].focus();tabs[next].click()});
document.addEventListener('paste',event=>{
 const input=event.target.closest('#service-probe-urls'),text=event.clipboardData?.getData('text/plain')||'';
 if(!input||!/[\t\r\n]/.test(text))return;
 event.preventDefault();
 input.setRangeText(text.replace(/\s+/g,' '),input.selectionStart,input.selectionEnd,'end');
 input.dispatchEvent(new Event('input',{bubbles:true}));
});
Promise.all([refresh(true),loadEnrollmentOptions()]).then(connectLive).catch(error=>{connection.textContent='Unavailable';connection.className='bad';app.innerHTML=`<p class="note error">${esc(error.message)}</p>`;setTimeout(()=>refresh(true).then(connectLive),2000)});

// Process progress can change without a new control fact. Refresh only the visible
// execution projection, leaving device editing drafts intact.
setInterval(()=>{const card=document.querySelector('#device-enrollment'),state=card?.querySelector('[data-ssh-state]')?.textContent;if(state!=='running')return;const id=card.querySelector('[data-invite-refresh]')?.dataset.inviteRefresh;if(id&&!inviteLoads.has(id)){inviteCache.delete(id);stableRender()}},3000);

function memberSection(){
 const members=list(projection.members),can=admin&&projection.capabilities?.member_changes,nodes=currentDevices(projection),pending=nodes.filter(device=>device.roles.includes('control')&&!members.some(member=>member.node_id===device.id));
 const name=id=>nodes.find(node=>node.id===id)?.name||id;
 return `<section id="control-members"><div class="administration-section-head"><div><h2>${headingIcon('devices')}Control nodes</h2><p class="dim">Membership gives a node authority to accept configuration changes.</p></div><a class="button" href="/devices?new=1" data-nav>＋ Add node</a></div><div class="administration-summary"><b>${members.length} current members${pending.length?' · '+pending.length+' joining':''}</b><span class="ok">Membership chain verified here</span></div>${table(['CONTROL NODE','MEMBERSHIP','CONFIGURATION RECEIVED'],members.map(member=>`<tr data-key="${esc(member.control_id)}"><td><a class="mono" href="/devices/${encodeURIComponent(member.node_id)}" data-nav>${esc(name(member.node_id))}</a><small>${esc(member.control_id)}</small></td><td>Member<small>Can sign ordinary changes</small></td><td>${member.node_id===projection.local_node_id?'<span class="ok">Current local view</span><small>Read directly from this control</small>':'<span class="dim">Unknown</span><small>No fresh peer receipt evidence</small>'}<a class="administration-row-action" href="/ssot?section=configuration#configuration-sources" data-nav>Sources</a></td></tr>`).join(''))}${pending.map(device=>`<div class="administration-help"><p><a class="mono" href="/devices/${encodeURIComponent(device.id)}" data-nav>${esc(device.name||device.id)}</a> · Joining · not a member yet</p><p class="dim">Requested responsibilities are not active until membership completes.</p></div>`).join('')}<p class="dim">No fresh peer receipt does not mean a control has lost membership.</p><p class="dim">Changes require ${Math.floor(members.length/2)+1} of the ${members.length} current members. Ordinary changes do not.</p><details class="administration-add"><summary>Manage control responsibility</summary>${can?`<form id="member-change-form" data-request-id="${crypto.randomUUID()}" data-base="${esc(projection.control_config_id)}"><div class="field"><label>Node</label><select name="node">${members.map(v=>`<option value="${esc(v.node_id)}">${esc(v.node_id)}</option>`).join('')}</select></div><div class="field"><label>Change</label><select name="change"><option value="revoke">Revoke control responsibility; keep ordinary responsibilities</option><option value="delete">Delete entire node and its permissions</option><option value="resign">Resign this control</option><option value="rotate">Rotate this control's signing key</option></select></div><div class="field"><label>Prepared public signing key (rotation only)</label><input name="public_key" autocomplete="off"><small>Resign and rotate must be submitted on the owning control (${esc(projection.local_node_id)}). Prepare the new key and transport certificate locally before rotation, then restart this control after certification.</small></div><span role="alert"></span><button type="submit" class="primary">Apply member change</button></form>`:''}</details></section>`;
}
async function submitMemberChange(request){
 const result=await api('/api/control/members',{method:'POST',headers:{'Content-Type':'application/json'},body:canonical(request)});
 await refresh(false);
 if(!result.requested_change_applied)throw Error(`The member table decided ${result.certificate.config.operation} for ${result.certificate.config.target_node_id}. This request is not complete; review the updated table before retrying.`);
 return result;
}
function invitationTermination(value){
 if(!value||!admin||!['open','bound','completed'].includes(value.state)||value.state==='completed'&&!value.member_enrollment)return '';
 if(value.member_enrollment&&value.state!=='open'&&!projection.capabilities?.member_changes)return '';
 if((!value.member_enrollment||value.state==='open')&&!canOperate('invite.cancel'))return '';
 const action=value.member_enrollment&&value.state==='completed'?'Delete entire joined node':'Cancel invitation';
 return `<form id="invite-termination-form" ${draftAttributes()} data-base="${esc(projection.control_config_id)}" data-transaction="${esc(JSON.stringify({id:value.transaction.id,node:value.transaction.device_id,material:value.material_id,member:value.member_enrollment,state:value.state}))}"><p>${value.member_enrollment&&value.state!=='open'?'Requires the current member majority. A completed join stays in history; terminating it deletes the entire node.':'The original bound identity and signed history are preserved.'}</p><span role="alert"></span><button class="danger" type="submit">${action}</button></form>`;
}
async function handleMemberForm(element){
 if(element.submitting)return;element.submitting=true;const output=element.querySelector('[role=alert]');output.textContent='Requesting the current member decision…';
 try{
  if(element.id==='member-change-form'){
   const data=new FormData(element),operation=String(data.get('change')),target=String(data.get('node'));
   if(['resign','rotate'].includes(operation)&&target!==projection.local_node_id)throw Error('Open the owning control to submit this voluntary change.');
   const request={schema:3,base_config_id:element.dataset.base,operation,target_node_id:target};
   if(operation==='rotate')request.public_key=String(data.get('public_key')).trim();
   await submitMemberChange(request);
   output.textContent=operation==='rotate'?'New signing key certified. Restart this control to activate the prepared identity.':'Member certificate accepted. Other controls apply it when received.';
  }else{
   const transaction=JSON.parse(element.dataset.transaction);
   if(transaction.member&&transaction.state!=='open'){
    const request={schema:3,base_config_id:element.dataset.base,operation:transaction.state==='completed'?'delete':'invalidate_join',target_node_id:transaction.node};
    if(request.operation==='invalidate_join'){request.transaction_id=transaction.id;request.reason='cancelled'}
    await submitMemberChange(request);
   }else{
    const dependencies=[...new Set([...targetDependencies(JSON.parse(element.dataset.targets),'invite',transaction.id),transaction.material])].sort();
    await api('/api/control/operations',{method:'POST',headers:{'Content-Type':'application/json'},body:canonical({schema:3,request_id:element.dataset.requestId,operation:'invite.cancel',target_kind:'invite',target_id:transaction.id,dependencies,payload:{transaction_id:transaction.id,invite_material_id:transaction.material}})});
   }
   inviteCache.delete(transaction.id);output.textContent='Termination accepted. Refresh the transaction to read back its final state.';await refresh(false);
  }
 }catch(error){output.textContent=error.message}finally{element.submitting=false;if(element.dataset.base!==projection.control_config_id){const message=output.textContent;render();const next=document.querySelector('#'+element.id+' [role=alert]');if(next)next.textContent=message;else toast(message)}}
}

document.addEventListener('change',event=>{const form=event.target.closest('#service-form');if(form)updateLANForm(form,event.target.name)});
document.addEventListener('input',event=>{if(event.target.matches('#service-form [name=id],#service-form [name=name]'))updateLANForm(event.target.form,event.target.name)});
document.addEventListener('click',event=>{const button=event.target.closest('[data-lan-allocate]');if(button){event.preventDefault();allocateLAN(button.closest('form'))}});

document.addEventListener('change',event=>{const form=event.target.closest('#policy-form');if(form&&['service_id','exit_scope_mode'].includes(event.target.name)){updatePolicyKind(form);updatePolicySummary(form)}});

// These parameters select the read-only topology projection.
document.addEventListener('change',event=>{const form=event.target.closest('[data-topology-filter]');if(!form)return;topologyPreviewPair='';const params=new URLSearchParams(location.search);for(const name of ['q','service']){const value=form.elements[name].value;value?params.set(name,value):params.delete(name)}for(const name of ['route'])params.set(name,form.elements[name].checked?'1':'0');history.pushState({},'','/topology?'+params);stableRender()});
document.addEventListener('submit',event=>{if(event.target.matches('[data-topology-filter]')){event.preventDefault();event.target.elements.q.dispatchEvent(new Event('change',{bubbles:true}))}});

document.addEventListener('input',event=>{if(event.target.matches('[data-configuration-search]'))configurationReview.filter(event.target.value)});

document.addEventListener('input',event=>{pickerInput(event)});
document.addEventListener('change',event=>{if(pickerChange(event))return;if(event.target.matches('[name$="_scope_mode"]:not([name="exit_scope_mode"])')){const scope=event.target.closest('[data-policy-scope]');scope.querySelector('[data-scope-nodes]').hidden=event.target.value!=='only';scope.querySelector('small').textContent=event.target.value==='any'?'All current and future eligible nodes.':event.target.value==='none'?'No nodes permitted for this part of the path.':'Select at least one node. Order does not define a route.'}});
document.addEventListener('click',event=>{if(pickerClick(event))event.preventDefault()});

function rememberCatalogFilter(){const params=new URLSearchParams(location.search),catalog=document.querySelector('.intent-catalog');if(!catalog)return;for(const [key,value]of [['q',catalog.querySelector('[data-catalog-search]').value],['service_filter',catalog.querySelector('[data-policy-service-filter]')?.value||'']])value?params.set(key,value):params.delete(key);history.replaceState({},'',location.pathname+(params.size?'?'+params:''));filterIntentCatalog()}
document.addEventListener('input',event=>{if(event.target.matches('input[data-catalog-search]'))rememberCatalogFilter();});
document.addEventListener('change',event=>{if(event.target.matches('[data-policy-service-filter]'))rememberCatalogFilter()});

document.addEventListener('input',event=>{const form=event.target.closest('#policy-form');if(form)updatePolicySummary(form)});
document.addEventListener('change',event=>{const form=event.target.closest('#policy-form');if(form)updatePolicySummary(form)});
document.addEventListener('click',event=>{if(event.target.closest('[data-node-remove]')){const form=event.target.closest('#policy-form');if(form)updatePolicySummary(form)}});

document.addEventListener('toggle',event=>{if(event.target.id==='device-runtime')loadHistories()},true);

document.addEventListener('change',event=>{
 const select=event.target.closest('[data-globe-transport]');if(!select)return;
 const params=new URLSearchParams(location.search),value=select.value;
 params.set('wg',['all','wireguard'].includes(value)?'1':'0');params.set('hy2',['all','hysteria2'].includes(value)?'1':'0');
 topologyPreviewPair='';history.replaceState({},'',location.pathname+'?'+params);stableRender();
});
