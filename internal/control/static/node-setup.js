const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const field=(name,label,value='',extra='')=>`<div class="field"><label for="${name}">${label}</label><input id="${name}" name="${name}" value="${escape(value)}" ${extra}></div>`;
const port=(name,label,value)=>field(name,label,value,'type="number" min="1" max="65535" required');

export function nodeSetupFields(options){
 const web=options.default_web_port||443;
 return `<section class="enrollment-section node-setup-fields" data-node-setup aria-labelledby="node-setup-heading" hidden>
 <div class="enrollment-section-heading"><h2 id="node-setup-heading">Service entries</h2><p>Configure how other nodes reach this device.</p></div>
 <div data-setup-address>${field('setup_host','Reachable IP or domain','','placeholder="demo-node.example" autocomplete="off" required')}<small class="node-setup-hint">Shared by the services below. Configure SSH access separately under Installation.</small></div>
 <fieldset class="node-entry-group" data-control-setup><legend>Control service</legend><p class="node-entry-description">Coordinate devices and provide network management.</p>
 <div class="node-control-entry">${port('setup_control_port','HTTPS / TLS port · TCP',web)}<label class="node-website-choice"><input type="checkbox" name="setup_website" checked><span><b>Management website</b><small>Include in the offline certificate batch.</small></span><span class="node-entry-name">control.loom</span></label></div></fieldset>
 <fieldset class="node-entry-group" data-transport-setup><legend>Business transports</legend><p class="node-entry-description">Enable either transport, or use both independently.</p>
 <div class="node-transport-options">
 <section class="node-transport-option"><label class="node-transport-toggle"><input type="checkbox" name="setup_wg" checked><span><b>WireGuard</b><small>One shared listener with reserve ports.</small></span><span class="node-entry-protocol">UDP</span></label><div class="node-transport-fields" data-wg-fields>${field('setup_wg_ranges','Public UDP ports','','placeholder="40000-40019, 40100-40109" required')}<small>Use a single port or multiple ranges. Unassigned ports in these ranges can also recover Hy2 connections.</small></div></section>
 <section class="node-transport-option"><label class="node-transport-toggle"><input type="checkbox" name="setup_hy2" checked><span><b>Hy2</b><small>Independent TLS transport.</small></span><span class="node-entry-protocol">UDP</span></label><div class="node-transport-fields" data-hy2-fields>${port('setup_hy2_port','Public main UDP port',443)}<small>The Hy2 main port has its own UDP mapping.</small></div></section>
 </div><small class="node-transport-empty" data-transport-empty hidden></small></fieldset>
 <details class="node-setup-mapping"><summary><span>Advanced settings</span><small>TLS names and local mappings</small></summary><div class="node-advanced-content">
 <fieldset class="node-advanced-group" data-tls-names><legend>TLS names</legend><small>Use the reachable address unless a certificate requires a different name.</small><div class="node-setup-grid"><div data-control-tls>${field('setup_control_name','Control TLS name (optional)','','placeholder="Same as reachable address"')}</div><div data-hy2-tls>${field('setup_hy2_name','Hy2 TLS name (optional)','','placeholder="Same as reachable address"')}</div></div></fieldset>
 <fieldset class="node-advanced-group"><legend>Local mappings</legend><small>Enter only mappings already provided for this machine.</small>${field('setup_local_host','Local listen address','0.0.0.0','required')}<label class="node-mapping-toggle"><input type="checkbox" name="setup_mapped"> Use different local ports</label><div data-local-mappings hidden><div data-wg-local>${field('setup_wg_local_ranges','Corresponding local UDP ports','','placeholder="50000-50019, 50100-50109" required')}<small>Each local range must contain as many ports as its public range.</small></div><div class="node-setup-grid"><div data-hy2-local>${port('setup_hy2_local_port','Local Hy2 UDP port',443)}</div><div data-control-local>${port('setup_control_local_port','Local control TCP port',web)}</div></div></div></fieldset>
 </div></details>
 </section>`;
}

export function updateNodeSetup(form){
 const root=form.querySelector('[data-node-setup]');if(!root)return;
 const roles=[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value),control=roles.includes('control'),transport=roles.includes('forward')||roles.includes('internet_egress'),enabled=control||transport;
 root.hidden=!enabled;root.querySelector('[data-control-setup]').hidden=!control;root.querySelector('[data-transport-setup]').hidden=!transport;
 const checked=name=>form.elements.namedItem(name)?.checked,wg=transport&&checked('setup_wg'),hy2=transport&&checked('setup_hy2'),mapped=enabled&&checked('setup_mapped');
 const addressed=control||wg||hy2;
 for(const [selector,visible] of [['[data-setup-address]',addressed],['.node-setup-mapping',addressed],['[data-wg-fields]',wg],['[data-hy2-fields]',hy2],['[data-tls-names]',control||hy2],['[data-control-tls]',control],['[data-hy2-tls]',hy2],['[data-local-mappings]',mapped&&(wg||hy2||control)],['[data-wg-local]',wg],['[data-hy2-local]',hy2],['[data-control-local]',control]])root.querySelector(selector).hidden=!visible;
 const empty=root.querySelector('[data-transport-empty]');empty.hidden=wg||hy2;empty.textContent=roles.includes('internet_egress')?'No incoming transport enabled. This device can still provide local internet egress.':'No incoming transport enabled.';
 for(const input of root.querySelectorAll('input,select')){
  const name=input.name;
  let active=enabled;
  if(['setup_host','setup_local_host','setup_mapped'].includes(name))active=addressed;
  if(['setup_control_port','setup_control_name','setup_website'].includes(name))active=control;
  if(['setup_wg','setup_hy2'].includes(name))active=transport;
  if(name==='setup_wg_ranges')active=wg;
  if(['setup_hy2_port','setup_hy2_name'].includes(name))active=hy2;
  if(name==='setup_wg_local_ranges')active=mapped&&wg;
  if(name==='setup_hy2_local_port')active=mapped&&hy2;
  if(name==='setup_control_local_port')active=mapped&&control;
  input.disabled=!active;
 }
}

function ranges(value,label){
 const rows=String(value||'').split(/[\s,]+/).filter(Boolean).map(text=>{
  if(!/^[1-9][0-9]*(?:-[1-9][0-9]*)?$/.test(text))throw Error('setup: Enter '+label+' as ports or first-last ranges.');
  const parts=text.split('-').map(Number),first=parts[0],last=parts[1]??first;
  if(first<1||last<first||last>65535)throw Error('setup: '+label+' must be within 1–65535.');return {first,last};
 });
 if(!rows.length)throw Error('setup: Enter the UDP range available to WireGuard.');
 return rows;
}

function portNumber(value){
 const number=Number(value);if(!Number.isSafeInteger(number)||number<1||number>65535)throw Error('setup: Ports must be integers within 1–65535.');return number;
}

function wgMappings(host,local,publicRanges,localRanges,hy2Public=0){
 const external=ranges(publicRanges,'WG UDP ports');
 const internal=localRanges===null?external:ranges(localRanges,'local WG UDP ports');
 if(external.length!==internal.length)throw Error('setup: Provide one local WG range for each public range.');
 const mappings=[];
 external.forEach((range,index)=>{
  const destination=internal[index];if(range.last-range.first!==destination.last-destination.first)throw Error('setup: Corresponding WG ranges must contain the same number of ports.');
  const hy2InRange=hy2Public>=range.first&&hy2Public<=range.last;
  const add=(first,last)=>{
   if(first>last)return;
   const hostPorts={first:destination.first+first-range.first,last:destination.first+last-range.first};
   mappings.push({purpose:'wireguard',protocol:'udp',public_host:host,public_ports:{first,last},host_address:local,host_ports:hostPorts});
  };
  if(hy2InRange){add(range.first,hy2Public-1);add(hy2Public+1,range.last)}else add(range.first,range.last);
 });
 if(!mappings.length)throw Error('setup: The WG range must include a port separate from Hy2.');
 mappings.sort((a,b)=>a.public_ports.first-b.public_ports.first);
 for(let i=1;i<mappings.length;i++)if(mappings[i-1].public_ports.last>=mappings[i].public_ports.first)throw Error('setup: UDP ranges overlap.');
 const localPorts=mappings.map(mapping=>mapping.host_ports).sort((a,b)=>a.first-b.first);
 for(let i=1;i<localPorts.length;i++)if(localPorts[i-1].last>=localPorts[i].first)throw Error('setup: Local UDP ranges overlap.');
 return mappings;
}

export function wgIngressForm(readback){
 const mappings=readback.ingress||[],format=range=>range.first===range.last?String(range.first):range.first+'-'+range.last;
 const first=mappings[0];
 const local=first?.host_address||'0.0.0.0',external=mappings.map(row=>format(row.public_ports)).join(', ')||String(readback.dial_port);
 const internal=mappings.map(row=>format(row.host_ports)).join(', ')||String(readback.configured_port);
 return `<form data-wg-ingress-form data-revision="${escape(readback.revision)}" data-host="${escape(readback.dial_host)}"><dl class="device-facts"><dt>Public main port</dt><dd>${escape(readback.dial_host)} · UDP ${escape(readback.dial_port)}</dd><dt>Saved listener</dt><dd>${escape(readback.configured_port)}</dd><dt>Running listener</dt><dd>${escape(readback.listen_port||'Unknown')}</dd></dl>
 ${field('setup_local_host','Local address',local,'required')}
 ${field('setup_wg_ranges','Public UDP ports',external,'required')}
 ${field('setup_wg_local_ranges','Corresponding local UDP ports',internal,'required')}
 <p class="note">Each public range maps in order to a local range of the same size. Unassigned ports are available for WireGuard and Hy2 recovery.</p>
 <button type="submit">Save WG mapping</button> <button type="button" data-wg-ingress-load>Read current settings</button> <span role="alert"></span></form>`;
}

export function wgIngressEdit(form){
 const value=name=>form.elements.namedItem(name).value.trim();
 return {revision:form.dataset.revision,ingress:wgMappings(form.dataset.host,value('setup_local_host'),value('setup_wg_ranges'),
  value('setup_wg_local_ranges'))};
}

export function nodeSetupValue(form){
 const root=form.querySelector('[data-node-setup]');if(!root||root.hidden)return undefined;
 const get=name=>form.elements.namedItem(name),text=name=>get(name).value.trim(),checked=name=>get(name).checked;
 const roles=[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value),control=roles.includes('control'),transport=roles.includes('forward')||roles.includes('internet_egress');
 if(!control&&(!transport||!checked('setup_wg')&&!checked('setup_hy2')))return {ingress:[],website:false};
 const host=text('setup_host'),local=text('setup_local_host'),mapped=checked('setup_mapped');
 if(!host||/[\s/@?#]/.test(host)||host.includes('://'))throw Error('setup: Enter a reachable IP address or domain.');
 if(!local)throw Error('setup: Enter a local IP listen address.');
 const number=name=>portNumber(text(name));
 const ingress=[],result={ingress,website:control&&checked('setup_website')};
 const single=(purpose,protocol,publicPort,localPort)=>ingress.push({purpose,protocol,public_host:host,public_ports:{first:publicPort,last:publicPort},host_address:local,host_ports:{first:localPort,last:localPort}});
 let hy2Public=0;
 if(control){const publicPort=number('setup_control_port');single('control','tcp',publicPort,mapped?number('setup_control_local_port'):publicPort);result.control_server_name=text('setup_control_name')||host}
 if(transport&&checked('setup_hy2')){hy2Public=number('setup_hy2_port');const hy2Local=mapped?number('setup_hy2_local_port'):hy2Public;single('hysteria2','udp',hy2Public,hy2Local);result.hysteria2_server_name=text('setup_hy2_name')||host}
 if(transport&&checked('setup_wg')){
  ingress.push(...wgMappings(host,local,text('setup_wg_ranges'),mapped?text('setup_wg_local_ranges'):null,hy2Public));
 }
 ingress.sort((a,b)=>a.protocol.localeCompare(b.protocol)||a.public_host.localeCompare(b.public_host)||a.public_ports.first-b.public_ports.first||a.purpose.localeCompare(b.purpose));
 for(let i=1;i<ingress.length;i++){const a=ingress[i-1],b=ingress[i];if(a.protocol===b.protocol&&a.public_host===b.public_host&&a.public_ports.last>=b.public_ports.first)throw Error('setup: UDP ranges overlap.');}
 return result;
}

export function nodeSetupCheckHTML(check){
 if(!check)return '';
 const labels={wireguard_udp_range_exhausted:'No available local UDP port remains in the WG ranges.',hysteria2_udp_port_occupied:'The local Hy2 UDP port is occupied.',control_tcp_port_occupied:'The local control TCP port is occupied.',invalid_node_setup:'Review the node service configuration.'};
 return `<div class="node-setup-check">${check.wireguard_port?`<p>Public WG UDP port <b>${escape(check.wireguard_port)}</b>${check.wireguard_listen_port?` · Local WG UDP port <b>${escape(check.wireguard_listen_port)}</b>`:''}</p>`:''}${check.conflicts.map(code=>`<p class="warn">${escape(labels[code]||code)}</p>`).join('')}${check.conflicts.length?'':'<p>Service port checks passed. TLS certificates will be prepared after joining.</p>'}</div>`;
}

export function nodeCertificateDelivery(value,device,links=[]){
 if(!value.transaction.node_setup)return '';
 const id=value.transaction.id,setup=value.node_setup||{};
 const labels={wireguard:'WireGuard',hysteria2:'Hy2',control:'Control entry',website:'control.loom'},states={not_registered:'Waiting for preparation',registered:'Registered · execution requires readback',prepared:'TLS entry prepared',serving:'Entry published · reachability requires measurement',draining:'Draining',retired:'Retired'};
 const rows=Object.entries(setup.services||{}).map(([kind,state])=>`<dt>${escape(labels[kind]||kind)}</dt><dd>${escape(states[state]||state)}</dd>`).join('');
 const required=value.transaction.node_setup.ingress.some(v=>['control','hysteria2'].includes(v.purpose)),certificateLabels={member:'Member TLS',hysteria2:'Hy2 TLS',website:'control.loom'},certificateStates={awaiting_request:'Waiting for CSR',awaiting_signing:'Waiting for offline signing',signed:'Signed · application requires readback'};
 const certificates=Object.entries(setup.certificates||{}).sort(([a],[b])=>a.localeCompare(b)).map(([purpose,state])=>`<dt>${escape(certificateLabels[purpose]||purpose)}</dt><dd>${escape(certificateStates[state]||state)}</dd>`).join('');
 const measured=Object.entries(setup.resource_ids||{}).map(([kind,id])=>{const values=links.filter(v=>v.resource_id===id||v.from_resource_id===id);return `<dt>${escape(labels[kind]||kind)} measurements</dt><dd>${values.length?values.map(v=>`${escape(v.from)} → ${escape(v.to)}: ${escape(v.availability||'unknown')}`).join('<br>'):'Unknown · no current measured relay links'}</dd>`}).join('');
 return `<section class="node-certificate-delivery"><h3>Node services</h3><p>Joining: <b>${escape(value.state)}</b> · Runtime: <b>${escape(device?.runtime_state||'unknown')}</b></p><dl class="device-facts">${rows}${certificates}${measured}</dl><p>${!required?'No offline TLS certificate is required for these entries.':setup.requests_available?'Public certificate requests are ready for offline signing.':'The target prepares its certificate requests after joining.'}</p>${required&&setup.requests_available?`<a class="button" href="/api/control/ui/invites/${encodeURIComponent(id)}/certificate-requests" download>Download signing requests</a>`:''}${required?`<form data-node-certificate-import><label>Signed certificate result bundle<input type="file" name="certificates" accept="application/json,.json" required></label><button type="submit">Import signed certificates</button><span role="alert"></span></form>`:''}<a class="button" href="/devices/${encodeURIComponent(value.transaction.device_id)}#device-runtime" data-nav>View runtime and business results</a><small>Returned certificates are applied through the authenticated device channel. Joining and service availability are verified separately.</small></section>`;
}
