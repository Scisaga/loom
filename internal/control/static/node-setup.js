const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const field=(name,label,value='',extra='')=>`<div class="field"><label for="${name}">${label}</label><input id="${name}" name="${name}" value="${escape(value)}" ${extra}></div>`;
const port=(name,label,value)=>field(name,label,value,'type="number" min="1" max="65535" required');

export function nodeSetupFields(options){
 const web=options.default_web_port||443;
 return `<section class="node-setup-fields" data-node-setup hidden>
 ${field('setup_host','Reachable address · IP or domain','','placeholder="demo-node.example" autocomplete="off" required')}
 <small>Confirm how other nodes reach this machine. SSH and service addresses may differ.</small>
 <fieldset data-control-setup><legend>Control service entry</legend><div class="node-setup-grid">${port('setup_control_port','HTTPS / TLS · TCP port',web)}${field('setup_control_name','TLS name (optional)','','placeholder="Same as reachable address"')}</div><label class="choice"><input type="checkbox" name="setup_website" checked> Provide the control.loom management website</label><small>Website name: <b>control.loom</b>. Requests are grouped for offline certificate signing.</small></fieldset>
 <fieldset data-transport-setup><legend>Business transport entries</legend><label class="choice"><input type="checkbox" name="setup_wg" checked> WireGuard</label>${field('setup_wg_ranges','Available WG UDP ports','','placeholder="40000-40019, 40100-40109" required')}<small>One shared WG listener uses an available port from these ranges.</small><label class="choice"><input type="checkbox" name="setup_hy2" checked> Hy2</label><div class="node-setup-grid">${port('setup_hy2_port','Hy2 · UDP port',443)}${field('setup_hy2_name','TLS name (optional)','','placeholder="Same as reachable address"')}</div></fieldset>
 <details class="node-setup-mapping"><summary>Local address and port mappings</summary><label class="choice"><input type="checkbox" name="setup_mapped"> Use different local ports</label>${field('setup_local_host','Local listen address','0.0.0.0','required')}<div data-local-mappings hidden>${field('setup_wg_local_ranges','Mapped local WG UDP ranges','','placeholder="50000-50019, 50100-50109" required')}<div class="node-setup-grid">${port('setup_hy2_local_port','Local Hy2 UDP port',443)}${port('setup_control_local_port','Local control TCP port',web)}</div><small>Only enter mappings already provided for this machine.</small></div></details>
 </section>`;
}

export function updateNodeSetup(form){
 const root=form.querySelector('[data-node-setup]');if(!root)return;
 const roles=[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value),control=roles.includes('control'),transport=roles.includes('forward')||roles.includes('internet_egress'),enabled=control||transport;
 root.hidden=!enabled;root.querySelector('[data-control-setup]').hidden=!control;root.querySelector('[data-transport-setup]').hidden=!transport;
 const checked=name=>form.elements.namedItem(name)?.checked,wg=transport&&checked('setup_wg'),hy2=transport&&checked('setup_hy2'),mapped=enabled&&checked('setup_mapped');
 const addressed=control||wg||hy2;
 root.querySelector('[name=setup_host]').closest('.field').hidden=!addressed;
 root.querySelector('.node-setup-mapping').hidden=!addressed;
 root.querySelector('[data-local-mappings]').hidden=!mapped;
 for(const input of root.querySelectorAll('input')){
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

export function nodeSetupValue(form){
 const root=form.querySelector('[data-node-setup]');if(!root||root.hidden)return undefined;
 const get=name=>form.elements.namedItem(name),text=name=>get(name).value.trim(),checked=name=>get(name).checked;
 const roles=[...form.querySelectorAll('[name=responsibility]:checked')].map(v=>v.value),control=roles.includes('control'),transport=roles.includes('forward')||roles.includes('internet_egress');
 if(!control&&(!transport||!checked('setup_wg')&&!checked('setup_hy2')))return {ingress:[],website:false};
 const host=text('setup_host'),local=text('setup_local_host'),mapped=checked('setup_mapped');
 if(!host||/[\s/@?#]/.test(host)||host.includes('://'))throw Error('setup: Enter a reachable IP address or domain.');
 if(!local)throw Error('setup: Enter a local IP listen address.');
 const number=name=>{const value=Number(text(name));if(!Number.isSafeInteger(value)||value<1||value>65535)throw Error('setup: Ports must be integers within 1–65535.');return value};
 const ingress=[],result={ingress,website:control&&checked('setup_website')};
 const single=(purpose,protocol,publicPort,localPort)=>ingress.push({purpose,protocol,public_host:host,public_ports:{first:publicPort,last:publicPort},host_address:local,host_ports:{first:localPort,last:localPort}});
 let hy2Public=0;
 if(control){const publicPort=number('setup_control_port');single('control','tcp',publicPort,mapped?number('setup_control_local_port'):publicPort);result.control_server_name=text('setup_control_name')||host}
 if(transport&&checked('setup_hy2')){hy2Public=number('setup_hy2_port');single('hysteria2','udp',hy2Public,mapped?number('setup_hy2_local_port'):hy2Public);result.hysteria2_server_name=text('setup_hy2_name')||host}
 if(transport&&checked('setup_wg')){
  const external=ranges(text('setup_wg_ranges'),'WG UDP ports'),internal=mapped?ranges(text('setup_wg_local_ranges'),'local WG UDP ports'):external;
  if(external.length!==internal.length)throw Error('setup: Provide one local WG range for each external range.');
  external.forEach((range,index)=>{
   const destination=internal[index];if(range.last-range.first!==destination.last-destination.first)throw Error('setup: Corresponding WG ranges must contain the same number of ports.');
   const add=(first,last)=>{if(first<=last)ingress.push({purpose:'wireguard',protocol:'udp',public_host:host,public_ports:{first,last},host_address:local,host_ports:{first:destination.first+first-range.first,last:destination.first+last-range.first}})};
   if(hy2Public>=range.first&&hy2Public<=range.last){add(range.first,hy2Public-1);add(hy2Public+1,range.last)}else add(range.first,range.last);
  });
  if(!ingress.some(v=>v.purpose==='wireguard'))throw Error('setup: The WG range must include a port separate from Hy2.');
 }
 ingress.sort((a,b)=>a.protocol.localeCompare(b.protocol)||a.public_host.localeCompare(b.public_host)||a.public_ports.first-b.public_ports.first||a.purpose.localeCompare(b.purpose));
 for(let i=1;i<ingress.length;i++){const a=ingress[i-1],b=ingress[i];if(a.protocol===b.protocol&&a.public_host===b.public_host&&a.public_ports.last>=b.public_ports.first)throw Error('setup: UDP ranges overlap.');}
 return result;
}

export function nodeSetupCheckHTML(check){
 if(!check)return '';
 const labels={wireguard_udp_range_exhausted:'No available local UDP port remains in the WG ranges.',hysteria2_udp_port_occupied:'The local Hy2 UDP port is occupied.',control_tcp_port_occupied:'The local control TCP port is occupied.',invalid_node_setup:'Review the node service configuration.'};
 return `<div class="node-setup-check">${check.wireguard_port?`<p>WG selected UDP port: <b>${escape(check.wireguard_port)}</b></p>`:''}${check.conflicts.map(code=>`<p class="warn">${escape(labels[code]||code)}</p>`).join('')}${check.conflicts.length?'':'<p>Service port checks passed. TLS certificates will be prepared after joining.</p>'}</div>`;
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
