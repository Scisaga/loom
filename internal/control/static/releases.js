import {headingIcon} from './icons.js';
import {esc,list,reportIsCurrent,componentComparisons,currentDevices} from './model.js';
const nav=(href,label,extra='')=>`<a href="${esc(href)}" data-nav ${extra}>${label}</a>`;
const ordered=values=>[...values].sort((a,b)=>{const x=a.name||a.id||a.path,y=b.name||b.id||b.path;return x<y?-1:x>y?1:0});
const platform=value=>value==='linux-server'?'linux':value==='windows-desktop'?'windows':value;
const key=value=>value.component_id+'\0'+value.platform;
const stamp=value=>value?new Date(value).toISOString().replace('T',' ').replace('Z',' UTC'):'No report';
const shortVersion=value=>/^[0-9a-f]{40}$/.test(value||'')?value.slice(0,12)+'…':value||'Unknown';
const versionText=(value,compact=false)=>{const text=esc(compact?shortVersion(value):value);return /^[0-9a-f]{40}$/.test(value||'')?`<span class="release-digest">${text}</span>`:text};
const coordinate=(value,compact=false)=>value?`<b class="mono${value.artifact_digest?' release-digest':''}" title="${esc(value.artifact_digest||'Digest unavailable')}">${esc(value.artifact_digest||'Digest unavailable')}</b><small title="${esc(value.version)}">${versionText(value.version,compact)} · ${esc(value.platform)}</small>`:'<span class="unknown">Unknown</span>';

function url(params,updates,path='/releases'){const q=new URLSearchParams(params);for(const [k,v] of Object.entries(updates)){if(v==null)q.delete(k);else q.set(k,String(v))}return path+(q.size?'?'+q:'')}
function tabs(active){return `<div class="release-tabs" role="tablist">${[['linux','Linux'],['android','Android'],['windows','Windows'],['deployments','Device versions']].map(([id,name])=>nav(id==='deployments'?'/deployments':'/releases?platform='+id,name,`role="tab" aria-selected="${active===id}"`)).join('')}</div>`}
function heading(name, detail) {
 return `<div class="network-heading releases-heading"><h1>${name}</h1><p class="dim">${detail}</p></div>`;
}
function catalogHTML(releases) {
 const values = list(releases);
 if (!values.length) return '<div class="release-catalog"><span class="dim">Verified catalog unavailable</span></div>';
 const catalogs = [...new Set(values.map(v=>v.catalog_digest))];
 const generations = [...new Set(values.map(v=>v.catalog_generation).filter(v=>v && v!=='0'))];
 const title = catalogs.length===1 ? 'Catalog '+esc(generations.length===1?generations[0]:'generation unknown') : 'Verified catalogs';
 const digests = catalogs.join(' · ');
 return `<div class="release-catalog"><b>${title}</b><span class="ok">Publisher signature verified</span><span class="mono release-digest" title="${esc(digests)}">${esc(digests)}</span></div>`;
}
function comparison(device,row,now){
 const report=device.evidence,current=device.authorized&&!device.conflicted&&reportIsCurrent(report,now)&&report.runtime?.applied_view_digest===report.view_digest;
 if(device.component_error)return {result:'unknown',label:'Expectation unavailable',reason:device.component_error};
 if(!row.expected)return {result:'unconfigured',label:'No expectation set',reason:'Reported coordinates do not set a target'};
 if(!current)return {result:'unknown',label:'Unknown',reason:!report?'No current-view report':!reportIsCurrent(report,now)?'Report is historical or expired':'Current View application is unconfirmed'};
 if(!row.actual)return {result:'unknown',label:'Unknown',reason:'No matching component / platform readback'};
 if(row.result==='unknown')return {result:'unknown',label:'Unknown',reason:'Report does not identify the exact component bytes'};
 return row.result==='reported_match'?{result:'matching',label:'Matching target',reason:'Current report · exact component coordinates match'}:{result:'different',label:'Differs from target',reason:'Current report · component coordinates differ'};
}
function fileLinks(value){return ['checksum','manifest','signature','sbom'].filter(k=>value[k]?.url).map(k=>`<a href="${esc(value[k].url)}" download title="SHA-256 ${esc(value[k].sha256)}">${esc(k[0].toUpperCase()+k.slice(1))}</a>`).join(' · ')}
function fileApplication(snapshot,value,params,now){
 const devices=ordered(currentDevices(snapshot).filter(d=>d.authorized&&platform(d.platform)===platform(value.platform))),requested=params.get('device'),device=requested?devices.find(d=>d.id===requested):devices[0];
 const name=platform(value.platform),select=devices.length?`<form data-page-filter class="release-device-select"><input type="hidden" name="platform" value="${esc(name)}"><input type="hidden" name="file" value="${esc(value.path)}">${params.get('details')==='closed'?'<input type="hidden" name="details" value="closed">':''}<label>Device<select name="device" aria-label="Device for selected file">${devices.map(d=>`<option value="${esc(d.id)}" ${d===device?'selected':''}>${esc(d.name||d.id)}</option>`).join('')}</select></label><button type="submit">Inspect</button></form>`:'<p>No joined deployment target for this platform. Downloading remains available.</p>';
 let content='';
 if(device){
  const components=new Set(list(value.components).map(key)),rows=componentComparisons(device,device.evidence).filter(r=>components.has(key(r)));
  content=rows.map(row=>{const result=comparison(device,row,now),assigned=list(device.expected_component_references).some(r=>key(r)===key(row)&&r.catalog_digest===value.catalog_digest&&r.manifest_digest===value.manifest_digest);return `<div class="release-application-row"><div><span class="label">DESIRED COMPONENT · ${esc(row.component_id)}</span>${row.expected?coordinate(row.expected):'Not set'}</div><div><span class="label">REPORTED COMPONENT</span>${coordinate(row.actual)}<small>${esc(stamp(device.evidence?.reported_at))}</small></div><div><span class="label">COMPARISON</span><b class="${assigned&&result.result==='matching'?'ok':result.result==='different'?'bad':'unknown'}">${assigned?esc(result.label):'Selected file is not this device’s target'}</b><small>${assigned?esc(result.reason):'The device’s current expectation and report are shown independently.'}</small></div></div>`}).join('')||'<p>No component coordinates reported or assigned for this file. Application is unknown.</p>';
 }else if(requested&&devices.length)content='<p>The requested device is unavailable in this platform. Select a current target.</p>';
 return `<section class="card release-application" data-file-application><div class="panel-heading"><h2>${headingIcon('devices')}Device application</h2><span class="tiny dim">Selected file · ${esc(value.name)}</span></div><div class="release-application-body"><div class="sectionhead">${select}${nav('/deployments','View device versions →')}</div>${content}</div><div class="release-panel-note"><span>This result belongs to the selected device and component. Catalog verification alone does not confirm application.</span>${device?nav('/devices/'+encodeURIComponent(device.id),'View device →'):''}</div></section>`;
}
export function releasesHTML(snapshot,params,now){
 const requested=params.get('platform'),os=['linux','android','windows'].includes(requested)?requested:'linux',all=list(snapshot.releases),values=ordered(all.filter(v=>platform(v.platform)===os)),selected=params.has('file')?values.find(v=>v.path===params.get('file')):values[0],title=os[0].toUpperCase()+os.slice(1);
 const rows = values.map(value=>{
  const active = value===selected, expanded = active && params.get('details')!=='closed';
  const label = os==='android' && value.name.endsWith('.apk') ? 'Download APK'
    : os==='windows' && value.name.endsWith('.msi') ? 'Download installer'
    : os==='windows' && value.variant?.toLowerCase().includes('portable') ? 'Download portable'
    : os==='linux' ? 'Download package' : 'Download';
  const detailsHref = url(params,{platform:os,file:value.path,details:expanded?'closed':null});
  const publicFile = value.audience==='public';
  return `<div class="release-file-record" data-release-file="${esc(value.path)}">
    <div class="release-file-row ${active?'selected':''}">
      <div>
        <div class="release-file-name"><span class="mono release-filename">${esc(value.name)}</span>
          ${nav(detailsHref,expanded?'Hide details ⌃':'Details ⌄',`class="release-details-link" aria-expanded="${expanded}"`)}
        </div>
        <small class="release-file-coordinate"><span>${versionText(value.version,true)} · ${esc(value.platform)} / ${esc(value.arch)} · ${esc(value.variant)}</span>
          <span class="mono release-digest" title="sha256:${esc(value.sha256)}">sha256:${esc(value.sha256)}</span>
        </small>
      </div>
      <div>${publicFile?'Generic public':'Authenticated delivery'}<small>${publicFile?'Signed public distribution permitted':'Public distribution not authorized'}</small></div>
      <div class="ok">● Verified file<small>Catalog signature and exact bytes</small></div>
      <div class="release-download"><a class="button primary" href="${esc(value.url)}" download>${label}</a><button type="button" data-copy-release-link="${esc(value.url)}">Copy link</button></div>
    </div>
    ${expanded?`<div class="release-file-details">
      <div><span class="label">File trust</span><p>Publisher key pinned by protected installation</p>
        <small>${esc(value.signing||'Verification details unavailable')}</small>
        <small>Immutable file · ${esc(value.size)} bytes · source <span${/^[0-9a-f]{40}$/.test(value.source_commit||'')?' class="mono release-digest"':''}>${esc(value.source_commit||'Unknown')}</span></small>
        <small class="mono release-digest">Manifest ${esc(value.manifest_digest)}</small><p>${fileLinks(value)}</p>
      </div>
      <div><span class="label">Minimum compatible version</span><p>Not declared for this component</p>
        <small>The same file address is used for download and copying. Access follows the file’s signed audience.</small>
      </div>
    </div>`:''}
  </div>`;
 }).join('');
 return heading(title+' releases','Download installation files and check device application.')+tabs(os)+`
  <section class="card release-files">
    <div class="panel-heading"><h2>${headingIcon('releases')}${title} files</h2><span class="tiny dim">${values.length} verified files</span></div>
    ${catalogHTML(all)}
    <div class="release-file-head"><span>File and version</span><span>Distribution</span><span>Verification</span><span>Actions</span></div>
    ${rows||'<p class="empty">No verified files for this platform.</p>'}
    <div class="release-panel-note">Public distribution requires a signed public audience. These downloads use the authenticated control.</div>
  </section>${selected?fileApplication(snapshot,selected,params,now):''}`;
}
export function deviceVersionsHTML(snapshot,params,now){
 const devices=ordered(currentDevices(snapshot)),records=devices.flatMap(device=>{const rows=componentComparisons(device,device.evidence);return (rows.length?rows:[{component_id:'',platform:device.platform||'Unknown',result:'missing'}]).map(row=>({device,row,...comparison(device,row,now)}))}),search=(params.get('q')||'').toLowerCase(),result=params.get('result')||'',os=params.get('platform')||'';
 const shown=records.filter(v=>(v.device.name+' '+v.device.id+' '+v.row.component_id).toLowerCase().includes(search)&&(!result||v.result===result)&&(!os||platform(v.device.platform)===os));
 const counts=['matching','different','unknown','unconfigured'].map(type=>[type,records.filter(v=>v.result===type).length]);
 const rows=shown.map(({device,row,result,label,reason})=>{const selected=params.get('device')===device.id&&params.get('component')===row.component_id&&params.get('component_platform')===row.platform,href=url(params,{device:selected?null:device.id,component:selected?null:row.component_id,component_platform:selected?null:row.platform},'/deployments');return `<div class="version-record" data-version-device="${esc(device.id)}" data-version-component="${esc(row.component_id)}" data-version-platform="${esc(row.platform)}" data-version-result="${result}"><div class="version-row ${selected?'selected':''}"><div>${nav(href,`<span class="mono">${esc(device.name||device.id)}</span>`)}<small>${esc(row.platform)} · ${esc(row.component_id||'No component coordinates')}</small></div><div class="version-coordinates"><div>${row.expected?coordinate(row.expected,true):'No expectation set'}<small>Assigned target</small></div><span aria-hidden="true">→</span><div>${coordinate(row.actual,true)}<small>Reported by device</small></div></div><div>${nav(href,esc(label),`class="${result==='matching'?'ok':result==='different'?'bad':'unknown'}"`)}<small>${esc(reason)}</small></div></div>${selected?`<div class="version-details"><h3>${esc(label)}</h3><div class="version-details-coordinates"><div><span class="label">FULL EXPECTED COORDINATES</span>${row.expected?coordinate(row.expected):'No expectation set'}</div><div><span class="label">FULL REPORTED COORDINATES</span>${coordinate(row.actual)}</div></div><p>${esc(reason)} · ${esc(stamp(device.evidence?.reported_at))}</p><p>Delivery and business health are not inferred from this comparison.</p>${nav('/devices/'+encodeURIComponent(device.id)+'#device-runtime','View device report →')} · ${nav('/releases?platform='+encodeURIComponent(platform(device.platform)),'View target packages →')}</div>`:''}</div>`}).join('');
 const hidden=['device','component','component_platform'].map(k=>params.has(k)?`<input type="hidden" name="${k}" value="${esc(params.get(k))}">`:'').join('');
 return heading('Device versions','Compare assigned and reported software for each device.')+tabs('deployments')+`
  <section class="card version-list">
    <div class="panel-heading"><h2>${headingIcon('releases')}Software by device</h2><span class="tiny dim">${devices.length} devices · ${records.length} component records</span></div>
    <div class="version-context">${catalogHTML(snapshot.releases)}<div class="version-counts">${counts.map(([type,count])=>`<span><b class="${type==='matching'?'ok':'unknown'}">${count}</b> ${type==='matching'?'matching target':type==='different'?'different file':type==='unconfigured'?'no expectation':type}</span>`).join('')}</div></div>
    <form class="version-filters" data-page-filter>${hidden}<input name="q" type="search" aria-label="Search device or component" placeholder="Search device or component" value="${esc(params.get('q')||'')}"><select name="result" aria-label="Component result"><option value="">All results</option>${counts.map(([v])=>`<option value="${v}" ${result===v?'selected':''}>${v}</option>`).join('')}</select><select name="platform" aria-label="Platform"><option value="">All platforms</option>${['linux','android','windows'].map(v=>`<option ${os===v?'selected':''}>${v}</option>`).join('')}</select><button type="submit">Apply</button>${nav('/releases?platform=linux','Linux packages →')}</form>
    <div class="version-table-head"><span>Device and component</span><span>Assigned → reported file</span><span>Result</span></div>${rows||'<p class="empty">No matching component records.</p>'}<div class="release-panel-note">A match requires a current same-View report for the component and platform. Unknown means there is not enough current information. Minimum compatibility is not inferred.</div></section>`;
}
