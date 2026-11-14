package control

import (
	"net/http/httptest"
	"os"
	"testing"
)

func TestWebChromeDeviceAccessSummaryKeepsAuthorizationAndSelectionSeparate(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for device access presentation acceptance")
	}
	server, _, _, _, _, _ := enrollmentAuthorityFixture(t)
	host := httptest.NewServer(server.AdminHandler())
	defer host.Close()
	debug := openCommandChrome(t, host.URL+"/devices")
	waitChromeEvaluation(t, debug, `document.querySelector('.node-inventory')`)
	if chromeDo(t, debug, `(async()=>{
 const {devicePolicyGroups,deviceAccessSummaryHTML}=await import('/assets/policy-selection.js');
 const now=Date.UTC(2030,0,2,12),services=[{id:'demo-a',name:'Demo media',kind:'internet'},{id:'demo-b',name:'Demo API',kind:'internet'},{id:'demo-lan',name:'Demo office',kind:'local_network'}];
 const policies=services.flatMap(service=>Array.from({length:service.kind==='internet'?4:1},(_,i)=>({id:service.id+'-'+i,name:'Demo '+service.id+' policy '+i,service_id:service.id,action:'allow'})));
 const device={id:'demo-access',authorized:true,roles:['access'],policy_ids:policies.map(v=>v.id),evidence:{freshness:'current',current_until:now+1000,reported_at:new Date(now).toISOString(),view_digest:'demo-view',policy_id:'demo-b-2',lan_policy_ids:{'demo-lan':'demo-lan-0'},runtime:{state:'running',applied_view_digest:'demo-view'}}};
 const snapshot={devices:[device],services,policies,targets:[]},before=JSON.stringify(snapshot),render=(source=snapshot,at=now)=>new DOMParser().parseFromString(deviceAccessSummaryHTML(source,source.devices[0],at),'text/html');
 const doc=render(),groups=devicePolicyGroups(snapshot,device);
 if(doc.querySelector('[data-internet-policy]').dataset.internetPolicy!=='demo-b-2'||!doc.querySelector('[data-device-policy-count]').textContent.includes('3 services · 9 policies')||doc.querySelectorAll('a').length!==2)throw Error('Authorization was expanded or mistaken for selection');
 if(groups.length!==3||groups.filter(v=>v.service.kind==='internet').length!==2||groups.at(-1).service.kind!=='local_network'||groups.at(-1).items.length!==1)throw Error('LAN was merged into Internet choices');
 if(doc.querySelector('.device-access-details').getAttribute('href')!=='/devices/demo-access?section=access')throw Error('Access detail lost device context');
 const unknown=source=>{const doc=render(source);if(doc.querySelector('[data-internet-policy]').dataset.internetPolicy||!doc.querySelector('.device-internet-choice').textContent.includes('Unknown'))throw Error('Invalid evidence inferred a current Policy')};
 for(const change of [p=>delete p.devices[0].evidence,p=>p.devices[0].evidence.current_until=now,p=>p.devices[0].evidence.freshness='stale',p=>p.devices[0].evidence.reported_at=new Date(now+5001).toISOString(),p=>p.devices[0].evidence.runtime.applied_view_digest='demo-old-view',p=>p.devices[0].authorized=false,p=>p.devices[0].conflicted=true,p=>p.devices[0].policy_ids=p.devices[0].policy_ids.filter(id=>id!=='demo-b-2'),p=>p.targets=[{target_kind:'service',target_id:'demo-b',conflicted:true}],p=>p.devices[0].evidence.policy_id='demo-lan-0']){const p=structuredClone(snapshot);change(p);unknown(p)}
 const expired=render(snapshot,now+1000);if(expired.querySelector('[data-internet-policy]').dataset.internetPolicy||!expired.body.textContent.includes('Report expired')||!expired.body.textContent.includes('9 policies'))throw Error('Expiry changed authorization or retained a current selection');
 let p=structuredClone(snapshot);delete p.devices[0].evidence.policy_id;if(!render(p).querySelector('.device-internet-choice').textContent.includes('Not selected'))throw Error('Pending Internet selection used LAN or a default');
 p=structuredClone(snapshot);p.devices[0].policy_ids=['demo-b-2'];delete p.devices[0].evidence;unknown(p);
 p=structuredClone(snapshot);p.devices[0].authorized=false;p.devices[0].enrollment='open';if(!render(p).body.textContent.includes('Planned:'))throw Error('Pending invitation became an effective grant');
 p.devices[0].enrollment='completed';if(!render(p).body.textContent.includes('Previous:'))throw Error('Revoked authorization still appeared available');
 p=structuredClone(snapshot);p.devices[0].policy_ids.push('demo-missing');const broken=render(p);if(!broken.body.textContent.includes('1 unavailable reference')||!broken.body.textContent.includes('3 services · 9 policies'))throw Error('Missing reference became a selectable grant');
 p=structuredClone(snapshot);p.policies.find(v=>v.id==='demo-b-2').name='Demo <img src=x onerror=alert(1)>';if(render(p).querySelector('img')||!render(p).body.textContent.includes('<img'))throw Error('Policy name was interpreted as markup');
 const shuffled=structuredClone(snapshot);shuffled.policies.reverse();shuffled.services.reverse();shuffled.devices[0].policy_ids.reverse();if(JSON.stringify(devicePolicyGroups(shuffled,shuffled.devices[0]))!==JSON.stringify(groups))throw Error('Grouping depended on input order');
 if(JSON.stringify(snapshot)!==before)throw Error('Read-only summary changed its inputs');
 return true;
})()`) != true {
		t.Fatal("device summary confused authorization, Internet selection or LAN access")
	}
}
