package control

import (
	"fmt"
	"net/http/httptest"
	"testing"
)

func TestChromeNodeSetupRolesDefaultsMappingsAndDraftPreservation(t *testing.T) {
	server, _, _, _, _, _ := enrollmentAuthorityFixture(t)
	server.EnrollmentSSH = demoSSHChoices{}
	httpServer := httptest.NewServer(server.AdminHandler())
	defer httpServer.Close()
	debug := openCommandChrome(t, httpServer.URL+"/devices?new=1")
	waitChromeEvaluation(t, debug, `!!document.querySelector('#enrollment-form [data-node-setup]')`)
	if chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');return f.querySelector('[data-node-setup]').hidden&&f.elements.setup_host.disabled&&f.elements.medium.value==='qr'})()`) != true {
		t.Fatal("pure access displayed server configuration")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.querySelector('[value=forward]').click();f.querySelector('[value=control]').click();f.elements.setup_host.value='192.0.2.10';f.elements.setup_wg_ranges.value='442-445,40000';return true})()`)
	if chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');return f.elements.setup_hy2.checked&&f.elements.setup_wg.checked&&f.elements.setup_hy2_port.value==='443'&&f.elements.setup_control_port.value==='443'&&f.elements.setup_website.checked})()`) != true {
		t.Fatal("independent role defaults were missing")
	}
	if chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');return [...f.querySelectorAll(':scope>.enrollment-section>.enrollment-section-heading h2')].map(v=>v.textContent).join('|')==='Device and roles|Service entries|Installation'&&!f.querySelector('.node-setup-mapping').open&&!!f.elements.setup_wg_ranges.closest('[data-wg-fields]')&&!!f.elements.setup_hy2_port.closest('[data-hy2-fields]')})()`) != true {
		t.Fatal("device, service and installation hierarchy or protocol ownership is unclear")
	}
	chromeDo(t, debug, `document.querySelector('[name=setup_hy2]').click();true`)
	if chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');return f.querySelector('[data-hy2-fields]').hidden&&f.elements.setup_hy2_port.disabled&&!f.querySelector('[data-wg-fields]').hidden&&f.elements.setup_hy2_port.value==='443'})()`) != true {
		t.Fatal("disabled transport left editable parameters or lost its draft")
	}
	chromeDo(t, debug, `document.querySelector('[name=setup_hy2]').click();true`)
	// TCP 443 and UDP 443 coexist, and the Hy2 UDP port is removed from WG
	// while preserving the corresponding position in the local NAT range.
	if chromeDo(t, debug, `(async()=>{const {nodeSetupValue}=await import('/assets/node-setup.js');const f=document.querySelector('#enrollment-form'),v=nodeSetupValue(f);return v.ingress.length===5&&v.control_server_name==='192.0.2.10'&&v.hysteria2_server_name==='192.0.2.10'&&v.ingress[0].protocol==='tcp'&&v.ingress[1].public_ports.first===442&&v.ingress[2].purpose==='hysteria2'&&v.ingress[3].public_ports.first===444})()`) != true {
		t.Fatal("WG did not exclude the independent Hy2 UDP port")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.querySelector('.node-setup-mapping summary').click();f.elements.setup_mapped.click();f.elements.setup_wg_local_ranges.value='50000-50003,50100';f.elements.setup_hy2_local_port.value='5443';f.elements.setup_control_local_port.value='9443';f.querySelector('[value=forward]').click();f.querySelector('[value=forward]').click();return true})()`)
	if chromeDo(t, debug, `(async()=>{const {nodeSetupValue}=await import('/assets/node-setup.js');const f=document.querySelector('#enrollment-form'),v=nodeSetupValue(f);return f.elements.setup_wg_ranges.value==='442-445,40000'&&v.ingress[0].host_ports.first===9443&&v.ingress[3].host_ports.first===50002&&v.ingress[4].host_ports.first===50100})()`) != true {
		t.Fatal("role changes lost the mapping draft or inferred the wrong NAT offset")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.name.value='Demo node';f.elements.setup_wg_local_ranges.value='';f.querySelector('.node-setup-mapping').open=false;f.reportValidity();return true})()`)
	if chromeDo(t, debug, `document.querySelector('.node-setup-mapping').open&&document.activeElement.name==='setup_wg_local_ranges'`) != true {
		t.Fatal("invalid advanced mapping remained hidden from the operator")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.setup_wg_local_ranges.value='50000-50003,50100';f.querySelector('.node-setup-mapping').open=false;return true})()`)
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `document.documentElement.scrollWidth<=innerWidth+1`) != true {
			t.Fatal("role configuration overflowed the viewport")
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("node-setup-hierarchy-%d", width))
	}
	if chromeDo(t, debug, `(async()=>{const {nodeSetupValue}=await import('/assets/node-setup.js');const f=document.querySelector('#enrollment-form');f.elements.setup_wg_local_ranges.value='50000,50100';try{nodeSetupValue(f);return false}catch(e){return e.message.includes('same number of ports')&&f.elements.setup_wg_ranges.value==='442-445,40000'}})()`) != true {
		t.Fatal("the form accepted a public range paired with one local port")
	}
	if chromeDo(t, debug, `(async()=>{const {nodeSetupValue}=await import('/assets/node-setup.js');const f=document.querySelector('#enrollment-form');f.elements.setup_wg_local_ranges.value='50000-50003,50100';f.elements.setup_hy2_port.value='446';const values=nodeSetupValue(f).ingress.filter(row=>row.purpose==='wireguard');return !f.elements.setup_wg_mapping&&!f.elements.setup_wg_local_ranges.disabled&&values.length===2&&values[0].public_ports.first===442&&values[0].public_ports.last===445&&values[0].host_ports.first===50000&&values[0].host_ports.last===50003;})()`) != true {
		t.Fatal("the enrollment form did not preserve the complete corresponding ranges")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.setup_wg.click();f.querySelector('[value=control]').click();f.querySelector('[value=forward]').click();f.querySelector('[value=internet_egress]').click();return true})()`)
	if chromeDo(t, debug, `(async()=>{const {nodeSetupValue}=await import('/assets/node-setup.js');const v=nodeSetupValue(document.querySelector('#enrollment-form'));return v.ingress.length===1&&v.ingress[0].purpose==='hysteria2'&&!v.website})()`) != true {
		t.Fatal("Hy2-only remote egress retained WG or control fields")
	}
}
