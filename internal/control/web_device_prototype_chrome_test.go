package control

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestWebChromeDeviceSectionsAndPolicyTags(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for native device interaction acceptance")
	}
	server, invite, _, claim, key, _ := enrollmentAuthorityFixture(t)
	server.Now = func() time.Time { return time.Now().UTC() }
	if enrollmentHTTP(t, server, "/enrollment/claim", claim, enrollmentTunnel(invite)).Code != http.StatusOK {
		t.Fatal("join failed")
	}
	p := server.Runtime.Authority.Snapshot()
	policy := p.NetworkIntent.Policies[0]
	policy.ID, policy.Name, policy.Action = "demo-replacement-policy", "Demo alternative", "allow"
	service, _ := p.CurrentTarget("service", policy.ServiceID)
	submitAuthority(t, server.Runtime, Operation{Schema: 3, RequestID: "demo-create-alternative", Operation: "policy.put", TargetKind: "policy", TargetID: policy.ID, Dependencies: service.MaterialIDs, Payload: policy})
	for i := 1; i <= 6; i++ {
		extra := policy
		extra.ID, extra.Name = fmt.Sprintf("demo-extra-policy-%d", i), fmt.Sprintf("Demo extra policy %d", i)
		submitAuthority(t, server.Runtime, Operation{Schema: 3, RequestID: "demo-create-" + extra.ID, Operation: "policy.put", TargetKind: "policy", TargetID: extra.ID, Dependencies: service.MaterialIDs, Payload: extra})
	}
	before := server.Runtime.Authority.Frontier()
	host := httptest.NewServer(server.AdminHandler())
	defer host.Close()
	debug := openCommandChrome(t, host.URL+"/devices/"+invite.DeviceID)
	waitChromeEvaluation(t, debug, `document.querySelector('.device-layout')&&document.querySelectorAll('[data-device-panel]:not([hidden])').length===1`)
	if chromeDo(t, debug, `document.querySelectorAll('.device-sidebar .device-section-link').length===3&&!document.querySelector('[data-device-panel=forward]')&&!document.querySelector('#app .card')`) != true {
		t.Fatal("pure access received a different identity page or forwarding panel")
	}
	waitChromeEvaluation(t, debug, `document.querySelector('.device-traffic-empty')?.textContent.includes('No valid WG counter intervals')&&document.querySelector('#device-joining-record summary')?.textContent.includes('QR')`)
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `(()=>{
		 const sidebar=document.querySelector('.device-sidebar').getBoundingClientRect(),main=document.querySelector('.device-content').getBoundingClientRect();
		 const entries=[...document.querySelectorAll('.device-sidebar a')].map(node=>node.getBoundingClientRect());
		 const status=[...document.querySelectorAll('#device-overview-panel .device-summary-metrics dd')],tops=status.map(node=>node.getBoundingClientRect().top);
		 const hasSpace=innerWidth>700?sidebar.width>=220&&sidebar.width<=260&&sidebar.right<main.left:sidebar.bottom<=main.top;
		 return hasSpace&&document.documentElement.scrollWidth<=innerWidth&&Math.max(...tops)-Math.min(...tops)<=1
		  &&entries.every(rect=>rect.top>=sidebar.top&&rect.bottom<=sidebar.bottom&&rect.height>=44)
		  &&status.map(node=>node.textContent).join('|')==='Effective|Unknown|Unknown'
		  &&document.querySelector('.device-heading a[href="/devices"]')&&document.querySelector('.device-heading a[href="/topology"]')
		  &&!document.querySelector('.device-traffic .wg-traffic-hour')&&document.querySelector('#device-measurements').closest('#device-overview-panel')!==null;
		})()`) != true {
			t.Fatalf("device overview lost the aligned status, compact empty traffic or header links at %d px", width)
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("demo-device-overview-%d", width))
	}
	chromeDo(t, debug, `document.querySelector('[data-device-section=identity]').click();true`)
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `(()=>{
		 const panel=document.querySelector('.device-content'),actions=document.querySelectorAll('.device-actions .device-action');
		 if(document.querySelector('#device-joining-record').open||actions.length!==2)return false;
		 const contentBottom=Math.max(...Array.from(actions[1].children,child=>child.getBoundingClientRect().bottom));
		 const inset=panel.getBoundingClientRect().bottom-contentBottom;
		 return inset>=12&&inset<=20&&document.documentElement.scrollWidth<=innerWidth;
		})()`) != true {
			t.Fatalf("joining disclosure or device action spacing drifted at %d px", width)
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("demo-device-identity-%d", width))
	}
	chromeDo(t, debug, `document.querySelector('#device-joining-record summary').click();document.querySelector('#device-joining-record [data-invite-refresh]').click();true`)
	waitChromeEvaluation(t, debug, `(()=>{
	 const invitation=document.querySelector('#device-joining-record'),current=document.querySelector('[data-device-panel="identity"]>.device-facts dd'),requested=invitation?.querySelector('dd');
	 return invitation?.open&&invitation.querySelector('summary').textContent.includes('QR')&&!!invitation.querySelector('.device-joining-policies li')
	  &&Math.abs(current.getBoundingClientRect().left-requested.getBoundingClientRect().left)<=1;
	})()`)
	chromeDo(t, debug, `document.querySelector('[data-device-section=overview]').click();true`)
	chromeDo(t, debug, `(()=>{window.demoDraft=document.querySelector('#device-policy-form');demoDraft.elements.name.value='Demo unsaved name';document.querySelector('[data-device-section=access]').click();document.querySelector('#device-authorization-draft').open=true;return true})()`)
	if chromeDo(t, debug, `demoDraft===document.querySelector('#device-policy-form')&&demoDraft.elements.name.value==='Demo unsaved name'&&document.querySelectorAll('[data-device-panel]:not([hidden])').length===1`) != true {
		t.Fatal("section navigation discarded the draft or mixed panels")
	}
	chromeDo(t, debug, `(()=>{window.confirm=()=>false;const picker=demoDraft.querySelector('.policy-picker');picker.querySelector('details').open=true;const search=picker.querySelector('[data-policy-search]');search.value='Demo alternative';search.dispatchEvent(new Event('input',{bubbles:true}));search.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));return true})()`)
	if chromeDo(t, debug, `demoDraft.querySelector('[name=policy_id][value=demo-policy]').checked&&demoDraft.querySelector('[value=demo-replacement-policy]').checked`) != true {
		t.Fatal("same-Service alternative replaced the earlier authorization")
	}
	if chromeDo(t, debug, `demoDraft.querySelectorAll('[name=policy_id]:checked').length===2&&demoDraft.querySelector('.policy-picker details').open&&demoDraft.querySelector('[data-selected-policy-summary]').textContent.includes('Direct')`) != true {
		t.Fatal("same-Service policy collection was lost or continuous selection closed")
	}
	if chromeDo(t, debug, `(()=>{const picker=demoDraft.querySelector('.policy-picker'),all=picker.querySelector('[data-policy-select-all]'),search=picker.querySelector('[data-policy-search]'),details=picker.querySelector('details');if(all.disabled)return false;details.open=false;if(getComputedStyle(picker.querySelector('.policy-tags')).display==='none')return false;picker.querySelector('[data-policy-remove=demo-policy]').click();if(all.disabled)return false;details.open=true;const top=picker.querySelector('.node-picker-popup').getBoundingClientRect().top;all.click();return all.disabled&&all.textContent==='All 8 selected'&&picker.querySelector('[data-policy-picker-label]').textContent==='All 8 policies selected'&&getComputedStyle(picker.querySelector('.policy-tags')).display!=='none'&&picker.querySelector('[value=demo-policy]').checked&&picker.querySelector('[value=demo-replacement-policy]').checked&&details.open&&search.value==='Demo alternative'&&picker.querySelector('[value=demo-policy]').closest('label').hidden&&Math.abs(picker.querySelector('.node-picker-popup').getBoundingClientRect().top-top)<1&&demoDraft.querySelectorAll('.selected-node-tag').length===8&&demoDraft.querySelector('[data-device-selection-count]').textContent.includes('8 policies')})()`) != true {
		t.Fatal("select all lost the filtered-out policy, duplicated selection or moved the menu")
	}
	for _, width := range []int{390, 1440} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `(()=>{const toolbar=demoDraft.querySelector('.policy-picker-toolbar'),search=toolbar.querySelector('input'),button=toolbar.querySelector('button');return toolbar.scrollWidth<=toolbar.clientWidth+1&&search.getBoundingClientRect().right<=button.getBoundingClientRect().left&&button.getBoundingClientRect().right<=innerWidth&&document.documentElement.scrollWidth<=innerWidth+1})()`) != true {
			t.Fatalf("select all toolbar overflowed or overlapped at %d px", width)
		}
	}
	assertPolicyPickerPresentationChrome(t, debug, "#device-policy-form")
	chromeDo(t, debug, `(()=>{window.confirm=()=>false;demoDraft.querySelector('[name=responsibility][value=access]').click();return true})()`)
	if chromeDo(t, debug, `demoDraft.querySelector('[name=responsibility][value=access]').checked&&demoDraft.querySelector('[value=demo-replacement-policy]').checked`) != true {
		t.Fatal("removing access discarded policies without confirmation")
	}
	chromeDo(t, debug, `(()=>{window.confirm=()=>true;demoDraft.querySelector('[name=responsibility][value=access]').click();document.querySelector('[data-device-section=identity]').click();history.back();return true})()`)
	waitChromeEvaluation(t, debug, `location.search==='?section=access'&&document.querySelector('[data-device-panel=access]')?.hidden===false`)
	if chromeDo(t, debug, `demoDraft===document.querySelector('#device-policy-form')&&demoDraft.querySelectorAll('[name=policy_id]:checked').length===0&&demoDraft.querySelector('[data-device-access]').hidden&&demoDraft.querySelector('[data-policy-select-all]').disabled`) != true || !reflect.DeepEqual(before, server.Runtime.Authority.Frontier()) {
		t.Fatal("draft selection or browser navigation wrote authority or lost input")
	}
	chromeDo(t, debug, `(()=>{demoDraft.querySelector('[name=responsibility][value=access]').click();demoDraft.querySelector('[data-policy-select-all]').click();demoDraft.requestSubmit();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('#notice').textContent.includes('Accepted locally')&&document.querySelectorAll('[data-policy-access-row]').length===8`)
	want := []string{"demo-extra-policy-1", "demo-extra-policy-2", "demo-extra-policy-3", "demo-extra-policy-4", "demo-extra-policy-5", "demo-extra-policy-6", "demo-policy", "demo-replacement-policy"}
	reopened, err := OpenAuthority(server.Runtime.Authority.root)
	if err != nil || !reflect.DeepEqual(reopened.Snapshot().DeviceAuthorizations[0].PolicyIDs, want) {
		t.Fatal("select all did not persist the exact canonical policy collection", err)
	}
	view, err := server.deviceEnvelope(invite.DeviceID)
	if err != nil || len(view.View.Policies) != 8 {
		t.Fatal("select all did not reach the authenticated device view", err)
	}
	report, err := SignDeviceReport(DeviceReport{Schema: 3, NetworkID: server.Config.NetworkID, DeviceID: invite.DeviceID,
		ReportSequence: 1, ViewDigest: view.ViewDigest, NetworkGeneration: "demo-network", ReportedAt: server.now().UnixMilli(),
		PolicyID: "demo-replacement-policy", Selections: []ReportSelection{}, Observations: []Observation{},
		Runtime: RuntimeReadback{State: "running", AppliedViewDigest: view.ViewDigest}, Components: []ComponentReadback{}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if response := enrollmentHTTP(t, server, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}); response.Code != http.StatusOK {
		t.Fatal("selected Policy report failed", response.Body.String())
	}
	chromeDo(t, debug, `location.href='/devices';true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-internet-policy="demo-replacement-policy"]')`)
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		geometry := chromeDo(t, debug, `(()=>{const summary=document.querySelector('[data-device-access-summary]'),row=summary.closest('tr'),wrap=row.closest('.table-wrap');return {policies:summary.querySelectorAll('a').length,count:summary.textContent.includes('1 service · 8 policies'),height:row.getBoundingClientRect().height,summaryOverflow:summary.scrollWidth-summary.clientWidth,documentOverflow:document.documentElement.scrollWidth-innerWidth,tableOverflow:wrap.scrollWidth-wrap.clientWidth}})()`).(map[string]any)
		if geometry["policies"] != float64(2) || geometry["count"] != true || geometry["height"].(float64) >= 140 || geometry["summaryOverflow"].(float64) > 1 || geometry["documentOverflow"].(float64) > 1 || geometry["tableOverflow"].(float64) < 0 {
			t.Fatalf("policy collection expanded or overflowed the device row at %d px: %v", width, geometry)
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("demo-device-access-summary-%d", width))
	}
	chromeDo(t, debug, `document.querySelector('.device-access-details').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-device-panel=access]')?.hidden===false&&document.querySelectorAll('[data-policy-access-row]').length===8`)
	if chromeDo(t, debug, `document.querySelectorAll('[data-device-policy-service="demo-service"]').length===1&&document.querySelectorAll('[data-device-service-path="demo-service"]').length===1`) != true {
		t.Fatal("same-Service policies duplicated the Service heading or current paths")
	}
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `document.documentElement.scrollWidth<=innerWidth+1`) != true {
			t.Fatalf("grouped authorization overflowed the detail page at %d px", width)
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("demo-device-access-groups-%d", width))
	}
	configured := server.Runtime.Authority.Frontier()
	report.ReportSequence++
	report.ReportedAt = server.now().Add(-webReportLifetime + 5*time.Second).UnixMilli()
	report, err = SignDeviceReport(report, key)
	if err != nil {
		t.Fatal(err)
	}
	if response := enrollmentHTTP(t, server, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}); response.Code != http.StatusOK {
		t.Fatal("expiring selected Policy report failed", response.Body.String())
	}
	chromeDo(t, debug, `location.href='/devices';true`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-internet-policy="demo-replacement-policy"]')`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-device-access-summary]')?.textContent.includes('Report expired')`)
	if chromeDo(t, debug, `!document.querySelector('[data-internet-policy="demo-replacement-policy"]')&&document.querySelector('[data-device-policy-count]').textContent.includes('1 service · 8 policies')`) != true || !reflect.DeepEqual(configured, server.Runtime.Authority.Frontier()) {
		t.Fatal("report expiry changed authorization or retained the old current Policy")
	}
	accessConfigurationChromeViewport(t, debug, 1440)
	accessConfigurationChromeScreenshot(t, debug, "demo-device-access-expired")

	chromeDo(t, debug, `document.querySelector('.device-access-details').click();document.querySelector('a[href$="?edit=access"]').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelector('#device-policy-form input[value="demo-extra-policy-1"]:checked')`)
	chromeDo(t, debug, `(()=>{const form=document.querySelector('#device-policy-form');form.querySelector('input[value="demo-extra-policy-1"]').click();form.requestSubmit();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('.access-result')?.textContent.includes('Saved grant is current on this control')&&document.querySelector('.access-result-columns').textContent.includes('Unknown')`)
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `(()=>{const grants=document.querySelectorAll('.access-result-columns ul');return grants[0].children.length===1&&grants[0].textContent.includes('Demo extra policy 1')&&grants[1].textContent.includes('No policies added')&&document.querySelector('.access-result-section').textContent.includes('8 → 7 policies')&&document.documentElement.scrollWidth<=innerWidth+1})()`) != true {
			t.Fatal("saved grant result lost its before/after readback or overflowed the viewport", width)
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("demo-device-access-result-%d", width))
	}
	view, err = server.deviceEnvelope(invite.DeviceID)
	if err != nil || len(view.View.Policies) != 7 {
		t.Fatal("saved result did not reach the current device configuration", err)
	}
	report.ReportSequence++
	report.ReportedAt, report.ViewDigest, report.Runtime.AppliedViewDigest = server.now().UnixMilli(), view.ViewDigest, view.ViewDigest
	report, err = SignDeviceReport(report, key)
	if err != nil {
		t.Fatal(err)
	}
	if response := enrollmentHTTP(t, server, "/device/report", report, tunnelIdentity{Mode: "device", DeviceID: invite.DeviceID}); response.Code != http.StatusOK {
		t.Fatal("saved device configuration report failed", response.Body.String())
	}
	waitChromeEvaluation(t, debug, `document.querySelector('.access-result-columns').textContent.includes('Reported applied')`)
	chromeDo(t, debug, `document.querySelector('.access-result-actions a').click();true`)
	waitChromeEvaluation(t, debug, `document.querySelectorAll('[data-policy-access-row]').length===7&&document.querySelector('[data-device-panel=access]')?.hidden===false`)
}

func TestWebChromeReaddUsesPermanentDeletionAndExactInvitationRetry(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for native replacement acceptance")
	}
	fixture := newEndpointFixture(t)
	server := fixture.server
	bootstrap, _, _ := fixture.join(t, "old-access")
	invite := bootstrap.Material.Payload.(Invite)
	handler := server.AdminHandler()
	var mu sync.Mutex
	var attempts [][]byte
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/control/operations" {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			op, err := DecodeOperation(body)
			if err == nil && op.Operation == "invite.issue" {
				mu.Lock()
				attempts = append(attempts, append([]byte{}, body...))
				first := len(attempts) == 1
				mu.Unlock()
				if first {
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, r)
					if response.Code != http.StatusOK {
						t.Errorf("replacement invitation failed: %s", response.Body.String())
					}
					http.Error(w, "Demo response lost after issuing", http.StatusBadGateway)
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer host.Close()
	debug := openCommandChrome(t, host.URL+"/devices?new=1&replace="+invite.DeviceID)
	waitChromeEvaluation(t, debug, `document.querySelector('#enrollment-form[data-replace-id]')`)
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.device_id.value='demo-readded-device';f.elements.name.value='Demo readded';f.elements.confirm_replace.checked=true;f.requestSubmit();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('#enrollment-status')?.textContent.includes('Old identity permanently deleted locally; new invitation is not confirmed')`)
	beforeRetry := server.Runtime.Authority.Frontier()
	old, _ := server.Runtime.Authority.Snapshot().CurrentTarget("device", invite.DeviceID)
	if !old.Deleted || old.DeviceForReview != nil {
		t.Fatal("replacement proceeded without a permanent tombstone")
	}
	chromeDo(t, debug, `(()=>{document.querySelector('#enrollment-form').requestSubmit();return true})()`)
	waitChromeEvaluation(t, debug, `location.pathname.startsWith('/devices/invites/')&&document.querySelector('#invite-uri')`)
	mu.Lock()
	same := len(attempts) == 2 && bytes.Equal(attempts[0], attempts[1])
	mu.Unlock()
	if !same || !reflect.DeepEqual(beforeRetry, server.Runtime.Authority.Frontier()) {
		t.Fatal("replacement retry reissued identity or changed canonical bytes")
	}
	reopened, err := OpenAuthority(server.Runtime.Authority.root)
	if err != nil {
		t.Fatal(err)
	}
	p := reopened.Snapshot()
	old, _ = p.CurrentTarget("device", invite.DeviceID)
	if !old.Deleted || old.DeviceForReview != nil || len(p.DeviceAuthorizations) != 0 {
		t.Fatal("restart revived the old identity or granted the unclaimed replacement")
	}
	mu.Lock()
	op, err := DecodeOperation(attempts[0])
	mu.Unlock()
	if err != nil || !containsString(op.Dependencies, old.MaterialIDs[0]) {
		t.Fatal("new invitation did not depend on the verified deletion", err)
	}
	if chromeDo(t, debug, `document.querySelector('#device-enrollment').textContent.includes('demo-readded-device')&&document.querySelector('#device-enrollment [data-enrollment-state]').textContent==='open'`) != true {
		t.Fatal("delivery did not read the new unclaimed identity")
	}
	encoded, _ := chromeDo(t, debug, `document.querySelector('#invite-uri').value`).(string)
	reference, err := DecodeInvite(encoded)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := server.bootstrapInvite(reference.TransactionID)
	if err != nil || reference.MatchesInvite(replacement) != nil {
		t.Fatal("reference differs from original", err)
	}
	key := testKey(t)
	material, _ := MaterialID(replacement.Material)
	newClaim, err := SignEnrollmentClaim(EnrollmentClaimRequest{Schema: 3, NetworkID: server.Config.NetworkID, GenesisDigest: server.Config.GenesisID, TransactionID: replacement.Material.TargetID, InviteMaterialID: material, RequestID: "demo-readded-claim", DevicePublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Platform: "linux"}, key)
	if err != nil {
		t.Fatal(err)
	}
	status, _ := endpointPost(t, fixture.dialBootstrap(t, replacement), "/enrollment/claim", newClaim)
	if status != http.StatusOK {
		t.Fatal("replacement failed to join through the real bootstrap transport")
	}
	view, err := server.deviceEnvelope("demo-readded-device")
	if err != nil || view.View.DevicePublicKey != newClaim.DevicePublicKey || len(testDeviceExecution(view.View).Routes) != 0 || testDeviceExecution(view.View).RuntimeProfile == nil {
		t.Fatal("new identity did not obtain its deny-only runtime configuration", err)
	}
	if _, err := server.deviceEnvelope(invite.DeviceID); err == nil {
		t.Fatal("replacement restored authorization for the deleted identity")
	}
}
