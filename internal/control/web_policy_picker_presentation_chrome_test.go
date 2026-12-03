package control

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"
)

func assertPolicyPickerPresentationChrome(t *testing.T, debug *chromeDevTools, selector string) {
	t.Helper()
	chromeDo(t, debug, fmt.Sprintf(`(()=>{const f=document.querySelector(%q);window.demoPickerForm=f;window.demoPickerIDs=[...new FormData(f).getAll('policy_id')].sort();window.demoPickerRequest=f.dataset.requestId;window.demoPickerTargets=f.dataset.targets;return true})()`, selector))
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		chromeDo(t, debug, `(()=>{const p=demoPickerForm.querySelector('.policy-picker'),details=p.querySelector('details');details.open=false;p.scrollIntoView({block:'center'});window.demoNextFieldTop=p.nextElementSibling.getBoundingClientRect().top;details.open=true;const input=p.querySelector('[data-policy-search]');input.value='Demo';input.dispatchEvent(new Event('input',{bubbles:true}));return true})()`)
		if chromeDo(t, debug, `(()=>{const p=demoPickerForm.querySelector('.policy-picker'),menu=p.querySelector('.node-picker-popup'),a=p.getBoundingClientRect(),b=menu.getBoundingClientRect(),list=demoPickerForm.querySelector('[data-policy-summary-list]');return getComputedStyle(p).borderBottomLeftRadius==='0px'&&getComputedStyle(p).borderBottomRightRadius==='0px'&&getComputedStyle(menu).borderTopLeftRadius==='0px'&&getComputedStyle(menu).borderTopRightRadius==='0px'&&Math.abs(a.left-b.left)<1&&Math.abs(a.right-b.right)<1&&Math.abs(a.bottom-b.top)<=1&&Math.abs(p.nextElementSibling.getBoundingClientRect().top-demoNextFieldTop)<1&&p.querySelector('.policy-tags').clientHeight>0&&list.clientHeight<=Math.min(480,innerHeight*.55)+1&&getComputedStyle(list).overflowY==='auto'&&document.documentElement.scrollWidth<=innerWidth+1})()`) != true {
			t.Fatalf("open picker moved the next field, hid selected policies or exceeded its bounds at %d px", width)
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("demo-policy-picker-open-%s-%d", selector[1:], width))
		if chromeDo(t, debug, `(()=>{const details=demoPickerForm.querySelector('.policy-picker details'),input=details.querySelector('[data-policy-search]');input.focus();input.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));const closed=!details.open&&document.activeElement===details.querySelector('summary');details.open=true;return closed})()`) != true {
			t.Fatal("Escape did not close the overlay and restore focus to the selector")
		}
		point := chromeDo(t, debug, `(()=>{const heading=demoPickerForm.querySelector('[data-device-access] h2');heading.scrollIntoView({block:'center'});const r=heading.getBoundingClientRect();return{x:r.left+r.width/2,y:r.top+r.height/2}})()`).(map[string]any)
		topologyMouseChrome(t, debug, "mousePressed", point, 0)
		topologyMouseChrome(t, debug, "mouseReleased", point, 0)
		waitChromeEvaluation(t, debug, `!demoPickerForm.querySelector('.policy-picker details').open`)
		if chromeDo(t, debug, `(()=>{const p=demoPickerForm.querySelector('.policy-picker');return p.querySelector('[data-policy-search]').value==='Demo'&&JSON.stringify([...new FormData(demoPickerForm).getAll('policy_id')].sort())===JSON.stringify(demoPickerIDs)&&getComputedStyle(p).borderBottomLeftRadius!=='0px'&&demoPickerForm.dataset.requestId===demoPickerRequest&&demoPickerForm.dataset.targets===demoPickerTargets})()`) != true {
			t.Fatal("outside click lost selection, search, reviewed dependencies or closed corners")
		}
	}
	if chromeDo(t, debug, `(()=>{const f=demoPickerForm,summary=f.querySelector('[data-selected-policy-summary]'),next=summary.querySelectorAll('[data-policy-summary-page]')[1],ids=[];do{const rows=[...summary.querySelectorAll('.selected-policy-summary:not([hidden])')];if(rows.length>3||!rows.length)return false;ids.push(...rows.map(row=>new URL(row.querySelector('.sectionhead a').href).searchParams.get('policy')));if(next.disabled)break;next.click()}while(true);return JSON.stringify(ids.sort())===JSON.stringify(demoPickerIDs)&&JSON.stringify([...new FormData(f).getAll('policy_id')].sort())===JSON.stringify(demoPickerIDs)&&summary.querySelector('[data-policy-summary-page-status]').textContent.includes('of 3')})()`) != true {
		t.Fatal("paging lost, duplicated or silently deselected a policy")
	}
	accessConfigurationChromeScreenshot(t, debug, "demo-policy-details-last-page-"+selector[1:])
	if chromeDo(t, debug, `(()=>{const f=demoPickerForm,inputs=[...f.querySelectorAll('[name=policy_id]:checked')];inputs.slice(2).forEach(input=>input.checked=false);inputs[0].dispatchEvent(new Event('change',{bubbles:true}));const summary=f.querySelector('[data-selected-policy-summary]');if(summary.dataset.page!=='0'||summary.querySelectorAll('.selected-policy-summary:not([hidden])').length!==2||!summary.querySelector('.policy-summary-pagination').hidden)return false;f.querySelector('.policy-picker details').open=true;f.querySelector('[data-policy-select-all]').click();f.querySelector('.policy-picker details').open=false;return JSON.stringify([...new FormData(f).getAll('policy_id')].sort())===JSON.stringify(demoPickerIDs)&&f.dataset.requestId===demoPickerRequest&&f.dataset.targets===demoPickerTargets})()`) != true {
		t.Fatal("selection reduction left an empty page or restore changed the draft")
	}
}

func TestWebChromeInvitationPolicyPickerDismissPagesAndPersist(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("requires browser command acceptance")
	}
	fixture := newEndpointFixture(t)
	server := fixture.server
	service := submitAuthority(t, server.Runtime, authorityService("demo-service", "demo-picker-service"))
	anyScope := PolicyScope{Mode: "any", NodeIDs: []string{}}
	policy := NetworkPolicy{ID: "demo-policy", Name: "Demo policy", ServiceID: "demo-service", Action: "allow", EntryScope: anyScope, RelayScope: anyScope, ExitScope: &anyScope, AllowDirect: new(true), LocalEgressDevices: new([]string{})}
	submitAuthority(t, server.Runtime, Operation{Schema: 3, RequestID: "demo-picker-policy", Operation: "policy.put", TargetKind: "policy", TargetID: policy.ID, Dependencies: []string{service.MaterialID}, Payload: policy})
	for i := 1; i <= 8; i++ {
		extra := policy
		extra.ID, extra.Name = fmt.Sprintf("demo-paged-policy-%d", i), fmt.Sprintf("Demo paged policy %d", i)
		submitAuthority(t, server.Runtime, Operation{Schema: 3, RequestID: "demo-create-" + extra.ID, Operation: "policy.put", TargetKind: "policy", TargetID: extra.ID, Dependencies: []string{service.MaterialID}, Payload: extra})
	}
	before := server.Runtime.Authority.Frontier()
	want := []string{}
	for _, value := range server.Runtime.Authority.Snapshot().NetworkIntent.Policies {
		want = append(want, value.ID)
	}
	slices.Sort(want)
	host := httptest.NewServer(server.AdminHandler())
	defer host.Close()
	debug := openCommandChrome(t, host.URL+"/devices?new=1")
	waitChromeEvaluation(t, debug, `document.querySelector('#enrollment-form [name=endpoint]')?.options.length>0`)
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.device_id.value='demo-paged-device';f.elements.name.value='Demo paged invitation';f.querySelector('.policy-picker details').open=true;f.querySelector('[data-policy-select-all]').click();return true})()`)
	assertPolicyPickerPresentationChrome(t, debug, "#enrollment-form")
	if !reflect.DeepEqual(before, server.Runtime.Authority.Frontier()) {
		t.Fatal("closing or paging the picker wrote an authorization")
	}
	scrollPreserved := t.Run("open picker keeps its scroll across live updates", func(t *testing.T) {
		accessConfigurationChromeViewport(t, debug, 1440)
		if chromeDo(t, debug, `(()=>{
			const picker=demoPickerForm.querySelector('.policy-picker');
			picker.querySelector('details').open=true;
			picker.scrollIntoView({block:'center'});
			const popup=picker.querySelector('.node-picker-popup');
			popup.scrollTop=popup.scrollHeight;
			window.demoPickerScroll=popup.scrollTop;
			window.demoPageScroll=scrollY;
			window.demoPickerReadbacks=0;
			new MutationObserver(()=>demoPickerReadbacks++).observe(document.querySelector('#connection'),{childList:true});
			return demoPickerScroll>0;
		})()`) != true {
			t.Fatal("the open picker did not reach a scrollable lower section")
		}
		submitAuthority(t, server.Runtime, authorityService("demo-picker-live-refresh", "demo-picker-unrelated-change"))
		waitChromeEvaluation(t, debug, `demoPickerReadbacks>0`)
		if chromeDo(t, debug, `(()=>{
			const picker=demoPickerForm.querySelector('.policy-picker');
			return picker.querySelector('details').open &&
			       Math.abs(picker.querySelector('.node-picker-popup').scrollTop-demoPickerScroll)<1 &&
			       Math.abs(scrollY-demoPageScroll)<1 &&
			       picker.querySelector('[data-policy-search]').value==='Demo';
		})()`) != true {
			t.Fatal("a live update changed the open picker's scroll, page offset or search")
		}
	})
	pressEnter := func(t *testing.T) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, kind := range []string{"keyDown", "keyUp"} {
			params := map[string]any{"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13}
			if kind == "keyDown" {
				params["text"] = "\r"
			}
			if err := debug.call(ctx, "Input.dispatchKeyEvent", params, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	nameStaysDraft := t.Run("Enter in the device name keeps the invitation a draft", func(t *testing.T) {
		if chromeDo(t, debug, `(()=>{
			const name=demoPickerForm.elements.name;
			demoPickerForm.querySelector('.policy-picker details').open=false;
			window.demoInviteSubmissions=0;
			demoPickerForm.addEventListener('submit',()=>demoInviteSubmissions++);
			name.focus();
			return name.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',isComposing:true,bubbles:true,cancelable:true}));
		})()`) != true {
			t.Fatal("the name field cancelled input method confirmation")
		}
		pressEnter(t)
		if chromeDo(t, debug, `location.pathname==='/devices' && location.search==='?new=1' &&
						document.activeElement===demoPickerForm.elements.name && demoInviteSubmissions===0 &&
						demoPickerForm.elements.name.value==='Demo paged invitation'`) != true {
			t.Fatal("Enter in the device name submitted or changed the draft")
		}
	})
	if !scrollPreserved || !nameStaysDraft {
		return
	}
	chromeDo(t, debug, `demoPickerForm.querySelector('button[type=submit]').focus();true`)
	pressEnter(t)
	waitChromeEvaluation(t, debug, `location.pathname.startsWith('/devices/invites/')&&document.querySelector('#device-enrollment img.qr')?.naturalWidth>0`)
	reopened, err := OpenAuthority(server.Runtime.Authority.root)
	if err != nil {
		t.Fatal(err)
	}
	for _, invite := range reopened.Snapshot().Invites {
		if invite.DeviceID == "demo-paged-device" {
			if !reflect.DeepEqual(invite.PolicyIDs, want) {
				t.Fatal("invite dropped policies from another summary page")
			}
			return
		}
	}
	t.Fatal("paged invitation did not persist through the formal entry")
}
