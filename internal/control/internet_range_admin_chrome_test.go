package control

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"loom/protocol"
)

func TestWebChromeInternetRangePaginationAndRowEdit(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for scope browser acceptance")
	}
	f := newMaterialFixtureWithMembers(t, "a")
	a, configs := materialAuthorities(t, f)
	rt, err := OpenRuntime(a[0].root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
	for i := range 55 {
		manifest.Rules = append(manifest.Rules, protocol.InternetRule(fmt.Sprintf("demo-%03d.example", i)))
	}
	delta, err := DiffInternetRanges(emptyInternetRangeManifest(), manifest)
	if err != nil {
		t.Fatal(err)
	}
	edits := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{{ServiceID: "demo-range", Delta: delta,
		Definition: &InternetRangeDefinition{Additions: manifest.Rules, Removals: []protocol.InternetRule{}},
		Metadata:   &InternetServiceMetadata{Name: "Demo range", ProbeURLs: []string{"https://demo-probe.example/health"}}}}}
	changes, err := edits.Digest()
	if err != nil {
		t.Fatal(err)
	}
	proposal := InternetRangeProposal{Schema: 3, RequestID: "demo-browser-seed", ChangesDigest: changes,
		Position: InternetRangePosition{NetworkID: f.genesis.NetworkID, ControlConfigID: f.configID, Sequence: 1, PreviousDigest: EmptyInternetRangeFrontier().Digest},
		Services: []InternetRangeServiceChange{{ServiceID: "demo-range", ReviewedMaterialIDs: []string{}, AfterDigest: delta.ResultDigest}}}
	if _, err := rt.ChangeInternetRange(context.Background(), InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: edits}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	server := &Server{Runtime: rt, Config: configs[0]}
	httpServer := httptest.NewServer(server.AdminHandler())
	defer httpServer.Close()
	browser := openCommandChrome(t, httpServer.URL+"/services?service=demo-range")
	waitChromeEvaluation(t, browser, `document.querySelectorAll('[data-service-range] tbody tr').length===50`)
	if got := chromeDo(t, browser, `!document.querySelector('[name=restrict_to_probe_targets]') && document.querySelector('#service-probe-urls').tagName==='INPUT'`); got != true {
		t.Fatal("the scoped form should expose independent probes and range")
	}
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, browser, width)
		assertDeleteButtonChrome(t, browser, `[data-range-change="remove"]`)
		assertDeleteButtonChrome(t, browser, `[data-delete-kind="service"]`)
		if got := chromeDo(t, browser, `(()=>{
		 const form=document.querySelector('#service-form'),input=form.elements.probe_urls,tablist=document.querySelector('.service-detail-tabs');
		 const tabs=[...tablist.querySelectorAll('[role=tab]')],visible=()=>[...document.querySelectorAll('[role=tabpanel]:not([hidden])')].map(panel=>panel.id).join();
		 for(const tab of tabs){
		  const bounds=tab.getBoundingClientRect(),label=document.createRange(),icon=tab.querySelector('.heading-icon');
		  label.selectNodeContents(tab.lastChild);
		  for(const content of [label.getBoundingClientRect(),...icon.getClientRects()]){
		   const top=content.top-bounds.top,bottom=bounds.bottom-content.bottom;
		   if(Math.abs(top-bottom)>1)return {tab:tab.id,top,bottom};
		  }
		 }
		 const editor=form.closest('.intent-editor'),firstHeight=tabs[0].getBoundingClientRect().top-editor.getBoundingClientRect().top;
		 const name=form.elements.name.parentElement.getBoundingClientRect(),probe=input.getBoundingClientRect();
		 const scope=editor.querySelector('[aria-label="Saved traffic range"]'),stats=[...scope.querySelectorAll('li')].map(row=>row.textContent.trim());
		 const impact=form.querySelector('[data-policy-impact]').getBoundingClientRect(),save=form.querySelector('[type=submit]').getBoundingClientRect();
		 const wide=innerWidth>760;
		 const summaryHeight=scope.getBoundingClientRect().height;
		 const fieldsAligned=wide?Math.abs(name.top-probe.top)<=1&&name.right<probe.left&&name.width<probe.width:name.bottom<probe.top;
		 const actionsAligned=wide?impact.right<save.left&&impact.top<save.bottom&&save.top<impact.bottom:impact.bottom<save.top;
		 const range=document.querySelector('[data-range-content] .table-wrap'),action=range.querySelector('[data-range-change]');
		 if(tabs.length!==3||wide&&summaryHeight>42||name.height!==probe.height||!fieldsAligned||!actionsAligned||stats.join('|')!=='55 domains|0 IPv4 rules|0 IPv6 rules'||visible()!=='service-panel-range'||document.documentElement.scrollWidth>innerWidth+1||tablist.scrollWidth>tablist.clientWidth+1||range.scrollWidth>range.clientWidth+1||action.offsetHeight>36)
		  return {firstHeight,summaryHeight,fieldsAligned,actionsAligned,stats,nameHeight:name.height,probeHeight:probe.height,panel:visible(),document:document.documentElement.scrollWidth,tablist:[tablist.scrollWidth,tablist.clientWidth],range:[range.scrollWidth,range.clientWidth],action:action.offsetHeight};
		 const saved=input.value, filter=document.querySelector('[data-range-filter] [name=q]');input.value='https://demo-unsaved.example/health';filter.value='demo-021';
		 tabs[1].click();
		 if(visible()!=='service-panel-policies')return false;
		 tabs[1].dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true}));
		 if(visible()!=='service-panel-probes'||document.activeElement!==tabs[2]||!document.querySelector('[data-service-saved-readback]').textContent.includes(saved))return false;
		 if(new URLSearchParams(location.search).get('section')!=='probes'||document.querySelector('#service-form')!==form||input.value!=='https://demo-unsaved.example/health')return false;
		 tabs[0].click();input.value=saved;
		 const preserved=visible()==='service-panel-range'&&document.querySelector('[data-range-filter] [name=q]')===filter&&filter.value==='demo-021';
		 filter.value='';document.activeElement.blur();
		 return preserved;
		})()`); got != true {
			t.Fatalf("Service panel spacing, tabs or local input at %d px: %v", width, got)
		}
		accessConfigurationChromeScreenshot(t, browser, fmt.Sprintf("demo-service-range-tabs-%d", width))
	}
	if chromeDo(t, browser, `(async()=>{
	 const {fixedPolicyExitLabel,policyDisplayNames}=await import('/assets/policy-selection.js');
	 const policy={id:'demo-direct',name:'Demo automatic exit',service_id:'demo-range',action:'allow',allow_direct:true,exit_scope:{mode:'none',node_ids:[]}};
	 const managed={...policy,id:'demo-managed',allow_direct:false,exit_scope:{mode:'only',node_ids:['demo-exit']}};
	 const devices=[{id:'demo-exit',name:'Demo exit'}],names=policyDisplayNames([policy,managed],devices);
	 return fixedPolicyExitLabel(policy,devices)==='Direct'&&names.get(policy.id)==='Direct · Demo automatic exit'
	  &&names.get(managed.id)==='Fixed exit · Demo exit · Demo automatic exit'&&policy.name===managed.name;
	})()`) != true {
		t.Fatal("fixed-exit labels did not distinguish identically named signed policies")
	}
	chromeDo(t, browser, `document.querySelector('[data-range-next=next]').click()`)
	waitChromeEvaluation(t, browser, `document.querySelectorAll('[data-service-range] tbody tr').length===5`)
	chromeDo(t, browser, `(()=>{const f=document.querySelector('[data-range-add]');f.elements.rule.value='https://api.demo.example/health';f.requestSubmit();return true})()`)
	waitChromeEvaluation(t, browser, `document.querySelector('[data-service-range]')?.textContent.includes('56 domains')`)
	value, err := rt.Authority.rangeAdminView("demo-range")
	if err != nil || value.position.Sequence != 3 || value.manifest.Rules[0] != "api.demo.example:443" {
		t.Fatal("browser edit did not persist the canonical rule through the confirmed range", err)
	}
	if chromeDo(t, browser, `(()=>{
	 const button=document.querySelector('[data-delete-kind=service]');
	 let requested=false;
	 window.confirm=()=>{requested=true;return false};
	 button.click();
	 return requested&&!button.disabled;
	})()`) != true {
		t.Fatal("Service deletion did not leave the action available after cancellation")
	}
	if current, found := rt.Authority.Snapshot().CurrentTarget("service", "demo-range"); !found || current.Deleted {
		t.Fatal("cancelled Service deletion changed the active target")
	}
	chromeDo(t, browser, `window.confirm=()=>true;document.querySelector('[data-delete-kind=service]').click()`)
	waitChromeEvaluation(t, browser, `document.querySelector('[data-service-range]')===null`)
	snapshot := rt.Authority.Snapshot()
	deleted, found := snapshot.CurrentTarget("service", "demo-range")
	if !found || !deleted.Deleted || snapshot.InternetRangeFrontier.Sequence != 3 {
		t.Fatal("browser deletion did not atomically retire its Service and release the range")
	}

	chromeDo(t, browser, `location.href='/services?new=1&kind=internet';true`)
	waitChromeEvaluation(t, browser, `document.querySelector('#service-form')?.elements.kind.value==='internet'`)
	if chromeDo(t, browser, `!document.querySelector('#service-probe-urls')&&!new FormData(document.querySelector('#service-form')).has('probe_urls')`) != true {
		t.Fatal("new Service has no range for probe URLs")
	}
	chromeDo(t, browser, `(()=>{const f=document.querySelector('#service-form');f.elements.id.value='demo-default';f.elements.name.value='Demo default';f.requestSubmit();return true})()`)
	waitChromeEvaluation(t, browser, `document.querySelector('[aria-label="Saved traffic range"] b')?.textContent==='Default Internet'&&document.querySelector('[data-range-add] button:not(:disabled)')!==null`)
	if chromeDo(t, browser, `!document.querySelector('#service-probe-urls,#service-tab-probes,#service-panel-probes')&&document.querySelectorAll('.service-detail-tabs [role=tab]').length===2`) != true {
		t.Fatal("Default Internet displayed a probe field or tab")
	}
	chromeDo(t, browser, `(()=>{document.querySelector('#service-form').elements.name.value='Demo renamed';const f=document.querySelector('[data-range-add]');f.elements.rule.value='demo-endpoint.example:443';f.requestSubmit();return true})()`)
	waitChromeEvaluation(t, browser, `document.querySelector('#service-probe-urls')?.tagName==='INPUT'&&document.querySelector('#service-form').elements.name.value==='Demo renamed'`)
	chromeDo(t, browser, `(()=>{const f=document.querySelector('#service-form');f.elements.probe_urls.value='https://demo-endpoint.example/health';f.requestSubmit();return true})()`)
	waitChromeEvaluation(t, browser, `document.querySelector('#notice').textContent.includes('Service saved on this control.')&&document.querySelector('[data-range-change=remove]:not(:disabled)')!==null`)
	chromeDo(t, browser, `window.confirm=message=>{window.demoRangeConfirm=message;return false};document.querySelector('[data-range-change=remove]').click();true`)
	waitChromeEvaluation(t, browser, `window.demoRangeConfirm?.includes('clears its probe URLs')&&document.querySelector('[data-range-change=remove]:not(:disabled)')!==null`)
	chromeDo(t, browser, `window.confirm=()=>true;document.querySelector('[data-range-change=remove]').click();true`)
	waitChromeEvaluation(t, browser, `document.querySelector('[aria-label="Saved traffic range"] b')?.textContent==='Default Internet'&&!document.querySelector('#service-probe-urls,#service-tab-probes,#service-panel-probes')`)
	if snapshot := rt.Authority.Snapshot(); len(snapshot.NetworkIntent.Services) != 1 || snapshot.NetworkIntent.Services[0].Name != "Demo renamed" || len(snapshot.NetworkIntent.Services[0].ProbeURLs) != 0 {
		t.Fatal("confirmed empty scope did not persist the reviewed metadata without probe URLs")
	}
}

func TestWebChromeInternetRangePresetReviewAndConfirm(t *testing.T) {
	if os.Getenv("LOOM_WEB_CHROME_TEST") != "1" {
		t.Skip("set LOOM_WEB_CHROME_TEST=1 for scope browser acceptance")
	}
	f := newMaterialFixtureWithMembers(t, "a")
	a, configs := materialAuthorities(t, f)
	runtime, err := OpenRuntime(a[0].root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	original := []byte("old.example\nignored.example\n")
	sourceDigest := endpointByteDigest(original)
	definition := InternetRangeDefinition{
		Preset:    &InternetRangePreset{Revision: strings.Repeat("a", 40), Sources: []InternetRangeSource{{Path: "geosite/demo.list", Digest: sourceDigest, Mode: "include"}}},
		Additions: []protocol.InternetRule{"manual.example"}, Removals: []protocol.InternetRule{"ignored.example"},
	}
	owned := []protocol.InternetRule{}
	var collision strings.Builder
	for i := range 55 {
		name := fmt.Sprintf("demo-owner-%03d.example", i)
		owned = append(owned, protocol.InternetRule(name))
		collision.WriteString(name + "\n")
	}
	manual := InternetRangeDefinition{Additions: owned, Removals: []protocol.InternetRule{}}
	seed := InternetRangeEdits{Schema: 3, Services: []InternetRangeEdit{}}
	position := InternetRangePosition{NetworkID: f.genesis.NetworkID, ControlConfigID: f.configID, Sequence: 1, PreviousDigest: EmptyInternetRangeFrontier().Digest}
	proposal := InternetRangeProposal{Schema: 3, Position: position, RequestID: "demo-preset-seed", Services: []InternetRangeServiceChange{}}
	for _, v := range []struct {
		id         string
		definition InternetRangeDefinition
	}{{"demo-owners", manual}, {"demo-preset", definition}} {
		manifest, err := compileInternetRange(v.definition, func(InternetRangeSource) ([]byte, error) { return original, nil })
		if err != nil {
			t.Fatal(err)
		}
		delta, err := DiffInternetRanges(emptyInternetRangeManifest(), manifest)
		if err != nil {
			t.Fatal(err)
		}
		seed.Services = append(seed.Services, InternetRangeEdit{ServiceID: v.id, Definition: &v.definition, Delta: delta, Metadata: &InternetServiceMetadata{Name: v.id}})
		proposal.Services = append(proposal.Services, InternetRangeServiceChange{ServiceID: v.id, ReviewedMaterialIDs: []string{}, AfterDigest: delta.ResultDigest})
	}
	proposal.ChangesDigest, err = seed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	submission := InternetRangeSubmission{Value: InternetRangeValue{Proposal: proposal, Edits: seed}, Sources: map[string]string{sourceDigest: base64.StdEncoding.EncodeToString(original)}}
	if _, err := runtime.ChangeInternetRange(t.Context(), submission, time.Now()); err != nil {
		t.Fatal(err)
	}
	server := &Server{Runtime: runtime, Config: configs[0], presetSource: func(_ context.Context, revision, path string) ([]byte, error) {
		if path != "geosite/demo.list" {
			return nil, errors.New("unknown demo input")
		}
		switch revision {
		case strings.Repeat("b", 40):
			return []byte("new.example\nignored.example\n"), nil
		case strings.Repeat("c", 40):
			return []byte(collision.String()), nil
		case strings.Repeat("a", 40):
			return original, nil
		default:
			return nil, errors.New("unavailable demo source")
		}
	}}
	httpServer := httptest.NewServer(server.AdminHandler())
	defer httpServer.Close()
	browser := openCommandChrome(t, httpServer.URL+"/services?service=demo-preset")
	waitChromeEvaluation(t, browser, `document.querySelectorAll('[data-range-content] tbody tr').length===2`)
	review := func(digit string) {
		t.Helper()
		chromeDo(t, browser, fmt.Sprintf(`(()=>{const f=document.querySelector('[data-range-preset-form]');f.closest('details').open=true;f.elements.revision.value=%q;f.requestSubmit();return true})()`, strings.Repeat(digit, 40)))
	}
	review("a")
	waitChromeEvaluation(t, browser, `document.querySelector('[data-range-preset-result]').textContent.includes('same effective rules')`)
	review("c")
	waitChromeEvaluation(t, browser, `document.querySelectorAll('[data-range-preset-result] tbody tr').length===50`)
	if got := chromeDo(t, browser, `!document.querySelector('[data-range-preset-confirm]') && document.querySelector('[data-range-preset-result]').textContent.includes('55 rules already belong')`); got != true {
		t.Fatal("overlapping preset was presented as confirmable")
	}
	chromeDo(t, browser, `document.querySelector('[data-range-preset-page="50"]').click()`)
	waitChromeEvaluation(t, browser, `document.querySelectorAll('[data-range-preset-result] tbody tr').length===5`)
	review("b")
	waitChromeEvaluation(t, browser, `Boolean(document.querySelector('[data-range-preset-confirm]'))`)
	const pane = `[data-range-preset-result]`
	if got := chromeDo(t, browser, fmt.Sprintf(`document.querySelector(%q).textContent.includes('1 new rules · 1 removed rules · 1 manual additions and 1 manual removals retained')`, pane)); got != true {
		t.Fatal("review omitted changes or manual overrides")
	}
	chromeDo(t, browser, `document.querySelector('[data-range-preset-confirm]').click()`)
	waitChromeEvaluation(t, browser, `document.querySelector('[data-range-content]').textContent.includes('new.example')`)
	value, err := runtime.Authority.rangeAdminView("demo-preset")
	if err != nil || value.definition.Preset.Revision != strings.Repeat("b", 40) || !slices.Equal(value.manifest.Rules, []protocol.InternetRule{"manual.example", "new.example"}) ||
		!slices.Equal(value.definition.Removals, definition.Removals) {
		t.Fatal("confirmed preset did not preserve authority and the manual override", err)
	}
}
