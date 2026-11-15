package control

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type demoSSHChoices struct{}

func (demoSSHChoices) Identity() (SSHKeyInfo, error) {
	return sshKeyInfoForDemo(demoSSHConnection().ClientKey), nil
}
func (demoSSHChoices) Probe(context.Context, SSHConnection) (SSHKeyInfo, error) {
	return sshKeyInfoForDemo(demoSSHConnection().HostKey), nil
}
func (demoSSHChoices) Run(context.Context, SSHConnection, string) ([]byte, error) {
	return nil, errors.New("unexpected transport")
}

func TestChromeSSHTargetEditsRequireNewInspectionAndPreserveExistingIdentity(t *testing.T) {
	server, invite, id, claim, _, _ := enrollmentAuthorityFixture(t)
	server.EnrollmentSSH = demoSSHChoices{}
	var checks, submissions atomic.Int32
	delayed := make(chan struct{})
	release := make(chan struct{})
	var released sync.Once
	releaseLate := func() { released.Do(func() { close(release) }) }
	admin := server.AdminHandler()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/control/ui/ssh/check" {
			body, err := boundedBody(w, r)
			var request sshCheckRequest
			if err != nil || DecodeCanonical(body, &request, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 8, MaxItems: 1024}) != nil {
				http.Error(w, "invalid check", 400)
				return
			}
			inspection := InstallationReadback{Platform: "linux", Architecture: "amd64", CanInstall: true}
			count := checks.Add(1)
			if request.Target.Host == "192.0.2.30" {
				close(delayed)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			if count > 1 {
				inspection.Identity = &DeviceIdentityReadback{NetworkID: claim.NetworkID, GenesisDigest: claim.GenesisDigest, DeviceID: invite.DeviceID, TransactionID: invite.ID, InviteMaterialID: id, ClaimRequestID: claim.RequestID, DevicePublicKey: claim.DevicePublicKey, Platform: "linux"}
			}
			if count > 2 {
				inspection.Identity.NetworkID = ""
				inspection.Identity.DeviceID = ""
				inspection.Identity.InviteMaterialID = ""
			}
			result := SSHInspection{Target: request.Target, Installation: inspection}
			if request.NodeSetup != nil {
				check := CheckNodeSetupPorts(*request.NodeSetup, nil, nil)
				result.NodeSetup = &check
			}
			writeJSON(w, 200, result)
			return
		}
		if r.URL.Path == "/api/control/operations" {
			submissions.Add(1)
		}
		admin.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	defer releaseLate()
	debug := openCommandChrome(t, httpServer.URL+"/devices?new=1")
	waitChromeEvaluation(t, debug, `!!document.querySelector('#enrollment-form [data-ssh-target]')`)
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.name.value='Demo SSH device';f.elements.setup_host.value='demo-node.example';f.elements.setup_wg_ranges.value='40000-40019';f.querySelector('[value=forward]').click();f.elements.ssh_host.value='192.0.2.10';f.elements.ssh_host.dispatchEvent(new Event('input',{bubbles:true}));f.querySelector('[data-ssh-check]').click();return true})()`)
	waitChromeEvaluation(t, debug, `!!document.querySelector('[data-ssh-trust]')`)
	if checks.Load() != 0 {
		t.Fatal("host key discovery authenticated before confirmation")
	}
	chromeDo(t, debug, `(()=>{document.querySelector('[data-ssh-trust]').click();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-ssh-check-result]').textContent.includes('No existing device identity')`)
	if chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');return !f.querySelector('[name=ssh_target]')&&f.elements.ssh_port.value==='22'&&f.elements.ssh_user.value==='root'&&f.querySelector('#ssh-public-key').value.startsWith('ssh-ed25519 ')})()`) != true {
		t.Fatal("direct fields or actual public key missing")
	}
	// The copy button must use the complete visible public key, with no invitation.
	chromeDo(t, debug, `(()=>{window.demoCopiedSSHKey='';Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{window.demoCopiedSSHKey=value}}});document.querySelector('[data-copy-ssh-key]').click();return true})()`)
	waitChromeEvaluation(t, debug, `window.demoCopiedSSHKey===document.querySelector('#ssh-public-key').value`)
	for _, width := range []int{1440, 390} {
		accessConfigurationChromeViewport(t, debug, width)
		if chromeDo(t, debug, `document.documentElement.scrollWidth<=innerWidth+1&&[...document.querySelectorAll('[data-ssh-target] input,[data-ssh-target] textarea')].every(v=>v.getBoundingClientRect().right<=innerWidth+1)`) != true {
			t.Fatal("SSH form overflows viewport")
		}
		accessConfigurationChromeScreenshot(t, debug, fmt.Sprintf("ssh-add-%d", width))
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.querySelector('[value=internet_egress]').click();f.requestSubmit();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('#enrollment-status').textContent.includes('Check the SSH connection')`)
	if submissions.Load() != 0 {
		t.Fatal("changed responsibilities reused old inspection")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.ssh_host.value='192.0.2.20';f.elements.ssh_host.dispatchEvent(new Event('input',{bubbles:true}));f.querySelector('[data-ssh-check]').click();return true})()`)
	waitChromeEvaluation(t, debug, `!!document.querySelector('[data-ssh-trust]')`)
	chromeDo(t, debug, `(()=>{document.querySelector('[data-ssh-trust]').click();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-ssh-check-result]').textContent.includes('Existing device:')`)
	chromeDo(t, debug, `(()=>{document.querySelector('#enrollment-form').requestSubmit();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('#enrollment-status').textContent.includes('Manage the existing device')`)
	if submissions.Load() != 0 || checks.Load() != 2 {
		t.Fatal("existing identity was issued another invitation")
	}
	if chromeDo(t, debug, `document.querySelector('[data-ssh-check-result] a').getAttribute('href')`) != "/devices/"+invite.DeviceID {
		t.Fatal("existing device management lost its stable identity")
	}
	// Before first binding, the protected identity has only its transaction/root.
	// The UI must not invent another network or a device coordinate.
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.ssh_host.value='192.0.2.10';f.elements.ssh_host.dispatchEvent(new Event('input',{bubbles:true}));f.querySelector('[data-ssh-check]').click();return true})()`)
	waitChromeEvaluation(t, debug, `!!document.querySelector('[data-ssh-trust]')`)
	chromeDo(t, debug, `(()=>{document.querySelector('[data-ssh-trust]').click();return true})()`)
	waitChromeEvaluation(t, debug, `document.querySelector('[data-ssh-check-result]').textContent.includes('Saved enrollment identity:')`)
	if chromeDo(t, debug, `(()=>{const e=document.querySelector('[data-ssh-check-result]');return e.textContent.includes('Network binding has not completed')&&!e.textContent.includes('belongs to another network')&&!e.textContent.includes('undefined')&&!e.querySelector('a[href^="/devices/"]')})()`) != true || submissions.Load() != 0 || checks.Load() != 3 {
		t.Fatal("pending inspection invented a network/device or replaced the saved identity")
	}

	// An old authenticated response must not restore a check after an address edit.
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.ssh_host.value='192.0.2.30';f.elements.ssh_host.dispatchEvent(new Event('input',{bubbles:true}));f.querySelector('[data-ssh-check]').click();return true})()`)
	waitChromeEvaluation(t, debug, `!!document.querySelector('[data-ssh-trust]')`)
	chromeDo(t, debug, `(()=>{document.querySelector('[data-ssh-trust]').click();return true})()`)
	select {
	case <-delayed:
	case <-time.After(5 * time.Second):
		t.Fatal("delayed SSH inspection did not start")
	}
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.elements.ssh_port.value='2222';f.elements.ssh_port.dispatchEvent(new Event('input',{bubbles:true}));return true})()`)
	releaseLate()
	waitChromeEvaluation(t, debug, `!document.querySelector('[data-ssh-check]').disabled`)
	if chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');return !f.sshCheck&&!f.sshHostKey&&f.querySelector('[data-ssh-check-result]').textContent.includes('Connection changed')})()`) != true {
		t.Fatal("late response trusted the edited connection")
	}
	// QR and manual script flows must not be blocked by hidden SSH inputs.
	chromeDo(t, debug, `(()=>{const f=document.querySelector('#enrollment-form');f.querySelector('[data-delivery-medium=sh]').click();return true})()`)
	if chromeDo(t, debug, `[...document.querySelectorAll('[name=ssh_host],[name=ssh_port],[name=ssh_user]')].every(v=>v.disabled)`) != true {
		t.Fatal("hidden SSH inputs block manual delivery")
	}

}
