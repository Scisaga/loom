package control

import (
	"errors"
	"loom/internal/netx"
	"net/http"
	"time"

	"github.com/makiuchi-d/gozxing"
	zxingqr "github.com/makiuchi-d/gozxing/qrcode"
	"github.com/skip2/go-qrcode"
)

type enrollmentPlatformOption struct {
	ID               string   `json:"id"`
	Responsibilities []string `json:"responsibilities"`
}
type enrollmentPolicyOption struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ServiceID string `json:"service_id"`
	Action    string `json:"action"`
}

func (server *Server) enrollmentOptions(w http.ResponseWriter, r *http.Request) {
	projection := server.Runtime.Authority.Snapshot()
	policies := []enrollmentPolicyOption{}
	for _, policy := range projection.NetworkIntent.Policies {
		for _, service := range projection.NetworkIntent.Services {
			if service.ID == policy.ServiceID {
				policies = append(policies, enrollmentPolicyOption{ID: policy.ID, Name: policy.Name, ServiceID: policy.ServiceID, Action: policy.Action})
				break
			}
		}
	}
	endpoints := []EndpointGeneration{}
	webPort := 443
	if entries, err := WebsiteEndpoints(projection); err == nil && len(entries) != 0 {
		webPort = entries[0].Port
	}
	sshIdentity := map[string]any{"available": false, "error_code": "ssh_executor_unavailable"}
	if server.EnrollmentSSH != nil {
		if key, err := server.EnrollmentSSH.Identity(); err == nil {
			sshIdentity = map[string]any{"available": true, "public_key": key.PublicKey, "fingerprint": key.Fingerprint}
		} else {
			sshIdentity["error_code"] = sshErrorCode(err)
		}
	}
	for _, endpoint := range projection.EndpointGenerations {
		if endpoint.OwnerControlID == server.Runtime.Config.ControlID && endpoint.State == "serving" && containsString(endpoint.Modes, "bootstrap") {
			endpoints = append(endpoints, endpoint)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"schema": 3, "genesis_digest": server.Runtime.Config.GenesisID, "issuer_control_id": server.Runtime.Config.ControlID, "platforms": []enrollmentPlatformOption{
		{ID: "android", Responsibilities: []string{"access"}}, {ID: "linux", Responsibilities: []string{"access", "control", "forward", "internet_egress"}}, {ID: "windows", Responsibilities: []string{"access"}},
	}, "policies": policies, "endpoints": endpoints, "targets": projection.Targets, "ssh": sshIdentity, "default_web_port": webPort, "default_dns_servers": netx.DomesticDNSResolvers()})
}

// Re-displaying an open Invite uses the same persisted signed Material. A
// completed or terminated transaction cannot issue a fresh-looking QR code.
func (server *Server) inviteValue(r *http.Request) (Invite, string, error) {
	if !server.admin(r) {
		return Invite{}, "", errors.New("administrator certificate required")
	}
	transactionID := r.PathValue("transaction")
	state, err := server.Runtime.Authority.EnrollmentState(transactionID)
	if err != nil {
		return Invite{}, "", err
	}
	if state != "open" {
		return Invite{}, "", errors.New("invite is not open for a new claim")
	}
	bootstrap, err := server.bootstrapInvite(transactionID)
	if err != nil {
		return Invite{}, "", err
	}
	invite := bootstrap.Material.Payload.(Invite)
	if !server.now().Before(time.UnixMilli(invite.ExpiresAt)) {
		return Invite{}, "", errors.New("invite is not open for a new claim")
	}
	encoded, err := EncodeInvite(bootstrap)
	return invite, encoded, err
}

// A bound sh transaction resumes only its original identity. Its capability
// cannot create a second claim, and initial invitation expiry is no longer a
// reason to strand a node waiting for offline certificate return.
func (server *Server) shellContinuation(transaction string) (string, error) {
	bootstrap, err := server.bootstrapInvite(transaction)
	if err != nil {
		return "", err
	}
	invite := bootstrap.Material.Payload.(Invite)
	state, err := server.Runtime.Authority.EnrollmentState(transaction)
	if err != nil || invite.Medium != "sh" || invite.NodeSetup == nil || invite.IssuerControlID != server.Config.ControlID || state != "bound" && state != "completed" {
		return "", errors.New("original shell installation is not resumable")
	}
	p := server.Runtime.Authority.Snapshot()
	if target, ok := p.CurrentTarget("invite", transaction); !ok || target.Deleted || target.Conflicted {
		return "", errors.New("original shell invitation is not current")
	}
	if state == "completed" {
		if _, _, _, err = server.setupOwner(invite.DeviceID); err != nil {
			return "", err
		}
	}
	return EncodeInvite(bootstrap)
}
func (server *Server) inviteReadback(w http.ResponseWriter, r *http.Request) {
	transactionID := r.PathValue("transaction")
	authority := server.Runtime.Authority
	authority.mu.RLock()
	material, err := authority.inviteOriginalLocked(transactionID)
	state, stateErr := authority.enrollmentStateLocked(transactionID)
	target, _ := authority.projection.CurrentTarget("invite", transactionID)
	memberEnrollment := err == nil && authority.memberEnrollmentLocked(material)
	if stateErr != nil && target.Conflicted {
		state, stateErr = "conflicted", nil
		if _, bound, bindingErr := authority.bindingLocked(transactionID); memberEnrollment && bound && bindingErr == nil {
			state = "bound"
		}
	}
	authority.mu.RUnlock()
	if err != nil {
		http.Error(w, "invite readback unavailable", http.StatusNotFound)
		return
	}
	if stateErr != nil {
		http.Error(w, "invite state unavailable", http.StatusConflict)
		return
	}
	value := material.Payload.(Invite)
	encoded := ""
	if state == "open" && !target.Conflicted && server.now().Before(time.UnixMilli(value.ExpiresAt)) {
		_, encoded, err = server.inviteValue(r)
		if err != nil {
			http.Error(w, "invite readback unavailable", http.StatusConflict)
			return
		}
	}
	continued := false
	if encoded == "" && value.Medium == "sh" {
		if original, resumeErr := server.shellContinuation(transactionID); resumeErr == nil {
			encoded, continued = original, true
		}
	}
	id, _ := MaterialID(material)
	command, deliveryError := "", ""
	var qrPNG []byte
	if encoded != "" && value.Medium == "qr" {
		png, qrErr := renderInviteQR(encoded)
		// The transaction may have been claimed while independent decoding ran.
		// The inline image and the copyable reference share the same boundary.
		latest, stateErr := authority.EnrollmentState(transactionID)
		if stateErr != nil {
			http.Error(w, "invite state unavailable", http.StatusConflict)
			return
		}
		state = latest
		if state != "open" || !server.now().Before(time.UnixMilli(value.ExpiresAt)) {
			encoded = ""
		} else if qrErr == nil {
			qrPNG = png
		}
		if encoded != "" && qrErr != nil {
			deliveryError = "The enrollment QR could not be rendered. Refresh the invitation to retry."
		}
	}
	if encoded != "" && value.Medium == "sh" {
		command, err = server.shellInviteBlock(r.Context(), encoded)
		if err != nil {
			deliveryError = "The signed installer is not available from an authenticated public distribution URL."
		}
		// A download check may overlap completion, revocation or expiry. Do not
		// hand out a stale command after that real transaction has closed.
		_, current, checkErr := server.inviteValue(r)
		if continued {
			current, checkErr = server.shellContinuation(transactionID)
		}
		if checkErr != nil || current != encoded {
			encoded, command, deliveryError = "", "", ""
			if latest, checkErr := server.Runtime.Authority.EnrollmentState(transactionID); checkErr == nil {
				state = latest
			}
		}
	}
	response := map[string]any{"schema": 3, "transaction": value, "state": state, "material_id": id, "invite": encoded, "expires_at": value.ExpiresAt, "shell_command": command, "qr_available": len(qrPNG) != 0, "delivery_error": deliveryError}
	if len(qrPNG) != 0 {
		response["qr_png"] = qrPNG
	}
	if continued {
		response["shell_continuation"] = true
	}
	response["member_enrollment"], response["identity_conflicted"] = memberEnrollment, target.Conflicted
	if value.NodeSetup != nil {
		var request NodeCertificateRequest
		available := readNodeMaterial(server.Runtime.Authority.root, value.DeviceID, "request.json", &request) == nil && server.validateSetupRequest(value.DeviceID, request) == nil
		services := map[string]string{}
		resourceIDs := map[string]string{}
		certificates := map[string]string{}
		p := server.Runtime.Authority.Snapshot()
		for _, mapping := range value.NodeSetup.Ingress {
			services[mapping.Purpose] = "not_registered"
		}
		if value.NodeSetup.Website {
			services["website"] = "not_registered"
		}
		for _, resource := range p.NetworkIntent.Resources {
			if resource.OwnerNodeID == value.DeviceID && (resource.Kind == "wireguard" || resource.Kind == "hysteria2") {
				services[resource.Kind] = "registered"
				resourceIDs[resource.Kind] = resource.ID
			}
		}
		for _, endpoint := range p.EndpointGenerations {
			if endpoint.OwnerControlID == value.DeviceID {
				purpose := "control"
				if endpoint.WebsiteTrustID != "" {
					purpose = "website"
				}
				services[purpose] = endpoint.State
			}
		}
		if len(value.NodeSetup.Mappings("hysteria2")) != 0 {
			certificates["hysteria2"] = "awaiting_request"
		}
		if len(value.NodeSetup.Mappings("control")) != 0 {
			certificates["member"] = "awaiting_request"
		}
		if value.NodeSetup.Website {
			certificates["website"] = "awaiting_request"
		}
		if available {
			for _, csr := range request.Requests {
				certificates[csr.Purpose] = "awaiting_signing"
				var signed NodeCertificate
				if readNodeMaterial(server.Runtime.Authority.root, value.DeviceID, NodeCSRHash(csr)[7:]+".json", &signed) == nil && VerifyNodeCertificate(signed, request, csr, server.now()) == nil {
					certificates[csr.Purpose] = "signed"
				}
			}
		}
		response["node_setup"] = map[string]any{"requests_available": available, "services": services, "resource_ids": resourceIDs, "certificates": certificates}
	}
	if value.Medium == "ssh" {
		response["ssh_execution"] = server.sshObservation(value.ID, value.SSHConnection)
		_, _, err := server.sshInvite(value.ID)
		response["ssh_executable"] = err == nil && server.EnrollmentSSH != nil
	}
	writeJSON(w, http.StatusOK, response)
}

var errInviteQRCapacity = errors.New("invite exceeds single QR capacity")

// QR sizes and correction levels are image encoding choices. Dense content can
// resemble extra finder patterns, so capacity alone does not prove readability.
// Choose deterministically using an independent client decoder, preserving every
// byte of the same minimal invitation reference.
func inviteQRCode(invite string) (*qrcode.QRCode, error) {
	fits := false
	for _, level := range []qrcode.RecoveryLevel{qrcode.Medium, qrcode.Low} {
		code, err := qrcode.New(invite, level)
		if err != nil {
			continue
		}
		fits = true
		for size := code.VersionNumber; size <= 40; size++ {
			candidate := code
			if size != code.VersionNumber {
				candidate, err = qrcode.NewWithForcedVersion(invite, size, level)
				if err != nil {
					return nil, err
				}
			}
			bitmap, err := gozxing.NewBinaryBitmapFromImage(candidate.Image(-5))
			if err != nil {
				return nil, err
			}
			decoded, err := zxingqr.NewQRCodeReader().Decode(bitmap, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true})
			if err == nil && decoded.GetText() == invite {
				return candidate, nil
			}
		}
	}
	if !fits {
		return nil, errInviteQRCapacity
	}
	return nil, errors.New("no single QR image passed independent client decoding")
}

func renderInviteQR(invite string) ([]byte, error) {
	code, err := inviteQRCode(invite)
	if err != nil {
		return nil, err
	}
	return code.PNG(-5)
}

func (server *Server) inviteQR(w http.ResponseWriter, r *http.Request) {
	value, invite, err := server.inviteValue(r)
	if err != nil || value.Medium != "qr" {
		http.Error(w, "QR invite unavailable", http.StatusForbidden)
		return
	}
	png, err := renderInviteQR(invite)
	if err != nil {
		http.Error(w, "enrollment QR rendering unavailable", http.StatusUnprocessableEntity)
		return
	}
	state, err := server.Runtime.Authority.EnrollmentState(value.ID)
	if err != nil || state != "open" || !server.now().Before(time.UnixMilli(value.ExpiresAt)) {
		http.Error(w, "QR invite unavailable", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", "inline; filename=loom-enrollment.png")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}
func (server *Server) inviteDownload(w http.ResponseWriter, r *http.Request) {
	_, invite, err := server.inviteValue(r)
	if err != nil {
		http.Error(w, "invite unavailable", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=loom-enrollment.txt")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(invite + "\n"))
}
