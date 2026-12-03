package control

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"loom/internal/localconfig"
)

type WireGuardIngressEdit struct {
	Revision string                       `json:"revision"`
	Ingress  []localconfig.IngressMapping `json:"ingress"`
}

var errWGIngressHy2Overlap = errors.New("wireguard mapping overlaps the assigned Hy2 public UDP port")

type WireGuardIngressReadback struct {
	ResourceID     string                       `json:"resource_id"`
	Revision       string                       `json:"revision"`
	DialHost       string                       `json:"dial_host"`
	DialPort       int                          `json:"dial_port"`
	ConfiguredPort int                          `json:"configured_port"`
	ListenPort     int                          `json:"listen_port,omitempty"`
	ReadyPorts     []int                        `json:"ready_ports,omitempty"`
	ReservedUDP    []int                        `json:"reserved_udp,omitempty"`
	Ingress        []localconfig.IngressMapping `json:"ingress"`
}

func (edit WireGuardIngressEdit) Validate() error {
	if ValidateDigest(edit.Revision) != nil || len(edit.Ingress) == 0 {
		return errors.New("WG mappings and their expected revision are required")
	}
	for _, mapping := range edit.Ingress {
		if mapping.Purpose != "wireguard" {
			return errors.New("this operation only edits WG mappings")
		}
	}
	return (NodeSetup{Ingress: edit.Ingress}).Validate()
}

// ValidatePublicPorts compares the editor's full declared ranges with the
// current signed public coordinates of independent UDP resources.
func (edit WireGuardIngressEdit) ValidatePublicPorts(resources []TransportResource) error {
	for _, mapping := range edit.Ingress {
		for _, resource := range resources {
			if resource.Kind == "hysteria2" && resource.DialHost == mapping.PublicHost &&
				resource.DialPort >= mapping.PublicPorts.First && resource.DialPort <= mapping.PublicPorts.Last {
				return errWGIngressHy2Overlap
			}
		}
	}
	return nil
}

func (server *Server) wireGuardIngress(w http.ResponseWriter, r *http.Request) {
	if !server.admin(r) {
		http.Error(w, "administrator certificate required", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); !localAdmin(r) && origin != "" && origin != "https://"+r.Host {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	var edit *WireGuardIngressEdit
	if r.Method == http.MethodPut {
		body, err := boundedBody(w, r)
		var input WireGuardIngressEdit
		if err != nil || DecodeCanonical(body, &input, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 8, MaxItems: 1024}) != nil || input.Validate() != nil {
			http.Error(w, "invalid WG mapping and revision", http.StatusBadRequest)
			return
		}
		edit = &input
	}
	readback, err := server.manageWireGuardIngress(r.Context(), r.PathValue("device"), edit)
	if err != nil {
		if errors.Is(err, errWGIngressHy2Overlap) {
			http.Error(w, "The WireGuard range contains the assigned Hy2 public UDP port. Resolve the Hy2 mapping before saving this range.", http.StatusConflict)
			return
		}
		http.Error(w, "WG settings could not be verified or applied. Reload the device settings before retrying.", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, readback)
}

func (server *Server) manageWireGuardIngress(ctx context.Context, node string, edit *WireGuardIngressEdit) (WireGuardIngressReadback, error) {
	var result WireGuardIngressReadback
	projection := server.Runtime.Authority.Snapshot()
	view, err := ProjectDeviceView(projection, node, server.expectedReleaseSets(projection)...)
	if err != nil || view.Platform != "linux" {
		return result, errors.New("a current Linux node is required")
	}
	var resource TransportResource
	for _, candidate := range view.Resources {
		if candidate.OwnerNodeID == node && candidate.Kind == "wireguard" {
			if resource.ID != "" {
				return result, errors.New("ambiguous WG receiver")
			}
			resource = candidate
		}
	}
	if resource.ID == "" {
		return result, errors.New("current WG receiver is missing")
	}
	if edit != nil {
		if err := edit.ValidatePublicPorts(view.Resources); err != nil {
			return result, err
		}
	}
	legacy, _ := server.SSH.(WGPortRecoveryExecutor)
	executor := &setupWGRecovery{server: server, legacy: legacy}
	target, err := executor.Resolve(ctx, node)
	if err != nil {
		return result, err
	}
	expected, err := CanonicalEncode(map[string]any{
		"device_id": view.DeviceID, "device_public_key": view.DevicePublicKey, "network_id": view.NetworkID,
		"resource_id": resource.ID, "dial_host": resource.DialHost, "dial_port": resource.DialPort,
	})
	if err != nil {
		return result, err
	}
	change := []byte("null")
	if edit != nil {
		change, err = CanonicalEncode(*edit)
		if err != nil {
			return result, err
		}
	}
	script := wgRecoveryPython + wgClientOptionsPython + fmt.Sprintf(
		"\nEXPECTED=json.loads(bytes.fromhex('%s'))\nCHANGE=bytes.fromhex('%s')\nLOCAL=%s\n",
		hex.EncodeToString(expected), hex.EncodeToString(change), wgRecoveryBool(target.Local),
	) + `
def main():
 identity(EXPECTED)
 management(LOCAL)
 option=client_options()
 args=[CLI,'client','node-setup','wg-ingress','-state',STATE,'-resource-inputs',option('-resource-inputs'),
       '-status',option('-status','/run/loom-client/status.json'),'-resource',EXPECTED['resource_id'],
       '-host',EXPECTED['dial_host'],'-port',str(EXPECTED['dial_port'])]
 if CHANGE!=b'null':
  run(args+['-apply'],CHANGE)
  run(['systemctl','reload','loom-client.service'])
 sys.stdout.buffer.write(run(args))
try:main()
except Exception:sys.exit(1)
`
	body, err := executor.Run(ctx, node, WGRecoveryPythonCommand(script))
	if err != nil {
		return result, err
	}
	if err := DecodeCanonical(bytes.TrimSuffix(body, []byte{'\n'}), &result, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 8, MaxItems: 1024}); err != nil {
		return result, err
	}
	if result.ResourceID != resource.ID || result.DialHost != resource.DialHost || result.DialPort != resource.DialPort || ValidateDigest(result.Revision) != nil ||
		result.ConfiguredPort < 1 || result.ConfiguredPort > 65535 || result.ListenPort < 0 || result.ListenPort > 65535 {
		return result, errors.New("WG mapping readback differs from the reviewed resource")
	}
	return result, nil
}
