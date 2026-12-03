package control

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"loom/internal/localconfig"
)

// HY2RecoveryIngress is a transient readback from the receiver's protected
// input and applied runtime. It grants no permission and owns no allocation.
type HY2RecoveryIngress struct {
	Supported bool                         `json:"supported"`
	Listener  *ResourceReadback            `json:"listener,omitempty"`
	Ingress   []localconfig.IngressMapping `json:"ingress,omitempty"`
	Occupied  []int                        `json:"occupied,omitempty"`
}

func (server *Server) hy2PeerCandidate(ctx context.Context, executor WGPortRecoveryExecutor, p Projection, resource TransportResource,
	link NetworkLink, attempts []peerPortAttempt, now time.Time) (int, error) {
	views, err := server.peerPortViews(p, link)
	if err != nil {
		return 0, err
	}
	var senderSupported bool
	var receiver HY2RecoveryIngress
	if err := wgPortRecoveryParallel(ctx, views, func(ctx context.Context, view DeviceView) error {
		current, err := readHY2RecoveryIngress(ctx, executor, view, resource)
		if view.DeviceID == resource.OwnerNodeID {
			receiver = current
		} else {
			senderSupported = current.Supported
		}
		return err
	}); err != nil {
		return 0, err
	}
	if !senderSupported || !receiver.Supported || receiver.Listener == nil || len(receiver.Ingress) == 0 {
		return 0, nil
	}
	ports := peerPortCandidates(receiver.Ingress, p, resource, link.FromNodeID, attempts, now)
	for _, port := range ports {
		if port == resource.DialPort {
			return port, nil
		}
		mapped, err := localconfig.ResolveIngress(receiver.Ingress, "udp", resource.DialHost, port)
		if err == nil && (!slices.Contains(receiver.Occupied, int(mapped.Port())) || slices.Contains(receiver.Listener.Hysteria2UDPPorts, port)) {
			return port, nil
		}
	}
	return 0, nil
}

func readHY2RecoveryIngress(ctx context.Context, executor WGPortRecoveryExecutor, view DeviceView, resource TransportResource) (HY2RecoveryIngress, error) {
	var result HY2RecoveryIngress
	target, err := executor.Resolve(ctx, view.DeviceID)
	if err != nil {
		return result, err
	}
	expected, err := CanonicalEncode(map[string]any{"device_id": view.DeviceID, "device_public_key": view.DevicePublicKey,
		"network_id": view.NetworkID, "resource_id": resource.ID, "dial_host": resource.DialHost, "dial_port": resource.DialPort})
	if err != nil {
		return result, err
	}
	receiver := resource.OwnerNodeID == view.DeviceID
	script := wgRecoveryPython + wgClientOptionsPython + fmt.Sprintf("\nEXPECTED=json.loads(bytes.fromhex('%s'))\nLOCAL=%s\nRECEIVER=%s\n",
		hex.EncodeToString(expected), wgRecoveryBool(target.Local), wgRecoveryBool(receiver)) + `
def main():
 identity(EXPECTED)
 management(LOCAL)
 option=client_options()
 pid=int(run(['systemctl','show','loom-client.service','-p','MainPID','--value']))
 if pid<=0 or not os.path.samefile(CLI,Path('/proc')/str(pid)/'exe'):raise ValueError('running binary differs')
 args=[CLI,'client','node-setup','hy2-recovery']
 try:capability=run(args+['-check'])
 except ValueError:
  sys.stdout.write('{"supported":false}\n')
  return
 if capability!=b'ok\n':raise ValueError('recovery capability differs')
 if RECEIVER:
  sys.stdout.buffer.write(run(args+['-state',STATE,'-resource-inputs',option('-resource-inputs'),
       '-status',option('-status','/run/loom-client/status.json'),'-resource',EXPECTED['resource_id'],
       '-host',EXPECTED['dial_host'],'-port',str(EXPECTED['dial_port'])]))
 else:sys.stdout.write('{"supported":true}\n')
try:main()
except Exception:sys.exit(1)
`
	body, err := executor.Run(ctx, view.DeviceID, WGRecoveryPythonCommand(script))
	if err != nil {
		return result, err
	}
	if err := DecodeCanonical([]byte(strings.TrimSuffix(string(body), "\n")), &result, ContractDecodeLimits{MaxBytes: 1 << 20, MaxDepth: 10, MaxItems: 65536}); err != nil {
		return result, err
	}
	if !receiver || !result.Supported {
		if result.Listener != nil || len(result.Ingress) != 0 || len(result.Occupied) != 0 {
			return result, errors.New("unexpected Hy2 ingress readback")
		}
		return result, nil
	}
	if result.Listener == nil || result.Listener.Validate() != nil || result.Listener.ResourceID != resource.ID ||
		result.Listener.ListenerID != resource.ListenerID || result.Listener.CertificateDigest == "" ||
		(NodeSetup{Ingress: append([]localconfig.IngressMapping{}, result.Ingress...)}).Validate() != nil {
		return result, errors.New("Hy2 recovery requires the current local listener and valid UDP reserve mappings")
	}
	return result, nil
}
