package nodesetup

import (
	"errors"
	"net/netip"
	"slices"

	"loom/internal/control"
	"loom/internal/deviceclient"
	"loom/internal/linuxclient"
	"loom/internal/localconfig"
)

// HY2RecoveryIngress reads the existing local input and runtime with no write.
func HY2RecoveryIngress(state, path, statusPath, resourceID, host string, port int) (control.HY2RecoveryIngress, error) {
	result := control.HY2RecoveryIngress{Supported: true}
	store, err := deviceclient.Load(state)
	if err != nil {
		return result, err
	}
	lkg := store.LKG()
	if lkg == nil {
		return result, errors.New("current authenticated Hy2 owner is required")
	}
	index := slices.IndexFunc(lkg.View.Resources, func(resource control.TransportResource) bool {
		return resource.ID == resourceID && resource.Kind == "hysteria2" && resource.OwnerNodeID == lkg.View.DeviceID &&
			resource.DialHost == host && resource.DialPort == port
	})
	if index < 0 {
		return result, errors.New("Hy2 resource differs from the reviewed public coordinate")
	}
	resource := lkg.View.Resources[index]
	body, err := readPrivate(InputPath(state, path))
	if err != nil {
		return result, err
	}
	var inputs linuxclient.ResourceInputs
	if err := control.DecodeCanonical(body, &inputs, control.ContractDecodeLimits{MaxBytes: 1 << 20, MaxDepth: 16, MaxItems: 8192}); err != nil {
		return result, err
	}
	if err := inputs.Validate(); err != nil {
		return result, err
	}
	listener := slices.IndexFunc(inputs.Listeners, func(input linuxclient.ResourceListenerInput) bool { return input.ResourceID == resource.ID })
	if listener < 0 || inputs.Listeners[listener].Listen == "" {
		return result, errors.New("Hy2 local listener input is missing")
	}
	status, err := linuxclient.ReadStatus(statusPath)
	if err != nil || status.Runtime != "running" || status.ViewDigest != lkg.ViewDigest || status.DeviceID != lkg.View.DeviceID {
		return result, errors.Join(err, errors.New("Hy2 listener status is unverified"))
	}
	acl, err := control.InboundACLDigest(lkg.View, resourceID)
	if err != nil {
		return result, err
	}
	actual := slices.IndexFunc(status.Resources, func(value control.ResourceReadback) bool {
		return value.ResourceID == resource.ID && value.ListenerID == resource.ListenerID && value.ACLDigest == acl &&
			value.CertificateDigest != "" && value.Listen == inputs.Listeners[listener].Listen
	})
	if actual < 0 {
		return result, errors.New("Hy2 local listener has no current runtime proof")
	}
	result.Listener = &status.Resources[actual]
	result.Ingress = localconfig.UDPReserveMappings(inputs.Ingress)
	result.Occupied, err = udpOccupancy()
	local, listenErr := netip.ParseAddrPort(result.Listener.Listen)
	if err != nil || listenErr != nil || !slices.Contains(result.Occupied, int(local.Port())) {
		return result, errors.Join(err, listenErr, errors.New("Hy2 local UDP socket is missing"))
	}
	return result, nil
}
