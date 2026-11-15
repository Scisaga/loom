package deviceclient

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"loom/internal/control"
)

func DownloadNodeSetupReleaseTo(ctx context.Context, store IdentityStore, request control.NodeSetupReleaseDownload, size int64, workspace string, destination io.Writer) error {
	invite := store.Invite().Material.Payload.(control.Invite)
	if request.Validate() != nil || invite.NodeSetup == nil || store.LKG() == nil {
		return errors.New("joined node installation required")
	}
	return downloadDeviceMaterialTo(ctx, store, request, "/device/node-setup/release", request.ArtifactDigest, store.LKG().ViewDigest, invite.IssuerControlID, size, workspace, destination, releaseHeaderTimeout, deviceRequestTimeout)
}

// ExchangeNodeSetup reuses the authenticated device transport. It neither
// advances the LKG nor turns a process readback into an authorization fact.
func ExchangeNodeSetup(ctx context.Context, store IdentityStore, input control.NodeSetupExchange) (control.NodeSetupResponse, error) {
	var zero control.NodeSetupResponse
	view := store.LKG()
	if view == nil || input.Validate() != nil {
		return zero, errors.New("node setup requires an accepted device configuration")
	}
	invite := store.Invite().Material.Payload.(control.Invite)
	if invite.NodeSetup == nil {
		return zero, errors.New("device has no signed node setup")
	}
	endpoints := []control.EndpointGeneration{}
	for _, endpoint := range servingDeviceEndpoints(view) {
		if endpoint.OwnerControlID == invite.IssuerControlID {
			endpoints = append(endpoints, endpoint)
		}
	}
	if len(endpoints) == 0 {
		return zero, errors.New("node installation issuer has no current device endpoint")
	}
	return requestDeviceEndpoints(withCertifiedDNS(ctx, view.View.DNSServers), endpoints, view.View.DeviceID, store.PrivateKey(), 2, 20*time.Second, control.DialEndpoint, func(attempt context.Context, connection net.Conn) (control.NodeSetupResponse, error) {
		var response control.NodeSetupResponse
		_, err := postJSON(attempt, connection, "/device/node-setup", input, &response)
		if err == nil {
			err = response.Validate()
		}
		return response, err
	})
}
