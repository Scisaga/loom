package control

import (
	"bytes"
	"context"
	"errors"
	"strings"
)

// This adapter adds only the direct SSH capability established by the original
// Invite. The existing recovery algorithm, signed resources and limits remain.
type setupWGRecovery struct {
	server *Server
	legacy WGPortRecoveryExecutor
}

func (server *Server) wgRecoveryExecutor() WGPortRecoveryExecutor {
	legacy, _ := server.SSH.(WGPortRecoveryExecutor)
	if server.EnrollmentSSH == nil {
		return legacy
	}
	return &setupWGRecovery{server: server, legacy: legacy}
}
func (e *setupWGRecovery) connection(node string) (SSHConnection, bool) {
	if e.server.EnrollmentSSH == nil {
		return SSHConnection{}, false
	}
	invite, _, _, err := e.server.setupOwner(node)
	if err != nil || invite.SSHConnection == nil {
		return SSHConnection{}, false
	}
	key, err := e.server.EnrollmentSSH.Identity()
	if err != nil || key.PublicKey != invite.SSHConnection.ClientKey {
		return SSHConnection{}, false
	}
	return *invite.SSHConnection, true
}
func (e *setupWGRecovery) Targets() ([]string, error) {
	if e.legacy == nil {
		return nil, nil
	}
	return e.legacy.Targets()
}
func (e *setupWGRecovery) Resolve(ctx context.Context, node string) (SSHTargetReadback, error) {
	if connection, ok := e.connection(node); ok {
		return SSHTargetReadback{ConfiguredHost: connection.Host, ConfiguredPort: connection.Port, ResolvedHost: connection.Host, ResolvedPort: connection.Port}, nil
	}
	if e.legacy != nil {
		return e.legacy.Resolve(ctx, node)
	}
	return SSHTargetReadback{}, errors.New("no independent management capability for node")
}
func (e *setupWGRecovery) Run(ctx context.Context, node, script string) ([]byte, error) {
	if connection, ok := e.connection(node); ok {
		return e.server.EnrollmentSSH.Run(ctx, connection, script)
	}
	if e.legacy != nil {
		return e.legacy.Run(ctx, node, script)
	}
	return nil, errors.New("node has no pinned management capability")
}

func (e *setupWGRecovery) WGPortCheck(ctx context.Context, node string, view DeviceView) error {
	connection, ok := e.connection(node)
	if !ok {
		if e.legacy != nil {
			return e.legacy.WGPortCheck(ctx, node, view)
		}
		return errors.New("no WG management capability")
	}
	if view.DeviceID != node {
		return errors.New("WG management target differs")
	}
	script, err := WGRecoveryCheckScript(view, false)
	if err != nil {
		return err
	}
	body, err := e.server.EnrollmentSSH.Run(ctx, connection, WGRecoveryPythonCommand(script)+"\n")
	if err != nil {
		return err
	}
	if !bytes.Equal(body, []byte("ok\n")) {
		return errors.New("independent management return path could not be verified")
	}
	return nil
}
func (e *setupWGRecovery) WGPortDeliver(ctx context.Context, node string, envelope DeviceViewEnvelope) error {
	connection, ok := e.connection(node)
	if !ok {
		if e.legacy != nil {
			return e.legacy.WGPortDeliver(ctx, node, envelope)
		}
		return errors.New("no WG management delivery capability")
	}
	if envelope.View.DeviceID != node || envelope.View.Platform != "linux" || envelope.Validate() != nil {
		return errors.New("invalid signed node configuration delivery")
	}
	body, err := CanonicalEncode(envelope)
	if err != nil || len(body) > 5<<20 {
		return errors.New("node view exceeds delivery bounds")
	}
	script := WGRecoveryPythonCommand(WGRecoveryDeliveryScript(envelope, body))
	marker := "LOOM_WG_VIEW_" + strings.TrimPrefix(ReleaseDigest(body), "sha256:")
	result, err := e.server.EnrollmentSSH.Run(ctx, connection, script+" <<'"+marker+"'\n"+string(body)+"\n"+marker+"\n")
	if err != nil {
		return err
	}
	if !bytes.Equal(result, []byte("ok\n")) {
		return errors.New("WG view and listener delivery could not be confirmed")
	}
	return nil
}
