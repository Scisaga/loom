package deployhost

import (
	"bytes"
	"context"
	"errors"
	"loom/internal/control"
)

// WGPortCheck verifies the current signed device identity and the independent
// SSH return path before any resource write. Local execution uses no WG route.
func (executor *Executor) WGPortCheck(ctx context.Context, alias string, view control.DeviceView) error {
	if alias != view.DeviceID {
		return errors.New("WG recovery target differs from the device")
	}
	target, err := executor.Resolve(ctx, alias)
	if err != nil {
		return err
	}
	script, err := wgCheckScript(view, target.Local)
	if err != nil {
		return err
	}
	body, err := executor.Run(ctx, alias, pythonCommand(script))
	if err != nil {
		return err
	}
	if !bytes.Equal(body, []byte("ok\n")) {
		return errors.New("WG recovery management readback is invalid")
	}
	return nil
}

// WGPortDeliver uses normal signed synchronization and reloads its execution.
func (executor *Executor) WGPortDeliver(ctx context.Context, alias string, envelope control.DeviceViewEnvelope) error {
	if alias != envelope.View.DeviceID || envelope.View.Platform != "linux" || envelope.Validate() != nil {
		return errors.New("WG recovery delivery is not a valid signed Linux device view")
	}
	body, err := control.CanonicalEncode(envelope)
	if err != nil || len(body) == 0 || len(body) > 5<<20 {
		return errors.New("WG recovery delivery exceeds the device view boundary")
	}
	result, err := executor.Stream(ctx, alias, pythonCommand(control.WGRecoveryDeliveryScript(envelope, body)), bytes.NewReader(body))
	if err != nil {
		return err
	}
	if !bytes.Equal(result, []byte("ok\n")) {
		return errors.New("WG recovery delivery readback is invalid")
	}
	return nil
}

func pythonCommand(script string) string { return control.WGRecoveryPythonCommand(script) }
func wgCheckScript(view control.DeviceView, local bool) (string, error) {
	return control.WGRecoveryCheckScript(view, local)
}
