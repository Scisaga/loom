package control

import (
	"context"
	"errors"
)

type recoveryManagementFixture struct {
	run     func(string) ([]byte, error)
	check   func(DeviceView) error
	deliver func(DeviceViewEnvelope) error
}

func (f recoveryManagementFixture) Targets() ([]string, error) { return nil, nil }
func (f recoveryManagementFixture) Resolve(context.Context, string) (SSHTargetReadback, error) {
	return SSHTargetReadback{}, nil
}
func (f recoveryManagementFixture) Run(_ context.Context, _ string, script string) ([]byte, error) {
	if f.run != nil {
		return f.run(script)
	}
	return nil, errors.New("unexpected management read")
}
func (f recoveryManagementFixture) WGPortCheck(_ context.Context, _ string, view DeviceView) error {
	return f.check(view)
}
func (f recoveryManagementFixture) WGPortDeliver(_ context.Context, _ string, envelope DeviceViewEnvelope) error {
	return f.deliver(envelope)
}
