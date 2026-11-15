package control

import (
	"context"
	"errors"
	"loom/internal/localconfig"
)

type recoveryManagementFixture struct {
	nodes   []localconfig.NodeNetwork
	local   string
	check   func(DeviceView) error
	deliver func(DeviceViewEnvelope) error
}

func (f recoveryManagementFixture) Targets() ([]string, error) { return nil, nil }
func (f recoveryManagementFixture) Resolve(context.Context, string) (SSHTargetReadback, error) {
	return SSHTargetReadback{}, errors.New("unused management operation")
}
func (f recoveryManagementFixture) Run(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("unused management operation")
}
func (f recoveryManagementFixture) WGPortMappings() ([]localconfig.NodeNetwork, string, error) {
	return f.nodes, f.local, nil
}
func (f recoveryManagementFixture) WGPortOccupied(context.Context, string, TransportResource) ([]int, error) {
	return nil, nil
}
func (f recoveryManagementFixture) WGPortCheck(_ context.Context, _ string, view DeviceView) error {
	return f.check(view)
}
func (f recoveryManagementFixture) WGPortDeliver(_ context.Context, _ string, envelope DeviceViewEnvelope, _ string) error {
	return f.deliver(envelope)
}
