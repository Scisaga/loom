package protocol

import (
	"context"
	"crypto/rand"
	"errors"
)

type NodeServiceChannel struct {
	NodeID    string `json:"node_id"`
	Transport string `json:"transport"`
}

func (channel NodeServiceChannel) Validate() error {
	if ValidateID(channel.NodeID) != nil || channel.NodeID == "direct" || channel.Transport != "wireguard" && channel.Transport != "hysteria2" {
		return errors.New("invalid node Service channel readback")
	}
	return nil
}

type nodeAttachContextKey struct{}

func WithNodeAttach(ctx context.Context) context.Context {
	return context.WithValue(ctx, nodeAttachContextKey{}, true)
}

func IsNodeAttach(ctx context.Context) bool {
	value, _ := ctx.Value(nodeAttachContextKey{}).(bool)
	return value
}

func NodeAttachRequest() (Request, []byte, error) {
	request := Request{Operation: AttachNode}
	if _, err := rand.Read(request.Nonce[:]); err != nil {
		return Request{}, nil, err
	}
	body, err := request.Marshal(0)
	return request, body, err
}
