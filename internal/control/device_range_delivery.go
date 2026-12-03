package control

import (
	"errors"

	"loom/protocol"
)

const DeviceRangeDeliveryMaxBytes = 32 << 20

// A private file can carry the original signed View and its referenced blobs
// together. The wrapper conveys no additional authorization.
type DeviceRangeDelivery struct {
	Schema        int                                       `json:"schema"`
	Configuration DeviceViewEnvelope                        `json:"configuration"`
	Manifests     map[string]protocol.InternetRangeManifest `json:"manifests"`
}

func (delivery DeviceRangeDelivery) Validate() error {
	if delivery.Schema != 3 || delivery.Configuration.View.InternetRanges == nil ||
		delivery.Manifests == nil || len(delivery.Manifests) != len(delivery.Configuration.View.SortedInternetRangeDigests()) {
		return errors.New("private range delivery must contain exactly the referenced manifests")
	}
	_, err := AuthenticatedInternetRanges(delivery.Configuration.View, delivery.Manifests)
	return err
}

func DecodeDeviceRangeDelivery(body []byte) (DeviceRangeDelivery, error) {
	var delivery DeviceRangeDelivery
	err := DecodeCanonical(body, &delivery, ContractDecodeLimits{MaxBytes: DeviceRangeDeliveryMaxBytes, MaxDepth: 128, MaxItems: 2 << 20})
	return delivery, err
}
