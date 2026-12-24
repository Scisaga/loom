package control

const DeviceConfigDigestHeader = "Loom-Config-Digest"
const DeviceConfigWaitHeader = "Loom-Config-Wait"

// Until a completed wait advertises support on the same authenticated
// connection the client stays within the original request budget.
const DeviceConfigWaitSeconds = 20
const DeviceConfigWaitMaxHeader = "Loom-Config-Wait-Max"
const DeviceConfigWaitMaxSeconds = 60

// DeviceConfigurationDigest is a disposable transport comparison of an already
// verified envelope. Member signatures can differ for the same certified state;
// the complete proof, frontier and signed View digest must still match.
func DeviceConfigurationDigest(envelope DeviceViewEnvelope) (string, error) {
	inputs := map[string]any{
		"schema": envelope.Schema, "network_id": envelope.NetworkID, "genesis_digest": envelope.GenesisDigest,
		"control_proof": envelope.ControlProof, "fact_frontier": envelope.FactFrontier, "view_digest": envelope.ViewDigest,
	}
	if envelope.RangeFrontier != nil && envelope.RangeProof != nil {
		inputs["range_frontier"] = *envelope.RangeFrontier
		inputs["range_proof"] = *envelope.RangeProof
	}
	return digestContractValue("loom-device-config-digest-v3\x00", inputs)
}
