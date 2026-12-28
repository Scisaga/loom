package loomcore

import (
	"errors"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

// AcceptAndroidCertifiedView imports a current View through the same identity
// and frontier checks as private synchronization. It does not migrate evidence.
func AcceptAndroidCertifiedView(original, replacement []byte) ([]byte, error) {
	return AcceptAndroidCertifiedViewWithRanges(original, replacement, "")
}

func AcceptAndroidCertifiedViewWithRanges(original, replacement []byte, directory string) ([]byte, error) {
	state, err := decodeState(original)
	if err != nil {
		return nil, err
	}
	envelope, delivery, err := deviceclient.ReadPolicySelectionReplacement(replacement)
	if err != nil {
		return nil, err
	}
	next, err := deviceclient.AcceptLKG(state, envelope)
	if err != nil {
		return nil, err
	}
	files := deviceclient.InternetRangeFiles(directory)
	if delivery != nil {
		if err := files.StageDelivery(*delivery); err != nil {
			return nil, err
		}
	}
	if _, err := files.VerifiedContent(envelope.View); err != nil {
		return nil, err
	}
	return deviceclient.EncodeIdentityState(next)
}

// AcceptFetchedAndroidCertifiedView operates only on the private follow
// response. Its signed authority can withdraw permissions before the full
// runtime content is available. Explicit file import still requires all data.
func AcceptFetchedAndroidCertifiedView(original, response []byte, directory string) ([]byte, error) {
	state, err := decodeState(original)
	if err != nil {
		return nil, err
	}
	var envelope control.DeviceViewEnvelope
	if err := control.DecodeCanonical(response, &envelope, control.ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
		return nil, err
	}
	if _, err := deviceclient.InternetRangeFiles(directory).VerifiedContent(envelope.View); err != nil {
		accepted, changed, acceptErr := deviceclient.AcceptSupersedingRangeAuthority(state, envelope)
		if acceptErr != nil || !changed {
			return nil, errors.Join(err, acceptErr)
		}
		return deviceclient.EncodeIdentityState(accepted)
	}
	accepted, err := deviceclient.AcceptLKG(state, envelope)
	if err != nil {
		return nil, err
	}
	return deviceclient.EncodeIdentityState(accepted)
}

func AndroidInternetRangeContentPending(body []byte, directory string) (bool, error) {
	state, err := decodeState(body)
	if err != nil || state.LKG == nil {
		return false, err
	}
	_, err = deviceclient.InternetRangeFiles(directory).VerifiedContent(state.LKG.View)
	return errors.Is(err, deviceclient.ErrInternetRangeContentUnavailable), nil
}

// Explicit file import only. The host preserves the old bytes in its Keystore
// evidence slot before atomically committing this one forward replacement.
func ReplaceAndroidTransport(original, replacement []byte) ([]byte, error) {
	var envelope control.DeviceViewEnvelope
	if err := control.DecodeCanonical(replacement, &envelope, control.ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
		return nil, err
	}
	if envelope.View.Platform != "android" {
		return nil, errors.New("replacement belongs to another platform")
	}
	next, err := deviceclient.ReplaceTransportLKG(original, envelope)
	if err != nil {
		return nil, err
	}
	return deviceclient.EncodeIdentityState(next)
}

// ReplaceAndroidPolicySelection is reachable only from explicit certified-file
// import. Historical execution is evidence, never a runtime fallback.
func ReplaceAndroidPolicySelection(original, replacement, previousPreference []byte) ([]byte, error) {
	return ReplaceAndroidPolicySelectionWithRanges(original, replacement, previousPreference, "")
}

func ReplaceAndroidPolicySelectionWithRanges(original, replacement, previousPreference []byte, directory string) ([]byte, error) {
	envelope, delivery, err := deviceclient.ReadPolicySelectionReplacement(replacement)
	if err != nil {
		return nil, err
	}
	if envelope.View.Platform != "android" {
		return nil, errors.New("replacement belongs to another platform")
	}
	state, _, err := deviceclient.ReplacePolicySelectionLKG(original, envelope, previousPreference)
	if err != nil {
		return nil, err
	}
	files := deviceclient.InternetRangeFiles(directory)
	if delivery != nil {
		if err := files.StageDelivery(*delivery); err != nil {
			return nil, err
		}
	}
	if _, err := files.VerifiedContent(envelope.View); err != nil {
		return nil, err
	}
	return deviceclient.EncodeIdentityState(state)
}

func MigrateAndroidPolicyPreference(original, replacement, previousPreference []byte) ([]byte, error) {
	var envelope control.DeviceViewEnvelope
	if err := control.DecodeCanonical(replacement, &envelope, control.ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
		return nil, err
	}
	if envelope.View.Platform != "android" {
		return nil, errors.New("replacement belongs to another platform")
	}
	_, preference, err := deviceclient.ReplacePolicySelectionLKG(original, envelope, previousPreference)
	if err != nil {
		return nil, err
	}
	return control.CanonicalEncode(preference)
}
