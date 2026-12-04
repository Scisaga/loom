// Package linuxclient implements the Linux HostAdapter for the shared client
// runtime model. Only disposable observations are stored here; identity, the
// certified LKG and the single selected Policy belong to deviceclient.Store.
package linuxclient

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

const localStateSchema = 3

// observationCache is the complete, sole persistent value in runtime.json.
// Execution inputs never enter canonical cache encoding or decoding.
type observationCache struct {
	Schema                int                       `json:"schema"`
	NetworkGeneration     string                    `json:"network_generation"`
	ObservationViewDigest string                    `json:"observation_view_digest,omitempty"`
	Observations          []clientmodel.Observation `json:"observations"`
	ResourceObservations  []control.Observation     `json:"resource_observations,omitempty"`
}

type LocalState struct {
	graphs []clientmodel.PolicyGraph
	observationCache
	Preference          clientmodel.Preference
	SelectionMemory     map[string]clientmodel.SelectionMemory
	NativeObservations  []clientmodel.Observation
	NativeExecutionSpec string
}

type SelectionStatus = clientadapter.SelectionStatus

// Status is a deletable readback projection. It is written under /run by the
// service and never used as authority on the next start.
type Status struct {
	Multipath                     *protocol.MultipathReadback           `json:"multipath,omitempty"`
	MeasurementUsage              *clientadapter.MeasurementUsage       `json:"measurement_usage,omitempty"`
	NativeMeasurements            *clientadapter.NativeMeasurementUsage `json:"native_measurements,omitempty"`
	NativeMeasurementsUnavailable bool                                  `json:"native_measurements_unavailable,omitempty"`
	PossiblePermissionRestoration bool                                  `json:"possible_permission_restoration"`
	Schema                        int                                   `json:"schema"`
	DeviceID                      string                                `json:"device_id"`
	ViewDigest                    string                                `json:"view_digest"`
	FactFrontier                  []control.FactFrontier                `json:"fact_frontier"`
	Preference                    clientmodel.Preference                `json:"preference"`
	NetworkGeneration             string                                `json:"network_generation"`
	Selections                    []SelectionStatus                     `json:"selections"`
	Observations                  []clientmodel.Observation             `json:"observations"`
	Runtime                       string                                `json:"runtime"`
	Reported                      bool                                  `json:"reported"`
	Resources                     []control.ResourceReadback            `json:"resources,omitempty"`
	ResourceObservations          []control.Observation                 `json:"resource_observations,omitempty"`
}

func defaultState(generation string) LocalState {
	return LocalState{observationCache: observationCache{Schema: localStateSchema,
		NetworkGeneration: generation, Observations: []clientmodel.Observation{}}, Preference: clientmodel.EmptyPreference()}
}

func (state LocalState) validate() error {
	if state.Schema != localStateSchema || state.NetworkGeneration == "" ||
		len(state.NetworkGeneration) > 128 || strings.TrimSpace(state.NetworkGeneration) != state.NetworkGeneration {
		return errors.New("Linux client local state is invalid")
	}
	if state.ObservationViewDigest != "" {
		digest, err := hex.DecodeString(strings.TrimPrefix(state.ObservationViewDigest, "sha256:"))
		if err != nil || len(digest) != sha256.Size || state.ObservationViewDigest != "sha256:"+hex.EncodeToString(digest) {
			return errors.New("Linux observation view binding is invalid")
		}
	}
	for index, observation := range state.Observations {
		if observation.Validate() != nil || observation.NetworkGeneration != state.NetworkGeneration ||
			index > 0 && state.Observations[index-1].Key() >= observation.Key() {
			return errors.New("Linux client observations are not current and uniquely sorted")
		}
	}
	if state.ResourceObservations != nil && (len(state.ResourceObservations) == 0 || state.ObservationViewDigest == "") {
		return errors.New("resource observation cache has no view binding or is noncanonical")
	}
	if err := validateResourceObservations(state.ResourceObservations, state.NetworkGeneration); err != nil {
		return err
	}
	return nil
}

func validateResourceObservations(values []control.Observation, generation string) error {
	key := func(value control.Observation) string {
		return value.ResourceID + "\x00" + value.Target + "\x00" + value.SpecDigest
	}
	for i, value := range values {
		if value.Validate() != nil || value.Level != "resource" || value.NetworkGeneration != generation ||
			i > 0 && key(values[i-1]) >= key(value) {
			return errors.New("resource observations are not current and uniquely sorted")
		}
	}
	return nil
}

func readStrict(path string, maximum int64, value any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maximum ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return errors.New("Linux client state must be an owner-only bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errors.New("Linux client state changed while opening")
	}
	body, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return err
	}
	return control.DecodeCanonical(body, value, control.ContractDecodeLimits{MaxBytes: int(maximum), MaxDepth: 32, MaxItems: 100000})
}

func atomicJSON(path string, value any) (retErr error) {
	body, err := control.CanonicalEncode(value)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".linux-client-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		_ = file.Close()
		if retErr != nil {
			_ = os.Remove(temporary)
		}
	}()
	if err = file.Chmod(0o600); err == nil {
		_, err = file.Write(body)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer directoryHandle.Close()
	return directoryHandle.Sync()
}

func withLock(path string, action func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) //nolint:errcheck
	return action()
}

// LoadLocalState resets observations when the host-provided underlay
// generation changes. It never manufactures an availability result.
func LoadLocalState(path, generation string) (LocalState, error) {
	return loadLocalState(path, generation, "")
}

// loadLocalState binds disposable observations to the exact authenticated view.
// A cache without that binding cannot prove that a reused candidate ID still
// describes the same authorization, targets and runtime inputs.
func loadLocalState(path, generation, viewDigest string) (LocalState, error) {
	return loadLocalStateWithEvidence(path, generation, viewDigest, nil)
}

func loadLocalStateWithEvidence(path, generation, viewDigest string, retain func(LocalState) ([]clientmodel.Observation, []control.Observation)) (LocalState, error) {
	var result LocalState
	err := withLock(path, func() error {
		var state LocalState
		if err := readStrict(path, 1<<20, &state.observationCache); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			state = defaultState(generation)
			if err := atomicJSON(path, state.observationCache); err != nil {
				return err
			}
		} else if err := state.validate(); err != nil {
			return err
		}
		if state.NetworkGeneration != generation || viewDigest != "" && state.ObservationViewDigest != viewDigest {
			observations := []clientmodel.Observation{}
			var resources []control.Observation
			if state.NetworkGeneration == generation && retain != nil {
				observations, resources = retain(state)
			}
			state.NetworkGeneration = generation
			state.ObservationViewDigest = viewDigest
			state.Observations = observations
			state.ResourceObservations = append([]control.Observation(nil), resources...)
			if err := atomicJSON(path, state.observationCache); err != nil {
				return err
			}
		}
		state.Preference = clientmodel.EmptyPreference()
		result = state
		return nil
	})
	return result, err
}

func SaveLocalState(path string, state LocalState) error {
	if err := state.validate(); err != nil {
		return err
	}
	return withLock(path, func() error { return atomicJSON(path, state.observationCache) })
}

// SaveObservations updates only the disposable observation cache. Preference
// is an in-memory input from the identity store and is never serialized here.
func SaveObservations(path string, state LocalState) (LocalState, error) {
	if err := state.validate(); err != nil {
		return LocalState{}, err
	}
	var saved LocalState
	err := withLock(path, func() error {
		var current LocalState
		if err := readStrict(path, 1<<20, &current.observationCache); err != nil {
			return err
		}
		if err := current.validate(); err != nil {
			return err
		}
		if current.NetworkGeneration != state.NetworkGeneration || current.ObservationViewDigest != state.ObservationViewDigest {
			return errors.New("network generation or certified view changed while recording observations")
		}
		current.Observations = append([]clientmodel.Observation{}, state.Observations...)
		current.ResourceObservations = append([]control.Observation(nil), state.ResourceObservations...)
		if err := atomicJSON(path, current.observationCache); err != nil {
			return err
		}
		current.Preference = state.Preference
		current.SelectionMemory = state.SelectionMemory
		current.NativeObservations = state.NativeObservations
		current.NativeExecutionSpec = state.NativeExecutionSpec
		saved = current
		return nil
	})
	return saved, err
}

func WriteStatus(path string, status Status) error {
	if err := status.validate(); err != nil {
		return err
	}
	return atomicJSON(path, status)
}

func (status Status) validate() error {
	if usage := status.MeasurementUsage; usage != nil && (usage.Epoch == "" || !usage.Flights.Valid() || !usage.HY2Authentications.Valid()) {
		return errors.New("invalid measurement usage snapshot")
	}
	if status.NativeMeasurements != nil && !status.NativeMeasurements.Valid() {
		return errors.New("invalid native measurement usage snapshot")
	}
	if status.Multipath != nil && (status.Runtime != "running" || status.Multipath.Validate() != nil) {
		return errors.New("invalid Linux multipath status")
	}
	if status.Schema != 3 || status.DeviceID == "" || control.ValidateDigest(status.ViewDigest) != nil || status.FactFrontier == nil ||
		status.Preference.Validate() != nil || status.NetworkGeneration == "" ||
		status.Runtime != "running" && status.Runtime != "error" && status.Runtime != "stopped" && status.Runtime != "unknown" ||
		status.Runtime != "running" && (len(status.Selections) != 0 || len(status.Observations) != 0) {
		return errors.New("Linux client status is incomplete")
	}
	if err := validateResourceObservations(status.ResourceObservations, status.NetworkGeneration); err != nil ||
		status.Runtime != "running" && len(status.ResourceObservations) > 0 {
		return errors.New("Linux resource observation status is invalid")
	}
	for index, value := range status.Resources {
		if status.Runtime != "running" || value.Validate() != nil || index > 0 && status.Resources[index-1].ResourceID >= value.ResourceID {
			return errors.New("Linux resource status is invalid")
		}
	}
	return nil
}

func ReadStatus(path string) (Status, error) {
	var status Status
	if err := readStrict(path, 1<<20, &status); err != nil {
		return status, err
	}
	if err := status.validate(); err != nil {
		return Status{}, err
	}
	return status, nil
}

// NetworkGeneration hashes only local underlay identity inputs. A reboot or a
// route/address/DNS change invalidates old observations without a random ID.
func NetworkGeneration() (string, error) {
	var values []string
	for _, path := range []string{"/proc/sys/kernel/random/boot_id", "/proc/net/route", "/proc/net/ipv6_route", "/etc/resolv.conf"} {
		body, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read network generation input %s: %w", path, err)
		}
		values = append(values, path+"\x00"+string(body))
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, networkInterface := range interfaces {
		addresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			return "", addressErr
		}
		for _, address := range addresses {
			values = append(values, networkInterface.Name+"\x00"+address.String())
		}
	}
	sort.Strings(values)
	digest := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return "net-" + hex.EncodeToString(digest[:16]), nil
}

func observationState(observations []clientmodel.Observation, candidateID, generation string, now time.Time) string {
	for _, observation := range observations {
		until, _ := time.Parse(time.RFC3339, observation.ValidUntil)
		if observation.CandidateID == candidateID && observation.NetworkGeneration == generation && now.Before(until) {
			return observation.Result
		}
	}
	return "unknown"
}
