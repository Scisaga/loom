package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"loom/internal/control"
	"loom/internal/deviceclient"
)

func cmdApplyInternetRangeMigration(args []string) error {
	flags := flag.NewFlagSet("control apply-internet-range-migration", flag.ContinueOnError)
	socket := flags.String("admin-socket", "/var/lib/loom-control/admin.sock", "owner-only local control socket")
	reviewFile := flags.String("review", "", "protected reviewed migration projection")
	operationFile := flags.String("operation", "", "matching canonical reviewed range operation")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *reviewFile == "" || *operationFile == "" {
		return errors.New("apply-internet-range-migration requires -review and -operation")
	}
	const maxInput = 8 << 20
	reviewBody, err := readBoundedRegular(*reviewFile, maxInput, true)
	if err != nil {
		return err
	}
	var review control.InternetRangeMigrationPreview
	if err := json.Unmarshal(reviewBody, &review); err != nil {
		return err
	}
	operationBody, err := readBoundedRegular(*operationFile, maxInput, true)
	if err != nil {
		return err
	}
	var operation control.InternetRangeOperation
	if err := control.DecodeCanonical(operationBody, &operation, control.ContractDecodeLimits{MaxBytes: maxInput, MaxDepth: 64, MaxItems: 1 << 20}); err != nil {
		return err
	}
	if !reflect.DeepEqual(operation.Payload.Value.Proposal, review.Proposal) {
		return errors.New("canonical range operation differs from the reviewed migration")
	}
	client := localControlAdminClient(*socket, 2*time.Minute)
	defer client.CloseIdleConnections()
	accepted := make(map[string]int)
	for round := 0; round < 5; round++ {
		snapshot, err := readMigrationSnapshot(*socket)
		if err != nil {
			return err
		}
		pending, err := control.InternetRangeMigrationOperations(snapshot, review)
		if err != nil {
			return err
		}
		if snapshot.InternetRangeFrontier == nil {
			if err := submitMigrationOperation(client, operationBody); err != nil {
				return err
			}
			accepted["internet_range.put"]++
			continue
		}
		if len(pending) == 0 {
			return json.NewEncoder(os.Stdout).Encode(struct {
				Frontier *control.InternetRangeFrontier `json:"range_frontier"`
				Writes   map[string]int                 `json:"accepted_this_call"`
			}{snapshot.InternetRangeFrontier, accepted})
		}
		for _, step := range pending {
			body, err := control.CanonicalEncode(step)
			if err != nil {
				return err
			}
			if err := submitMigrationOperation(client, body); err != nil {
				return fmt.Errorf("%s stopped: %w", step.Operation, err)
			}
			accepted[step.Operation]++
		}
	}
	return errors.New("range migration did not reach an authoritative readback")
}

func submitMigrationOperation(client *http.Client, body []byte) error {
	response, err := client.Post("http://loom.local/api/control/operations", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("private control operation returned %s: %s", response.Status, detail)
	}
	_, err = io.Copy(io.Discard, response.Body)
	return err
}

type rangeMigrationSavedChoice struct {
	DeviceID        string            `json:"device_id"`
	PolicyID        string            `json:"policy_id,omitempty"`
	Status          string            `json:"status"`
	ServicePolicies map[string]string `json:"service_policy_ids,omitempty"`
}

func cmdInspectInternetRangeMigration(args []string) error {
	flags := flag.NewFlagSet("control inspect internet-range-migration", flag.ContinueOnError)
	socket := flags.String("admin-socket", "/var/lib/loom-control/admin.sock", "owner-only local control socket")
	inputs := flags.String("inputs", "", "directory containing the reviewed geosite and geoip source files")
	domestic := flags.String("domestic-service", "", "existing domestic Service ID")
	international := flags.String("international-service", "", "existing Service ID to rename")
	fallback := flags.String("fallback-service", "", "unallocated Service ID for the internet fallback")
	operationFile := flags.String("operation-out", "", "write the exact reviewed range operation to a new private file")
	var deviceStates []string
	flags.Func("device-state", "read an existing protected Linux device state for a migration choice preview", func(path string) error {
		deviceStates = append(deviceStates, path)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *inputs == "" || *domestic == "" || *international == "" || *fallback == "" {
		return errors.New("internet-range-migration requires -inputs and the domestic, international and fallback Service IDs")
	}

	root, err := os.OpenRoot(*inputs)
	if err != nil {
		return err
	}
	defer root.Close()
	snapshot, err := readMigrationSnapshot(*socket)
	if err != nil {
		return err
	}
	preview, err := control.PreviewInitialInternetRangeMigration(snapshot, root.FS(), *domestic, *international, *fallback)
	if err != nil {
		return err
	}
	choices := make([]rangeMigrationSavedChoice, 0, len(preview.Devices))
	for _, grant := range preview.Devices {
		choices = append(choices, rangeMigrationSavedChoice{DeviceID: grant.ID, Status: "not_read"})
	}
	for _, path := range deviceStates {
		store, err := deviceclient.Load(path)
		if err != nil {
			return err
		}
		lkg := store.LKG()
		if lkg == nil || lkg.View.NetworkID != preview.NetworkID {
			return errors.New("protected device state does not belong to the reviewed network")
		}
		offset := slices.IndexFunc(preview.Devices, func(grant control.InternetRangeMigrationGrant) bool {
			return grant.ID == lkg.View.DeviceID
		})
		if offset < 0 || choices[offset].Status != "not_read" {
			return errors.New("protected device state must match one affected device")
		}
		choices[offset] = previewSavedRangeChoice(preview, preview.Devices[offset], store.Preference().PolicyID, *fallback)
	}
	if *operationFile != "" {
		if !filepath.IsAbs(*operationFile) || filepath.Clean(*operationFile) != *operationFile {
			return errors.New("operation-out requires an absolute private filename")
		}
		operation, err := control.PrepareInitialInternetRangeOperation(preview, root.FS())
		if err != nil {
			return err
		}
		body, err := control.CanonicalEncode(operation)
		if err != nil || len(body) > 8<<20 {
			return errors.New("reviewed range operation exceeds the control write boundary")
		}
		file, err := os.OpenFile(*operationFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = file.Write(body); err == nil {
			err = file.Sync()
		}
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(struct {
		control.InternetRangeMigrationPreview
		SavedChoices []rangeMigrationSavedChoice `json:"saved_choices"`
	}{preview, choices})
}

func readMigrationSnapshot(socket string) (control.WebSnapshot, error) {
	client := localControlAdminClient(socket, 30*time.Second)
	defer client.CloseIdleConnections()
	response, err := client.Get("http://loom.local/api/control/ui/snapshot")
	if err != nil {
		return control.WebSnapshot{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return control.WebSnapshot{}, fmt.Errorf("admin snapshot read failed: %s", response.Status)
	}
	const maxSnapshotBytes = 32 << 20
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSnapshotBytes+1))
	if err != nil {
		return control.WebSnapshot{}, err
	}
	if len(body) > maxSnapshotBytes {
		return control.WebSnapshot{}, errors.New("admin snapshot exceeds migration read bound")
	}
	var snapshot control.WebSnapshot
	if err := json.Unmarshal(body, &snapshot); err != nil {
		return control.WebSnapshot{}, err
	}
	return snapshot, nil
}

func previewSavedRangeChoice(preview control.InternetRangeMigrationPreview, grant control.InternetRangeMigrationGrant, policyID, fallbackID string) rangeMigrationSavedChoice {
	choice := rangeMigrationSavedChoice{DeviceID: grant.ID, PolicyID: policyID, Status: "no_previous_choice"}
	if policyID == "" {
		return choice
	}
	if !slices.Contains(grant.Before, policyID) {
		choice.Status = "no_longer_granted"
		return choice
	}
	for _, policy := range preview.Policies {
		if policy.Before.ID != policyID {
			continue
		}
		choice.Status = "choose_or_leave_empty"
		if !policy.RequiresChoice {
			choice.Status = "mapped_fixed"
			exit := policy.Alternatives[0]
			choice.ServicePolicies = map[string]string{
				policy.Before.ServiceID: exit.ScopePolicyID,
				fallbackID:              exit.FallbackPolicyID,
			}
		}
		return choice
	}
	choice.Status = "outside_migration"
	return choice
}
