//go:build windows

package main

import (
	"errors"
	"flag"
	"io"
	"os"

	"loom/internal/clientsecret"
	"loom/internal/control"
	"loom/internal/deviceclient"
)

func migrateWindowsTransport(args []string, edition clientEdition) error {
	return migrateWindowsCertified(args, edition, false)
}
func migrateWindowsPolicySelection(args []string, edition clientEdition) error {
	return migrateWindowsCertified(args, edition, true)
}
func migrateWindowsCertified(args []string, edition clientEdition, policySelection bool) error {
	command := "migrate-transport"
	if policySelection {
		command = "migrate-policy-selection"
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	state := fs.String("state", "", "existing protected identity file")
	view := fs.String("view", "", "certified replacement file")
	evidence := fs.String("evidence", "", "protected historical evidence file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *state == "" || *view == "" || *evidence == "" {
		return errors.New(command + " requires -state, -view and -evidence")
	}
	ui, err := acquireWindowsClientUILock()
	if err != nil {
		return err
	}
	defer ui.close()
	data, err := acquireWindowsDataPlaneLock()
	if err != nil {
		return err
	}
	defer data.close()
	file, err := os.Open(*view)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > control.DeviceRangeDeliveryMaxBytes {
		return errors.New("replacement requires a bounded regular file")
	}
	body, err := io.ReadAll(io.LimitReader(file, control.DeviceRangeDeliveryMaxBytes+1))
	if err != nil {
		return err
	}
	defer clear(body)
	envelope, delivery, err := deviceclient.ReadPolicySelectionReplacement(body)
	if err != nil {
		return err
	}
	if envelope.View.Platform != "windows" {
		return errors.New("replacement belongs to another platform")
	}
	var protector clientsecret.Protector = clientsecret.UserProtector{}
	if edition == editionInstalled {
		protector = clientsecret.MachineProtector{}
	}
	if policySelection {
		if delivery != nil {
			if _, err := deviceclient.PreviewPolicySelectionFile(*state, *evidence, envelope, nil, protector); err != nil {
				return err
			}
			if err := deviceclient.InternetRangeFiles(*state + ".ranges").StageDelivery(*delivery); err != nil {
				return err
			}
		}
		_, err := deviceclient.MigratePolicySelectionFile(*state, *evidence, envelope, nil, protector)
		return err
	}
	if envelope.View.InternetRanges != nil {
		return errors.New("scoped configuration requires migrate-policy-selection")
	}
	return deviceclient.MigrateTransportFile(*state, *evidence, envelope, protector)
}
