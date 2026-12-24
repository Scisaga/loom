package loomcore

import (
	"context"
	"time"

	"loom/internal/clientadapter"
	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

func androidBackupFirstHops(ctx context.Context, view control.DeviceExecution, probes map[string]control.ResourceProbe, current map[string]clientmodel.Selection,
	required []string, previous []control.Observation, linksBody []byte, now time.Time, timing clientadapter.MeasurementTiming,
	readMultipath func(context.Context) (*protocol.MultipathReadback, error)) map[string]bool {
	readLinks := func() ([]control.DeviceLinkObservation, error) {
		if len(linksBody) == 0 {
			return nil, nil
		}
		var shared []control.DeviceLinkObservation
		err := decodeStrictJSON(linksBody, androidMeasurementSnapshotLimit, &shared)
		return shared, err
	}
	return clientadapter.BackupFirstHops(ctx, view, probes, current, required, previous, readLinks, now, timing, readMultipath)
}
