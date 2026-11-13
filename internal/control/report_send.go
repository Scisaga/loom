package control

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

func (runtime *Runtime) pushReportOriginals(ctx context.Context, member Member, wanted map[string]reportScope) error {
	ordered := sortedReportIDs(wanted)
	projection := runtime.Authority.Snapshot()
	batch := reportBatch{Schema: 3, Reports: []DeviceReport{}}
	size := len(`{"reports":[],"schema":3}`)
	for _, id := range ordered {
		// Only a fitting batch and one possible next original are resident;
		// the item limit is not a bound on the sum of stored report sizes.
		originals, err := runtime.Reports.readReports(ctx, []string{id})
		if err != nil {
			return err
		}
		report, found := originals[id]
		if !found {
			return errors.New("outgoing report original is missing")
		}
		authorization, allowed := identityFor(projection, report.DeviceID)
		scope := wanted[id]
		body, err := CanonicalEncode(report)
		if err != nil || len(body) > controlHTTPBodyLimit || ReleaseDigest(body) != id ||
			report.NetworkID != projection.NetworkID || report.DeviceID != scope.DeviceID || reportRangeStart(report.ReportSequence) != scope.FirstSequence ||
			!allowed || report.Verify(authorization.DevicePublicKey) != nil {
			return errors.New("outgoing report differs from its authorized original or leaf")
		}
		if size+len(body)+1 > reportBatchBytes {
			break
		}
		size += len(body) + 1
		batch.Reports = append(batch.Reports, report)
	}
	body, err := CanonicalEncode(batch)
	if err != nil || len(body) > reportBatchBytes {
		return errors.New("outgoing report batch exceeds its boundary")
	}
	_, err = runtime.peerRead(ctx, member, http.MethodPut, "/internal/reports", body, nil, func(response *http.Response) ([]byte, error) {
		if response.StatusCode != http.StatusNoContent {
			return nil, fmt.Errorf("private report merge failed: HTTP %d", response.StatusCode)
		}
		body, err := readPeerResponseBody(response, 1)
		if err != nil || len(body) != 0 {
			return nil, errors.New("private report merge returned an invalid acknowledgement")
		}
		return nil, nil
	})
	return err
}
