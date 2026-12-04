package clientadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"loom/internal/control"
	"loom/protocol"
)

func DecodeMultipathReadback(body []byte) (*protocol.MultipathReadback, error) {
	if len(body) == 0 || len(body) > 512<<10 {
		return nil, errors.New("multipath readback exceeds its input bound")
	}
	var value protocol.MultipathReadback
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF || value.Validate() != nil {
		return nil, errors.New("multipath readback is invalid")
	}
	return &value, nil
}

// ObserveMultipath uses the authenticated local process, including the
// existing namespace dialer where the host cannot open its loopback directly.
func ObserveMultipath(ctx context.Context) (*protocol.MultipathReadback, error) {
	source, ok := ctx.Value(nativeDiagnosticKey{}).(nativeDiagnostic)
	if !ok {
		return nil, errors.New("multipath readback owner is unavailable")
	}
	attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return source.dial(ctx, "tcp", "127.0.0.1:61800")
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(attempt, http.MethodGet, "http://127.0.0.1:61800/loom/multipath", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+source.secret)
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("native multipath readback unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("native multipath readback refused")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (512<<10)+1))
	if err != nil {
		return nil, err
	}
	return DecodeMultipathReadback(body)
}

func SetMultipathReport(report *control.DeviceReport, view control.DeviceView, value *protocol.MultipathReadback) {
	if value == nil || report.Runtime.State != "running" || report.Runtime.AppliedViewDigest != report.ViewDigest || value.ObservedAt > report.ReportedAt+3000 {
		return
	}
	filtered := &protocol.MultipathReadback{ObservedAt: value.ObservedAt, Paths: []protocol.MultipathPath{}}
	for _, path := range control.MultipathPathsForView(view, value.Paths) {
		if report.SelectedPolicy(path.ServiceID) == path.PolicyID {
			filtered.Paths = append(filtered.Paths, path)
		}
	}
	if filtered.ObservedAt > report.ReportedAt {
		report.ReportedAt = filtered.ObservedAt
	}
	report.Multipath = filtered
}
