package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync"
	"time"
)

type endpointProbeRequest struct {
	Schema   int                `json:"schema"`
	Endpoint EndpointGeneration `json:"endpoint"`
}

func (v endpointProbeRequest) Validate() error {
	if v.Schema != 3 || v.Endpoint.Validate() != nil || v.Endpoint.State != "prepared" && v.Endpoint.State != "serving" {
		return errors.New("invalid advertised endpoint probe")
	}
	return nil
}

type endpointProbeResponse struct {
	Schema            int    `json:"schema"`
	EndpointID        string `json:"endpoint_id"`
	Generation        U64    `json:"generation"`
	CertificateDigest string `json:"certificate_digest"`
	Verified          bool   `json:"verified"`
}

func (v endpointProbeResponse) Validate() error {
	if v.Schema != 3 || ValidateID(v.EndpointID) != nil || v.Generation == 0 || ValidateDigest(v.CertificateDigest) != nil || !v.Verified {
		return errors.New("invalid endpoint probe result")
	}
	return nil
}

func (server *Server) internalEndpointProbe(w http.ResponseWriter, r *http.Request) {
	var input endpointProbeRequest
	if !readDeviceJSON(w, r, &input) {
		return
	}
	if !server.memberProposer(r, input.Endpoint.OwnerControlID) {
		http.Error(w, "endpoint owner required", http.StatusForbidden)
		return
	}
	projection := server.Runtime.Authority.Snapshot()
	found := false
	for _, endpoint := range projection.EndpointGenerations {
		if endpoint.ID != input.Endpoint.ID || endpoint.State != "prepared" && endpoint.State != "serving" {
			continue
		}
		endpoint.State = input.Endpoint.State
		found = reflect.DeepEqual(endpoint, input.Endpoint)
	}
	if !found {
		http.Error(w, "exact current endpoint required", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if ProbeEndpoint(ctx, input.Endpoint) != nil {
		http.Error(w, "advertised TLS not verified", http.StatusConflict)
		return
	}
	writeCanonical(w, http.StatusOK, endpointProbeResponse{Schema: 3, EndpointID: input.Endpoint.ID, Generation: input.Endpoint.Generation, CertificateDigest: input.Endpoint.CertificateDigest, Verified: true})
}

func (server *Server) endpointServingReady(ctx context.Context, endpoint EndpointGeneration) bool {
	runtime := server.endpointRuntime()
	if runtime == nil || !runtime.locallyReady(endpoint) {
		return false
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	err := ProbeEndpoint(probe, endpoint)
	cancel()
	if err == nil {
		return true
	}
	if server.Channel == nil {
		return false
	}
	ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, err := CanonicalEncode(endpointProbeRequest{Schema: 3, Endpoint: endpoint})
	if err != nil {
		return false
	}
	semaphore := make(chan struct{}, 2)
	var workers sync.WaitGroup
	results := make(chan bool, len(server.Runtime.Authority.Snapshot().Config.Members))
	for _, member := range server.Runtime.Authority.Snapshot().Config.Members {
		if member.ControlID == server.Config.ControlID {
			continue
		}
		workers.Add(1)
		go func(node string) {
			defer workers.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-semaphore }()
			client, err := server.Channel.peerClientFor(node, false)
			if err != nil {
				return
			}
			defer client.CloseIdleConnections()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://control.loom/internal/endpoint-probe", bytes.NewReader(body))
			if err != nil {
				return
			}
			request.Header.Set("Content-Type", "application/json")
			response, err := client.Do(request)
			if err != nil {
				return
			}
			defer response.Body.Close()
			var value endpointProbeResponse
			raw, readErr := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
			if response.StatusCode == 200 && readErr == nil && DecodeCanonical(raw, &value, ContractDecodeLimits{MaxBytes: 64 << 10, MaxDepth: 4, MaxItems: 32}) == nil && value.EndpointID == endpoint.ID && value.Generation == endpoint.Generation && value.CertificateDigest == endpoint.CertificateDigest {
				results <- true
				cancel()
			}
		}(member.NodeID)
	}
	workers.Wait()
	return len(results) != 0
}
