package deviceclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"loom/internal/control"
	"loom/internal/netx"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type IdentityStore interface {
	Invite() control.BootstrapInvite
	Reference() (control.InvitationReference, error)
	SaveEnrollmentProof(control.BootstrapInvite) error
	Platform() string
	ClaimRequestID() string
	PublicKey() string
	PrivateKey() ed25519.PrivateKey
	// LKG returns the last configuration authenticated by this store.
	LKG() *control.DeviceViewEnvelope
	SaveLKG(control.DeviceViewEnvelope) error
	ReserveReportSequence() (control.U64, error)
}

func tunnelHTTPClient(connection net.Conn) *http.Client {
	used := false
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("private device redirect is forbidden") }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		if used {
			return nil, errors.New("private tunnel already used")
		}
		used = true
		return connection, nil
	}}}
}
func postJSON(ctx context.Context, connection net.Conn, path string, requestValue, responseValue any) (int, error) {
	body, err := control.CanonicalEncode(requestValue)
	if err != nil {
		return 0, err
	}
	return postCanonicalJSON(ctx, connection, path, body, responseValue)
}

func postCanonicalJSON(ctx context.Context, connection net.Conn, path string, body []byte, responseValue any) (int, error) {
	return postEncodedJSON(ctx, connection, path, body, "", responseValue)
}

func postEncodedJSON(ctx context.Context, connection net.Conn, path string, body []byte, encoding string, responseValue any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://loom.private"+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		request.Header.Set("Content-Encoding", encoding)
	}
	response, err := tunnelHTTPClient(connection).Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	return readCanonicalResponse(response, responseValue)
}

func readCanonicalResponse(response *http.Response, responseValue any) (int, error) {
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil {
		return response.StatusCode, err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		return response.StatusCode, errors.New("private device service rejected request")
	}
	if err := control.DecodeCanonical(responseBody, responseValue, control.ContractDecodeLimits{MaxBytes: 8 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
		return response.StatusCode, err
	}
	return response.StatusCode, nil
}
func endpointOrder(endpoints []control.EndpointGeneration) []control.EndpointGeneration {
	result := append([]control.EndpointGeneration{}, endpoints...)
	sort.Slice(result, func(i, j int) bool {
		if result[i].Preference != result[j].Preference {
			return result[i].Preference < result[j].Preference
		}
		if result[i].ID != result[j].ID {
			return result[i].ID < result[j].ID
		}
		return result[i].Generation < result[j].Generation
	})
	return result
}
func Claim(ctx context.Context, store IdentityStore) (control.EnrollmentResponse, error) {
	return enroll(ctx, store, false)
}
func Resume(ctx context.Context, store IdentityStore) (control.EnrollmentResponse, error) {
	return enroll(ctx, store, true)
}
func enroll(ctx context.Context, store IdentityStore, resume bool) (control.EnrollmentResponse, error) {
	var start control.EnrollmentStart
	var connection net.Conn
	var err error
	joined := resume && store.LKG() != nil
	if joined {
		invite := store.Invite()
		if err := invite.Validate(); err != nil {
			return control.EnrollmentResponse{}, err
		}
		payload := invite.Material.Payload.(control.Invite)
		id, err := control.MaterialID(invite.Material)
		if err != nil {
			return control.EnrollmentResponse{}, err
		}
		start = control.EnrollmentStart{Schema: 3, NetworkID: invite.NetworkID, GenesisDigest: invite.GenesisDigest, TransactionID: payload.ID, InviteMaterialID: id}
	} else {
		reference, refErr := store.Reference()
		if refErr != nil {
			return control.EnrollmentResponse{}, refErr
		}
		connection, start, err = control.DialInvitation(withCertifiedDNS(ctx, netx.DomesticDNSResolvers()), reference)
		if err != nil {
			return control.EnrollmentResponse{}, err
		}
		defer connection.Close()
	}
	request := control.EnrollmentClaimRequest{Schema: 3, NetworkID: start.NetworkID, GenesisDigest: start.GenesisDigest, TransactionID: start.TransactionID, InviteMaterialID: start.InviteMaterialID, RequestID: store.ClaimRequestID(), DevicePublicKey: store.PublicKey(), Platform: store.Platform()}
	path := "/enrollment/claim"
	var signed any
	if resume {
		signed, err = control.SignEnrollmentResume(control.EnrollmentResumeRequest(request), store.PrivateKey())
		path = "/enrollment/resume"
	} else {
		signed, err = control.SignEnrollmentClaim(request, store.PrivateKey())
	}
	if err != nil {
		return control.EnrollmentResponse{}, err
	}
	readResponse := func(attempt context.Context, connection net.Conn) (control.EnrollmentResponse, error) {
		var response control.EnrollmentResponse
		if _, err := postJSON(attempt, connection, path, signed, &response); err != nil {
			return response, err
		}
		if response.TransactionID != start.TransactionID {
			return response, errors.New("enrollment response belongs to another transaction")
		}
		if !joined && (response.State == "bound" || response.State == "completed") {
			proof := response.EnrollmentProof
			if proof == nil || proof.NetworkID != start.NetworkID || proof.GenesisDigest != start.GenesisDigest {
				return response, errors.New("bound enrollment requires original proof")
			}
			id, err := control.MaterialID(proof.Material)
			if err != nil || id != start.InviteMaterialID {
				return response, errors.New("enrollment proof differs from authenticated claim")
			}
			if err := store.SaveEnrollmentProof(*proof); err != nil {
				return response, err
			}
		}
		if response.DeviceView != nil {
			if err := validateFetchedView(store, *response.DeviceView); err != nil {
				return response, err
			}
		}
		return response, nil
	}
	var response control.EnrollmentResponse
	if joined {
		response, err = requestDevice(ctx, store, store.LKG(), 2, deviceRequestTimeout, readResponse)
	} else {
		response, err = readResponse(ctx, connection)
	}
	if err != nil {
		return control.EnrollmentResponse{}, err
	}
	if response.DeviceView != nil {
		if err := stageInternetRangeContent(ctx, store, store.LKG(), *response.DeviceView); err != nil {
			return control.EnrollmentResponse{}, err
		}
		if err := store.SaveLKG(*response.DeviceView); err != nil {
			return control.EnrollmentResponse{}, err
		}
	}
	return response, nil
}

// Callers verify their Invite or LKG before supplying its DNS addresses. The
// inherited dialer keeps Android socket protection on both DNS and TLS traffic.
func withCertifiedDNS(ctx context.Context, servers []string) context.Context {
	underlay := control.EndpointDialer(ctx)
	cache, _ := ctx.Value(endpointDNSCacheKey{}).(*EndpointDNSCache)
	return control.WithEndpointDialer(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		dial := func(addresses []netip.Addr) (net.Conn, error) {
			var failures []error
			for _, ip := range addresses {
				attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
				connection, err := underlay(attempt, network, net.JoinHostPort(ip.String(), port))
				cancel()
				if err == nil {
					return connection, nil
				}
				failures = append(failures, err)
			}
			return nil, errors.Join(failures...)
		}
		if cache != nil {
			if entry := cache.get(host, servers, time.Now()); entry != nil {
				if connection, err := dial(entry.addresses); err == nil {
					return connection, nil
				}
				cache.remove(entry)
			}
		}
		started := time.Now()
		addresses, lifetime, err := netx.ResolveCertifiedIPLifetime(ctx, host, servers, underlay)
		if err != nil {
			return nil, err
		}
		connection, err := dial(addresses)
		if err == nil && cache != nil {
			cache.store(host, servers, addresses, started, started.Add(min(lifetime, 2*time.Minute)), time.Now())
		}
		return connection, err
	})
}
func endpointDialAddresses(ctx context.Context, address string, dnsAddresses []string) ([]string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("device endpoint address is invalid")
	}
	ips, err := netx.ResolveCertifiedIPs(ctx, host, dnsAddresses, control.EndpointDialer(ctx))
	if err != nil {
		return nil, err
	}
	values := make([]string, 0, len(ips))
	for _, ip := range ips {
		values = append(values, ip.String())
	}
	return canonicalEndpointAddresses(values, port)
}

func canonicalEndpointAddresses(addresses []string, port string) ([]string, error) {
	values := append([]string(nil), addresses...)
	sort.Slice(values, func(i, j int) bool {
		leftV4, rightV4 := strings.Count(values[i], ":") == 0, strings.Count(values[j], ":") == 0
		if leftV4 != rightV4 {
			return leftV4
		}
		return values[i] < values[j]
	})
	result := make([]string, 0, len(values))
	previous := ""
	for _, value := range values {
		parsed := net.ParseIP(value)
		if parsed == nil || parsed.String() == previous {
			continue
		}
		previous = parsed.String()
		result = append(result, net.JoinHostPort(previous, port))
	}
	if len(result) == 0 {
		return nil, errors.New("certified device DNS returned no endpoint addresses")
	}
	return result, nil
}

// EndpointRouteExclusions resolves only certified serving EndpointGeneration
// addresses and returns exact host prefixes suitable for a platform TUN
// exclusion. The result is local runtime input: endpoint identity continues to
// come from the certified server name and SPKI.
func EndpointRouteExclusions(ctx context.Context, endpoints []control.EndpointGeneration, dnsAddresses []string) ([]string, error) {
	prefixes := map[string]bool{}
	serving := 0
	for _, endpoint := range endpointOrder(endpoints) {
		if endpoint.State != "serving" {
			continue
		}
		serving++
		addresses, err := endpointDialAddresses(ctx, net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port)), dnsAddresses)
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, errors.New("resolved device endpoint address is invalid")
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return nil, errors.New("resolved device endpoint is not an IP address")
			}
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			prefixes[fmt.Sprintf("%s/%d", ip.String(), bits)] = true
		}
	}
	if serving == 0 || len(prefixes) == 0 {
		return nil, errors.New("device view has no resolvable serving endpoint")
	}
	result := make([]string, 0, len(prefixes))
	for prefix := range prefixes {
		result = append(result, prefix)
	}
	sort.Strings(result)
	return result, nil
}

// Fetch verifies authentication without applying a runtime. SaveLKG is the
// durable acceptance boundary; execution and probes happen only afterward.
func Fetch(ctx context.Context, store IdentityStore) (control.DeviceViewEnvelope, error) {
	return fetchConfiguration(ctx, store, false, 0)
}

// AwaitConfiguration uses the same authenticated operation and signed output.
// The round is a disposable fairness offset, never a cursor or trusted progress.
func AwaitConfiguration(ctx context.Context, store IdentityStore, round uint64) (control.DeviceViewEnvelope, error) {
	return fetchConfiguration(ctx, store, true, round)
}

var errConfigurationUnchanged = errors.New("authenticated configuration is unchanged")

func fetchConfiguration(ctx context.Context, store IdentityStore, wait bool, round uint64) (control.DeviceViewEnvelope, error) {
	previous := store.LKG()
	if previous == nil {
		return control.DeviceViewEnvelope{}, errors.New("device has no accepted View")
	}
	digest, err := control.DeviceConfigurationDigest(*previous)
	if err != nil {
		return control.DeviceViewEnvelope{}, err
	}
	endpoints := servingDeviceEndpoints(previous)
	if len(endpoints) == 0 {
		return control.DeviceViewEnvelope{}, errors.New("device LKG has no serving endpoint")
	}
	offset := int(round % uint64(len(endpoints)))
	endpoints = append(append([]control.EndpointGeneration{}, endpoints[offset:]...), endpoints[:offset]...)
	timeout := deviceRequestTimeout
	requestContext := ctx
	if wait {
		timeout += control.DeviceConfigWaitSeconds * time.Second
		var cancel context.CancelFunc
		requestContext, cancel = context.WithTimeout(ctx, timeout+deviceRequestTimeout)
		defer cancel()
	}
	var unchanged atomic.Bool
	read := func(attempt context.Context, do func(*http.Request) (*http.Response, error)) (control.DeviceViewEnvelope, error) {
		var envelope control.DeviceViewEnvelope
		request, err := http.NewRequestWithContext(attempt, http.MethodPost, "http://loom.private/device/config", strings.NewReader("{}"))
		if err != nil {
			return envelope, err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(control.DeviceConfigDigestHeader, digest)
		waiting := ""
		if wait {
			seconds := control.DeviceConfigWaitSeconds
			if deadline, ok := attempt.Deadline(); ok {
				seconds = min(seconds, int((time.Until(deadline)-deviceRequestTimeout)/time.Second))
			}
			if seconds > 0 {
				waiting = strconv.Itoa(seconds)
				request.Header.Set(control.DeviceConfigWaitHeader, waiting)
			}
		}
		response, err := do(request)
		if err != nil {
			return envelope, err
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusNoContent {
			body, err := io.ReadAll(io.LimitReader(response.Body, 1))
			if err != nil || len(body) != 0 || response.Header.Get(control.DeviceConfigDigestHeader) != digest || waiting != "" && response.Header.Get(control.DeviceConfigWaitHeader) != waiting {
				return envelope, errors.New("unchanged device configuration was not confirmed")
			}
			// The private store supplied this already authenticated value. A
			// short confirmation carries no new envelope to verify or accept.
			if wait {
				unchanged.Store(true)
				// A confirmation must not cancel another member's fresh value.
				return control.DeviceViewEnvelope{}, errConfigurationUnchanged
			}
			return *previous, nil
		} else if _, err := readCanonicalResponse(response, &envelope); err != nil {
			return control.DeviceViewEnvelope{}, err
		}
		if err := validateFetchedView(store, envelope); err != nil {
			return control.DeviceViewEnvelope{}, err
		}
		if wait {
			current, err := control.DeviceConfigurationDigest(envelope)
			if err != nil {
				return control.DeviceViewEnvelope{}, err
			}
			if current == digest {
				return control.DeviceViewEnvelope{}, errors.New("configuration wait was not acknowledged")
			}
		}
		return envelope, nil
	}
	requestContext = withCertifiedDNS(requestContext, previous.View.DNSServers)
	var value control.DeviceViewEnvelope
	follow, _ := requestContext.Value(configurationFollowKey{}).(*ConfigurationFollow)
	if wait && follow != nil {
		if store.PublicKey() != previous.View.DevicePublicKey {
			return value, errors.New("device view identity changed")
		}
		value, err = follow.await(requestContext, endpoints, previous.View.DeviceID, store.PrivateKey(), digest, round, timeout, read)
		if stopped := follow.ctx.Err(); stopped != nil {
			return control.DeviceViewEnvelope{}, stopped
		}
	} else {
		value, err = requestDeviceEndpoints(requestContext, endpoints, previous.View.DeviceID, store.PrivateKey(), 2, timeout, control.DialEndpoint,
			func(attempt context.Context, connection net.Conn) (control.DeviceViewEnvelope, error) {
				return read(attempt, tunnelHTTPClient(connection).Do)
			})
	}
	var seen *rangeFilesSeen
	if wait && err != nil && unchanged.Load() && ctx.Err() == nil {
		// An authenticated short receipt installs nothing. Only look for
		// local repair after all competing requests for changes have joined.
		if follow != nil {
			seen = observeRangeFiles(store, previous.View, digest)
			if seen.same(follow.ranges.Load()) {
				return *previous, nil
			}
		}
		value, err = *previous, nil
	}
	if err == nil {
		if err = stageInternetRangeContent(ctx, store, previous, value); err != nil {
			err = errors.Join(ErrInternetRangeContentUnavailable, err)
		}
	}
	if wait && follow != nil {
		if err != nil || (seen != nil && !seen.same(observeRangeFiles(store, previous.View, digest))) {
			seen = nil
		}
		follow.ranges.Store(seen)
	}
	return value, err
}

func validateFetchedView(store IdentityStore, envelope control.DeviceViewEnvelope) error {
	if err := control.VerifyDeviceViewEnvelope(envelope, store.Invite()); err != nil {
		return err
	}
	if envelope.View.DevicePublicKey != store.PublicKey() || envelope.View.Platform != store.Platform() {
		return errors.New("device view identity changed")
	}
	if previous := store.LKG(); previous != nil {
		if err := control.CheckDeviceViewAdvance(envelope, *previous, previous.FactFrontier); err != nil {
			return err
		}
	}
	return nil
}
func Sync(ctx context.Context, store IdentityStore) (control.DeviceViewEnvelope, error) {
	envelope, err := Fetch(ctx, store)
	if err != nil {
		if errors.Is(err, ErrInternetRangeContentUnavailable) {
			if authority, available := store.(interface {
				SaveRangeAuthority(control.DeviceViewEnvelope) (bool, error)
			}); available {
				_, persistErr := authority.SaveRangeAuthority(envelope)
				err = errors.Join(err, persistErr)
			}
		}
		return control.DeviceViewEnvelope{}, err
	}
	if err := store.SaveLKG(envelope); err != nil {
		return control.DeviceViewEnvelope{}, err
	}
	return envelope, nil
}

// ImportView accepts the same current signed envelope as online synchronization.
// The caller supplies an explicitly delivered private file, never a fallback state.
func ImportView(store IdentityStore, body []byte) (control.DeviceViewEnvelope, error) {
	var envelope control.DeviceViewEnvelope
	if err := control.DecodeCanonical(body, &envelope, control.ContractDecodeLimits{MaxBytes: 5 << 20, MaxDepth: 128, MaxItems: 1 << 20}); err != nil {
		return control.DeviceViewEnvelope{}, err
	}
	if err := store.SaveLKG(envelope); err != nil {
		return control.DeviceViewEnvelope{}, err
	}
	return envelope, nil
}

func Report(ctx context.Context, store IdentityStore, report control.DeviceReport) error {
	sequence, err := store.ReserveReportSequence()
	if err != nil {
		return err
	}
	lkg := store.LKG()
	if lkg == nil {
		return errors.New("device has no accepted LKG")
	}
	if report.ViewDigest != "" && report.ViewDigest != lkg.ViewDigest {
		return errors.New("report observations belong to another accepted view")
	}
	report.Schema = 3
	report.NetworkID = lkg.NetworkID
	report.DeviceID = lkg.View.DeviceID
	report.ViewDigest = lkg.ViewDigest
	report.ReportSequence = sequence
	report.Observations, err = UnreportedObservations(report, store.PublicKey())
	if err != nil {
		return err
	}
	report, err = control.SignDeviceReport(report, store.PrivateKey())
	if err != nil {
		return err
	}
	return PostSignedReport(ctx, store, report)
}

// PostSignedReport sends an already reserved and signed report. Mobile hosts
// first commit ReserveReportSequence in their protected state, then call this
// same transport; this function never invents or advances persistent progress.
func PostSignedReport(ctx context.Context, store IdentityStore, report control.DeviceReport) error {
	lkg := store.LKG()
	if lkg == nil || report.NetworkID != lkg.NetworkID || report.DeviceID != lkg.View.DeviceID || report.ViewDigest != lkg.ViewDigest {
		return errors.New("signed report is not bound to this accepted view")
	}
	if err := report.Verify(store.PublicKey()); err != nil {
		return err
	}
	body, err := control.CanonicalEncode(report)
	if err != nil {
		return err
	}
	encoding := ""
	if len(body) >= 1024 {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(body); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
		body, encoding = compressed.Bytes(), "gzip"
	}
	_, err = requestPeriodic(ctx, store, lkg, func(attempt context.Context, connection net.Conn) (struct{}, error) {
		var response control.DeviceReportResponse
		if _, err := postEncodedJSON(attempt, connection, "/device/report", body, encoding, &response); err != nil {
			return struct{}{}, err
		}
		if response.ReportSequence != report.ReportSequence {
			return struct{}{}, errors.New("device report acknowledgement sequence mismatch")
		}
		return struct{}{}, nil
	})
	if err != nil {
		return err
	}
	return confirmedMeasurements.remember(report, store.PublicKey())
}
