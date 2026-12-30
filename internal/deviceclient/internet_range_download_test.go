package deviceclient

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"loom/internal/control"
	"loom/protocol"
)

// Exercise the response reader on a private in-memory connection. Both
// digests come from the caller, independently of what the peer returns.
func requestTestRange(t testing.TB, base protocol.InternetRangeManifest, expected, header string, body []byte) (protocol.InternetRangeManifest, error) {
	t.Helper()
	want := control.DeviceInternetRangeRequest{Schema: 3, ServiceID: "demo-service", Digest: expected}
	if base.Schema != 0 {
		digest, err := control.InternetRangeDigest(base)
		if err != nil {
			t.Fatal(err)
		}
		want.BaseDigest = digest
	}
	request, err := control.CanonicalEncode(want)
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err == nil {
			_, err = io.Copy(io.Discard, req.Body)
			req.Body.Close()
			if req.Method != http.MethodPost || req.URL.Path != "/device/internet-range" {
				err = fmt.Errorf("unexpected range request %s %s", req.Method, req.URL.Path)
			}
		}
		if err == nil {
			_, err = fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n", len(body), header)
		}
		if err == nil {
			_, err = server.Write(body)
		}
		done <- err
	}()
	result, err := downloadInternetRange(context.Background(), client, request, base, expected)
	client.Close()
	if peerErr := <-done; peerErr != nil {
		t.Fatal(peerErr)
	}
	return result, err
}

func TestDownloadedRangeRequiresAuthenticatedContent(t *testing.T) {
	initial := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.demo-old.example"}}
	next := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.demo-new.example"}}
	delta, err := control.DiffInternetRanges(initial, next)
	if err != nil {
		t.Fatal(err)
	}
	full, err := control.CanonicalEncode(next)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := control.CanonicalEncode(delta)
	if err != nil {
		t.Fatal(err)
	}
	empty := protocol.InternetRangeManifest{}
	const header = control.InternetRangeDeltaHeader + ": 1\r\n"
	for _, tc := range []struct {
		name             string
		base             protocol.InternetRangeManifest
		expected, header string
		response         []byte
		accept           bool
	}{
		{"full", empty, delta.ResultDigest, "", full, true},
		{"full-with-base", initial, delta.ResultDigest, "", full, true},
		{"wrong-full", initial, delta.BaseDigest, "", full, false},
		{"delta", initial, delta.ResultDigest, header, patch, true},
		{"no-base", empty, delta.ResultDigest, header, patch, false},
		{"wrong-base", next, delta.ResultDigest, header, patch, false},
		{"wrong-result", initial, delta.BaseDigest, header, patch, false},
		{"ambiguous", initial, delta.ResultDigest, header + header, patch, false},
		{"unmarked", initial, delta.ResultDigest, "", patch, false},
		{"trailing-data", initial, delta.ResultDigest, header, append(slices.Clone(patch), ' '), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.base.Rules)
			got, err := requestTestRange(t, tc.base, tc.expected, tc.header, tc.response)
			if !slices.Equal(tc.base.Rules, before) {
				t.Fatal("response changed the current base")
			}
			if tc.accept {
				if err != nil || got.Schema != next.Schema || !slices.Equal(got.Rules, next.Rules) {
					t.Fatal("failed to deliver the authenticated range", err)
				}
			} else if err == nil || got.Rules != nil {
				t.Fatal("returned content for a rejected transfer", err)
			}
		})
	}
}

// Keep the installed file larger than the decoded cache budget so each
// iteration covers a fresh transfer and an independent persistent readback.
func BenchmarkInternetRangeDownloadAndReadback(b *testing.B) {
	manifest := protocol.InternetRangeManifest{Schema: 3, Rules: make([]protocol.InternetRule, 120_000)}
	suffix := strings.Repeat("a", 40) + ".example"
	for i := range manifest.Rules {
		manifest.Rules[i] = protocol.InternetRule(fmt.Sprintf("+.r%06d.%s", i, suffix))
	}
	body, err := control.CanonicalEncode(manifest)
	if err != nil {
		b.Fatal(err)
	}
	digest, err := control.InternetRangeDigest(manifest)
	if err != nil {
		b.Fatal(err)
	}
	exact, err := control.VerifyInternetRangeContent(body, digest)
	if err != nil || exact.DecodedSize() <= decodedInternetRangeBudget {
		b.Fatal("expected an uncached manifest", err)
	}
	files := InternetRangeFiles(filepath.Join(b.TempDir(), "ranges"))
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		got, err := requestTestRange(b, protocol.InternetRangeManifest{}, digest, "", body)
		if err != nil {
			b.Fatal(err)
		}
		if err := files.SaveInternetRange(digest, got); err != nil {
			b.Fatal(err)
		}
		if _, err := files.loadVerifiedRange(digest); err != nil {
			b.Fatal(err)
		}
	}
}
