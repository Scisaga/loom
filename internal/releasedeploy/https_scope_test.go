package releasedeploy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"loom/internal/control"
)

func demoHTTPSProbe(body string) httpsProbe {
	length := min(httpsProbeBytes, len(body))
	offset := (len(body) - length) / 2
	return httpsProbe{
		artifact: control.ReleaseArtifact{
			Name: "demo-package.zip", Digest: control.ReleaseDigest([]byte(body)), Size: control.U64(len(body)), Audience: "public", MediaType: "application/zip",
		},
		offset: int64(offset), sample: []byte(body[offset : offset+length]),
	}
}

func demoRangeResponse(probe httpsProbe, body io.ReadCloser) *http.Response {
	header := http.Header{}
	header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", probe.offset, probe.offset+int64(len(probe.sample))-1, probe.artifact.Size))
	return &http.Response{
		StatusCode: http.StatusPartialContent, ContentLength: int64(len(probe.sample)), Header: header, Body: body,
	}
}

func TestHTTPSChecksOnlyTheRequestedRange(t *testing.T) {
	body := strings.Repeat("a", 2048) + strings.Repeat("b", 1024) + strings.Repeat("c", 2048)
	probe := demoHTTPSProbe(body)
	var requested, verified, read atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Range") != "bytes=2048-3071" || r.Header.Get("Accept-Encoding") != "identity" ||
			r.URL.Path != "/bin/"+strings.TrimPrefix(probe.artifact.Digest, "sha256:") || r.URL.RawQuery != "" {
			t.Errorf("unexpected HTTPS path or sample request")
		}
		http.ServeContent(w, r, probe.artifact.Name, time.Time{}, strings.NewReader(body))
	}))
	defer server.Close()
	err := verifyHTTPS(context.Background(), server.Client(), []string{server.URL + "/"}, []httpsProbe{probe}, func(result Result) {
		if result.Operation == "https_range" && result.Verified {
			verified.Add(1)
			read.Add(result.ReadBytes)
		}
	})
	if err != nil || requested.Load() != 1 || verified.Load() != 1 || read.Load() != 1024 {
		t.Fatal("HTTPS did not verify just the expected sample", err, requested.Load(), verified.Load(), read.Load())
	}
}

func TestHTTPSRejectsWrongRangeOrSampleWithoutDownloadingPackages(t *testing.T) {
	probe := demoHTTPSProbe(strings.Repeat("demo package body", 256))
	for _, mode := range []string{"full", "redirect", "encoding", "offset", "total", "duplicate-range", "length", "wrong-bytes", "short", "extra"} {
		t.Run(mode, func(t *testing.T) {
			var checked, closed, reads atomic.Int64
			client := &http.Client{Transport: demoHTTP(func(request *http.Request) (*http.Response, error) {
				checked.Add(1)
				body := string(probe.sample)
				response := demoRangeResponse(probe, nil)
				switch mode {
				case "full":
					response.StatusCode = http.StatusOK
					response.ContentLength = int64(probe.artifact.Size)
				case "redirect":
					response.StatusCode = http.StatusFound
					response.Header.Set("Location", "https://other.example/")
				case "encoding":
					response.Header.Set("Content-Encoding", "gzip")
				case "offset":
					response.Header.Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(body)-1, probe.artifact.Size))
				case "total":
					response.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", probe.offset, probe.offset+int64(len(body))-1, probe.artifact.Size+1))
				case "duplicate-range":
					response.Header.Add("Content-Range", response.Header.Get("Content-Range"))
				case "length":
					response.ContentLength--
				case "wrong-bytes":
					body = strings.Repeat("x", len(body))
				case "short":
					body = body[:len(body)-1]
				case "extra":
					body += "x"
				}
				response.Body = &closedBody{Reader: &countedTransfer{Reader: strings.NewReader(body), count: &reads}, closed: &closed}
				return response, nil
			})}
			err := verifyHTTPS(context.Background(), client, []string{"https://demo.example/"}, []httpsProbe{probe}, func(result Result) {
				if result.Verified {
					t.Error("invalid response marked verified")
				}
			})
			if err == nil || checked.Load() != 1 || closed.Load() != 1 {
				t.Fatal("invalid response was accepted, retried, or left open", err)
			}
			switch mode {
			case "wrong-bytes", "short", "extra":
				if reads.Load() == 0 || reads.Load() > httpsProbeBytes+1 {
					t.Fatal("invalid sample read beyond the probe bound", reads.Load())
				}
			default:
				if reads.Load() != 0 {
					t.Fatal("the publisher read the body after rejecting the headers", reads.Load())
				}
			}
		})
	}
}
