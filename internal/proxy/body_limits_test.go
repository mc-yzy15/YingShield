package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Boundary tests for the body inspection limit, using a small custom
// limit via WithMaxBodyInspectBytes so the exact-limit, one-over and
// disabled edges are exercised precisely. The default-limit behaviour
// is covered in proxy_body_test.go; helpers zones, captureInspect,
// postBytes and failingBody are shared from there.

// bodyLimitCapture records what the upstream actually received.
type bodyLimitCapture struct {
	hits             int
	body             []byte
	contentLength    int64
	transferEncoding []string
	contentEncoding  string
}

func bodyLimitUpstream(t *testing.T) (*httptest.Server, *bodyLimitCapture) {
	t.Helper()
	cap := &bodyLimitCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		cap.hits++
		cap.body = body
		cap.contentLength = r.ContentLength
		cap.transferEncoding = r.TransferEncoding
		cap.contentEncoding = r.Header.Get("Content-Encoding")
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func bodyLimitHandler(upstreamURL string, limit int64, dst **core.RequestContext) http.Handler {
	return New(zones(upstreamURL), captureInspect(dst, core.ActionAllow),
		WithMaxBodyInspectBytes(limit))
}

// bodyLimitPayload returns n deterministic, position-dependent bytes
// so prefix/suffix mix-ups cannot pass unnoticed.
func bodyLimitPayload(n int) []byte {
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = byte(i*17 + 3)
	}
	return payload
}

func TestBodyLimitAtAndBelowCustomLimitNotTruncated(t *testing.T) {
	const limit = 16
	for _, size := range []int{0, 1, limit - 1, limit} {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			var rc *core.RequestContext
			h := bodyLimitHandler(upstream.URL, limit, &rc)
			payload := bodyLimitPayload(size)
			rec := postBytes(h, payload, "application/octet-stream")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if rc == nil {
				t.Fatal("inspect not called")
			}
			if rc.BodyTruncated {
				t.Fatalf("BodyTruncated = true for %d-byte body at limit %d", size, limit)
			}
			if !bytes.Equal(rc.Body, payload) {
				t.Fatalf("rc.Body = %v, want full %d-byte payload", rc.Body, size)
			}
			if cap.hits != 1 || !bytes.Equal(cap.body, payload) {
				t.Fatalf("upstream hits=%d body=%v, want 1/full payload", cap.hits, cap.body)
			}
			if cap.contentLength != int64(size) {
				t.Fatalf("upstream ContentLength = %d, want %d (preserved)", cap.contentLength, size)
			}
		})
	}
}

func TestBodyLimitOverCustomLimitTruncatesInspectionOnly(t *testing.T) {
	const limit = 16
	// limit+1 is the minimal overage: the single probe byte past the
	// limit must still reach the upstream. The large case proves the
	// uninspected remainder streams through whole.
	for _, size := range []int{limit + 1, limit + 2, 100_000} {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			var rc *core.RequestContext
			h := bodyLimitHandler(upstream.URL, limit, &rc)
			payload := bodyLimitPayload(size)
			rec := postBytes(h, payload, "application/octet-stream")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if rc == nil || !rc.BodyTruncated {
				t.Fatalf("BodyTruncated = %v, want true for %d-byte body at limit %d",
					rc != nil && rc.BodyTruncated, size, limit)
			}
			if !bytes.Equal(rc.Body, payload[:limit]) {
				t.Fatalf("rc.Body = %v, want first %d bytes", rc.Body, limit)
			}
			if cap.hits != 1 || !bytes.Equal(cap.body, payload) {
				t.Fatalf("upstream hits=%d received %d bytes, want 1/%d byte-exact",
					cap.hits, len(cap.body), size)
			}
			if cap.contentLength != int64(size) {
				t.Fatalf("upstream ContentLength = %d, want %d (preserved)", cap.contentLength, size)
			}
			if !bytes.Equal(rec.Body.Bytes(), payload) {
				t.Fatal("echoed response differs from payload")
			}
		})
	}
}

func TestBodyLimitChunkedTransferPreserved(t *testing.T) {
	const limit = 1024
	for _, tc := range []struct {
		name      string
		size      int
		truncated bool
	}{
		{"under_limit", 500, false},
		{"exactly_limit", limit, false},
		{"over_limit", 5000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			var rc *core.RequestContext
			front := httptest.NewServer(bodyLimitHandler(upstream.URL, limit, &rc))
			t.Cleanup(front.Close)
			payload := bodyLimitPayload(tc.size)
			// A reader type http.Client cannot size => chunked transfer.
			req, err := http.NewRequest(http.MethodPost, front.URL+"/upload",
				struct{ io.Reader }{bytes.NewReader(payload)})
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "example.com"
			req.Header.Set("Content-Type", "application/octet-stream")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
				t.Fatalf("status %d, echoed %d bytes, want 200/%d byte-exact",
					resp.StatusCode, len(got), tc.size)
			}
			if cap.hits != 1 || !bytes.Equal(cap.body, payload) {
				t.Fatalf("upstream hits=%d received %d bytes, want 1/%d byte-exact",
					cap.hits, len(cap.body), tc.size)
			}
			// Chunked in must stay chunked out: no Content-Length
			// may be invented for a body whose length was unknown.
			if cap.contentLength != -1 {
				t.Fatalf("upstream ContentLength = %d, want -1 (chunked)", cap.contentLength)
			}
			chunked := false
			for _, te := range cap.transferEncoding {
				if strings.EqualFold(te, "chunked") {
					chunked = true
				}
			}
			if !chunked {
				t.Fatalf("upstream TransferEncoding = %v, want chunked", cap.transferEncoding)
			}
			if rc == nil || rc.BodyTruncated != tc.truncated {
				t.Fatalf("BodyTruncated = %v, want %v", rc != nil && rc.BodyTruncated, tc.truncated)
			}
			wantInspected := payload
			if tc.truncated {
				wantInspected = payload[:limit]
			}
			if !bytes.Equal(rc.Body, wantInspected) {
				t.Fatalf("rc.Body is %d bytes, want %d inspected prefix",
					len(rc.Body), len(wantInspected))
			}
		})
	}
}

func TestBodyLimitGzipPassthroughOverLimit(t *testing.T) {
	const limit = 32
	// Incompressible plaintext so the gzip stream itself is well
	// past the inspection limit.
	plaintext := make([]byte, 4096)
	state := uint32(0x12345678)
	for i := range plaintext {
		state = state*1664525 + 1013904223
		plaintext[i] = byte(state >> 24)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := buf.Bytes()
	if len(compressed) <= limit {
		t.Fatalf("compressed body %d bytes, want > limit %d for this test", len(compressed), limit)
	}

	upstream, cap := bodyLimitUpstream(t)
	var rc *core.RequestContext
	h := bodyLimitHandler(upstream.URL, limit, &rc)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(compressed))
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	// Byte-exact passthrough: still compressed, header intact.
	if cap.hits != 1 || !bytes.Equal(cap.body, compressed) {
		t.Fatalf("upstream hits=%d body %d bytes, want 1/%d byte-exact compressed",
			cap.hits, len(cap.body), len(compressed))
	}
	if cap.contentEncoding != "gzip" {
		t.Fatalf("upstream Content-Encoding = %q, want gzip", cap.contentEncoding)
	}
	// And the bytes the upstream got really are the original gzip
	// stream, not a re-encoded or truncated variant.
	zr, err := gzip.NewReader(bytes.NewReader(cap.body))
	if err != nil {
		t.Fatalf("upstream body is not valid gzip: %v", err)
	}
	roundTrip, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(roundTrip, plaintext) {
		t.Fatalf("gunzipped upstream body differs from plaintext (err=%v)", err)
	}
	// Inspection saw bounded decompressed plaintext from the raw
	// prefix, marked truncated and opaque: the full plaintext was
	// never inspected, and that must carry a score signal.
	if rc == nil || !rc.BodyTruncated {
		t.Fatal("BodyTruncated = false for over-limit gzip body")
	}
	if len(rc.Body) > limit {
		t.Fatalf("rc.Body is %d bytes, want <= inspection limit %d", len(rc.Body), limit)
	}
	if !bytes.HasPrefix(plaintext, rc.Body) {
		t.Fatal("rc.Body is not a prefix of the decompressed plaintext")
	}
	opaque := false
	for _, d := range rc.Decisions {
		if d.Module == "proxy" && d.Score > 0 {
			opaque = true
		}
	}
	if !opaque {
		t.Fatalf("no opaque-body score signal in decisions %v", rc.Decisions)
	}
}

func TestBodyLimitGETWithoutBody(t *testing.T) {
	for _, tc := range []struct {
		name string
		body io.ReadCloser
	}{
		{"nil_body", nil},
		{"no_body", http.NoBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			var rc *core.RequestContext
			h := bodyLimitHandler(upstream.URL, 16, &rc)
			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			req.Host = "example.com"
			req.RemoteAddr = "203.0.113.7:54321"
			req.Body = tc.body
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if rc == nil {
				t.Fatal("inspect not called for bodyless GET")
			}
			if len(rc.Body) != 0 || rc.BodyTruncated {
				t.Fatalf("rc.Body=%q truncated=%v, want empty/false", rc.Body, rc.BodyTruncated)
			}
			if cap.hits != 1 || len(cap.body) != 0 {
				t.Fatalf("upstream hits=%d body=%q, want 1/empty", cap.hits, cap.body)
			}
		})
	}
}

func TestBodyLimitReadErrorFailsClosedBeforeInspect(t *testing.T) {
	const limit = 16
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"immediate_error", nil},
		{"partial_then_error", []byte("partial")},
		// Exactly limit bytes then an error instead of EOF: the
		// truncation probe read fails, so this is a read error,
		// not a clean exactly-at-limit body.
		{"exactly_limit_then_error", bodyLimitPayload(limit)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			inspectCalls := 0
			h := New(zones(upstream.URL),
				func(_ context.Context, _ *core.RequestContext) core.Decision {
					inspectCalls++
					return core.Decision{Action: core.ActionAllow, Module: "test"}
				},
				WithMaxBodyInspectBytes(limit))
			req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", nil)
			req.Host = "example.com"
			req.RemoteAddr = "203.0.113.7:54321"
			req.Body = &failingBody{data: tc.data}
			req.ContentLength = int64(len(tc.data)) + 100
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 on body read error", rec.Code)
			}
			if inspectCalls != 0 {
				t.Fatalf("inspect called %d times on unreadable body, want 0 (fail closed)", inspectCalls)
			}
			if cap.hits != 0 {
				t.Fatal("request with unreadable body reached upstream")
			}
		})
	}
}

func TestBodyLimitDisabledStreamsUntouched(t *testing.T) {
	for _, limit := range []int64{0, -1} {
		t.Run(fmt.Sprintf("limit_%d", limit), func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			var rc *core.RequestContext
			h := bodyLimitHandler(upstream.URL, limit, &rc)
			payload := bodyLimitPayload(4096)
			rec := postBytes(h, payload, "application/octet-stream")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if rc == nil || len(rc.Body) != 0 || rc.BodyTruncated {
				t.Fatalf("rc.Body %d bytes truncated=%v, want empty/false with inspection disabled",
					len(rc.Body), rc != nil && rc.BodyTruncated)
			}
			if cap.hits != 1 || !bytes.Equal(cap.body, payload) {
				t.Fatalf("upstream hits=%d received %d bytes, want 1/%d byte-exact",
					cap.hits, len(cap.body), len(payload))
			}
		})
	}
}
