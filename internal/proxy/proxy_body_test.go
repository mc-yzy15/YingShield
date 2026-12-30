package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// echoUpstream returns the exact bytes it received.
func echoUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// captureInspect records the RequestContext it was given.
func captureInspect(dst **core.RequestContext, action core.Action) InspectFunc {
	return func(_ context.Context, rc *core.RequestContext) core.Decision {
		*dst = rc
		return core.Decision{Action: action, Module: "test"}
	}
}

func postBytes(h http.Handler, body []byte, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(body))
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestBodyInspectedAndPreservedByteExact(t *testing.T) {
	var rc *core.RequestContext
	h := New(zones(echoUpstream(t).URL), captureInspect(&rc, core.ActionAllow))
	payload := []byte(`{"q":"1' OR '1'='1"}`)
	rec := postBytes(h, payload, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("upstream body = %q, want byte-exact %q", rec.Body.Bytes(), payload)
	}
	if rc == nil || !bytes.Equal(rc.Body, payload) {
		t.Fatalf("rc.Body = %q, want %q", rc.Body, payload)
	}
	if rc.BodyTruncated {
		t.Fatal("BodyTruncated = true for small body")
	}
	if rc.ContentType != "application/json" {
		t.Fatalf("rc.ContentType = %q", rc.ContentType)
	}
}

func TestBodyExactlyAtLimitNotTruncated(t *testing.T) {
	var rc *core.RequestContext
	h := New(zones(echoUpstream(t).URL), captureInspect(&rc, core.ActionAllow))
	payload := bytes.Repeat([]byte("a"), DefaultMaxBodyInspectBytes)
	rec := postBytes(h, payload, "text/plain")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("status %d, upstream %d bytes", rec.Code, rec.Body.Len())
	}
	if rc.BodyTruncated || len(rc.Body) != DefaultMaxBodyInspectBytes {
		t.Fatalf("truncated=%v inspected=%d, want false/%d",
			rc.BodyTruncated, len(rc.Body), DefaultMaxBodyInspectBytes)
	}
}

func TestLargeBodyTruncatedInspectionFullUpstream(t *testing.T) {
	var rc *core.RequestContext
	h := New(zones(echoUpstream(t).URL), captureInspect(&rc, core.ActionAllow))
	// 1 MiB deterministic payload, well past the 64 KiB limit.
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	rec := postBytes(h, payload, "application/octet-stream")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if sha256.Sum256(rec.Body.Bytes()) != sha256.Sum256(payload) {
		t.Fatal("upstream did not receive the full large body byte-exact")
	}
	if !rc.BodyTruncated {
		t.Fatal("BodyTruncated = false for 1 MiB body")
	}
	if !bytes.Equal(rc.Body, payload[:DefaultMaxBodyInspectBytes]) {
		t.Fatal("rc.Body is not the first 64 KiB")
	}
}

func TestChunkedBodyInspectedAndPreserved(t *testing.T) {
	var rc *core.RequestContext
	front := httptest.NewServer(New(zones(echoUpstream(t).URL), captureInspect(&rc, core.ActionAllow)))
	t.Cleanup(front.Close)
	payload := strings.Repeat("chunked-data-", 10000) // ~130 KiB, truncated inspection
	// A reader type http.Client cannot size => chunked transfer.
	req, err := http.NewRequest(http.MethodPost, front.URL+"/upload",
		struct{ io.Reader }{strings.NewReader(payload)})
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "example.com"
	req.Header.Set("Content-Type", "text/plain")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(got) != payload {
		t.Fatalf("status %d, upstream %d bytes, want 200/%d", resp.StatusCode, len(got), len(payload))
	}
	if rc == nil || !rc.BodyTruncated || string(rc.Body) != payload[:DefaultMaxBodyInspectBytes] {
		t.Fatalf("rc truncated=%v inspected=%d", rc.BodyTruncated, len(rc.Body))
	}
}

func TestNoBody(t *testing.T) {
	var rc *core.RequestContext
	h := New(zones(upstream(t).URL), captureInspect(&rc, core.ActionAllow))
	rec := request(h, http.MethodGet, "example.com", "http://example.com/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(rc.Body) != 0 || rc.BodyTruncated {
		t.Fatalf("rc.Body=%q truncated=%v, want empty/false", rc.Body, rc.BodyTruncated)
	}
}

func TestGzipBodyInspectedDecompressedAndPreserved(t *testing.T) {
	var rc *core.RequestContext
	h := New(zones(echoUpstream(t).URL), captureInspect(&rc, core.ActionAllow))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte("hello gzip world"))
	_ = gz.Close()
	compressed := buf.Bytes()

	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(compressed))
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), compressed) {
		t.Fatalf("status %d, upstream body not byte-exact compressed bytes", rec.Code)
	}
	// Inspection sees the decompressed plaintext an upstream
	// decoder would see; restoration above stayed byte-exact.
	if string(rc.Body) != "hello gzip world" {
		t.Fatalf("rc.Body = %q, want decompressed plaintext", rc.Body)
	}
	if rc.BodyTruncated || len(rc.Decisions) != 0 {
		t.Fatalf("truncated=%v decisions=%v, want clean fully-inspected gzip",
			rc.BodyTruncated, rc.Decisions)
	}
}

func TestBlockedBodyNeverReachesUpstream(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	t.Cleanup(srv.Close)
	var rc *core.RequestContext
	h := New(zones(srv.URL), captureInspect(&rc, core.ActionBlock))
	rec := postBytes(h, []byte("evil"), "text/plain")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if hits != 0 {
		t.Fatal("blocked request reached upstream")
	}
	if string(rc.Body) != "evil" {
		t.Fatalf("rc.Body = %q, want inspected body", rc.Body)
	}
}

type failingBody struct{ data []byte }

func (b *failingBody) Read(p []byte) (int, error) {
	if len(b.data) > 0 {
		n := copy(p, b.data)
		b.data = b.data[n:]
		return n, nil
	}
	return 0, errors.New("connection reset")
}
func (b *failingBody) Close() error { return nil }

func TestBodyReadErrorFailsClosed(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	t.Cleanup(srv.Close)
	h := New(zones(srv.URL), decide(core.ActionAllow))
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", nil)
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Body = &failingBody{data: []byte("partial")}
	req.ContentLength = 100
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 on body read error", rec.Code)
	}
	if hits != 0 {
		t.Fatal("request with unreadable body reached upstream")
	}
}

// TestForgedUpgradeBodyInspectedAndBlocked is the H1 regression
// test: an Upgrade header must not wave a body past inspection.
// Only a genuine WebSocket handshake (GET, no body, websocket)
// skips the body read; every other shape is inspected normally,
// so an injection payload wearing a forged header is blocked.
func TestForgedUpgradeBodyInspectedAndBlocked(t *testing.T) {
	payload := `q=1' OR '1'='1`
	cases := []struct {
		name    string
		method  string
		upgrade string
	}{
		{"post websocket", http.MethodPost, "websocket"},
		{"get websocket with body", http.MethodGet, "websocket"},
		{"post other protocol", http.MethodPost, "h2c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
			}))
			t.Cleanup(srv.Close)
			var rc *core.RequestContext
			inspect := func(_ context.Context, got *core.RequestContext) core.Decision {
				rc = got
				if strings.Contains(string(got.Body), "' OR '1'='1") {
					return core.Decision{Action: core.ActionBlock, Module: "test"}
				}
				return core.Decision{Action: core.ActionAllow, Module: "test"}
			}
			h := New(zones(srv.URL), inspect)
			req := httptest.NewRequest(tc.method, "http://example.com/api", strings.NewReader(payload))
			req.Host = "example.com"
			req.RemoteAddr = "203.0.113.7:54321"
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", tc.upgrade)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (forged upgrade body must be inspected and blocked)", rec.Code)
			}
			if hits != 0 {
				t.Fatal("blocked forged-upgrade request reached upstream")
			}
			if rc == nil || string(rc.Body) != payload {
				t.Fatalf("rc.Body = %q, want inspected payload %q", rc.Body, payload)
			}
		})
	}
}

// TestWebSocketHandshakeBodyNotInspectedAndAllowed: a genuine
// handshake (GET, no body, Upgrade: websocket in any case) still
// skips the body read and is proxied.
func TestWebSocketHandshakeBodyNotInspectedAndAllowed(t *testing.T) {
	var rc *core.RequestContext
	h := New(zones(echoUpstream(t).URL), captureInspect(&rc, core.ActionAllow))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	// A body that errors on any read proves the handshake path
	// really skips the inspection read (a read would 400).
	req.Body = &failingBody{}
	req.ContentLength = 0
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "WebSocket")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (genuine handshake proxied)", rec.Code)
	}
	if rc == nil {
		t.Fatal("inspect not called")
	}
	if len(rc.Body) != 0 || rc.BodyTruncated {
		t.Fatalf("handshake rc.Body=%q truncated=%v, want empty/false", rc.Body, rc.BodyTruncated)
	}
}
