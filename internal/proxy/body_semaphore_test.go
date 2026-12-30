package proxy

// Tests for the per-client-IP share of the body prefix-read
// concurrency cap and the inspection-limit clamp: one source
// saturating its share must 503 only itself, and an absurd
// inspection limit must clamp instead of overflowing into a
// fail-open empty prefix.

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func postFromIP(h http.Handler, ip string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload",
		strings.NewReader(string(body)))
	req.Host = "example.com"
	req.RemoteAddr = ip + ":54321"
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// With a global cap of 16 the per-IP share is 2: two dripping
// uploads from one IP exhaust its share (its third request 503s),
// while another IP's upload still goes through — the single
// source cannot saturate the site.
func TestBodyReadPerIPShareDoesNotSaturateSite(t *testing.T) {
	upstream, _ := bodyLimitUpstream(t)
	// No captureInspect here: it writes a shared rc, which would
	// race across the concurrent held uploads.
	allow := func(ctx context.Context, rc *core.RequestContext) core.Decision {
		return core.Decision{Action: core.ActionAllow}
	}
	h := New(zones(upstream.URL), allow,
		WithMaxConcurrentBodyReads(16),
		WithBodyPrefixTimeout(5*time.Second))

	const attacker = "203.0.113.7"
	var bodies []*blockingBody
	done := make(chan int, 2)
	for i := 0; i < 2; i++ {
		body := &blockingBody{
			started: make(chan struct{}),
			release: make(chan struct{}),
			data:    []byte("hello"),
		}
		bodies = append(bodies, body)
		go func(body *blockingBody) {
			req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", nil)
			req.Host = "example.com"
			req.RemoteAddr = attacker + ":54321"
			req.Body = body
			req.ContentLength = 5
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			done <- rec.Code
		}(body)
		<-body.started // this request holds one of the IP's slots
	}

	if rec := postFromIP(h, attacker, []byte("third")); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("attacker past its share: status=%d, want 503", rec.Code)
	}
	if rec := postFromIP(h, "198.51.100.9", []byte("bystander")); rec.Code != http.StatusOK {
		t.Fatalf("bystander during attacker saturation: status=%d, want 200", rec.Code)
	}

	for _, body := range bodies {
		close(body.release)
	}
	for i := 0; i < 2; i++ {
		if code := <-done; code != http.StatusOK {
			t.Fatalf("held upload finished with %d, want 200", code)
		}
	}
	// Slots freed: the attacker can upload again.
	if rec := postFromIP(h, attacker, []byte("again")); rec.Code != http.StatusOK {
		t.Fatalf("after release: status=%d, want 200", rec.Code)
	}
}

func TestMaxConcurrentBodyReadsPerIPShare(t *testing.T) {
	for total, want := range map[int]int{512: 64, 16: 2, 8: 2, 2: 2, 1: 1} {
		if got := maxConcurrentBodyReadsPerIP(total); got != want {
			t.Errorf("total=%d: share=%d, want %d", total, got, want)
		}
	}
}

// An inspection limit near math.MaxInt64 used to overflow
// limit+1, read an empty prefix, and proxy the body uninspected.
// It must clamp to MaxBodyInspectBytes and inspection must see
// the body.
func TestWithMaxBodyInspectBytesClampsOverflow(t *testing.T) {
	upstream, _ := bodyLimitUpstream(t)
	var rc *core.RequestContext
	h := New(zones(upstream.URL), captureInspect(&rc, core.ActionAllow),
		WithMaxBodyInspectBytes(math.MaxInt64))
	if got := h.(*Handler).maxBodyInspect; got != MaxBodyInspectBytes {
		t.Fatalf("maxBodyInspect=%d, want clamped %d", got, MaxBodyInspectBytes)
	}
	rec := postBytes(h, []byte("hello"), "text/plain")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if rc == nil || string(rc.Body) != "hello" || rc.BodyTruncated {
		t.Fatalf("inspection saw body=%q truncated=%v, want hello/false",
			rc.Body, rc.BodyTruncated)
	}
}
