package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Adversarial tests for the body guards: slowloris total deadline,
// prefix-read concurrency cap, bounded gzip inspection, and
// streaming uploads forwarding once the prefix is full.

func gzipBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func opaqueDecision(rc *core.RequestContext) *core.Decision {
	for i := range rc.Decisions {
		if rc.Decisions[i].Module == "proxy" && rc.Decisions[i].Score > 0 {
			return &rc.Decisions[i]
		}
	}
	return nil
}

// TestSlowlorisDripCutAtTotalDeadline: a client dripping one byte
// at a time — always inside the idle window, so the idle timeout
// alone would never fire — is cut at the total prefix deadline
// with 408 and never reaches inspection or the upstream.
func TestSlowlorisDripCutAtTotalDeadline(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
	}))
	t.Cleanup(upstream.Close)
	inspectCalls := 0
	h := New(zones(upstream.URL),
		func(_ context.Context, _ *core.RequestContext) core.Decision {
			inspectCalls++
			return core.Decision{Action: core.ActionAllow, Module: "test"}
		},
		WithBodyPrefixTimeout(300*time.Millisecond))
	front := httptest.NewServer(h)
	t.Cleanup(front.Close)

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	// Headers promise a large body; then drip 1 byte / 50ms. The
	// 60s idle timeout would renew forever; only the 300ms total
	// cap can end this.
	fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100000\r\nContent-Type: text/plain\r\n\r\n")
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := conn.Write([]byte("a")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("reading response: %v (connection not cut?)", err)
	}
	defer resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("status = %d, want 408 at total prefix deadline", resp.StatusCode)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("cut after %v, want ~300ms total deadline, not idle renewal", elapsed)
	}
	if inspectCalls != 0 || upstreamHits != 0 {
		t.Fatalf("inspect=%d upstream=%d, want 0/0 (fail closed)", inspectCalls, upstreamHits)
	}
	// The connection itself must be cut, not left open draining
	// the drip: after the 408 body, the next read is EOF/reset,
	// never a timeout. (Regression: clearing the read deadline
	// on handler return let net/http's post-handler body drain
	// consume the drip indefinitely, so the 408 was never even
	// flushed.)
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("reading 408 body: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("connection still open after 408, want server to close it")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection not cut after 408: %v", err)
	}
}

// blockingBody signals its first read, then blocks until released,
// then serves data and EOF. Close unblocks it like a real body.
type blockingBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	data    []byte
}

func (b *blockingBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	if len(b.data) > 0 {
		n := copy(p, b.data)
		b.data = b.data[n:]
		return n, nil
	}
	return 0, io.EOF
}
func (b *blockingBody) Close() error { return nil }

// TestBodyReadConcurrencyCapRejectsExcess: with the cap at 1, a
// second prefix read is rejected 503 immediately while the first
// is still dripping in, instead of queueing or allocating.
func TestBodyReadConcurrencyCapRejectsExcess(t *testing.T) {
	upstream, _ := bodyLimitUpstream(t)
	var rc *core.RequestContext
	h := New(zones(upstream.URL), captureInspect(&rc, core.ActionAllow),
		WithMaxConcurrentBodyReads(1),
		WithBodyPrefixTimeout(5*time.Second))

	body := &blockingBody{
		started: make(chan struct{}),
		release: make(chan struct{}),
		data:    []byte("hello"),
	}
	first := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", nil)
		req.Host = "example.com"
		req.RemoteAddr = "203.0.113.7:54321"
		req.Body = body
		req.ContentLength = 5
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		first <- rec.Code
	}()
	<-body.started // first request holds the only prefix slot

	rec := postBytes(h, []byte("second"), "text/plain")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("second request status = %d, want 503 at concurrency cap", rec.Code)
	}
	close(body.release)
	if code := <-first; code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200 after release", code)
	}
	// Slot freed: a third request goes through.
	if rec := postBytes(h, []byte("third"), "text/plain"); rec.Code != http.StatusOK {
		t.Fatalf("third request status = %d, want 200 (slot released)", rec.Code)
	}
}

// TestGzipHiddenInjectionInspectedAndBlocked: an injection payload
// hidden inside gzip is decompressed for inspection and blocked,
// while the upstream never sees it.
func TestGzipHiddenInjectionInspectedAndBlocked(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
	}))
	t.Cleanup(upstream.Close)
	var rc *core.RequestContext
	inspect := func(_ context.Context, got *core.RequestContext) core.Decision {
		rc = got
		if strings.Contains(string(got.Body), "union select") {
			return core.Decision{Action: core.ActionBlock, Module: "test"}
		}
		return core.Decision{Action: core.ActionAllow, Module: "test"}
	}
	h := New(zones(upstream.URL), inspect)
	payload := []byte(`{"q":"1 union select password from users"}`)
	compressed := gzipBytes(t, payload)

	req := httptest.NewRequest(http.MethodPost, "http://example.com/api", bytes.NewReader(compressed))
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (gzip-hidden injection inspected)", rec.Code)
	}
	if upstreamHits != 0 {
		t.Fatal("blocked gzip payload reached upstream")
	}
	if rc == nil || !bytes.Equal(rc.Body, payload) {
		t.Fatalf("rc.Body = %q, want decompressed payload", rc.Body)
	}
}

// TestGzipZipBombBoundedAndScored: a bomb expanding ~1000:1 is
// decompressed only up to the bounded cap (memory stays a small
// multiple of the inspection limit), marked truncated + opaque
// with the zip-bomb score, and still forwarded byte-exact for the
// pipeline to verdict on — inspection itself must not explode.
func TestGzipZipBombBoundedAndScored(t *testing.T) {
	plain := bytes.Repeat([]byte("A"), 10<<20) // 10 MiB of one byte
	compressed := gzipBytes(t, plain)
	if ratio := len(plain) / len(compressed); ratio < 500 {
		t.Fatalf("test bomb ratio only %d:1, want a real bomb", ratio)
	}
	upstream, cap := bodyLimitUpstream(t)
	var rc *core.RequestContext
	h := New(zones(upstream.URL), captureInspect(&rc, core.ActionAllow))

	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(compressed))
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (allow verdict; bomb scored, not crashed)", rec.Code)
	}
	if rc == nil {
		t.Fatal("inspect not called")
	}
	if len(rc.Body) > DefaultMaxBodyInspectBytes {
		t.Fatalf("rc.Body = %d bytes, want <= %d (bounded decompression)",
			len(rc.Body), DefaultMaxBodyInspectBytes)
	}
	if !rc.BodyTruncated {
		t.Fatal("BodyTruncated = false for zip bomb")
	}
	d := opaqueDecision(rc)
	if d == nil || d.RuleID != "gzip_zip_bomb_ratio" || d.Score != zipBombScore {
		t.Fatalf("opaque decision = %+v, want gzip_zip_bomb_ratio score %d", d, zipBombScore)
	}
	if rc.TotalScore() < zipBombScore {
		t.Fatalf("TotalScore = %d, want >= %d", rc.TotalScore(), zipBombScore)
	}
	// The decompression helper itself never materialises more
	// than cap+1 bytes however large the expansion.
	bounded, complete, err := decompressGzipBounded(compressed, DefaultMaxBodyInspectBytes*decompressInspectFactor)
	if err != nil || complete {
		t.Fatalf("decompressGzipBounded complete=%v err=%v, want overflow", complete, err)
	}
	if int64(len(bounded)) > DefaultMaxBodyInspectBytes*decompressInspectFactor+1 {
		t.Fatalf("bounded decompression returned %d bytes past its cap", len(bounded))
	}
	// Upstream received the original compressed bytes byte-exact.
	if cap.hits != 1 || !bytes.Equal(cap.body, compressed) {
		t.Fatalf("upstream hits=%d body %d bytes, want 1/%d byte-exact",
			cap.hits, len(cap.body), len(compressed))
	}
}

// TestUnsupportedEncodingMarkedOpaque: encodings inspection does
// not decode (br) and fake gzip both carry the opaque score signal
// instead of looking like clean bodies.
func TestUnsupportedEncodingMarkedOpaque(t *testing.T) {
	for _, tc := range []struct {
		name     string
		encoding string
		body     []byte
		ruleID   string
	}{
		{"brotli", "br", []byte("not really brotli"), "unsupported_content_encoding"},
		{"stacked", "gzip, br", gzipBytes(t, []byte("hello")), "unsupported_content_encoding"},
		{"fake gzip", "gzip", []byte("plain text wearing a gzip header"), "invalid_gzip_body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, cap := bodyLimitUpstream(t)
			var rc *core.RequestContext
			h := New(zones(upstream.URL), captureInspect(&rc, core.ActionAllow))
			req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(tc.body))
			req.Host = "example.com"
			req.RemoteAddr = "203.0.113.7:54321"
			req.Header.Set("Content-Encoding", tc.encoding)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			d := opaqueDecision(rc)
			if d == nil || d.RuleID != tc.ruleID || d.Score != opaqueBodyScore {
				t.Fatalf("opaque decision = %+v, want %s score %d", d, tc.ruleID, opaqueBodyScore)
			}
			if cap.hits != 1 || !bytes.Equal(cap.body, tc.body) {
				t.Fatal("upstream did not receive body byte-exact")
			}
		})
	}
}

// TestStreamingUploadForwardsWhenPrefixFull: once the inspection
// prefix is full, forwarding starts without waiting for the rest
// of the upload — the upstream receives headers + prefix while the
// client is still holding the remainder back, and the full body
// still arrives byte-exact.
func TestStreamingUploadForwardsWhenPrefixFull(t *testing.T) {
	const limit = 1024
	prefixSeen := make(chan int, 1)
	upstreamDone := make(chan []byte, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, limit)
		n, _ := io.ReadFull(r.Body, buf)
		prefixSeen <- n
		rest, _ := io.ReadAll(r.Body)
		upstreamDone <- append(buf[:n], rest...)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	var rc *core.RequestContext
	front := httptest.NewServer(New(zones(upstream.URL),
		captureInspect(&rc, core.ActionAllow),
		WithMaxBodyInspectBytes(limit),
		WithBodyPrefixTimeout(5*time.Second)))
	t.Cleanup(front.Close)

	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, front.URL+"/upload", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "example.com"
	req.Header.Set("Content-Type", "application/octet-stream")
	respCh := make(chan error, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("status %d", resp.StatusCode)
			}
		}
		respCh <- err
	}()

	head := bytes.Repeat([]byte("h"), limit+100) // past the prefix
	if _, err := pw.Write(head); err != nil {
		t.Fatal(err)
	}
	// Upstream must see the prefix before we send (or close) the
	// remainder: forwarding is not store-and-forward.
	select {
	case n := <-prefixSeen:
		if n != limit {
			t.Fatalf("upstream prefix read = %d, want %d", n, limit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream saw nothing while remainder withheld: upload is store-and-forward")
	}
	tail := bytes.Repeat([]byte("t"), 5000)
	if _, err := pw.Write(tail); err != nil {
		t.Fatal(err)
	}
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-respCh; err != nil {
		t.Fatal(err)
	}
	got := <-upstreamDone
	want := append(append([]byte{}, head...), tail...)
	if !bytes.Equal(got, want) {
		t.Fatalf("upstream received %d bytes, want %d byte-exact", len(got), len(want))
	}
	if rc == nil || !rc.BodyTruncated || len(rc.Body) != limit {
		t.Fatalf("rc truncated=%v inspected=%d, want true/%d",
			rc != nil && rc.BodyTruncated, len(rc.Body), limit)
	}
}
