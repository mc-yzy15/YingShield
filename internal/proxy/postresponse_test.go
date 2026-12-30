package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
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

type postCall struct {
	rc     *core.RequestContext
	status int
	bytes  int64
}

// postCollector records hook invocations; safe for concurrent use,
// as the hook contract requires of implementations.
type postCollector struct {
	mu    sync.Mutex
	calls []postCall
}

func (c *postCollector) hook() PostResponseFunc {
	return func(rc *core.RequestContext, status int, responseBytes int64) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls = append(c.calls, postCall{rc, status, responseBytes})
	}
}

func (c *postCollector) snapshot() []postCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]postCall(nil), c.calls...)
}

// requireOne asserts the hook fired exactly once, with the status
// and body size the client actually received.
func (c *postCollector) requireOne(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) postCall {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("client status = %d, want %d; body %q", rec.Code, wantStatus, rec.Body)
	}
	calls := c.snapshot()
	if len(calls) != 1 {
		t.Fatalf("hook called %d times, want exactly 1: %+v", len(calls), calls)
	}
	call := calls[0]
	if call.rc == nil {
		t.Fatal("hook received nil rc")
	}
	if call.status != wantStatus {
		t.Errorf("hook status = %d, want %d", call.status, wantStatus)
	}
	if want := int64(rec.Body.Len()); call.bytes != want {
		t.Errorf("hook bytes = %d, want %d (client body)", call.bytes, want)
	}
	return call
}

// TestPostResponseEveryExitPath proves the hook fires exactly once
// with correct status/bytes on every exit after routing: proxied,
// blocked, challenged, rate-limited and bad-gateway (408 has its
// own test below).
func TestPostResponseEveryExitPath(t *testing.T) {
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/created" {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "hello upstream")
			return
		}
		_, _ = io.WriteString(w, "ok") // Write only: implicit 200
	}))
	t.Cleanup(upstreamSrv.Close)
	up := upstreamSrv.URL

	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	downURL := down.URL
	down.Close()

	tests := []struct {
		name       string
		build      func(c *postCollector) http.Handler
		target     string
		wantStatus int
	}{
		{"proxied write-only", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.ActionAllow), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusOK},
		{"proxied explicit status", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.ActionAllow), WithPostResponse(c.hook()))
		}, "http://example.com/created", http.StatusCreated},
		{"proxied log action", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.ActionLog), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusOK},
		{"proxied nil inspect", func(c *postCollector) http.Handler {
			return New(zones(up), nil, WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusOK},
		{"blocked", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.ActionBlock), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusForbidden},
		{"unknown action fails closed", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.Action(99)), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusForbidden},
		{"inspect panic fails closed", func(c *postCollector) http.Handler {
			return New(zones(up), func(context.Context, *core.RequestContext) core.Decision {
				panic("boom")
			}, WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusForbidden},
		{"rate limited", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.ActionRateLimit), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusTooManyRequests},
		{"challenged default", func(c *postCollector) http.Handler {
			return New(zones(up), decide(core.ActionChallenge), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusServiceUnavailable},
		{"challenged custom handler", func(c *postCollector) http.Handler {
			challenge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTeapot)
				_, _ = io.WriteString(w, "solve this")
			})
			return New(zones(up), decide(core.ActionChallenge),
				WithChallengeHandler(challenge), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusTeapot},
		{"challenged handler writes nothing", func(c *postCollector) http.Handler {
			challenge := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
			return New(zones(up), decide(core.ActionChallenge),
				WithChallengeHandler(challenge), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusOK},
		{"challenged handler panics", func(c *postCollector) http.Handler {
			challenge := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("boom")
			})
			return New(zones(up), decide(core.ActionChallenge),
				WithChallengeHandler(challenge), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusServiceUnavailable},
		{"bad gateway invalid upstream", func(c *postCollector) http.Handler {
			return New(zones("://not a url"), decide(core.ActionAllow), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusBadGateway},
		{"bad gateway upstream down", func(c *postCollector) http.Handler {
			return New(zones(downURL), decide(core.ActionAllow), WithPostResponse(c.hook()))
		}, "http://example.com/", http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &postCollector{}
			rec := request(tt.build(c), http.MethodGet, "example.com", tt.target, "")
			call := c.requireOne(t, rec, tt.wantStatus)
			if call.rc.Host != "example.com" || call.rc.Method != http.MethodGet {
				t.Errorf("hook rc = host %q method %q", call.rc.Host, call.rc.Method)
			}
		})
	}
}

// The hook must receive the identical rc the pipeline inspected.
func TestPostResponseSameRequestContext(t *testing.T) {
	var inspected *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		inspected = rc
		return core.Decision{Action: core.ActionBlock, Module: "test"}
	}
	c := &postCollector{}
	h := New(zones(upstream(t).URL), inspect, WithPostResponse(c.hook()))
	rec := request(h, http.MethodGet, "api.example.com", "http://api.example.com/probe?x=1", "")
	call := c.requireOne(t, rec, http.StatusForbidden)
	if call.rc != inspected {
		t.Error("hook rc is not the rc inspect saw")
	}
	if call.rc.Path != "/probe" {
		t.Errorf("hook rc path = %q, want /probe", call.rc.Path)
	}
}

// 408: the body-prefix total deadline fires before inspection; the
// request is still reported, with the rc that was built for it.
func TestPostResponse408BodyPrefixTimeout(t *testing.T) {
	inspectCalls := 0
	inspect := func(_ context.Context, _ *core.RequestContext) core.Decision {
		inspectCalls++
		return core.Decision{Action: core.ActionAllow, Module: "test"}
	}
	c := &postCollector{}
	h := New(zones(upstream(t).URL), inspect,
		WithPostResponse(c.hook()),
		WithBodyPrefixTimeout(200*time.Millisecond))

	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", nil)
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Body = io.NopCloser(pr) // never delivers: prefix read stalls
	req.ContentLength = 100000
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	call := c.requireOne(t, rec, http.StatusRequestTimeout)
	if inspectCalls != 0 {
		t.Errorf("inspect called %d times, want 0 (fail closed)", inspectCalls)
	}
	if call.rc.Path != "/upload" {
		t.Errorf("hook rc path = %q, want /upload", call.rc.Path)
	}
}

// Requests rejected before a RequestContext exists (unknown host,
// CONNECT, duplicate singleton header, nil URL) are not reported:
// there is no rc to report, per the wiring spec.
func TestPostResponseNotCalledBeforeRouting(t *testing.T) {
	c := &postCollector{}
	h := New(zones(upstream(t).URL), decide(core.ActionAllow), WithPostResponse(c.hook()))

	if rec := request(h, http.MethodGet, "other.example.net", "http://other.example.net/", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want 404", rec.Code)
	}
	if rec := request(h, http.MethodConnect, "example.com", "http://example.com/", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT status = %d, want 405", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.Header["User-Agent"] = []string{"a", "b"}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate UA status = %d, want 400", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.URL = nil
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("nil URL status = %d, want 400", rec.Code)
	}
	if calls := c.snapshot(); len(calls) != 0 {
		t.Fatalf("hook called %d times for pre-routing rejects, want 0", len(calls))
	}
}

func TestPostResponseNilHookDisables(t *testing.T) {
	up := upstream(t).URL
	// Explicit nil, and nil overriding an earlier hook (last wins).
	for name, opts := range map[string][]Option{
		"nil":        {WithPostResponse(nil)},
		"overridden": {WithPostResponse((&postCollector{}).hook()), WithPostResponse(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			h := New(zones(up), decide(core.ActionAllow), opts...)
			if rec := request(h, http.MethodGet, "example.com", "http://example.com/", ""); rec.Code != http.StatusOK {
				t.Fatalf("proxied status = %d, want 200", rec.Code)
			}
		})
	}
	c := &postCollector{}
	h := New(zones(up), decide(core.ActionAllow),
		WithPostResponse(c.hook()), WithPostResponse(nil))
	request(h, http.MethodGet, "example.com", "http://example.com/", "")
	if calls := c.snapshot(); len(calls) != 0 {
		t.Fatalf("hook called %d times after being disabled, want 0", len(calls))
	}
}

// A panicking hook must not affect the response, on either the
// proxied or the blocked path.
func TestPostResponseHookPanicRecovered(t *testing.T) {
	attempts := 0
	hook := func(*core.RequestContext, int, int64) {
		attempts++
		panic("hook boom")
	}
	up := upstream(t).URL
	rec := request(New(zones(up), decide(core.ActionAllow), WithPostResponse(hook)),
		http.MethodGet, "example.com", "http://example.com/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("proxied status = %d, want 200 despite hook panic", rec.Code)
	}
	rec = request(New(zones(up), decide(core.ActionBlock), WithPostResponse(hook)),
		http.MethodGet, "example.com", "http://example.com/", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked status = %d, want 403 despite hook panic", rec.Code)
	}
	if attempts != 2 {
		t.Fatalf("hook attempted %d times, want 2 (once per request)", attempts)
	}
}

func TestPostResponseConcurrentExactlyOnce(t *testing.T) {
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		if rc.Path == "/block" {
			return core.Decision{Action: core.ActionBlock, Module: "test"}
		}
		return core.Decision{Action: core.ActionAllow, Module: "test"}
	}
	c := &postCollector{}
	h := New(zones(upstream(t).URL), inspect, WithPostResponse(c.hook()))

	const n = 32
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "http://example.com/ok"
			if i%2 == 0 {
				target = "http://example.com/block"
			}
			request(h, http.MethodGet, "example.com", target, "")
		}()
	}
	wg.Wait()

	calls := c.snapshot()
	if len(calls) != n {
		t.Fatalf("hook called %d times for %d requests", len(calls), n)
	}
	ids := make(map[string]bool, n)
	statuses := map[int]int{}
	for _, call := range calls {
		if ids[call.rc.ID] {
			t.Errorf("duplicate hook call for request %s", call.rc.ID)
		}
		ids[call.rc.ID] = true
		statuses[call.status]++
		if call.bytes <= 0 {
			t.Errorf("status %d reported %d bytes, want > 0", call.status, call.bytes)
		}
	}
	if statuses[http.StatusOK] != n/2 || statuses[http.StatusForbidden] != n/2 {
		t.Errorf("statuses = %v, want %d OK + %d Forbidden", statuses, n/2, n/2)
	}
}

// Wrapping must not break WebSocket hijacking; the hook reports
// the 101 upgrade with unmeasured (-1) tunnel bytes, once the
// tunnel closes.
func TestPostResponseWebSocketUpgrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(conn, br)
	}()

	c := &postCollector{}
	h := New(zones("http://"+ln.Addr().String()), decide(core.ActionAllow),
		WithPostResponse(c.hook()))
	front := httptest.NewServer(h)
	defer front.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.com\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("upgrade status line = %q, err = %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, err = %v", buf, err)
	}
	conn.Close() // tunnel ends; only now may the hook fire

	deadline := time.Now().Add(5 * time.Second)
	for len(c.snapshot()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("hook not called after tunnel closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	calls := c.snapshot()
	if len(calls) != 1 {
		t.Fatalf("hook called %d times, want exactly 1", len(calls))
	}
	if calls[0].status != http.StatusSwitchingProtocols || calls[0].bytes != -1 {
		t.Errorf("hook = status %d bytes %d, want 101 / -1 (unmeasured tunnel)",
			calls[0].status, calls[0].bytes)
	}
	if calls[0].rc.Path != "/ws" {
		t.Errorf("hook rc path = %q, want /ws", calls[0].rc.Path)
	}
}

// Wrapping must not buffer streaming responses: Flush reaches the
// client through the recorder, and the final tally covers both
// chunks.
func TestPostResponseStreamingFlush(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: two\n\n")
	}))
	t.Cleanup(srv.Close)
	defer close(release)

	c := &postCollector{}
	h := New(zones(srv.URL), decide(core.ActionAllow), WithPostResponse(c.hook()))
	front := httptest.NewServer(h)
	defer front.Close()

	req, _ := http.NewRequest(http.MethodGet, front.URL+"/events", nil)
	req.Host = "example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, len("data: one\n\n"))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(resp.Body, buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil || string(buf) != "data: one\n\n" {
			t.Fatalf("first chunk = %q, err = %v", buf, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first SSE chunk was buffered by the recorder")
	}
	if calls := c.snapshot(); len(calls) != 0 {
		t.Fatalf("hook fired %d times mid-stream, want 0 until response complete", len(calls))
	}
	release <- struct{}{}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "data: two\n\n" {
		t.Fatalf("rest = %q, err = %v", rest, err)
	}
	calls := c.snapshot()
	if len(calls) != 1 || calls[0].status != http.StatusOK ||
		calls[0].bytes != int64(len("data: one\n\ndata: two\n\n")) {
		t.Fatalf("hook calls = %+v, want one 200 with full byte count", calls)
	}
}

// fakeWriter is a minimal ResponseWriter recording what reached it.
// Unlike httptest.ResponseRecorder it does not collapse 1xx into a
// final code, so recorder semantics can be tested against net/http
// server behaviour.
type fakeWriter struct {
	header  http.Header
	codes   []int
	body    bytes.Buffer
	flushed bool
}

func newFakeWriter() *fakeWriter { return &fakeWriter{header: make(http.Header)} }
func (f *fakeWriter) Header() http.Header {
	return f.header
}
func (f *fakeWriter) WriteHeader(code int) { f.codes = append(f.codes, code) }
func (f *fakeWriter) Write(p []byte) (int, error) {
	return f.body.Write(p)
}
func (f *fakeWriter) Flush() { f.flushed = true }

type fakeReaderFromWriter struct {
	*fakeWriter
	readFromUsed bool
}

func (f *fakeReaderFromWriter) ReadFrom(src io.Reader) (int64, error) {
	f.readFromUsed = true
	return io.Copy(&f.body, src)
}

type fakeHijackWriter struct {
	*fakeWriter
	conn net.Conn
}

func (f *fakeHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return f.conn, bufio.NewReadWriter(bufio.NewReader(f.conn), bufio.NewWriter(f.conn)), nil
}

func TestStatusRecorderSemantics(t *testing.T) {
	t.Run("nothing written is implicit 200 empty", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: newFakeWriter()}
		if rec.Status() != http.StatusOK || rec.Bytes() != 0 {
			t.Errorf("Status/Bytes = %d/%d, want 200/0", rec.Status(), rec.Bytes())
		}
	})
	t.Run("write only implies 200", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: newFakeWriter()}
		_, _ = rec.Write([]byte("hello"))
		_, _ = rec.Write([]byte("!"))
		if rec.Status() != http.StatusOK || rec.Bytes() != 6 {
			t.Errorf("Status/Bytes = %d/%d, want 200/6", rec.Status(), rec.Bytes())
		}
	})
	t.Run("first final status wins, duplicates forwarded", func(t *testing.T) {
		fake := newFakeWriter()
		rec := &statusRecorder{ResponseWriter: fake}
		rec.WriteHeader(http.StatusNotFound)
		rec.WriteHeader(http.StatusOK)
		_, _ = rec.Write([]byte("nope"))
		if rec.Status() != http.StatusNotFound || rec.Bytes() != 4 {
			t.Errorf("Status/Bytes = %d/%d, want 404/4", rec.Status(), rec.Bytes())
		}
		if fmt.Sprint(fake.codes) != "[404 200]" {
			t.Errorf("forwarded codes = %v, want [404 200]", fake.codes)
		}
	})
	t.Run("informational 1xx does not commit", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: newFakeWriter()}
		rec.WriteHeader(http.StatusEarlyHints)
		rec.WriteHeader(http.StatusForbidden)
		if rec.Status() != http.StatusForbidden {
			t.Errorf("Status = %d, want 403 after 103", rec.Status())
		}
		rec2 := &statusRecorder{ResponseWriter: newFakeWriter()}
		rec2.WriteHeader(http.StatusEarlyHints)
		_, _ = rec2.Write([]byte("x"))
		if rec2.Status() != http.StatusOK {
			t.Errorf("Status = %d, want implicit 200 after 103 + Write", rec2.Status())
		}
	})
	t.Run("101 is final", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: newFakeWriter()}
		rec.WriteHeader(http.StatusSwitchingProtocols)
		rec.WriteHeader(http.StatusOK)
		if rec.Status() != http.StatusSwitchingProtocols {
			t.Errorf("Status = %d, want 101", rec.Status())
		}
	})
	t.Run("flush implies 200 and delegates", func(t *testing.T) {
		fake := newFakeWriter()
		rec := &statusRecorder{ResponseWriter: fake}
		rec.Flush()
		if rec.Status() != http.StatusOK || !fake.flushed {
			t.Errorf("Status = %d flushed = %v, want 200/true", rec.Status(), fake.flushed)
		}
	})
	t.Run("readfrom fallback counts once", func(t *testing.T) {
		fake := newFakeWriter()
		rec := &statusRecorder{ResponseWriter: fake}
		n, err := rec.ReadFrom(strings.NewReader("streamed"))
		if err != nil || n != 8 || rec.Bytes() != 8 || rec.Status() != http.StatusOK {
			t.Errorf("n/err/Bytes/Status = %d/%v/%d/%d, want 8/nil/8/200",
				n, err, rec.Bytes(), rec.Status())
		}
		if fake.body.String() != "streamed" {
			t.Errorf("body = %q", fake.body.String())
		}
	})
	t.Run("readfrom delegates and counts", func(t *testing.T) {
		fake := &fakeReaderFromWriter{fakeWriter: newFakeWriter()}
		rec := &statusRecorder{ResponseWriter: fake}
		rec.WriteHeader(http.StatusCreated)
		n, err := rec.ReadFrom(strings.NewReader("payload"))
		if err != nil || n != 7 || rec.Bytes() != 7 || rec.Status() != http.StatusCreated {
			t.Errorf("n/err/Bytes/Status = %d/%v/%d/%d, want 7/nil/7/201",
				n, err, rec.Bytes(), rec.Status())
		}
		if !fake.readFromUsed {
			t.Error("underlying ReadFrom not used")
		}
	})
	t.Run("hijack unsupported", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: newFakeWriter()}
		if _, _, err := rec.Hijack(); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("Hijack err = %v, want ErrNotSupported", err)
		}
		if rec.Status() != http.StatusOK || rec.Bytes() != 0 {
			t.Errorf("Status/Bytes = %d/%d after failed hijack, want 200/0",
				rec.Status(), rec.Bytes())
		}
		if err := rec.Push("/style.css", nil); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("Push err = %v, want ErrNotSupported", err)
		}
	})
	t.Run("hijack reports 101 and unmeasured bytes", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		rec := &statusRecorder{ResponseWriter: &fakeHijackWriter{
			fakeWriter: newFakeWriter(), conn: server,
		}}
		if _, _, err := rec.Hijack(); err != nil {
			t.Fatal(err)
		}
		// Writes after hijack must not rewrite the recorded verdict.
		rec.WriteHeader(http.StatusOK)
		_, _ = rec.Write([]byte("raw"))
		if rec.Status() != http.StatusSwitchingProtocols || rec.Bytes() != -1 {
			t.Errorf("Status/Bytes = %d/%d, want 101/-1", rec.Status(), rec.Bytes())
		}
	})
	t.Run("unwrap exposes underlying", func(t *testing.T) {
		fake := newFakeWriter()
		rec := &statusRecorder{ResponseWriter: fake}
		if rec.Unwrap() != http.ResponseWriter(fake) {
			t.Error("Unwrap did not return the underlying writer")
		}
	})
}
