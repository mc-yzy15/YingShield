package proxy

// Regression tests for the Codex review fixes (task E):
// 高1 access/auth enforcement reaches the upstream or not,
// 高2 strict body inspection, 高4 trusted-proxy CIDRs,
// 中1 upstream dial guard, 中3 forwarding concurrency + write
// idle deadline, 低2 idleTimeoutReader timer race.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// countingUpstream records hits and the last XFF it saw.
func countingUpstream(t *testing.T) (*httptest.Server, *atomic.Int64, *atomic.Value) {
	t.Helper()
	var hits atomic.Int64
	var lastXFF atomic.Value
	lastXFF.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		lastXFF.Store(r.Header.Get("X-Forwarded-For"))
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, &lastXFF
}

func shaHash(pass string) string {
	sum := sha1.Sum([]byte(pass))
	return "{SHA}" + base64.StdEncoding.EncodeToString(sum[:])
}

// 高1: site-level access_rules / auth_basic are enforced in the
// dispatch chain — an unauthorised request never reaches the
// upstream, an authorised one does.
func TestAccessAuthNeverReachUpstream(t *testing.T) {
	up, hits, _ := countingUpstream(t)
	mk := func(opts core.SiteOptions) http.Handler {
		return New([]core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{
			{Host: "example.com", Upstream: up.URL, SiteOptions: opts},
		}}}, decide(core.ActionAllow))
	}
	get := func(h http.Handler, user, pass string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Host = "example.com"
		req.RemoteAddr = "203.0.113.7:54321"
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// deny all: 403, upstream untouched.
	h := mk(core.SiteOptions{AccessRules: []core.AccessRule{{Action: "deny", CIDR: "all"}}})
	if code := get(h, "", ""); code != http.StatusForbidden {
		t.Fatalf("deny all: status %d, want 403", code)
	}
	if hits.Load() != 0 {
		t.Fatalf("deny all reached upstream %d times", hits.Load())
	}

	// auth_basic: no/wrong credentials 401 and no upstream hit;
	// correct credentials proxy.
	h = mk(core.SiteOptions{AuthBasic: &core.AuthBasicOptions{
		Realm: "R",
		Users: []core.BasicUser{{Username: "alice", PasswordHash: shaHash("secret")}},
	}})
	if code := get(h, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("no credentials: status %d, want 401", code)
	}
	if code := get(h, "alice", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: status %d, want 401", code)
	}
	if hits.Load() != 0 {
		t.Fatalf("unauthenticated request reached upstream %d times", hits.Load())
	}
	if code := get(h, "alice", "secret"); code != http.StatusOK {
		t.Fatalf("correct password: status %d, want 200", code)
	}
	if hits.Load() != 1 {
		t.Fatalf("authenticated hits = %d, want 1", hits.Load())
	}

	// satisfy all: allowed IP still needs auth; denied IP is
	// refused even with correct credentials.
	h = mk(core.SiteOptions{
		AccessRules: []core.AccessRule{
			{Action: "allow", CIDR: "198.51.100.0/24"},
			{Action: "deny", CIDR: "all"},
		},
		AuthBasic: &core.AuthBasicOptions{
			Realm: "R",
			Users: []core.BasicUser{{Username: "alice", PasswordHash: shaHash("secret")}},
		},
	})
	if code := get(h, "alice", "secret"); code != http.StatusForbidden {
		t.Fatalf("denied IP with credentials: status %d, want 403", code)
	}
	if hits.Load() != 1 {
		t.Fatalf("denied-IP request reached upstream, hits = %d", hits.Load())
	}
}

// 高2 strict mode: blindness is a hard 413/415 before inspection;
// inspectable bodies pass. Non-strict: blindness scores 60 and
// the body still forwards whole when the pipeline allows.
func TestStrictBodyInspection(t *testing.T) {
	up, hits, _ := countingUpstream(t)
	large := bytes.Repeat([]byte("a"), DefaultMaxBodyInspectBytes+1024)
	var gotRC *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		gotRC = rc
		return core.Decision{Action: core.ActionAllow, Module: "test"}
	}
	post := func(h http.Handler, body []byte, encoding string) int {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/submit", bytes.NewReader(body))
		req.Host = "example.com"
		req.RemoteAddr = "203.0.113.7:54321"
		if encoding != "" {
			req.Header.Set("Content-Encoding", encoding)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	strict := New(zones(up.URL), inspect, WithStrictBodyInspection(true))
	cases := []struct {
		name     string
		body     []byte
		encoding string
		want     int
	}{
		{"small plain", []byte("hello"), "", http.StatusOK},
		{"large plain", large, "", http.StatusRequestEntityTooLarge},
		{"small br", []byte("compressed"), "br", http.StatusUnsupportedMediaType},
		{"invalid gzip", []byte("not gzip at all"), "gzip", http.StatusUnsupportedMediaType},
		{"small gzip", gzipBytes(t, []byte("hello")), "gzip", http.StatusOK},
		{"large gzip plaintext", gzipBytes(t, large), "gzip", http.StatusRequestEntityTooLarge},
		{"empty br", nil, "br", http.StatusOK},
	}
	for _, tc := range cases {
		before := hits.Load()
		if code := post(strict, tc.body, tc.encoding); code != tc.want {
			t.Errorf("strict %s: status %d, want %d", tc.name, code, tc.want)
		}
		if tc.want != http.StatusOK && hits.Load() != before {
			t.Errorf("strict %s reached upstream", tc.name)
		}
	}

	// Non-strict default: large plain forwards, carrying the
	// challenge-level opaque score for the pipeline to act on.
	lax := New(zones(up.URL), inspect)
	if code := post(lax, large, ""); code != http.StatusOK {
		t.Fatalf("non-strict large plain: status %d, want 200", code)
	}
	found := false
	for _, d := range gotRC.Decisions {
		if d.RuleID == "body_truncated_at_inspection_limit" && d.Score == opaqueBodyScore {
			found = true
		}
	}
	if !found || opaqueBodyScore < 60 {
		t.Fatalf("non-strict truncation decisions = %v, want opaque score >= 60", gotRC.Decisions)
	}
}

// 高4: with trusted-proxy CIDRs set, a direct peer outside them
// cannot spoof identity via XFF, and the forwarded chain is
// rebuilt from the trusted suffix only.
func TestTrustedProxyCIDRs(t *testing.T) {
	up, _, lastXFF := countingUpstream(t)
	var gotRC *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		gotRC = rc
		return core.Decision{Action: core.ActionAllow, Module: "test"}
	}
	h := New(zones(up.URL), inspect,
		WithTrustedProxyCIDRs([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}))

	get := func(peer, xff string) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Host = "example.com"
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", xff)
		req.Header.Set("X-Forwarded-Proto", "https")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	// Direct client outside the CIDRs: XFF ignored entirely.
	get("203.0.113.7:54321", "198.51.100.99")
	if gotRC.ClientIP != "203.0.113.7" {
		t.Fatalf("untrusted peer ClientIP = %q, want peer", gotRC.ClientIP)
	}
	if xff := lastXFF.Load().(string); xff != "203.0.113.7" {
		t.Fatalf("untrusted peer upstream XFF = %q, want peer only", xff)
	}

	// Trusted peer: client-written entries left of the trusted
	// hop are dropped from identity and from the forwarded chain.
	get("10.0.0.1:1234", "1.1.1.1, 198.51.100.99, 192.0.2.55")
	if gotRC.ClientIP != "192.0.2.55" {
		t.Fatalf("trusted peer ClientIP = %q, want appended entry", gotRC.ClientIP)
	}
	if xff := lastXFF.Load().(string); xff != "192.0.2.55, 10.0.0.1" {
		t.Fatalf("trusted peer upstream XFF = %q, want trusted suffix + peer", xff)
	}

	// Two trusted hops: both appended entries survive, the
	// client-written prefix does not.
	h2 := New(zones(up.URL), inspect,
		WithTrustedProxyHops(2),
		WithTrustedProxyCIDRs([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.RemoteAddr = "10.0.0.2:1234"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 192.0.2.55, 10.0.0.1")
	h2.ServeHTTP(httptest.NewRecorder(), req)
	if gotRC.ClientIP != "192.0.2.55" {
		t.Fatalf("two hops ClientIP = %q, want 192.0.2.55", gotRC.ClientIP)
	}
	if xff := lastXFF.Load().(string); xff != "192.0.2.55, 10.0.0.1, 10.0.0.2" {
		t.Fatalf("two hops upstream XFF = %q, want trusted suffix + peer", xff)
	}
}

// 中1: the dial guard sees resolved IPs and can deny YingShield's
// own ports while allowing a legitimate loopback upstream.
func TestUpstreamDialGuard(t *testing.T) {
	up, hits, _ := countingUpstream(t)
	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	upPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	get := func(h http.Handler) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Host = "example.com"
		req.RemoteAddr = "203.0.113.7:54321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Deny loopback on the upstream's port: 502, no hit.
	deny := New(zones(up.URL), decide(core.ActionAllow),
		WithUpstreamDialGuard(func(ip netip.Addr, port int) bool {
			return !(ip.IsLoopback() && port == upPort)
		}))
	if code := get(deny); code != http.StatusBadGateway {
		t.Fatalf("denied dial: status %d, want 502", code)
	}
	if hits.Load() != 0 {
		t.Fatalf("denied dial reached upstream %d times", hits.Load())
	}

	// Deny loopback on some other (panel) port only: the
	// legitimate 127.0.0.1 upstream still works.
	allow := New(zones(up.URL), decide(core.ActionAllow),
		WithUpstreamDialGuard(func(ip netip.Addr, port int) bool {
			return !(ip.IsLoopback() && port == 1)
		}))
	if code := get(allow); code != http.StatusOK {
		t.Fatalf("allowed loopback upstream: status %d, want 200", code)
	}
	if hits.Load() != 1 {
		t.Fatalf("allowed dial hits = %d, want 1", hits.Load())
	}

	// Hostname upstream: guard receives the resolved IP, not the
	// name — a name resolving to loopback is denied the same way.
	localhostURL := "http://localhost:" + portStr
	var sawLoopback atomic.Bool
	denyLocal := New(zones(localhostURL), decide(core.ActionAllow),
		WithUpstreamDialGuard(func(ip netip.Addr, port int) bool {
			if ip.IsLoopback() {
				sawLoopback.Store(true)
				return false
			}
			return true
		}))
	if code := get(denyLocal); code != http.StatusBadGateway {
		t.Fatalf("localhost denied dial: status %d, want 502", code)
	}
	if !sawLoopback.Load() {
		t.Fatal("guard never saw a resolved loopback IP for localhost")
	}
	if hits.Load() != 1 {
		t.Fatalf("localhost denied dial reached upstream, hits = %d", hits.Load())
	}
}

// 中3: forwarding concurrency caps — global and per-IP — reject
// excess with 503 while a stream is held open.
func TestForwardConcurrencyCaps(t *testing.T) {
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	defer close(release)

	hold := func(h http.Handler, peer string) chan int {
		done := make(chan int, 1)
		go func() {
			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			req.Host = "example.com"
			req.RemoteAddr = peer
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			done <- rec.Code
		}()
		<-entered
		return done
	}
	quick := func(h http.Handler, peer string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Host = "example.com"
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Global cap 1: second request (any IP) is 503.
	h := New(zones(up.URL), decide(core.ActionAllow), WithMaxConcurrentForwards(1))
	done := hold(h, "203.0.113.7:1")
	if code := quick(h, "198.51.100.9:1"); code != http.StatusServiceUnavailable {
		t.Fatalf("global cap: status %d, want 503", code)
	}
	release <- struct{}{}
	if code := <-done; code != http.StatusOK {
		t.Fatalf("held request: status %d, want 200", code)
	}

	// Per-IP cap 1 (global generous): same IP 503, other IP held
	// open in parallel proves it was admitted.
	h = New(zones(up.URL), decide(core.ActionAllow),
		WithMaxConcurrentForwards(16), WithMaxConcurrentForwardsPerIP(1))
	done = hold(h, "203.0.113.7:1")
	if code := quick(h, "203.0.113.7:2"); code != http.StatusServiceUnavailable {
		t.Fatalf("per-IP cap: status %d, want 503", code)
	}
	done2 := hold(h, "198.51.100.9:1")
	release <- struct{}{}
	release <- struct{}{}
	if code := <-done; code != http.StatusOK {
		t.Fatalf("held request 1: status %d, want 200", code)
	}
	if code := <-done2; code != http.StatusOK {
		t.Fatalf("held request 2: status %d, want 200", code)
	}
}

// deadlineRecorder is a ResponseWriter whose write deadline the
// ResponseController can set, recording every value.
type deadlineRecorder struct {
	header    http.Header
	mu        sync.Mutex
	deadlines []time.Time
	hijacked  bool
}

func (d *deadlineRecorder) Header() http.Header {
	if d.header == nil {
		d.header = make(http.Header)
	}
	return d.header
}
func (d *deadlineRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (d *deadlineRecorder) WriteHeader(status int)      {}
func (d *deadlineRecorder) Flush()                      {}
func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deadlines = append(d.deadlines, t)
	return nil
}
func (d *deadlineRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	d.hijacked = true
	return nil, nil, http.ErrNotSupported
}

// 中3: the write-idle writer re-arms a future deadline on every
// write/flush/header and clears it on hijack.
func TestWriteIdleDeadlineWriter(t *testing.T) {
	rec := &deadlineRecorder{}
	ww := &writeIdleDeadlineWriter{
		ResponseWriter: rec,
		controller:     http.NewResponseController(rec),
		timeout:        time.Minute,
	}
	before := time.Now()
	ww.WriteHeader(http.StatusOK)
	if _, err := ww.Write([]byte("chunk")); err != nil {
		t.Fatal(err)
	}
	ww.Flush()
	if len(rec.deadlines) != 3 {
		t.Fatalf("deadline arms = %d, want 3", len(rec.deadlines))
	}
	for _, dl := range rec.deadlines {
		if dl.Before(before.Add(30*time.Second)) || dl.After(time.Now().Add(90*time.Second)) {
			t.Fatalf("armed deadline %v not ~1m out", dl)
		}
	}
	_, _, _ = ww.Hijack()
	if !rec.hijacked {
		t.Fatal("hijack not delegated")
	}
	if last := rec.deadlines[len(rec.deadlines)-1]; !last.IsZero() {
		t.Fatalf("hijack deadline = %v, want cleared", last)
	}
}

// 低2: a timer callback that fires after a read extended the
// deadline must not close the body; one that fires after the
// deadline genuinely passes must.
type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return nil
}

func TestIdleTimeoutReaderTimerRechecksDeadline(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("hello world")}
	r := newIdleTimeoutReader(body, time.Hour)
	defer r.Close()

	// Simulate: read extended the deadline, then the already-
	// running old callback executes. Body must stay open.
	r.mu.Lock()
	r.deadline = time.Now().Add(time.Hour)
	r.mu.Unlock()
	r.onTimer()
	if body.closed.Load() {
		t.Fatal("stale timer callback closed an active body")
	}

	// Deadline genuinely passed: callback closes.
	r.mu.Lock()
	r.deadline = time.Now().Add(-time.Second)
	r.mu.Unlock()
	r.onTimer()
	if !body.closed.Load() {
		t.Fatal("expired timer callback did not close the body")
	}
}
