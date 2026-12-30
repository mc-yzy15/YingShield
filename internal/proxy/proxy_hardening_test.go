package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// echoHeaders upstream reports selected inbound headers.
func echoHeaders(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{
			"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
			"X-Real-IP", "CF-Connecting-IP", "X-Original-URL",
			"X-Rewrite-URL", "Forwarded", "X-YingShield-Verified",
			"Authorization",
		} {
			_, _ = io.WriteString(w, name+"="+r.Header.Get(name)+"\n")
		}
		_, _ = io.WriteString(w, "uri="+r.URL.RequestURI()+"\n")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSpoofableHeadersStripped(t *testing.T) {
	h := New(zones(echoHeaders(t).URL), decide(core.ActionAllow))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/public", nil)
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	for name, value := range map[string]string{
		"X-Real-IP":             "192.0.2.1",
		"CF-Connecting-IP":      "192.0.2.2",
		"X-Original-URL":        "/admin",
		"X-Rewrite-URL":         "/admin",
		"Forwarded":             "for=192.0.2.3",
		"X-YingShield-Verified": "1",
		"X-Forwarded-Proto":     "https",
	} {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, leaked := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "/admin", "X-YingShield-Verified=1"} {
		if strings.Contains(body, leaked) {
			t.Errorf("spoofed value %q reached upstream:\n%s", leaked, body)
		}
	}
	for _, want := range []string{
		"X-Forwarded-For=203.0.113.7",
		"X-Forwarded-Host=example.com",
		"X-Forwarded-Proto=http", // observed scheme, not client claim
		"uri=/public",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("upstream echo missing %q:\n%s", want, body)
		}
	}
}

func TestTrustedHopsClientIP(t *testing.T) {
	var got *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		got = rc
		return core.Decision{Action: core.ActionAllow}
	}
	up := upstream(t).URL

	// Two trusted proxies: chain is spoof, client, first-proxy.
	h := New(zones(up), inspect, WithTrustedProxyHops(2))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.RemoteAddr = "10.0.0.2:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.99, 192.0.2.55, 10.0.0.1")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got.ClientIP != "192.0.2.55" {
		t.Errorf("ClientIP = %q, want 192.0.2.55", got.ClientIP)
	}

	// Chain shorter than trusted hops: did not come through the
	// expected proxies, so no entry may be trusted.
	req.Header.Set("X-Forwarded-For", "192.0.2.55")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got.ClientIP != "10.0.0.2" {
		t.Errorf("ClientIP = %q, want peer fallback 10.0.0.2", got.ClientIP)
	}

	// Multiple XFF header lines are one chain.
	h1 := New(zones(up), inspect, WithTrustProxy(true))
	req.Header["X-Forwarded-For"] = []string{"198.51.100.99", "192.0.2.77"}
	h1.ServeHTTP(httptest.NewRecorder(), req)
	if got.ClientIP != "192.0.2.77" {
		t.Errorf("ClientIP = %q, want 192.0.2.77 from second XFF line", got.ClientIP)
	}
}

func TestConnectAndDuplicateUARejected(t *testing.T) {
	h := New(zones(upstream(t).URL), decide(core.ActionAllow))
	if rec := request(h, http.MethodConnect, "example.com", "http://example.com:443/", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("CONNECT status = %d, want 405", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.Header["User-Agent"] = []string{"browser", "sqlmap"}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("duplicate UA status = %d, want 400", rec.Code)
	}
}

func TestMalformedHostsDoNotRoute(t *testing.T) {
	h := New(zones(upstream(t).URL), decide(core.ActionAllow))
	for _, host := range []string{
		"example.com:abc", "example.com:99999", "example.com:80:80",
		"example.com@evil.com", "exam ple.com", "example..com",
		"-example.com", "example.com..", "example.com/path",
	} {
		if rec := request(h, http.MethodGet, host, "http://example.com/", ""); rec.Code != http.StatusNotFound {
			t.Errorf("host %q status = %d, want 404", host, rec.Code)
		}
	}
}

func TestIPv6SiteRouting(t *testing.T) {
	up := upstream(t).URL
	for _, siteHost := range []string{"::1", "[::1]"} {
		h := New([]core.ZoneConfig{{Zone: "::1", Sites: []core.Site{
			{Host: siteHost, Upstream: up},
		}}}, decide(core.ActionAllow))
		if rec := request(h, http.MethodGet, "[::1]:8443", "http://[::1]/", ""); rec.Code != http.StatusOK {
			t.Errorf("site host %q: status = %d, want 200", siteHost, rec.Code)
		}
	}
}

func TestUpstreamCredentialsAndQueryStripped(t *testing.T) {
	up := echoHeaders(t).URL
	// Inject userinfo and a query into the configured upstream.
	target := strings.Replace(up, "http://", "http://user:secret@", 1) + "/base?token=abc"
	h := New([]core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{
		{Host: "example.com", Upstream: target},
	}}}, decide(core.ActionAllow))
	rec := request(h, http.MethodGet, "example.com", "http://example.com/page", "")
	body := rec.Body.String()
	if strings.Contains(body, "Authorization=Basic") || strings.Contains(body, "token=abc") {
		t.Errorf("upstream credentials/query leaked into request:\n%s", body)
	}
	if !strings.Contains(body, "uri=/base/page") {
		t.Errorf("upstream path prefix not preserved:\n%s", body)
	}
}

func TestInspectPanicFailsClosed(t *testing.T) {
	inspect := func(context.Context, *core.RequestContext) core.Decision {
		panic("boom")
	}
	h := New(zones(upstream(t).URL), inspect)
	rec := request(h, http.MethodGet, "example.com", "http://example.com/", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 on inspection panic", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("rejection must be no-store")
	}
}

func TestUpstreamCannotSpoofRequestID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-YingShield-Request-ID", "spoofed")
		w.Header().Set("X-YingShield-Challenge", "required")
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	h := New(zones(srv.URL), decide(core.ActionAllow))
	rec := request(h, http.MethodGet, "example.com", "http://example.com/", "")
	ids := rec.Header().Values("X-YingShield-Request-ID")
	if len(ids) != 1 || ids[0] == "spoofed" || len(ids[0]) != 32 {
		t.Errorf("request ID values = %v, want single generated ID", ids)
	}
	if rec.Header().Get("X-YingShield-Challenge") != "" {
		t.Error("upstream spoofed challenge header passed through")
	}
}

// TestWebSocketUpgradePassesThrough exercises a raw 101 upgrade
// against a TCP echo upstream: the proxy must not break hijacking.
func TestWebSocketUpgradePassesThrough(t *testing.T) {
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
		for { // consume request headers
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(conn, br) // echo raw bytes
	}()

	h := New(zones("http://"+ln.Addr().String()), decide(core.ActionAllow))
	front := httptest.NewServer(h)
	defer front.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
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
}

// TestSSEStreamingFlushes checks chunks arrive incrementally.
func TestSSEStreamingFlushes(t *testing.T) {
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

	h := New(zones(srv.URL), decide(core.ActionAllow))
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
		t.Fatal("first SSE chunk was buffered by the proxy")
	}
}

func TestIdleTimeoutReaderClosesStalledBody(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	r := newIdleTimeoutReader(pr, 50*time.Millisecond)
	done := make(chan error, 1)
	go func() {
		_, err := r.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled read returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle timeout did not close stalled body")
	}
}
