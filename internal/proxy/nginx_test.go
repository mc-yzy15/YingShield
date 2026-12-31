package proxy

// Tests for the nginx-semantics extension: upstream load
// balancing, location matching, variables, add_header,
// return/rewrite, client_max_body_size, static root/try_files and
// websocket through a location.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func siteHandlerFor(site core.Site) http.Handler {
	if site.Host == "" {
		site.Host = "example.com"
	}
	return New([]core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{site}}}, nil)
}

func doReq(t *testing.T, h http.Handler, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.Host = "example.com"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func namedUpstream(t *testing.T, name string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", name)
		fmt.Fprintf(w, "%s %s %s", name, r.Method, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWeightedRoundRobin(t *testing.T) {
	a := namedUpstream(t, "a")
	b := namedUpstream(t, "b")
	h := siteHandlerFor(core.Site{
		Upstreams: []core.UpstreamServer{
			{URL: a.URL, Weight: 3},
			{URL: b.URL, Weight: 1},
		},
	})
	counts := map[string]int{}
	for i := 0; i < 8; i++ {
		rec := doReq(t, h, "GET", "http://example.com/", nil, nil)
		if rec.Code != 200 {
			t.Fatalf("status %d", rec.Code)
		}
		counts[rec.Header().Get("X-Upstream")]++
	}
	if counts["a"] != 6 || counts["b"] != 2 {
		t.Errorf("weighted distribution = %v, want a=6 b=2", counts)
	}
}

func TestBackupOnlyWhenPrimaryFails(t *testing.T) {
	primary := namedUpstream(t, "primary")
	backup := namedUpstream(t, "backup")
	h := siteHandlerFor(core.Site{
		Upstreams: []core.UpstreamServer{
			{URL: primary.URL},
			{URL: backup.URL, Backup: true},
		},
	})
	for i := 0; i < 3; i++ {
		rec := doReq(t, h, "GET", "http://example.com/", nil, nil)
		if got := rec.Header().Get("X-Upstream"); got != "primary" {
			t.Fatalf("healthy primary: got %q", got)
		}
	}
	// Primary dies: backup takes over via next_upstream retry.
	primary.Close()
	rec := doReq(t, h, "GET", "http://example.com/", nil, nil)
	if rec.Code != 200 || rec.Header().Get("X-Upstream") != "backup" {
		t.Errorf("after primary failure: status %d upstream %q, want backup 200",
			rec.Code, rec.Header().Get("X-Upstream"))
	}
}

func TestLocationPriority(t *testing.T) {
	mk := func(name string) *httptest.Server { return namedUpstream(t, name) }
	exact, caret, regex, prefix, root := mk("exact"), mk("caret"), mk("regex"), mk("prefix"), mk("root")
	h := siteHandlerFor(core.Site{
		Upstream: root.URL,
		Locations: []core.Location{
			{Path: "/", Upstream: root.URL},
			{Path: "/api/", Upstream: prefix.URL},
			{Path: `^/api/.*\.json$`, Modifier: "~", Upstream: regex.URL},
			{Path: "/api/static/", Modifier: "^~", Upstream: caret.URL},
			{Path: "/api/exact", Modifier: "=", Upstream: exact.URL},
		},
	})
	cases := map[string]string{
		"/api/exact":          "exact",  // = beats prefix and regex
		"/api/static/x.json":  "caret",  // ^~ longest prefix suppresses regex
		"/api/data.json":      "regex",  // regex beats plain prefix
		"/api/users":          "prefix", // longest plain prefix
		"/other":              "root",   // / location
		"/api/static/app.css": "caret",
	}
	for path, want := range cases {
		rec := doReq(t, h, "GET", "http://example.com"+path, nil, nil)
		if got := rec.Header().Get("X-Upstream"); got != want {
			t.Errorf("%s -> %q, want %q", path, got, want)
		}
	}
}

func TestProxySetHeaderVariables(t *testing.T) {
	var got http.Header
	var gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		gotHost = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	h := siteHandlerFor(core.Site{
		Upstream: upstream.URL,
		SiteOptions: core.SiteOptions{
			ProxySetHeaders: []core.HeaderKV{
				{Name: "X-Host", Value: "$host"},
				{Name: "X-Real-IP", Value: "$remote_addr"},
				{Name: "X-Forwarded-For", Value: "$proxy_add_x_forwarded_for"},
				{Name: "X-Scheme", Value: "$scheme"},
				{Name: "X-URI", Value: "$uri"},
				{Name: "X-Request-URI", Value: "$request_uri"},
				{Name: "X-Server", Value: "$server_name"},
				{Name: "X-Custom", Value: "$http_x_custom_in"},
				{Name: "Host", Value: "internal.local"},
				{Name: "X-Remove-Me", Value: ""},
			},
		},
	})
	rec := doReq(t, h, "GET", "http://example.com/path?q=1", nil, map[string]string{
		"X-Custom-In":     "hello",
		"X-Forwarded-For": "203.0.113.9",
		"X-Remove-Me":     "present",
	})
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	want := map[string]string{
		"X-Host":          "example.com",
		"X-Real-IP":       "192.0.2.1",
		"X-Forwarded-For": "203.0.113.9, 192.0.2.1",
		"X-Scheme":        "http",
		"X-URI":           "/path",
		"X-Request-URI":   "/path?q=1",
		"X-Server":        "example.com",
		"X-Custom":        "hello",
	}
	for name, value := range want {
		if got.Get(name) != value {
			t.Errorf("upstream %s = %q, want %q", name, got.Get(name), value)
		}
	}
	if gotHost != "internal.local" {
		t.Errorf("upstream Host = %q, want internal.local", gotHost)
	}
	if got.Get("X-Remove-Me") != "" {
		t.Errorf("X-Remove-Me should be deleted, got %q", got.Get("X-Remove-Me"))
	}
}

func TestAddHeaderAlwaysAndInheritance(t *testing.T) {
	upstream := namedUpstream(t, "up")
	h := siteHandlerFor(core.Site{
		Upstream: upstream.URL,
		SiteOptions: core.SiteOptions{
			AddHeaders: []core.HeaderKV{{Name: "X-Site", Value: "1"}},
		},
		Locations: []core.Location{
			{Path: "/own/", SiteOptions: core.SiteOptions{
				AddHeaders: []core.HeaderKV{{Name: "X-Loc", Value: "2"}},
			}},
			{Path: "/gone/", SiteOptions: core.SiteOptions{
				Return: &core.ReturnRule{Code: 404, Text: "gone"},
			}},
		},
	})
	rec := doReq(t, h, "GET", "http://example.com/", nil, nil)
	if rec.Header().Get("X-Site") != "1" {
		t.Errorf("site add_header missing: %v", rec.Header())
	}
	rec = doReq(t, h, "GET", "http://example.com/own/x", nil, nil)
	if rec.Header().Get("X-Loc") != "2" || rec.Header().Get("X-Site") != "" {
		t.Errorf("location add_header must replace site's: %v", rec.Header())
	}
	// always semantics: present on error responses too.
	rec = doReq(t, h, "GET", "http://example.com/gone/", nil, nil)
	if rec.Code != 404 || rec.Header().Get("X-Site") != "1" {
		t.Errorf("add_header on 404: status %d headers %v", rec.Code, rec.Header())
	}
}

func TestReturnAndRewrite(t *testing.T) {
	upstream := namedUpstream(t, "up")
	h := siteHandlerFor(core.Site{
		Upstream: upstream.URL,
		Locations: []core.Location{
			{Path: "/old/", SiteOptions: core.SiteOptions{
				Rewrites: []core.RewriteRule{
					{Pattern: "^/old/(.*)$", Replacement: "/new/$1", Flag: "permanent"},
				},
			}},
			{Path: "/redir", SiteOptions: core.SiteOptions{
				Return: &core.ReturnRule{Code: 302, URL: "https://elsewhere.example$request_uri"},
			}},
			{Path: "/hello", SiteOptions: core.SiteOptions{
				Return: &core.ReturnRule{Code: 200, Text: "hello $host"},
			}},
			{Path: "/api/", SiteOptions: core.SiteOptions{
				Rewrites: []core.RewriteRule{
					{Pattern: "^/api/(.*)$", Replacement: "/v2/$1", Flag: "break"},
				},
			}},
			{Path: "/jump/", SiteOptions: core.SiteOptions{
				Rewrites: []core.RewriteRule{
					{Pattern: "^/jump/(.*)$", Replacement: "/hello", Flag: "last"},
				},
			}},
		},
	})
	rec := doReq(t, h, "GET", "http://example.com/old/page", nil, nil)
	if rec.Code != 301 || !strings.HasSuffix(rec.Header().Get("Location"), "/new/page") {
		t.Errorf("rewrite permanent: %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = doReq(t, h, "GET", "http://example.com/redir?x=1", nil, nil)
	if rec.Code != 302 || rec.Header().Get("Location") != "https://elsewhere.example/redir?x=1" {
		t.Errorf("return redirect: %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = doReq(t, h, "GET", "http://example.com/hello", nil, nil)
	if rec.Code != 200 || rec.Body.String() != "hello example.com" {
		t.Errorf("return text: %d %q", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, "GET", "http://example.com/api/users", nil, nil)
	if !strings.Contains(rec.Body.String(), "/v2/users") {
		t.Errorf("rewrite break should proxy rewritten path, got %q", rec.Body.String())
	}
	rec = doReq(t, h, "GET", "http://example.com/jump/x", nil, nil)
	if rec.Body.String() != "hello example.com" {
		t.Errorf("rewrite last should re-match /hello, got %d %q", rec.Code, rec.Body.String())
	}
}

func TestClientMaxBodySize(t *testing.T) {
	var received atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) == "small" {
			received.Store(int64(len(body)))
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	h := siteHandlerFor(core.Site{
		Upstream: upstream.URL,
		SiteOptions: core.SiteOptions{
			ClientMaxBodyBytes: 10,
		},
	})
	// Known Content-Length over the cap: precheck 413.
	rec := doReq(t, h, "POST", "http://example.com/", strings.NewReader(strings.Repeat("x", 100)), nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("content-length precheck: status %d, want 413", rec.Code)
	}
	// Chunked (unknown length): streaming cap also answers 413.
	req := httptest.NewRequest("POST", "http://example.com/", io.NopCloser(strings.NewReader(strings.Repeat("y", 100))))
	req.Host = "example.com"
	req.ContentLength = -1
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked cap: status %d, want 413", rec2.Code)
	}
	// Under the cap passes.
	rec = doReq(t, h, "POST", "http://example.com/", strings.NewReader("small"), nil)
	if rec.Code != 200 || received.Load() != 5 {
		t.Errorf("small body: status %d received %d", rec.Code, received.Load())
	}
}

func TestStaticRootTryFilesAndTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("home"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "app.css"), []byte("css"), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(filepath.Dir(root), "secret.txt")
	if err := os.WriteFile(secret, []byte("topsecret"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink escape attempt.
	_ = os.Symlink(secret, filepath.Join(root, "escape.txt"))

	upstream := namedUpstream(t, "api")
	h := siteHandlerFor(core.Site{
		SiteOptions: core.SiteOptions{
			Root:     root,
			TryFiles: []string{"$uri", "$uri/", "=404"},
		},
		Locations: []core.Location{
			{Path: "/api/", Upstream: upstream.URL},
			{Path: "/spa/", SiteOptions: core.SiteOptions{
				TryFiles: []string{"$uri", "/index.html"},
			}},
		},
	})
	cases := []struct {
		path string
		code int
		body string
	}{
		{"/", 200, "home"},
		{"/assets/app.css", 200, "css"},
		{"/missing.txt", 404, ""},
		{"/spa/deep/route", 200, "home"},
		{"/api/users", 200, "api GET /api/users"},
		{"/../secret.txt", 404, ""},
		{"/%2e%2e/secret.txt", 404, ""},
		{"/escape.txt", 404, ""},
	}
	for _, c := range cases {
		rec := doReq(t, h, "GET", "http://example.com"+c.path, nil, nil)
		if rec.Code != c.code {
			t.Errorf("%s: status %d, want %d (body %q)", c.path, rec.Code, c.code, rec.Body.String())
			continue
		}
		if c.body != "" && rec.Body.String() != c.body {
			t.Errorf("%s: body %q, want %q", c.path, rec.Body.String(), c.body)
		}
		if strings.Contains(rec.Body.String(), "topsecret") {
			t.Errorf("%s: traversal leaked secret", c.path)
		}
	}
	// Directory redirect to trailing slash.
	rec := doReq(t, h, "GET", "http://example.com/assets", nil, nil)
	if rec.Code != 301 || !strings.HasSuffix(rec.Header().Get("Location"), "/assets/") {
		t.Errorf("dir redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestWebSocketThroughLocation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	}))
	defer upstream.Close()
	h := siteHandlerFor(core.Site{
		Locations: []core.Location{
			{Path: "/ws/", Upstream: upstream.URL, SiteOptions: core.SiteOptions{
				AddHeaders: []core.HeaderKV{{Name: "X-Ws", Value: "1"}},
				Gzip:       &core.GzipOptions{Enabled: true},
				ErrorPages: []core.ErrorPage{{Codes: []int{502}, URI: "/50x.html"}},
			}},
		},
		SiteOptions: core.SiteOptions{Root: t.TempDir()},
	})
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET /ws/chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("upgrade status line %q err %v", status, err)
	}
	// Drain headers.
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Errorf("echo = %q err %v, want ping", buf, err)
	}
}
