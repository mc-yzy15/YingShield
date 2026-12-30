package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func auditUpstream(eff *compiledOptions, respond func(*http.Request) (http.Header, string)) {
	for _, reverse := range eff.proxies {
		reverse.Transport = resourceRoundTripper(func(req *http.Request) (*http.Response, error) {
			headers, body := respond(req)
			return &http.Response{StatusCode: http.StatusOK, Header: headers, Body: io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)), Request: req}, nil
		})
	}
}

func TestAuditStaticAccess(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "restricted"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"restricted/page.txt", "index.html"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("restricted data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	deny := core.SiteOptions{AccessRules: []core.AccessRule{{Action: "deny", CIDR: "all"}}}
	for _, test := range []struct {
		name, target string
		option       core.SiteOptions
	}{
		{"dot segments", "/public/../restricted/page.txt", core.SiteOptions{}},
		{"file trailing slash", "/index.html/", core.SiteOptions{}},
		{"try files", "/missing", core.SiteOptions{TryFiles: []string{"$uri", "/restricted/page.txt"}}},
		{"relative index", "/", core.SiteOptions{Index: "index.html"}},
		{"absolute index", "/", core.SiteOptions{Index: "/restricted/page.txt"}},
		{"error page", "/missing", core.SiteOptions{ErrorPages: []core.ErrorPage{{Codes: []int{404}, URI: "/restricted/page.txt"}}}},
		{"rewrite break", "/public/file", core.SiteOptions{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.option.Root = root
			handler := siteHandlerFor(core.Site{SiteOptions: test.option, Locations: []core.Location{
				{Path: "/restricted/", SiteOptions: deny},
				{Path: "/index.html", Modifier: "=", SiteOptions: deny},
				{Path: "/public/", SiteOptions: core.SiteOptions{Rewrites: []core.RewriteRule{{
					Pattern: `^/public/file$`, Replacement: "/restricted/page.txt", Flag: "break",
				}}}},
			}})
			response := doReq(t, handler, http.MethodGet, "http://example.com"+test.target, nil, nil)
			want := http.StatusForbidden
			if test.name == "error page" {
				want = http.StatusNotFound
			}
			if response.Code != want || strings.Contains(response.Body.String(), "restricted data") {
				t.Fatalf("got %d %q; want %d without restricted data", response.Code, response.Body.String(), want)
			}
		})
	}
}

func TestAuditAccelRedirectChecksDestination(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "page.txt"), []byte("restricted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := siteHandlerFor(core.Site{SiteOptions: core.SiteOptions{Root: root}, Locations: []core.Location{
		{Path: "/public", Upstream: "http://origin.example"},
		{Path: "/page.txt", SiteOptions: core.SiteOptions{AuthBasic: &core.AuthBasicOptions{Realm: "Restricted"}}},
	}}).(*Handler)
	auditUpstream(handler.routes["example.com"].site.locations[0].eff, func(*http.Request) (http.Header, string) {
		return http.Header{"X-Accel-Redirect": {"/page.txt"}}, "redirect"
	})
	rec := doReq(t, handler, http.MethodGet, "http://example.com/public", nil, nil)
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "restricted data") {
		t.Fatalf("redirect got %d %q", rec.Code, rec.Body.String())
	}
}

func TestAuditCacheIsolation(t *testing.T) {
	for _, test := range []struct {
		name     string
		request  http.Header
		response http.Header
		body     string
	}{
		{name: "authorization", request: http.Header{"Authorization": {"Bearer test"}}},
		{name: "cookie", request: http.Header{"Cookie": {"session=test"}}},
		{name: "api key", request: http.Header{"X-Api-Key": {"test-key"}}},
		{name: "body", body: "request data"},
		{name: "duplicate cache control", response: http.Header{"Cache-Control": {"max-age=60", "private"}}},
		{name: "duplicate vary", response: http.Header{"Vary": {"Accept-Encoding", "X-Variant"}}},
		{name: "encoding variant", response: http.Header{"Vary": {"Accept-Encoding"}}},
		{name: "hidden set-cookie", response: http.Header{"Set-Cookie": {"session=test"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := siteHandlerFor(core.Site{Upstream: "http://origin.example", SiteOptions: core.SiteOptions{
				Proxy: &core.ProxyOptions{Cache: boolPtr(true), CacheValidSeconds: 60, HideHeaders: []string{"Set-Cookie"}},
			}}).(*Handler)
			calls := 0
			auditUpstream(handler.routes["example.com"].site.eff, func(*http.Request) (http.Header, string) {
				calls++
				if calls == 1 {
					return test.response.Clone(), "first"
				}
				return make(http.Header), fmt.Sprint(calls)
			})
			request := func(headers http.Header, body string) string {
				var reader io.Reader
				if body != "" {
					reader = strings.NewReader(body)
				}
				req := httptest.NewRequest(http.MethodGet, "http://example.com/page", reader)
				req.Header = headers.Clone()
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Body.String()
			}
			if first, second, third := request(test.request, test.body), request(nil, ""), request(test.request, test.body); first != "first" || second != "2" || (len(test.request) > 0 || test.body != "") && third != "3" {
				t.Fatalf("responses = %q, %q, %q", first, second, third)
			}
		})
	}
}

func TestAuditCacheHeadDoesNotPopulateGETWithoutConversion(t *testing.T) {
	handler := siteHandlerFor(core.Site{Upstream: "http://origin.example", SiteOptions: core.SiteOptions{
		Proxy: &core.ProxyOptions{Cache: boolPtr(true), CacheValidSeconds: 60, CacheConvertHead: boolPtr(false)},
	}}).(*Handler)
	auditUpstream(handler.routes["example.com"].site.eff, func(req *http.Request) (http.Header, string) {
		if req.Method == http.MethodHead {
			return make(http.Header), ""
		}
		return make(http.Header), "GET response"
	})
	doReq(t, handler, http.MethodHead, "http://example.com/page", nil, nil)
	if got := doReq(t, handler, http.MethodGet, "http://example.com/page", nil, nil).Body.String(); got != "GET response" {
		t.Fatalf("GET received %q after HEAD", got)
	}
}

func TestAuditCacheBounds(t *testing.T) {
	cache := newResponseCache()
	for index := range 2 * defaultCacheMaxEntries {
		cache.noteUse(fmt.Sprint(index))
	}
	if len(cache.uses) > defaultCacheMaxEntries {
		t.Fatalf("unbounded use counters: %d", len(cache.uses))
	}
	entry := &cacheEntry{body: make([]byte, defaultCacheMaxEntryBytes)}
	for index := range maxCacheBytes/defaultCacheMaxEntryBytes + 1 {
		cache.store(fmt.Sprint(index), entry, 0)
	}
	if cache.get("0") != nil || cache.bytes > maxCacheBytes {
		t.Fatalf("cache did not evict: %d bytes", cache.bytes)
	}
	for index := range maxCacheUpdates {
		if !cache.beginUpdate(fmt.Sprint(index)) {
			t.Fatalf("refresh %d rejected below cap", index)
		}
	}
	if cache.beginUpdate("overflow") {
		t.Fatal("allowed refresh beyond cap")
	}
	for range maxCacheCaptures {
		if !cache.beginCapture() {
			t.Fatal("cache fill rejected below cap")
		}
	}
	if cache.beginCapture() {
		t.Fatal("allowed a cache fill beyond cap")
	}
	cache.endCapture()
	if !cache.beginCapture() {
		t.Fatal("released cache fill slot could not be reused")
	}
}

func TestAuditCacheLocationNamespace(t *testing.T) {
	handler := siteHandlerFor(core.Site{Upstream: "http://public.example", SiteOptions: core.SiteOptions{
		Proxy: &core.ProxyOptions{Cache: boolPtr(true), CacheKey: "shared-key", CacheValidSeconds: 60},
	}, Locations: []core.Location{{Path: "/private", Upstream: "http://private.example", SiteOptions: core.SiteOptions{
		AccessRules: []core.AccessRule{{Action: "allow", CIDR: "192.0.2.1"}, {Action: "deny", CIDR: "all"}},
	}}}}).(*Handler)
	site := handler.routes["example.com"].site
	respond := func(req *http.Request) (http.Header, string) { return make(http.Header), req.URL.Host }
	auditUpstream(site.eff, respond)
	auditUpstream(site.locations[0].eff, respond)
	for _, test := range []struct{ path, host string }{{"/private", "private.example"}, {"/public", "public.example"}} {
		if got := doReq(t, handler, http.MethodGet, "http://example.com"+test.path, nil, nil).Body.String(); got != test.host {
			t.Fatalf("%s returned %q, want %q", test.path, got, test.host)
		}
	}
}

func TestAuditForwardedTrust(t *testing.T) {
	for _, test := range []struct {
		peer, chain, want string
		options           []Option
		config            core.SiteOptions
	}{
		{peer: "10.0.0.2", chain: "198.51.100.1, invalid, 10.0.0.1", want: "10.0.0.2", options: []Option{WithTrustedProxyHops(2)}},
		{peer: "10.0.0.2", chain: "198.51.100.1", want: "10.0.0.2", options: []Option{WithTrustedProxyHops(2)}},
		{peer: "10.0.0.2", chain: "192.0.2.5", want: "192.0.2.5", options: []Option{WithTrustedProxyCIDRs([]netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")})}},
		{peer: "10.0.0.2", chain: "198.51.100.1, invalid, 10.0.0.1", want: "10.0.0.2", config: core.SiteOptions{
			RealIPHeader: "X-Forwarded-For", SetRealIPFrom: []string{"10.0.0.0/8"}, RealIPRecursive: boolPtr(true),
		}},
	} {
		var clientIP string
		handler := New([]core.ZoneConfig{{Sites: []core.Site{{Host: "example.com", Upstream: "http://origin.example", SiteOptions: test.config}}}},
			func(_ context.Context, rc *core.RequestContext) core.Decision {
				clientIP = rc.ClientIP
				return core.Decision{Action: core.ActionAllow}
			}, test.options...).(*Handler)
		auditUpstream(handler.routes["example.com"].site.eff, func(req *http.Request) (http.Header, string) {
			return make(http.Header), req.Header.Get("X-Forwarded-For")
		})
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = test.peer + ":1234"
		req.Header.Set("X-Forwarded-For", test.chain)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if clientIP != test.want || strings.Split(rec.Body.String(), ",")[0] != test.want {
			t.Errorf("%q: clientIP=%s, XFF=%q, want %s first", test.chain, clientIP, rec.Body.String(), test.want)
		}
	}
}

func TestAuditDuplicateSingletonHeaders(t *testing.T) {
	handler := New(zones("http://origin.example"), decide(core.ActionAllow))
	for _, name := range []string{"Content-Type", "Authorization"} {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/", nil)
		req.Header[name] = []string{"first", "second"}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("duplicate %s: status %d", name, rec.Code)
		}
	}
}

func TestAuditOpaqueTargetsFailClosed(t *testing.T) {
	handler := New(zones("http://origin.example"), func(context.Context, *core.RequestContext) core.Decision {
		t.Error("inspection should not receive a target without a well-defined path")
		return core.Decision{Action: core.ActionBlock}
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.URL = &url.URL{Scheme: "http", Opaque: "opaque"}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("opaque request got %d", rec.Code)
	}
}

func TestAuditAutoindexLinksAreRelative(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "report #1.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	handler := siteHandlerFor(core.Site{SiteOptions: core.SiteOptions{Root: root, AutoIndex: boolPtr(true)}})
	rec := doReq(t, handler, http.MethodGet, "http://example.com/", nil, nil)
	if !strings.Contains(rec.Body.String(), `href="./report%20%231.txt"`) {
		t.Fatalf("listing does not contain a relative, path-escaped link: %s", rec.Body.String())
	}
}

func TestAuditSensitiveLogging(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	const secret = "sensitive test value"
	handler := New(zones("http://origin.example"), func(context.Context, *core.RequestContext) core.Decision {
		panic(secret)
	}, WithPostResponse(func(*core.RequestContext, int, int64) { panic(secret) }))
	rec := doReq(t, handler, http.MethodGet, "http://example.com/", nil, nil)
	if rec.Code != http.StatusForbidden || strings.Contains(output.String(), secret) {
		t.Fatalf("status=%d, logs=%s", rec.Code, output.String())
	}
	handler = New(zones("http://origin.example"), decide(core.ActionChallenge),
		WithChallengeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(secret) })))
	rec = doReq(t, handler, http.MethodGet, "http://example.com/", nil, nil)
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(output.String(), secret) {
		t.Fatalf("challenge status=%d, logs=%s", rec.Code, output.String())
	}
	file := filepath.Join(t.TempDir(), "access.log")
	handler = siteHandlerFor(core.Site{SiteOptions: core.SiteOptions{AccessLog: file, LogFormat: "$uri", Root: t.TempDir()}})
	doReq(t, handler, http.MethodGet, "http://example.com/report%0Asecond", nil, nil)
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "/report\\nsecond\n" {
		t.Fatalf("log = %q, err = %v", data, err)
	}
}

func TestAuditUpstreamReservationReleasedOnAbort(t *testing.T) {
	handler := siteHandlerFor(core.Site{Upstreams: []core.UpstreamServer{
		{URL: "http://primary.example", MaxConns: 1}, {URL: "http://backup.example", Backup: true},
	}}).(*Handler)
	eff := handler.routes["example.com"].site.eff
	abort := true
	auditUpstream(eff, func(req *http.Request) (http.Header, string) {
		if abort {
			panic(http.ErrAbortHandler)
		}
		return make(http.Header), req.URL.Host
	})
	func() {
		defer func() {
			if recover() != http.ErrAbortHandler {
				t.Error("expected upstream abort")
			}
		}()
		doReq(t, handler, http.MethodGet, "http://example.com/", nil, nil)
	}()
	abort = false
	if got := doReq(t, handler, http.MethodGet, "http://example.com/", nil, nil).Body.String(); got != "primary.example" {
		t.Fatalf("active slot leaked: selected %s", got)
	}
}

func TestAuditRequestBodyLimitTracker(t *testing.T) {
	handler := siteHandlerFor(core.Site{Upstream: "http://origin.example", SiteOptions: core.SiteOptions{ClientMaxBodyBytes: 2}}).(*Handler)
	eff := handler.routes["example.com"].site.eff
	for _, reverse := range eff.proxies {
		reverse.Transport = resourceRoundTripper(func(req *http.Request) (*http.Response, error) {
			result := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, req.Body)
				result <- err
			}()
			return nil, <-result
		})
	}
	req := httptest.NewRequest(http.MethodPost, "http://example.com/", io.NopCloser(strings.NewReader("large")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("streaming body beyond limit got %d", rec.Code)
	}
}
