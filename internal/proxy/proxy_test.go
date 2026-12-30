package proxy

import (
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// upstream echoes what it received so tests can assert pass-through.
func upstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream", "yes")
		_, _ = io.WriteString(w, r.Method+" "+r.URL.RequestURI()+
			" host="+r.Host+" xff="+r.Header.Get("X-Forwarded-For")+
			" body="+string(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func zones(upstreamURL string) []core.ZoneConfig {
	return []core.ZoneConfig{{
		Zone: "example.com",
		Sites: []core.Site{
			{Host: "example.com", Upstream: upstreamURL},
			{Host: "api.example.com", Upstream: upstreamURL},
		},
	}}
}

func decide(action core.Action) InspectFunc {
	return func(context.Context, *core.RequestContext) core.Decision {
		return core.Decision{Action: action, Module: "test", RuleID: "r1", Reason: "secret-reason"}
	}
}

func request(h http.Handler, method, host, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = host
	req.RemoteAddr = "203.0.113.7:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAllowProxiesToUpstream(t *testing.T) {
	h := New(zones(upstream(t).URL), decide(core.ActionAllow))
	rec := request(h, http.MethodPost, "api.example.com", "http://api.example.com/v1/chat?x=1", "hello")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %q", rec.Code, rec.Body)
	}
	got := rec.Body.String()
	for _, want := range []string{"POST /v1/chat?x=1", "host=api.example.com", "body=hello"} {
		if !strings.Contains(got, want) {
			t.Errorf("upstream echo %q missing %q", got, want)
		}
	}
	if rec.Header().Get("X-Upstream") != "yes" {
		t.Error("upstream response header not passed through")
	}
	if id := rec.Header().Get("X-YingShield-Request-ID"); len(id) != 32 {
		t.Errorf("request ID header = %q, want 32 hex chars", id)
	}
}

func TestLogAndNilInspectProxy(t *testing.T) {
	up := upstream(t).URL
	for name, inspect := range map[string]InspectFunc{
		"log": decide(core.ActionLog),
		"nil": nil,
	} {
		t.Run(name, func(t *testing.T) {
			rec := request(New(zones(up), inspect), http.MethodGet, "example.com", "http://example.com/", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
		})
	}
}

func TestDecisionRejections(t *testing.T) {
	up := upstream(t).URL
	tests := []struct {
		action core.Action
		status int
	}{
		{core.ActionBlock, http.StatusForbidden},
		{core.ActionRateLimit, http.StatusTooManyRequests},
		{core.ActionChallenge, http.StatusServiceUnavailable},
		{core.Action(99), http.StatusForbidden}, // unknown fails closed
	}
	for _, tt := range tests {
		rec := request(New(zones(up), decide(tt.action)),
			http.MethodGet, "example.com", "http://example.com/", "")
		if rec.Code != tt.status {
			t.Errorf("action %v: status = %d, want %d", tt.action, rec.Code, tt.status)
		}
		if strings.Contains(rec.Body.String(), "secret-reason") {
			t.Errorf("action %v: rejection leaked decision reason", tt.action)
		}
		if tt.action == core.ActionChallenge &&
			rec.Header().Get("X-YingShield-Challenge") == "" {
			t.Error("challenge response missing X-YingShield-Challenge header")
		}
	}
}

func TestUnknownHost404AndHostNormalisation(t *testing.T) {
	h := New(zones(upstream(t).URL), decide(core.ActionAllow))
	if rec := request(h, http.MethodGet, "other.example.net", "http://other.example.net/", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want 404", rec.Code)
	}
	// Case, port and trailing dot must still route.
	rec := request(h, http.MethodGet, "API.Example.COM:8443", "http://api.example.com/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("normalised host status = %d, want 200", rec.Code)
	}
}

func TestRequestContextFields(t *testing.T) {
	var got *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		got = rc
		return core.Decision{Action: core.ActionAllow}
	}
	h := New(zones(upstream(t).URL), inspect)
	req := httptest.NewRequest(http.MethodGet, "http://api.example.com/a/b?q=2", nil)
	req.Host = "api.example.com:443"
	req.RemoteAddr = "198.51.100.9:1234"
	req.Header.Set("User-Agent", "test-agent/1.0")
	req.Header.Set("X-Forwarded-For", "192.0.2.1") // spoof attempt
	h.ServeHTTP(httptest.NewRecorder(), req)

	if got == nil {
		t.Fatal("inspect not called")
	}
	if raw, err := hex.DecodeString(got.ID); err != nil || len(raw) != 16 {
		t.Errorf("ID = %q, want 16 random bytes hex-encoded", got.ID)
	}
	if got.Zone != "example.com" || got.Host != "api.example.com" {
		t.Errorf("zone/host = %q/%q", got.Zone, got.Host)
	}
	if got.ClientIP != "198.51.100.9" {
		t.Errorf("ClientIP = %q, want RemoteAddr IP (XFF untrusted)", got.ClientIP)
	}
	if got.Method != http.MethodGet || got.Path != "/a/b" || got.Query != "q=2" {
		t.Errorf("method/path/query = %q %q %q", got.Method, got.Path, got.Query)
	}
	if got.UserAgent != "test-agent/1.0" || got.Headers.Get("User-Agent") != "test-agent/1.0" {
		t.Errorf("user agent not carried: %q", got.UserAgent)
	}
	if got.StartedAt.IsZero() {
		t.Error("StartedAt not set")
	}
}

func TestTrustProxyClientIP(t *testing.T) {
	var got *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		got = rc
		return core.Decision{Action: core.ActionAllow}
	}
	h := New(zones(upstream(t).URL), inspect, WithTrustProxy(true))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.RemoteAddr = "10.0.0.1:1234"
	// The client supplied a spoofed first entry; the trusted proxy
	// appended the address it actually observed last.
	req.Header.Set("X-Forwarded-For", "198.51.100.99, 192.0.2.55")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got.ClientIP != "192.0.2.55" {
		t.Errorf("ClientIP = %q, want entry appended by trusted proxy", got.ClientIP)
	}

	// Garbage XFF falls back to RemoteAddr.
	req.Header.Set("X-Forwarded-For", "not-an-ip")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got.ClientIP != "10.0.0.1" {
		t.Errorf("ClientIP = %q, want RemoteAddr fallback", got.ClientIP)
	}
}

func TestUntrustedForwardedHeadersStripped(t *testing.T) {
	h := New(zones(upstream(t).URL), decide(core.ActionAllow))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "192.0.2.1") {
		t.Errorf("spoofed XFF reached upstream: %q", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "xff=203.0.113.7") {
		t.Errorf("real client IP not forwarded: %q", rec.Body)
	}
}

func TestZoneFallback(t *testing.T) {
	var got *core.RequestContext
	inspect := func(_ context.Context, rc *core.RequestContext) core.Decision {
		got = rc
		return core.Decision{Action: core.ActionAllow}
	}
	// No Zone configured: last-two-labels fallback applies.
	h := New([]core.ZoneConfig{{Sites: []core.Site{
		{Host: "api.example.com", Upstream: upstream(t).URL},
	}}}, inspect)
	request(h, http.MethodGet, "api.example.com", "http://api.example.com/", "")
	if got.Zone != "example.com" {
		t.Errorf("fallback zone = %q, want example.com", got.Zone)
	}
}

func TestInvalidAndDownUpstream502(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	downURL := down.URL
	down.Close()

	for name, upstreamURL := range map[string]string{
		"invalid": "://not a url",
		"scheme":  "ftp://127.0.0.1:21",
		"down":    downURL,
	} {
		t.Run(name, func(t *testing.T) {
			h := New([]core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{
				{Host: "example.com", Upstream: upstreamURL},
			}}}, decide(core.ActionAllow))
			rec := request(h, http.MethodGet, "example.com", "http://example.com/", "")
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
		})
	}
}
