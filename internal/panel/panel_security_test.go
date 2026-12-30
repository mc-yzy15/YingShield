package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reqWith(h http.Handler, path, host string, headers map[string]string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	h.ServeHTTP(rec, req)
	return rec
}

func TestUnauthenticatedLoopbackHostOnly(t *testing.T) {
	h := New(Deps{})
	// DNS-rebinding shape: attacker hostname resolving to loopback.
	if rec := reqWith(h, "/", "evil.example.com", nil); rec.Code != http.StatusForbidden {
		t.Errorf("rebinding host status = %d, want 403", rec.Code)
	}
	if rec := reqWith(h, "/api/events", "evil.example.com", nil); rec.Code != http.StatusForbidden {
		t.Errorf("rebinding api status = %d, want 403", rec.Code)
	}
	for _, host := range []string{"127.0.0.1:8081", "localhost:8081", "[::1]:8081", "panel.localhost"} {
		if rec := reqWith(h, "/", host, nil); rec.Code != http.StatusOK {
			t.Errorf("loopback host %q status = %d, want 200", host, rec.Code)
		}
	}
	// healthz stays reachable for monitoring, leaks nothing.
	rec := reqWith(h, "/healthz", "evil.example.com", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "yingshield") {
		t.Errorf("healthz = %d %s", rec.Code, rec.Body.String())
	}
}

func TestAllowedHosts(t *testing.T) {
	h := New(Deps{AllowedHosts: []string{"panel.internal"}})
	if rec := reqWith(h, "/", "panel.internal:8081", nil); rec.Code != http.StatusOK {
		t.Errorf("allowed host status = %d, want 200", rec.Code)
	}
	if rec := reqWith(h, "/", "other.internal", nil); rec.Code != http.StatusForbidden {
		t.Errorf("unlisted host status = %d, want 403", rec.Code)
	}
}

func TestAuthToken(t *testing.T) {
	h := New(Deps{AuthToken: "correct horse battery staple"})
	// Authenticated mode accepts non-loopback Hosts but demands token.
	if rec := reqWith(h, "/", "panel.example.com", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token status = %d, want 401", rec.Code)
	}
	if rec := reqWith(h, "/api/stats", "panel.example.com",
		map[string]string{"Authorization": "Bearer wrong"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token status = %d, want 401", rec.Code)
	}
	if rec := reqWith(h, "/", "panel.example.com",
		map[string]string{"Authorization": "Bearer correct horse battery staple"}); rec.Code != http.StatusOK {
		t.Errorf("bearer status = %d, want 200", rec.Code)
	}
	if rec := reqWith(h, "/credits", "panel.example.com",
		map[string]string{"X-YingShield-Panel-Token": "correct horse battery staple"}); rec.Code != http.StatusOK {
		t.Errorf("header token status = %d, want 200", rec.Code)
	}
	if rec := reqWith(h, "/healthz", "panel.example.com", nil); rec.Code != http.StatusOK {
		t.Errorf("healthz without token status = %d, want 200", rec.Code)
	}
}

func TestCrossSiteAPIFetchRejected(t *testing.T) {
	h := New(Deps{})
	if rec := reqWith(h, "/api/events", "127.0.0.1",
		map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site api status = %d, want 403", rec.Code)
	}
	if rec := reqWith(h, "/api/events", "127.0.0.1",
		map[string]string{"Sec-Fetch-Site": "same-origin"}); rec.Code != http.StatusOK {
		t.Errorf("same-origin api status = %d, want 200", rec.Code)
	}
}

type greedyEvents struct{}

func (greedyEvents) Events(limit int) []Event {
	out := make([]Event, 5000)
	for i := range out {
		out[i] = Event{
			Host:   "<script>alert(1)</script>",
			Method: "GET\x00\x1b[31m",
			Path:   "/" + strings.Repeat("a", 5000),
			Reason: "x\u202ey\u200b<script>alert(2)</script>",
		}
	}
	return out
}

func TestEventSanitizationAndProviderCap(t *testing.T) {
	h := New(Deps{Events: greedyEvents{}, Zone: "<script>alert(3)</script>", Version: "v\x00x"})
	rec := reqWith(h, "/", "127.0.0.1", nil)
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert") {
		t.Error("dashboard contains unescaped script")
	}
	if strings.ContainsAny(body, "\x00\x1b\u202e\u200b") {
		t.Error("dashboard contains control/bidi characters")
	}
	if len(body) > 64<<10 {
		t.Errorf("dashboard body = %d bytes, provider cap/truncation failed", len(body))
	}

	rec = reqWith(h, "/api/events?limit=5", "127.0.0.1", nil)
	body = rec.Body.String()
	if strings.Contains(body, "<script>") {
		t.Error("JSON events contain unescaped <script> (HTML escaping off?)")
	}
	if n := strings.Count(body, `"path"`); n != 5 {
		t.Errorf("api returned %d events, want provider capped at 5", n)
	}
}

func TestTightenedHeaders(t *testing.T) {
	h := New(Deps{})
	rec := reqWith(h, "/", "127.0.0.1", nil)
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "form-action 'none'", "object-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
	if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Errorf("CORP = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	// 403 responses carry the same headers.
	rec = reqWith(h, "/", "evil.example.com", nil)
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("403 response missing CSP")
	}
}
