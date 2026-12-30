package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reqWith(h http.Handler, path, host string, headers map[string]string) *httptest.ResponseRecorder {
	// Unauthenticated panel access is loopback-source only, so the
	// default test request comes from loopback (httptest defaults
	// RemoteAddr to the non-loopback 192.0.2.1).
	return reqFrom(h, path, host, "127.0.0.1:54321", headers)
}

func reqFrom(h http.Handler, path, host, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	req.RemoteAddr = remoteAddr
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

// Without a token, a forged loopback Host header from a remote
// source must not reach the panel: Host is client-controlled, so
// only a loopback RemoteAddr is served.
func TestUnauthenticatedRemoteAddrMustBeLoopback(t *testing.T) {
	h := New(Deps{})
	for _, path := range []string{"/", "/api/stats", "/api/events", "/credits"} {
		for _, host := range []string{"localhost", "127.0.0.1:8081", "[::1]:8081", "panel.localhost"} {
			if rec := reqFrom(h, path, host, "203.0.113.9:12345", nil); rec.Code != http.StatusForbidden {
				t.Errorf("remote forged host %q %s status = %d, want 403", host, path, rec.Code)
			}
		}
	}
	// An AllowedHosts entry does not help a remote source either.
	hAllowed := New(Deps{AllowedHosts: []string{"panel.internal"}})
	if rec := reqFrom(hAllowed, "/", "panel.internal", "203.0.113.9:12345", nil); rec.Code != http.StatusForbidden {
		t.Errorf("remote allowed-host status = %d, want 403", rec.Code)
	}
	if rec := reqFrom(hAllowed, "/", "panel.internal", "127.0.0.1:12345", nil); rec.Code != http.StatusOK {
		t.Errorf("loopback allowed-host status = %d, want 200", rec.Code)
	}
	// Loopback sources in their various spellings are served.
	for _, remote := range []string{"127.0.0.1:12345", "127.0.0.2:12345", "[::1]:12345", "[::ffff:127.0.0.1]:12345", "[::1%lo]:12345"} {
		if rec := reqFrom(h, "/", "localhost", remote, nil); rec.Code != http.StatusOK {
			t.Errorf("loopback source %q status = %d, want 200", remote, rec.Code)
		}
	}
	// Missing or unparseable source addresses fail closed.
	for _, remote := range []string{"", "garbage", "192.168.1.5:12345", "[fe80::1]:12345"} {
		if rec := reqFrom(h, "/", "localhost", remote, nil); rec.Code != http.StatusForbidden {
			t.Errorf("source %q status = %d, want 403", remote, rec.Code)
		}
	}
	// healthz stays reachable for monitoring and leaks nothing.
	if rec := reqFrom(h, "/healthz", "localhost", "203.0.113.9:12345", nil); rec.Code != http.StatusOK {
		t.Errorf("remote healthz status = %d, want 200", rec.Code)
	}
	// With a token, remote sources are served once authenticated;
	// without the token they get 401, not data.
	hToken := New(Deps{AuthToken: "correct horse battery staple"})
	if rec := reqFrom(hToken, "/", "panel.example.com", "203.0.113.9:12345",
		map[string]string{"Authorization": "Bearer correct horse battery staple"}); rec.Code != http.StatusOK {
		t.Errorf("remote with token status = %d, want 200", rec.Code)
	}
	if rec := reqFrom(hToken, "/", "localhost", "203.0.113.9:12345", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("remote forged host without token status = %d, want 401", rec.Code)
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
	for _, want := range []string{"default-src 'none'", "form-action 'none'", "object-src 'none'", "frame-ancestors 'none'", "style-src 'self'", "script-src 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP %q must serve assets same-origin, not unsafe-inline", csp)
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

// Event payloads are attacker-controlled and reflected into both the
// HTML dashboard and the JSON API. Every field must stay inert
// (escaped, never markup/attribute/script), display-spoofing
// characters must be stripped, and credential-shaped substrings in
// Path/Reason must be redacted rather than republished.
func TestEventPayloadReflectionAndRedaction(t *testing.T) {
	payload := `"><svg onload=alert(1)><script>alert(2)</script>`
	secret := "s3cr3t-value-1234567890"
	ev := Event{
		Host:     payload,
		ClientIP: payload,
		Method:   payload,
		Path:     "/reset/" + secret + "?token=" + secret + "&next=/" + payload,
		Action:   payload,
		Module:   payload,
		RuleID:   payload,
		Reason: "matched Authorization: Bearer " + secret +
			" api_key=" + secret + " user victim@example.com " + payload +
			" line\u2028sep\u2029zalgo a" + strings.Repeat("\u0301", 12),
		Score: 9999,
	}
	h := New(Deps{Events: &fakeEvents{events: []Event{ev}}})

	for _, path := range []string{"/", "/api/events"} {
		body := reqWith(h, path, "127.0.0.1", nil).Body.String()
		for _, bad := range []string{
			"<svg onload", "<script>alert", secret, "victim@example.com",
			"\u2028", "\u2029", strings.Repeat("\u0301", 3),
		} {
			if strings.Contains(body, bad) {
				t.Errorf("%s reflects %q unescaped/unredacted", path, bad)
			}
		}
		if !strings.Contains(body, "[redacted]") {
			t.Errorf("%s should show redaction marker", path)
		}
	}
	// Score is clamped to the 0..100 scale, time normalised to UTC.
	got := sanitizeEvent(Event{Score: -5})
	if got.Score != 0 {
		t.Errorf("negative score = %d, want 0", got.Score)
	}
	if got := sanitizeEvent(ev); got.Score != 100 {
		t.Errorf("oversized score = %d, want 100", got.Score)
	}
}
