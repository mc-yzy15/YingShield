package tests

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// scannerGate fakes the detect/rules behaviour the e2e matrix
// expects from the real modules: scanner user agents get challenged
// (unless already verified), .env probes get blocked outright.
func scannerGate() *FakeModule {
	return FuncModule("fake-detect", func(_ context.Context, rc *core.RequestContext) core.Decision {
		if strings.Contains(rc.Path, ".env") {
			return core.Decision{Action: core.ActionBlock, RuleID: "probe-env", Reason: ".env probe", Score: 80}
		}
		ua := strings.ToLower(rc.UserAgent)
		if !rc.Verified && (strings.Contains(ua, "nuclei") || strings.Contains(ua, "sqlmap")) {
			return core.Decision{Action: core.ActionChallenge, RuleID: "scanner-ua", Reason: "scanner user agent", Score: 60}
		}
		return core.Decision{Action: core.ActionAllow}
	})
}

func startHarness(t *testing.T, modules []core.Module, observation bool) (*httptest.Server, *DummyUpstream) {
	t.Helper()
	upstream := NewDummyUpstream()
	t.Cleanup(upstream.Close)
	h := &Harness{
		Zone:        "example.com",
		Sites:       map[string]string{"www.example.com": upstream.URL()},
		Modules:     modules,
		Observation: observation,
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, upstream
}

func get(t *testing.T, srv *httptest.Server, host, path, ua string, cookie bool) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if cookie {
		req.AddCookie(&http.Cookie{Name: VerifiedCookie, Value: "1"})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

// The tests below rehearse the planned e2e matrix (README.md) against
// fake modules. When the real proxy/pipeline/modules land, the same
// scenarios must pass against them unchanged.

func TestHarnessNormalPass(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{scannerGate()}, false)
	resp, body := get(t, srv, "www.example.com", "/hello?x=1", "Mozilla/5.0", false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"path":"/hello"`) || !strings.Contains(body, `"host":"www.example.com"`) {
		t.Errorf("upstream echo = %s", body)
	}
	if upstream.Hits() != 1 {
		t.Errorf("upstream hits = %d, want 1", upstream.Hits())
	}
}

func TestHarnessScannerUAChallenge(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{scannerGate()}, false)
	resp, _ := get(t, srv, "www.example.com", "/", "Nuclei - Open-source project", false)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 challenge", resp.StatusCode)
	}
	if got := resp.Header.Get("X-YingShield-Action"); got != "challenge" {
		t.Errorf("X-YingShield-Action = %q, want challenge", got)
	}
	if upstream.Hits() != 0 {
		t.Errorf("challenged request reached upstream %d times", upstream.Hits())
	}
}

func TestHarnessEnvProbeBlock(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{scannerGate()}, false)
	resp, _ := get(t, srv, "www.example.com", "/.env", "Mozilla/5.0", false)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 block", resp.StatusCode)
	}
	if got := resp.Header.Get("X-YingShield-Action"); got != "block" {
		t.Errorf("X-YingShield-Action = %q, want block", got)
	}
	if got := resp.Header.Get("X-YingShield-Rule"); got != "probe-env" {
		t.Errorf("X-YingShield-Rule = %q, want probe-env", got)
	}
	if upstream.Hits() != 0 {
		t.Errorf("blocked request reached upstream %d times", upstream.Hits())
	}
}

func TestHarnessRateLimit429(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{
		RateLimitModule("fake-ratelimit", "ip-burst", "too many requests"),
	}, false)
	resp, _ := get(t, srv, "www.example.com", "/login", "Mozilla/5.0", false)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("429 without Retry-After header")
	}
	if upstream.Hits() != 0 {
		t.Errorf("rate-limited request reached upstream %d times", upstream.Hits())
	}
}

func TestHarnessObservationModeLogOnly(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{scannerGate()}, true)
	resp, body := get(t, srv, "www.example.com", "/.env", "sqlmap/1.8", false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("observation mode status = %d, want 200 (log-only), body %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-YingShield-Observed-Action"); got != "block" {
		t.Errorf("X-YingShield-Observed-Action = %q, want block", got)
	}
	if upstream.Hits() != 1 {
		t.Errorf("observation mode upstream hits = %d, want 1", upstream.Hits())
	}
}

func TestHarnessUnknownHost404(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{scannerGate()}, false)
	resp, _ := get(t, srv, "evil.example.net", "/", "Mozilla/5.0", false)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if upstream.Hits() != 0 {
		t.Errorf("unknown-host request reached upstream %d times", upstream.Hits())
	}
}

func TestHarnessChallengeCookiePass(t *testing.T) {
	srv, upstream := startHarness(t, []core.Module{scannerGate()}, false)
	// Same scanner UA that gets challenged without a cookie passes
	// once it holds a valid challenge cookie.
	resp, _ := get(t, srv, "www.example.com", "/", "Nuclei - Open-source project", true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verified status = %d, want 200", resp.StatusCode)
	}
	if upstream.Hits() != 1 {
		t.Errorf("upstream hits = %d, want 1", upstream.Hits())
	}
}
