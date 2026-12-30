package tests

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// mixedGate classifies traffic the way the real rules/detect modules
// are expected to, deterministically by path and user agent, so load
// tests can assert exact verdict counts under concurrency:
//
//   - /.env probes            -> Block
//   - scanner UA, unverified  -> Challenge
//   - everything else         -> Allow
func mixedGate() *FakeModule {
	return FuncModule("fake-mixed-gate", func(_ context.Context, rc *core.RequestContext) core.Decision {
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

// loadClient is tuned for many keep-alive connections to one host so
// benchmarks measure the harness pipeline, not TCP/TLS setup churn.
func loadClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     30 * time.Second,
		},
		Timeout: 30 * time.Second,
	}
}

func startLoadHarness(tb testing.TB) (*httptest.Server, *DummyUpstream, *FakeModule) {
	tb.Helper()
	upstream := NewDummyUpstream()
	tb.Cleanup(upstream.Close)
	gate := mixedGate()
	h := &Harness{
		Zone:    "example.com",
		Sites:   map[string]string{"www.example.com": upstream.URL()},
		Modules: []core.Module{gate, AllowModule("fake-allow")},
	}
	srv := httptest.NewServer(h)
	tb.Cleanup(srv.Close)
	return srv, upstream, gate
}

// doRequest issues one request and fully drains the body so the
// connection returns to the pool. It returns the status code and the
// X-YingShield-Action header (empty for proxied requests).
func doRequest(client *http.Client, baseURL, host, path, ua string) (int, string, error) {
	req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
	if err != nil {
		return 0, "", err
	}
	req.Host = host
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, resp.Header.Get("X-YingShield-Action"), nil
}

const browserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"

// BenchmarkProxyPipelineAllow measures the full allow path: host
// routing, module pipeline, reverse proxy to the dummy upstream.
func BenchmarkProxyPipelineAllow(b *testing.B) {
	srv, upstream, _ := startLoadHarness(b)
	client := loadClient()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		code, _, err := doRequest(client, srv.URL, "www.example.com", "/hello", browserUA)
		if err != nil {
			b.Fatal(err)
		}
		if code != http.StatusOK {
			b.Fatalf("status = %d, want 200", code)
		}
	}
	b.StopTimer()
	if got := upstream.Hits(); got != int64(b.N) {
		b.Fatalf("upstream hits = %d, want %d", got, b.N)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}

// BenchmarkProxyPipelineBlocked measures the reject path: the
// pipeline blocks and the upstream is never contacted.
func BenchmarkProxyPipelineBlocked(b *testing.B) {
	srv, upstream, _ := startLoadHarness(b)
	client := loadClient()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		code, action, err := doRequest(client, srv.URL, "www.example.com", "/.env", browserUA)
		if err != nil {
			b.Fatal(err)
		}
		if code != http.StatusForbidden || action != "block" {
			b.Fatalf("status = %d action = %q, want 403 block", code, action)
		}
	}
	b.StopTimer()
	if got := upstream.Hits(); got != 0 {
		b.Fatalf("blocked requests reached upstream %d times", got)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}

// BenchmarkProxyPipelineMixed rotates normal / scanner / probe /
// unknown-host traffic in a fixed 6:2:1:1 ratio, like a site under
// background AI-automated scanning with real users mixed in.
func BenchmarkProxyPipelineMixed(b *testing.B) {
	srv, upstream, _ := startLoadHarness(b)
	client := loadClient()
	type shape struct {
		host, path, ua string
		want           int
	}
	shapes := []shape{
		{"www.example.com", "/", browserUA, http.StatusOK},
		{"www.example.com", "/products", browserUA, http.StatusOK},
		{"www.example.com", "/about", browserUA, http.StatusOK},
		{"www.example.com", "/api/items", browserUA, http.StatusOK},
		{"www.example.com", "/blog/post-1", browserUA, http.StatusOK},
		{"www.example.com", "/static/app.css", browserUA, http.StatusOK},
		{"www.example.com", "/", "Nuclei - Open-source project", http.StatusForbidden},
		{"www.example.com", "/admin", "sqlmap/1.8", http.StatusForbidden},
		{"www.example.com", "/.env", browserUA, http.StatusForbidden},
		{"evil.example.net", "/", browserUA, http.StatusNotFound},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := shapes[i%len(shapes)]
		code, _, err := doRequest(client, srv.URL, s.host, s.path, s.ua)
		if err != nil {
			b.Fatal(err)
		}
		if code != s.want {
			b.Fatalf("iter %d (%s %s): status = %d, want %d", i, s.host, s.path, code, s.want)
		}
	}
	b.StopTimer()
	// 6 of every 10 shapes are allowed through to the upstream.
	wantHits := int64(b.N / len(shapes) * 6)
	for i := 0; i < b.N%len(shapes); i++ {
		if shapes[i].want == http.StatusOK {
			wantHits++
		}
	}
	if got := upstream.Hits(); got != wantHits {
		b.Fatalf("upstream hits = %d, want %d", got, wantHits)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}

// BenchmarkProxyPipelineParallelAllow measures allow-path throughput
// under parallel load (GOMAXPROCS workers).
func BenchmarkProxyPipelineParallelAllow(b *testing.B) {
	srv, upstream, _ := startLoadHarness(b)
	client := loadClient()
	var failures atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			code, _, err := doRequest(client, srv.URL, "www.example.com", "/hello", browserUA)
			if err != nil || code != http.StatusOK {
				failures.Add(1)
			}
		}
	})
	b.StopTimer()
	if got := failures.Load(); got != 0 {
		b.Fatalf("%d parallel requests failed", got)
	}
	if got := upstream.Hits(); got != int64(b.N) {
		b.Fatalf("upstream hits = %d, want %d", got, b.N)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}

// TestConcurrentMixedTraffic hammers the harness from many goroutines
// with a deterministic traffic mix and asserts exact verdict counts,
// zero transport errors, and that only allowed traffic reaches the
// upstream. Run with -race it also proves the harness, fake modules
// and dummy upstream are concurrency-safe.
func TestConcurrentMixedTraffic(t *testing.T) {
	srv, upstream, gate := startLoadHarness(t)
	client := loadClient()

	const workers = 32
	const perWorker = 50
	const total = workers * perWorker // 1600

	// Deterministic mix by global index mod 10:
	// 0-5 normal (200), 6-7 scanner (403 challenge),
	// 8 .env probe (403 block), 9 unknown host (404).
	var allowed, challenged, blocked, unknown, failures atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				idx := w*perWorker + i
				var host, path, ua string
				var wantCode int
				var wantAction string
				var counter *atomic.Int64
				switch idx % 10 {
				case 6, 7:
					host, path, ua = "www.example.com", "/", "Nuclei - Open-source project"
					wantCode, wantAction, counter = http.StatusForbidden, "challenge", &challenged
				case 8:
					host, path, ua = "www.example.com", "/.env", browserUA
					wantCode, wantAction, counter = http.StatusForbidden, "block", &blocked
				case 9:
					host, path, ua = "evil.example.net", "/", browserUA
					wantCode, wantAction, counter = http.StatusNotFound, "unknown_host", &unknown
				default:
					host, path, ua = "www.example.com", fmt.Sprintf("/page-%d", idx%7), browserUA
					wantCode, wantAction, counter = http.StatusOK, "", &allowed
				}
				code, action, err := doRequest(client, srv.URL, host, path, ua)
				if err != nil || code != wantCode || action != wantAction {
					failures.Add(1)
					t.Errorf("idx %d: code=%d action=%q err=%v, want %d %q",
						idx, code, action, err, wantCode, wantAction)
					continue
				}
				counter.Add(1)
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)

	if got := failures.Load(); got != 0 {
		t.Fatalf("%d/%d requests failed or misclassified", got, total)
	}
	want := map[string]int64{
		"allowed":    total * 6 / 10,
		"challenged": total * 2 / 10,
		"blocked":    total * 1 / 10,
		"unknown":    total * 1 / 10,
	}
	got := map[string]int64{
		"allowed":    allowed.Load(),
		"challenged": challenged.Load(),
		"blocked":    blocked.Load(),
		"unknown":    unknown.Load(),
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %d, want %d", k, got[k], w)
		}
	}
	if hits := upstream.Hits(); hits != want["allowed"] {
		t.Errorf("upstream hits = %d, want %d (only allowed traffic)", hits, want["allowed"])
	}
	// Unknown-host requests are rejected before the pipeline runs.
	if calls := gate.Calls(); calls != int64(total)-want["unknown"] {
		t.Errorf("gate calls = %d, want %d", calls, int64(total)-want["unknown"])
	}
	t.Logf("concurrent mixed traffic: %d requests, %d workers, %s elapsed, %.0f req/s",
		total, workers, elapsed.Round(time.Millisecond),
		float64(total)/elapsed.Seconds())
}

// TestChallengeFlowE2ERehearsal walks the full human-verification
// loop a real client takes through the original PoW challenge:
//
//  1. scanner-like client without a cookie -> challenged, upstream untouched
//  2. client solves the challenge and receives the verified cookie
//     (simulated here by setting the harness cookie, as the real
//     challenge endpoint's Set-Cookie would)
//  3. same client retries with the cookie -> proxied through
//  4. forged/expired cookie value -> challenged again
//  5. cookie dropped -> challenged again; normal browser unaffected
func TestChallengeFlowE2ERehearsal(t *testing.T) {
	srv, upstream, _ := startLoadHarness(t)
	client := loadClient()
	const scannerUA = "Nuclei - Open-source project"

	request := func(ua string, cookie *http.Cookie) (int, string, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "www.example.com"
		req.Header.Set("User-Agent", ua)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header.Get("X-YingShield-Action"), string(body)
	}

	// 1. No cookie: challenged before reaching the upstream.
	code, action, _ := request(scannerUA, nil)
	if code != http.StatusForbidden || action != "challenge" {
		t.Fatalf("step 1: code=%d action=%q, want 403 challenge", code, action)
	}
	if hits := upstream.Hits(); hits != 0 {
		t.Fatalf("step 1: challenged request reached upstream %d times", hits)
	}

	// 2+3. Solved challenge -> verified cookie -> same request passes.
	verified := &http.Cookie{Name: VerifiedCookie, Value: "1"}
	code, action, body := request(scannerUA, verified)
	if code != http.StatusOK || action != "" {
		t.Fatalf("step 3: code=%d action=%q, want 200 proxied", code, action)
	}
	if !strings.Contains(body, `"service":"dummy-upstream"`) {
		t.Errorf("step 3: body = %s, want upstream echo", body)
	}
	if hits := upstream.Hits(); hits != 1 {
		t.Fatalf("step 3: upstream hits = %d, want 1", hits)
	}

	// 4. Forged cookie value does not verify.
	forged := &http.Cookie{Name: VerifiedCookie, Value: "forged"}
	code, action, _ = request(scannerUA, forged)
	if code != http.StatusForbidden || action != "challenge" {
		t.Fatalf("step 4: code=%d action=%q, want 403 challenge", code, action)
	}

	// 5. Cookie dropped (expired/cleared): challenged again, while a
	// normal browser UA still passes without any cookie.
	code, action, _ = request(scannerUA, nil)
	if code != http.StatusForbidden || action != "challenge" {
		t.Fatalf("step 5: code=%d action=%q, want 403 challenge", code, action)
	}
	code, _, _ = request(browserUA, nil)
	if code != http.StatusOK {
		t.Fatalf("step 5: browser code=%d, want 200", code)
	}
	if hits := upstream.Hits(); hits != 2 {
		t.Fatalf("final upstream hits = %d, want 2 (verified + browser)", hits)
	}
}
