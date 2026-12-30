package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/aidefense"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
)

// The panel must never show "not wired" for a stage cmd built:
// off is reported as off, local heuristic fallback as degraded.
func TestAIStatusAdapterOff(t *testing.T) {
	cfg := config.DefaultAIDefense()
	cfg.Enabled = false
	status := aiStatusAdapter{cfg: cfg, module: aidefense.New(cfg)}.AIStatus()
	if !status.Configured || status.Enabled {
		t.Fatalf("off status = %+v, want configured and disabled", status)
	}
	if status.Provider != "" || status.Triggered != 0 || status.Calls != 0 {
		t.Fatalf("off status carries provider/counters: %+v", status)
	}
	if !strings.Contains(status.ResourceSummary, "off") {
		t.Fatalf("resource summary should say off: %q", status.ResourceSummary)
	}

	cfg = config.DefaultAIDefense()
	cfg.Mode = config.AIModeOff
	status = aiStatusAdapter{cfg: cfg, module: aidefense.New(cfg)}.AIStatus()
	if status.Enabled || status.Mode != "off" {
		t.Fatalf("mode-off status = %+v, want disabled/off", status)
	}
}

func TestAIStatusAdapterLocalDegraded(t *testing.T) {
	// Pin local-model paths at nonexistent files so the module
	// deterministically degrades to the heuristic, whatever is
	// installed on the test machine.
	t.Setenv("YINGSHIELD_LOCAL_MODEL_PATH", "/nonexistent/yingshield-test/model.onnx")
	t.Setenv("YINGSHIELD_LOCAL_MODEL_VOCAB_PATH", "/nonexistent/yingshield-test/vocab.txt")
	cfg := config.DefaultAIDefense()
	module := aidefense.New(cfg)
	if module == nil {
		t.Fatal("default AI defense module is nil")
	}
	status := aiStatusAdapter{cfg: cfg, module: module}.AIStatus()
	if !status.Configured || !status.Enabled || status.Mode != "local" {
		t.Fatalf("local status = %+v, want configured/enabled/local", status)
	}
	if status.Model != string(config.AIModelClassifier) || status.ModelPinned {
		t.Fatalf("model = %q pinned=%v, want classifier tier, unpinned", status.Model, status.ModelPinned)
	}
	// No local model can run here (default build / no model file):
	// the panel must say degraded with the heuristic reason, not
	// "running".
	if !status.Degraded || !strings.Contains(status.DegradedReason, "heuristic") {
		t.Fatalf("local status degraded=%v reason=%q, want heuristic fallback disclosed", status.Degraded, status.DegradedReason)
	}
	if !strings.Contains(status.Provider, "heuristic") {
		t.Fatalf("provider = %q, want heuristic fallback named", status.Provider)
	}
	if status.FailMode == "" || status.UnknownAPIPolicy != string(config.UnknownAPIChallenge) {
		t.Fatalf("fail mode / unknown-API policy missing: %+v", status)
	}
	if status.ResourceSummary != cfg.ResourceSummary() {
		t.Fatalf("resource summary not mapped from config: %q", status.ResourceSummary)
	}
}

// Counters and endpoint inventory come from the live module, not
// from config: drive an unknown-API request through it and watch
// the adapter's numbers move.
func TestAIStatusAdapterCountersFromModule(t *testing.T) {
	cfg := config.DefaultAIDefense()
	module := aidefense.New(cfg)
	adapter := aiStatusAdapter{cfg: cfg, module: module}
	if got := adapter.AIStatus(); got.Triggered != 0 || got.EndpointCount != 0 {
		t.Fatalf("fresh status = %+v, want zero counters", got)
	}
	rc := &core.RequestContext{
		ClientIP: "203.0.113.7", Host: "example.com", Method: "POST",
		Path: "/api/v1/unknown-thing", ContentType: "application/json",
		Body: []byte(`{"q":"' OR 1=1 --"}`),
	}
	_ = module.Inspect(context.Background(), rc)
	status := adapter.AIStatus()
	if status.Triggered == 0 {
		t.Fatalf("unknown-API request did not move Triggered: %+v", status)
	}
	if status.Calls+status.CacheHits == 0 {
		t.Fatalf("triggered inspection recorded no call/cache hit: %+v", status)
	}
}

// Cloud mode with a valid key serves the cloud provider and is
// not degraded; cloud mode whose provider cannot be constructed
// falls back locally and the adapter must report that as degraded
// rather than parroting the configured cloud mode as healthy.
func TestAIStatusAdapterCloudFallbackDegraded(t *testing.T) {
	t.Setenv("YINGSHIELD_LOCAL_MODEL_PATH", "/nonexistent/yingshield-test/model.onnx")
	t.Setenv("YINGSHIELD_LOCAL_MODEL_VOCAB_PATH", "/nonexistent/yingshield-test/vocab.txt")
	cfg := config.DefaultAIDefense()
	cfg.Mode = config.AIModeCloud
	cfg.CloudAPIKey = "test-key"
	module := aidefense.New(cfg)
	if module == nil {
		t.Fatal("cloud AI defense module is nil")
	}
	status := aiStatusAdapter{cfg: cfg, module: module}.AIStatus()
	if status.Mode != "cloud" || !status.Enabled {
		t.Fatalf("cloud status = %+v, want enabled/cloud", status)
	}
	if status.Model == "" || status.ModelPinned {
		t.Fatalf("cloud model = %q pinned=%v, want named, unpinned", status.Model, status.ModelPinned)
	}
	// Whatever provider actually serves must be reflected honestly:
	// heuristic/degraded serving <=> degraded with a reason. With
	// a valid key the cloud provider constructs, so this is the
	// healthy cloud path.
	provider := module.AIStats().Provider
	degradedServing := strings.Contains(provider, "heuristic") ||
		strings.Contains(provider, "degraded")
	if status.Degraded != degradedServing {
		t.Fatalf("degraded=%v but serving provider=%q", status.Degraded, provider)
	}
	if provider != "cloud-yingguang" || status.Degraded {
		t.Fatalf("valid cloud key: provider=%q degraded=%v, want cloud-yingguang/false",
			provider, status.Degraded)
	}

	// Invalid key: construction fails, local heuristic serves,
	// and the status must say degraded with the reason — never
	// cloud-healthy.
	cfg.CloudAPIKey = "bad key with spaces"
	module = aidefense.New(cfg)
	status = aiStatusAdapter{cfg: cfg, module: module}.AIStatus()
	if !status.Degraded || !strings.Contains(status.DegradedReason, "degraded") ||
		!strings.Contains(status.DegradedReason, "heuristic") {
		t.Fatalf("invalid cloud key: degraded=%v reason=%q, want degraded heuristic disclosed",
			status.Degraded, status.DegradedReason)
	}
	if strings.HasPrefix(status.Provider, "cloud") {
		t.Fatalf("invalid cloud key: provider %q claims cloud", status.Provider)
	}
}

// End to end: buildHandlers wires the adapter into the panel, so
// /api/stats carries a configured AI status instead of not_wired.
func TestPanelAIStatusWired(t *testing.T) {
	cfg := config.Defaults()
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: "http://127.0.0.1:1"}},
	}}
	_, panelHandler, _, err := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"), "")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/stats", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	panelHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("panel stats code=%d body=%q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "not_wired") {
		t.Fatalf("panel still reports AI not wired: %s", body)
	}
	if !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"mode":"local"`) {
		t.Fatalf("panel stats missing configured local AI status: %s", body)
	}
}

// End to end: buildHandlers wires proxy.WithPostResponse, so a
// proxied 200 API response is learned status-aware (shadow
// candidate visible in panel stats) without Inspect learning
// anything status-blind.
func TestPostResponseWiredEndToEnd(t *testing.T) {
	t.Setenv("YINGSHIELD_LOCAL_MODEL_PATH", "/nonexistent/yingshield-test/model.onnx")
	t.Setenv("YINGSHIELD_LOCAL_MODEL_VOCAB_PATH", "/nonexistent/yingshield-test/vocab.txt")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := config.Defaults()
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: upstream.URL}},
	}}
	// Score-only unknown-API policy lets the request reach the
	// upstream so the learned sample carries a real 200.
	cfg.AIDefense.UnknownAPIPolicy = config.UnknownAPIScore
	proxyHandler, panelHandler, _, err := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"), "")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/v1/widgets", nil)
	req.Host = "example.com"
	req.RemoteAddr = "203.0.113.7:1234"
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxied status = %d body=%q, want 200", rec.Code, rec.Body.String())
	}

	statsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/stats", nil)
	statsReq.RemoteAddr = "127.0.0.1:1234"
	statsRec := httptest.NewRecorder()
	panelHandler.ServeHTTP(statsRec, statsReq)
	if body := statsRec.Body.String(); !strings.Contains(body, `"shadow_endpoint_count":1`) {
		t.Fatalf("post-response learning not wired; stats = %s", body)
	}
}
