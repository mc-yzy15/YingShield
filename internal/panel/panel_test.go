package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type fakeStats struct{ stats Stats }

func (f fakeStats) Stats() Stats { return f.stats }

type fakeEvents struct {
	events    []Event
	lastLimit int
}

func (f *fakeEvents) Events(limit int) []Event {
	f.lastLimit = limit
	if limit < len(f.events) {
		return f.events[:limit]
	}
	return f.events
}

func testHandler() (http.Handler, *fakeEvents) {
	fe := &fakeEvents{events: []Event{
		{
			Time:     time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC),
			Host:     "api.example.com",
			ClientIP: "203.0.113.7",
			Method:   "GET",
			Path:     "/.env",
			Action:   core.ActionBlock.String(),
			Module:   "rules",
			RuleID:   "probe-dotenv",
			Reason:   "config file probe",
			Score:    80,
		},
		{
			Time:     time.Date(2026, 12, 30, 20, 1, 0, 0, time.UTC),
			Host:     "example.com",
			ClientIP: "198.51.100.3",
			Method:   "GET",
			Path:     "/<script>alert(1)</script>",
			Action:   core.ActionChallenge.String(),
			Reason:   "automation suspected",
		},
	}}
	h := New(Deps{
		Stats:   fakeStats{Stats{TotalRequests: 100, Allowed: 80, Blocked: 12, Challenged: 5, RateLimited: 2, Logged: 1}},
		Events:  fe,
		Zone:    "example.com",
		Level:   core.LevelMedium,
		Version: "v0.1.0",
	})
	return h, fe
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "127.0.0.1:8081" // unauthenticated panel is loopback only
	req.RemoteAddr = "127.0.0.1:54321"
	h.ServeHTTP(rec, req)
	return rec
}

func TestDashboard(t *testing.T) {
	h, _ := testHandler()
	rec := get(t, h, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"YingShield", "example.com", "medium",
		"100", "12", "api.example.com", "/.env", "block",
		"/static/panel.css", "/static/panel.js",
		"本项目由瀛光 AI 赞助", "https://ai.yzy15.dpdns.org",
		"/credits",
		// AI status section is always present; with no provider
		// wired it must say so instead of showing healthy zeros.
		"AI 防御", "未接线",
		// Events distinguish module/rule/score, time labelled UTC.
		"时间 (UTC)", "rules", "probe-dotenv", "80",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	if strings.Contains(body, "linear-gradient") || strings.Contains(body, "radial-gradient") {
		t.Error("dashboard must not use gradients")
	}
	// Event fields are attacker-controlled; they must be escaped.
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("dashboard contains unescaped event path")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("dashboard should contain escaped event path")
	}
}

func TestAPIStats(t *testing.T) {
	h, _ := testHandler()
	rec := get(t, h, "/api/stats")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out struct {
		Zone            string   `json:"zone"`
		ProtectionLevel string   `json:"protection_level"`
		Version         string   `json:"version"`
		Stats           Stats    `json:"stats"`
		AI              AIStatus `json:"ai"`
		GeneratedAt     string   `json:"generated_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Zone != "example.com" || out.ProtectionLevel != "medium" || out.Version != "v0.1.0" {
		t.Errorf("meta = %+v", out)
	}
	if out.Stats.TotalRequests != 100 || out.Stats.Blocked != 12 || out.Stats.Challenged != 5 {
		t.Errorf("stats = %+v", out.Stats)
	}
	if out.GeneratedAt == "" {
		t.Error("generated_at empty")
	}
	// No AI provider in testHandler: reported as not wired, not off.
	if out.AI.Configured || out.AI.State != "not_wired" || out.AI.Mode != "unknown" {
		t.Errorf("ai = %+v, want not_wired", out.AI)
	}
}

type fakeRuntime struct{ snap RuntimeSnapshot }

func (f fakeRuntime) Runtime() RuntimeSnapshot { return f.snap }

type fakeInventory struct{ snap InventorySnapshot }

func (f fakeInventory) Inventory() InventorySnapshot { return f.snap }

func TestAIStatusDisplay(t *testing.T) {
	h := New(Deps{Runtime: fakeRuntime{RuntimeSnapshot{AI: AIStatus{
		Enabled: true, Mode: "cloud", Provider: "cloud (Yingguang-provided)",
		Model: "bert-base-uncased-webattack", ModelPinned: false,
		Degraded: true, DegradedReason: "local heuristic fallback (BERT engine not yet wired)",
		FailMode: "fail_challenge", UnknownAPIPolicy: "challenge",
		EndpointCount: 42, ShadowEndpointCount: 3,
		ResourceSummary: "billed per call (estimate)",
		Triggered:       10, Calls: 7, CacheHits: 2, BudgetRejected: 1,
		Errors: 1, Timeouts: 1, Blocks: 2, Challenges: 3, CacheEntries: 5,
	}}}})
	body := get(t, h, "/").Body.String()
	for _, want := range []string{
		"AI 防御", "降级运行", "cloud", "bert-base-uncased-webattack", "未钉版",
		"fail_challenge", "42", "离开本机", "按次计费", "资源估算",
		"AI 触发", "预算拒绝", "超时",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard AI section missing %q", want)
		}
	}
	var out struct {
		AI AIStatus `json:"ai"`
	}
	rec := get(t, h, "/api/stats")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !out.AI.Configured || out.AI.State != "degraded" || out.AI.Triggered != 10 ||
		out.AI.BudgetRejected != 1 || out.AI.ShadowEndpointCount != 3 {
		t.Errorf("ai = %+v", out.AI)
	}

	// Explicitly off is distinct from not wired.
	hOff := New(Deps{Runtime: fakeRuntime{RuntimeSnapshot{AI: AIStatus{Enabled: false, Mode: "off"}}}})
	if body := get(t, hOff, "/").Body.String(); !strings.Contains(body, "已关闭") ||
		strings.Contains(body, "AI 防御状态未接线") {
		t.Error("off AI should render 已关闭 without 未接线")
	}
}

func TestAPIEventsLimit(t *testing.T) {
	h, fe := testHandler()

	rec := get(t, h, "/api/events?limit=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out struct {
		Events []Event `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Events) != 1 || out.Events[0].Path != "/.env" {
		t.Errorf("events = %+v", out.Events)
	}
	if fe.lastLimit != 1 {
		t.Errorf("lister limit = %d, want 1", fe.lastLimit)
	}

	// Oversized limits are clamped, invalid limits rejected.
	get(t, h, "/api/events?limit=9999")
	if fe.lastLimit != 200 {
		t.Errorf("clamped limit = %d, want 200", fe.lastLimit)
	}
	if rec := get(t, h, "/api/events?limit=-1"); rec.Code != http.StatusBadRequest {
		t.Errorf("negative limit status = %d, want 400", rec.Code)
	}
	if rec := get(t, h, "/api/events?limit=abc"); rec.Code != http.StatusBadRequest {
		t.Errorf("non-numeric limit status = %d, want 400", rec.Code)
	}
}

func TestCredits(t *testing.T) {
	h, _ := testHandler()
	rec := get(t, h, "/credits")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"开源致谢",
		// The one truly integrated, Apache-obligated entry: locked
		// to the embedded version so it cannot be dropped or
		// downgraded to a mere reference unnoticed.
		"OWASP CRS", crsVersion, "4.32.0", "规则底座", "筛选转换", "不是完整的 CRS",
		"Trustwave", "THIRD_PARTY_NOTICES.md",
		"https://github.com/coreruleset/coreruleset",
		"ALTCHA", "MIT", "设计参照", "原创实现", "https://github.com/altcha-org/altcha",
		"Cap", "Apache-2.0", "功能参照", "https://github.com/tiagozip/cap",
		"Anubis", "机制参照", "https://github.com/TecharoHQ/anubis",
		// Model/engine candidates: named with author + repo, but
		// explicitly unpinned and not integrated/downloaded.
		"bert-base-uncased-webattack", "xxhama",
		"https://huggingface.co/xxhama/bert-base-uncased-webattack",
		"Qwen2.5-0.5B-Instruct-GGUF", "Qwen",
		"https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF",
		"onnxruntime_go", "yalue", "https://github.com/yalue/onnxruntime_go",
		"ONNX Runtime", "Microsoft", "https://github.com/microsoft/onnxruntime",
		"模型候选（未整合）", "引擎候选（未整合）", "尚未钉版", "unpinned", "未下载",
		"本项目由瀛光 AI 赞助", "https://ai.yzy15.dpdns.org",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("credits missing %q", want)
		}
	}
	// Human verification is original; ALTCHA is a design reference
	// only and must not be claimed as integrated. Likewise the
	// model/engine candidates must not be claimed as integrated
	// before they are pinned and actually wired.
	if strings.Contains(body, "整合使用") || strings.Contains(body, "已整合") {
		t.Errorf("credits must not claim ALTCHA/candidate integration")
	}
}

func TestHealthz(t *testing.T) {
	h, _ := testHandler()
	rec := get(t, h, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["ok"] != true {
		t.Errorf("healthz = %v", out)
	}
}

func TestNilDeps(t *testing.T) {
	h := New(Deps{})
	for _, path := range []string{"/", "/api/stats", "/api/events", "/credits", "/healthz"} {
		if rec := get(t, h, path); rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", path, rec.Code)
		}
	}
	rec := get(t, h, "/")
	if !strings.Contains(rec.Body.String(), "暂无事件") {
		t.Error("empty dashboard should say 暂无事件")
	}
	// Events must serialize as [] rather than null.
	rec = get(t, h, "/api/events")
	if !strings.Contains(rec.Body.String(), `"events":[]`) {
		t.Errorf("empty events body = %s", rec.Body.String())
	}
}

func TestMethodAndNotFound(t *testing.T) {
	h, _ := testHandler()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Host = "127.0.0.1:8081"
	req.RemoteAddr = "127.0.0.1:54321"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / status = %d, want 405", rec.Code)
	}
	if rec := get(t, h, "/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope status = %d, want 404", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h, _ := testHandler()
	rec := get(t, h, "/")
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") {
		t.Errorf("CSP = %q", got)
	}
}

// Frontend assets are separate embedded files served same-origin,
// behind the same guard as the pages.
func TestStaticAssets(t *testing.T) {
	h, _ := testHandler()
	rec := get(t, h, "/static/panel.css")
	if rec.Code != http.StatusOK {
		t.Fatalf("css status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("css Content-Type = %q", ct)
	}
	css := rec.Body.String()
	for _, want := range []string{"prefers-color-scheme", "color-scheme: light dark"} {
		if !strings.Contains(css, want) {
			t.Errorf("css missing %q", want)
		}
	}
	if strings.Contains(css, "linear-gradient") || strings.Contains(css, "radial-gradient") {
		t.Error("css must not use gradients")
	}
	rec = get(t, h, "/static/panel.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("js status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("js Content-Type = %q", ct)
	}
	// Static assets sit behind the same guard: token required when
	// configured, loopback-only otherwise.
	ht := New(Deps{AuthToken: "s3cret"})
	req := httptest.NewRequest(http.MethodGet, "/static/panel.css", nil)
	req.Host = "panel.example.com"
	req.RemoteAddr = "203.0.113.5:1234"
	rec = httptest.NewRecorder()
	ht.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("static css without token = %d, want 401", rec.Code)
	}
	req.Header.Set("Authorization", "Bearer s3cret")
	rec = httptest.NewRecorder()
	ht.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("static css with token = %d, want 200", rec.Code)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/static/panel.js", nil)
	req2.Host = "localhost"
	req2.RemoteAddr = "203.0.113.5:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req2)
	if rec.Code != http.StatusForbidden {
		t.Errorf("static js from remote without token = %d, want 403", rec.Code)
	}
	// No directory listing / traversal surface.
	for _, path := range []string{"/static/", "/static/../panel.go", "/static/web/dashboard.html"} {
		if rec := get(t, h, path); rec.Code == http.StatusOK {
			t.Errorf("GET %s = 200, want not served", path)
		}
	}
}
