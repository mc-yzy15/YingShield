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
		"prefers-color-scheme", "color-scheme: light dark",
		"本项目由瀛光 AI 赞助", "https://ai.yzy15.dpdns.org",
		"/credits",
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
		Zone            string `json:"zone"`
		ProtectionLevel string `json:"protection_level"`
		Version         string `json:"version"`
		Stats           Stats  `json:"stats"`
		GeneratedAt     string `json:"generated_at"`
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
		"ALTCHA", "MIT", "设计参照", "原创实现", "https://github.com/altcha-org/altcha",
		"Cap", "Apache-2.0", "功能参照", "https://github.com/tiagozip/cap",
		"Anubis", "机制参照", "https://github.com/TecharoHQ/anubis",
		"本项目由瀛光 AI 赞助", "https://ai.yzy15.dpdns.org",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("credits missing %q", want)
		}
	}
	// Human verification is original; ALTCHA is a design reference
	// only and must not be claimed as integrated.
	if strings.Contains(body, "整合使用") {
		t.Errorf("credits must not claim ALTCHA integration")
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
