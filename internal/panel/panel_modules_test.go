package panel

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeGeo struct{ snap GeoSnapshot }

func (f fakeGeo) GeoSnapshot() GeoSnapshot { return f.snap }

type fakeConfig struct {
	snap    ConfigSnapshot
	applied []ConfigPatch
	err     error
}

func (f *fakeConfig) Config() ConfigSnapshot { return f.snap }
func (f *fakeConfig) ApplyConfig(p ConfigPatch) (ConfigApplyResult, error) {
	if f.err != nil {
		return ConfigApplyResult{}, f.err
	}
	f.applied = append(f.applied, p)
	return ConfigApplyResult{Message: "applied", Config: f.snap}, nil
}

func postConfig(t *testing.T, h http.Handler, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
	req.Host = "127.0.0.1:8081"
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	h.ServeHTTP(rec, req)
	return rec
}

// csrfFromDashboard extracts the embedded CSRF token the way the
// browser JS does.
func csrfFromDashboard(t *testing.T, h http.Handler) string {
	t.Helper()
	body := get(t, h, "/").Body.String()
	const marker = `name="yingshield-csrf" content="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatal("dashboard missing csrf meta")
	}
	rest := body[i+len(marker):]
	return rest[:strings.Index(rest, `"`)]
}

func TestConfigApplyGuards(t *testing.T) {
	store := &fakeConfig{snap: ConfigSnapshot{Level: "medium", Ruleset: "filtered"}}
	h := New(Deps{Config: store})
	token := csrfFromDashboard(t, h)
	if len(token) != 64 {
		t.Fatalf("csrf token length = %d", len(token))
	}

	// No CSRF token: refused even from loopback.
	if rec := postConfig(t, h, `{"level":"high"}`, nil); rec.Code != http.StatusForbidden {
		t.Errorf("no csrf = %d, want 403", rec.Code)
	}
	// Wrong token.
	if rec := postConfig(t, h, `{"level":"high"}`,
		map[string]string{"X-YingShield-CSRF": strings.Repeat("0", 64)}); rec.Code != http.StatusForbidden {
		t.Errorf("wrong csrf = %d, want 403", rec.Code)
	}
	// Cross-site fetch tag.
	if rec := postConfig(t, h, `{"level":"high"}`, map[string]string{
		"X-YingShield-CSRF": token, "Sec-Fetch-Site": "cross-site",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site = %d, want 403", rec.Code)
	}
	// Foreign Origin.
	if rec := postConfig(t, h, `{"level":"high"}`, map[string]string{
		"X-YingShield-CSRF": token, "Origin": "https://evil.example.com",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("foreign origin = %d, want 403", rec.Code)
	}
	// Unknown (fine-grained / secret) fields are rejected outright.
	for _, body := range []string{
		`{"challenge_secret":"x"}`,
		`{"panel_token":"x"}`,
		`{"cloud_api_key":"x"}`,
		`{"rule_threshold":42}`,
	} {
		if rec := postConfig(t, h, body, map[string]string{"X-YingShield-CSRF": token}); rec.Code != http.StatusBadRequest {
			t.Errorf("patch %s = %d, want 400", body, rec.Code)
		}
	}
	// Enum allowlist.
	if rec := postConfig(t, h, `{"level":"paranoid"}`,
		map[string]string{"X-YingShield-CSRF": token}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad level = %d, want 400", rec.Code)
	}
	if rec := postConfig(t, h, `{"ai_mode":"custom-endpoint"}`,
		map[string]string{"X-YingShield-CSRF": token}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad ai_mode = %d, want 400", rec.Code)
	}
	// Wildcards are commercial, rejected with that wording.
	rec := postConfig(t, h, `{"sites":[{"host":"*.example.com","upstream":"http://127.0.0.1:8080"}]}`,
		map[string]string{"X-YingShield-CSRF": token})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "commercial") {
		t.Errorf("wildcard = %d %s", rec.Code, rec.Body.String())
	}
	// Over-limit: 11 hostnames rejected, store never called, so
	// existing sites cannot be dropped to make room.
	sites := make([]string, 11)
	for i := range sites {
		sites[i] = `{"host":"h` + string(rune('a'+i)) + `.example.com","upstream":"http://127.0.0.1:8080"}`
	}
	rec = postConfig(t, h, `{"sites":[`+strings.Join(sites, ",")+`]}`,
		map[string]string{"X-YingShield-CSRF": token})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "existing sites are unchanged") {
		t.Errorf("over-limit = %d %s", rec.Code, rec.Body.String())
	}
	if len(store.applied) != 0 {
		t.Fatalf("store called %d times for rejected patches", len(store.applied))
	}

	// Happy path.
	rec = postConfig(t, h, `{"level":"high","ruleset":"filtered"}`,
		map[string]string{"X-YingShield-CSRF": token, "Origin": "http://127.0.0.1:8081"})
	if rec.Code != http.StatusOK {
		t.Fatalf("apply = %d %s", rec.Code, rec.Body.String())
	}
	if len(store.applied) != 1 || *store.applied[0].Level != "high" {
		t.Errorf("applied = %+v", store.applied)
	}

	// Store validation errors surface as 400 with the message.
	store.err = errors.New("config: invalid level")
	if rec := postConfig(t, h, `{"level":"low"}`,
		map[string]string{"X-YingShield-CSRF": token}); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "invalid level") {
		t.Errorf("store error = %d %s", rec.Code, rec.Body.String())
	}
}

func TestConfigNotWiredIsReadOnly(t *testing.T) {
	h := New(Deps{})
	body := get(t, h, "/").Body.String()
	if !strings.Contains(body, "配置存储未接线") {
		t.Error("dashboard should say config store not wired")
	}
	token := csrfFromDashboard(t, h)
	if rec := postConfig(t, h, `{"level":"high"}`,
		map[string]string{"X-YingShield-CSRF": token}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("unwired apply = %d, want 503", rec.Code)
	}
	var out struct {
		Config ConfigSnapshot `json:"config"`
	}
	if err := json.Unmarshal(get(t, h, "/api/config").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Config.Configured {
		t.Error("unwired config must report configured=false")
	}
}

func TestGeoSnapshotSanitization(t *testing.T) {
	h := New(Deps{Geo: fakeGeo{GeoSnapshot{
		Source:      "离线数据库 DB-IP Lite（本地解析）",
		Attribution: "IP Geolocation by DB-IP", AttributionURL: "https://db-ip.com",
		ServerKnown: true, ServerLabel: "Beijing", ServerLat: 39.9, ServerLon: 116.4,
		Origins: []GeoOrigin{
			{Country: "United States", CountryCode: "us", Lat: 39.8, Lon: -98.6, Count: 50},
			{Country: "Nowhere", Lat: 999, Lon: 0, Count: 7},  // unplaceable
			{Country: "Empty", Lat: 0, Lon: 0, Count: 0},      // no attacks
			{Country: "<script>", Lat: 10, Lon: 10, Count: 3}, // escaped on render
		},
		UnknownCount: 5,
	}}})
	body := get(t, h, "/").Body.String()
	for _, want := range []string{"攻击地图", "United States", "离线解析，IP 不离开本机", "IP Geolocation by DB-IP", "https://db-ip.com", "地理未知"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard geo missing %q", want)
		}
	}
	if strings.Contains(body, "<script>") && !strings.Contains(body, "&lt;script&gt;") {
		t.Error("geo country not escaped")
	}
	var out struct {
		Geo GeoSnapshot `json:"geo"`
	}
	if err := json.Unmarshal(get(t, h, "/api/stats").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// Unplaceable origin's count joins unknown; empty origin dropped.
	if out.Geo.UnknownCount != 12 {
		t.Errorf("unknown = %d, want 12", out.Geo.UnknownCount)
	}
	if len(out.Geo.Origins) != 2 || out.Geo.Origins[0].CountryCode != "US" {
		t.Errorf("origins = %+v", out.Geo.Origins)
	}
	if out.Geo.WindowHours != 24 {
		t.Errorf("window = %d, want 24", out.Geo.WindowHours)
	}

	// No geo provider: basemap note, no invented points.
	body = get(t, New(Deps{}), "/").Body.String()
	if !strings.Contains(body, "地理数据未接入") || !strings.Contains(body, "默认离线优先，不联网查询任何 IP") {
		t.Error("unwired geo must say so honestly")
	}
}

func TestDashboardSections(t *testing.T) {
	h, _ := testHandler()
	body := get(t, h, "/").Body.String()
	for _, want := range []string{
		"概览", "站点", "Zone 列表", "子域名", "证书管理", "攻击事件", "规则", "AI 防御", "端点清单",
		"限流", "人机验证", "日志", "系统状态", "设置", "开源致谢",
		"总请求", "独立 IP", "请求趋势", "攻击地图", "攻击类型",
		"最近事件", "付费版",
		"/static/vendor/d3-geo.min.js", "/static/vendor/land-110m.js",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing section %q", want)
		}
	}
	// No prices, no popup upsell machinery.
	if strings.Contains(body, "¥") {
		t.Error("dashboard must not show prices or popup upsells")
	}
}

func TestVendorAssets(t *testing.T) {
	h, _ := testHandler()
	for path, want := range map[string]string{
		"/static/vendor/d3-geo.min.js":           "geoNaturalEarth1",
		"/static/vendor/topojson-client.min.js":  "topojson",
		"/static/vendor/land-110m.js":            "YingShieldLand110m",
		"/static/vendor/LICENSE-world-atlas.txt": "Michael Bostock",
	} {
		rec := get(t, h, path)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET %s = %d, want 200 containing %q", path, rec.Code, want)
		}
	}
	// Vendor assets sit behind the same guard.
	req := httptest.NewRequest(http.MethodGet, "/static/vendor/land-110m.js", nil)
	req.Host = "localhost"
	req.RemoteAddr = "203.0.113.5:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("vendor from remote without token = %d, want 403", rec.Code)
	}
	// Credits register the map libraries and basemap license.
	credits := get(t, h, "/credits").Body.String()
	for _, want := range []string{"d3-geo", "topojson-client", "world-atlas", "Natural Earth", "公有领域", "ISC"} {
		if !strings.Contains(credits, want) {
			t.Errorf("credits missing %q", want)
		}
	}
}

func TestEventSearchFilters(t *testing.T) {
	fe := &fakeEvents{events: []Event{
		{Time: time.Now(), Host: "api.example.com", ClientIP: "203.0.113.7", Method: "GET", Path: "/.env", Action: "block", Module: "rules", RuleID: "probe-dotenv"},
		{Time: time.Now(), Host: "www.example.com", ClientIP: "198.51.100.3", Method: "GET", Path: "/", Action: "allow"},
		{Time: time.Now(), Host: "api.example.com", ClientIP: "203.0.113.9", Method: "POST", Path: "/login", Action: "challenge", Module: "detect"},
	}}
	h := New(Deps{Events: fe})
	var out struct {
		Events      []Event `json:"events"`
		SampleScope int     `json:"sample_scope"`
	}
	rec := get(t, h, "/api/events?action=block")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Events) != 1 || out.Events[0].Path != "/.env" || out.SampleScope != 3 {
		t.Errorf("action filter = %+v scope %d", out.Events, out.SampleScope)
	}
	rec = get(t, h, "/api/events?q=login")
	out.Events = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Events) != 1 || out.Events[0].Action != "challenge" {
		t.Errorf("q filter = %+v", out.Events)
	}
	rec = get(t, h, "/api/events?host=api.example.com&ip=203.0.113.9")
	out.Events = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Events) != 1 || out.Events[0].Path != "/login" {
		t.Errorf("host+ip filter = %+v", out.Events)
	}
}

func TestCertificateStatusAndCoverage(t *testing.T) {
	now := time.Now().UTC()
	if got := certStatus(time.Time{}, now); got != "unknown" {
		t.Errorf("zero expiry = %q, want unknown", got)
	}
	if got := certStatus(now.Add(-time.Hour), now); got != "expired" {
		t.Errorf("past expiry = %q, want expired", got)
	}
	if got := certStatus(now.Add(10*24*time.Hour), now); got != "expiring" {
		t.Errorf("10d expiry = %q, want expiring", got)
	}
	if got := certStatus(now.Add(90*24*time.Hour), now); got != "valid" {
		t.Errorf("90d expiry = %q, want valid", got)
	}
	if !certCovers("*.example.com", "www.example.com") ||
		certCovers("*.example.com", "a.b.example.com") ||
		certCovers("*.example.com", "example.com") ||
		!certCovers("API.example.com", "api.example.com") {
		t.Error("wildcard/exact coverage matching wrong")
	}
	sites := []SiteView{{Host: "www.example.com"}, {Host: "blog.example.com"}}
	rows := certCoverage(sites, CertificateSnapshot{})
	if rows[0].Status != "unknown" || rows[1].Status != "unknown" {
		t.Errorf("unwired coverage must be unknown, got %+v", rows)
	}
	rows = certCoverage(sites, CertificateSnapshot{Configured: true, Certificates: []CertificateView{
		{Domains: []string{"*.example.com"}, Issuer: "CA", Status: "valid",
			NotAfter: now.Add(60 * 24 * time.Hour)},
	}})
	if rows[0].Status != "valid" || rows[1].Status != "valid" {
		t.Errorf("wildcard coverage = %+v, want valid", rows)
	}
	rows = certCoverage(sites, CertificateSnapshot{Configured: true})
	if rows[0].Status != "uncovered" {
		t.Errorf("wired but no cert = %q, want uncovered", rows[0].Status)
	}
}
