package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/rules"
)

func strptr(s string) *string { return &s }
func boolptr(b bool) *bool    { return &b }
func intptr(i int) *int       { return &i }

func TestSystemAdapterSnapshot(t *testing.T) {
	store := events.NewMemoryStore(2)
	for i := 0; i < 3; i++ {
		store.Add(events.Event{Time: time.Now(), Action: core.ActionAllow})
	}
	started := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	adapter := systemAdapter{
		version:     "9.9.9-test",
		startedAt:   started,
		listen:      ":8080",
		panelListen: "127.0.0.1:8081",
		ruleset:     "filtered",
		preset:      presetFor(core.LevelHigh),
		ownRules:    len(rules.DefaultRules()),
		crsRules:    124,
		crsVersion:  crsdata.CRSVersion,
		store:       store,
		now:         func() time.Time { return started.Add(90 * time.Second) },
	}
	s := adapter.SystemStatus()
	if !s.Configured || s.Version != "9.9.9-test" || !s.StartedAt.Equal(started) || s.UptimeSeconds != 90 {
		t.Fatalf("system identity = %+v", s)
	}
	if s.Listen != ":8080" || s.PanelListen != "127.0.0.1:8081" || s.Ruleset != "filtered" {
		t.Fatalf("system listen/ruleset = %+v", s)
	}
	// Preset values are derived from the level, not configured.
	preset := presetFor(core.LevelHigh)
	if s.RateLimitPerWindow != preset.rateLimit || s.RateWindowSeconds != 60 ||
		s.ChallengeDifficulty != preset.difficulty {
		t.Fatalf("preset derivation = %+v, want %+v", s, preset)
	}
	if s.OwnRuleCount != len(rules.DefaultRules()) || s.CRSRuleCount != 124 || s.CRSVersion != crsdata.CRSVersion {
		t.Fatalf("rule counts = %+v", s)
	}
	if s.EventCapacity != 2 || s.EventRetained != 2 || s.EventDropped != 1 {
		t.Fatalf("event occupancy = cap %d retained %d dropped %d, want 2/2/1",
			s.EventCapacity, s.EventRetained, s.EventDropped)
	}
}

func TestRuleCountsHonestWhenOff(t *testing.T) {
	own, crs, crsVersion := ruleCounts(nil, nil)
	if own != 0 || crs != 0 || crsVersion != "" {
		t.Fatalf("ruleset off counts = %d/%d/%q, want 0/0/empty", own, crs, crsVersion)
	}
	own, _, _ = ruleCounts(rules.Default(), nil)
	if own != len(rules.DefaultRules()) {
		t.Fatalf("own rule count = %d, want %d", own, len(rules.DefaultRules()))
	}
}

func TestEndpointAdapterSnapshot(t *testing.T) {
	registry := endpoint.NewRegistry(endpoint.DefaultConfig())
	if err := registry.Add(endpoint.Endpoint{
		Method: "GET", Path: "/api/users/{id}", Source: endpoint.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	// One API-shaped observation from one source stays a shadow
	// candidate (promotion needs multi-source evidence).
	registry.Observe(&core.RequestContext{
		Method: "POST", Path: "/api/widgets", ClientIP: "192.0.2.1",
		Headers: http.Header{"Content-Type": []string{"application/json"}},
	})
	snap := endpointAdapter{registry: registry}.EndpointSnapshot()
	if !snap.Configured || len(snap.Endpoints) != 1 || len(snap.Candidates) != 1 {
		t.Fatalf("snapshot = %+v", snap)
	}
	ep := snap.Endpoints[0]
	if ep.Method != "GET" || ep.Path != "/api/users/{id}" || ep.Source != "manual" {
		t.Fatalf("endpoint view = %+v", ep)
	}
	cand := snap.Candidates[0]
	if cand.Method != "POST" || cand.Path != "/api/widgets" || cand.Count != 1 || cand.Sources != 1 {
		t.Fatalf("candidate view = %+v", cand)
	}
	// Nil registry must not panic and must not invent entries.
	empty := endpointAdapter{}.EndpointSnapshot()
	if len(empty.Endpoints) != 0 || len(empty.Candidates) != 0 {
		t.Fatalf("nil registry snapshot = %+v", empty)
	}
}

func testStoreConfig() *config.Config {
	cfg := config.Defaults()
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: "http://127.0.0.1:9000"}},
	}}
	cfg.ChallengeSecret = "test-challenge-secret-at-least-32-chars"
	cfg.PanelToken = "test-panel-token-0123456789"
	cfg.AIDefense.CloudAPIKey = "test-cloud-key-preserve-me"
	return cfg
}

func TestConfigStoreApplyPersistsAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "yingshield.json")
	store := newConfigStore(path, testStoreConfig())

	snap := store.Config()
	if !snap.Configured || snap.Zone != "example.com" || len(snap.Sites) != 1 ||
		snap.Level != "medium" || snap.Ruleset != "filtered" || snap.MaxSites != config.MaxSites {
		t.Fatalf("snapshot = %+v", snap)
	}

	sites := []panel.SiteView{
		{Host: "example.com", Upstream: "http://127.0.0.1:9000"},
		{Host: "www.example.com", Upstream: "http://127.0.0.1:9001"},
	}
	result, err := store.ApplyConfig(panel.ConfigPatch{
		Level: strptr("high"),
		Sites: &sites,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.RestartRequired {
		t.Fatal("apply must report restart_required: nothing is live until restart")
	}
	if result.Config.Level != "high" || len(result.Config.Sites) != 2 {
		t.Fatalf("result config = %+v", result.Config)
	}
	if store.Config().Level != "high" {
		t.Fatal("pending config not retained for the next patch")
	}

	// The file on disk loads through the real config path and
	// carries the patch plus the preserved secrets.
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Level != core.LevelHigh || len(loaded.Zones) != 1 || len(loaded.Zones[0].Sites) != 2 {
		t.Fatalf("loaded = %+v", loaded)
	}
	if loaded.ChallengeSecret != "test-challenge-secret-at-least-32-chars" ||
		loaded.PanelToken != "test-panel-token-0123456789" ||
		loaded.AIDefense.CloudAPIKey != "test-cloud-key-preserve-me" {
		t.Fatal("secrets not preserved through panel write-back")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config file perm = %o, want 600 (it carries secrets)", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestConfigStoreRejectsInvalidPatchUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "yingshield.json")
	store := newConfigStore(path, testStoreConfig())
	if _, err := store.ApplyConfig(panel.ConfigPatch{Level: strptr("low")}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// 11 hostnames: over the Community Edition cap. The whole
	// patch is rejected; existing sites keep working.
	sites := make([]panel.SiteView, 0, config.MaxSites+1)
	for i := 0; i <= config.MaxSites; i++ {
		sites = append(sites, panel.SiteView{
			Host:     fmt.Sprintf("s%d.example.com", i),
			Upstream: "http://127.0.0.1:9000",
		})
	}
	if _, err := store.ApplyConfig(panel.ConfigPatch{Sites: &sites}); err == nil {
		t.Fatal("11 sites must be rejected by config.Validate")
	}
	// Site outside the zone.
	outside := []panel.SiteView{{Host: "other.example.net", Upstream: "http://127.0.0.1:9000"}}
	if _, err := store.ApplyConfig(panel.ConfigPatch{Sites: &outside}); err == nil {
		t.Fatal("site outside zone must be rejected")
	}
	// Cloud AI mode with no key in the file: the panel cannot
	// accept secrets, so Validate refuses and says why.
	noKey := testStoreConfig()
	noKey.AIDefense.CloudAPIKey = ""
	noKeyStore := newConfigStore(filepath.Join(dir, "nokey.json"), noKey)
	if _, err := noKeyStore.ApplyConfig(panel.ConfigPatch{AIMode: strptr("cloud")}); err == nil ||
		!strings.Contains(err.Error(), "cloud_api_key") {
		t.Fatalf("cloud without key err = %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("rejected patch modified the config file")
	}
	if snap := store.Config(); snap.Level != "low" || len(snap.Sites) != 1 {
		t.Fatalf("rejected patch modified pending config: %+v", snap)
	}
}

func TestConfigStoreZoneLifecycleAndTrustProxy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "yingshield.json")
	cfg := config.Defaults() // no zone yet
	cfg.TrustProxy = true
	cfg.TrustedProxyHops = 2
	store := newConfigStore(path, cfg)

	// Sites without a zone are refused with a clear reason.
	sites := []panel.SiteView{{Host: "example.com", Upstream: "http://127.0.0.1:9000"}}
	if _, err := store.ApplyConfig(panel.ConfigPatch{Sites: &sites}); err == nil ||
		!strings.Contains(err.Error(), "zone") {
		t.Fatalf("sites without zone err = %v", err)
	}
	// Zone + sites together create the protected zone.
	if _, err := store.ApplyConfig(panel.ConfigPatch{Zone: strptr("example.com"), Sites: &sites}); err != nil {
		t.Fatal(err)
	}
	// Turning trust_proxy off with the form's stale hop count
	// succeeds and zeroes hops instead of failing Validate.
	result, err := store.ApplyConfig(panel.ConfigPatch{
		TrustProxy: boolptr(false), TrustedProxyHops: intptr(2),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Config.TrustProxy || result.Config.TrustedProxyHops != 0 {
		t.Fatalf("trust proxy off = %+v", result.Config)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Zones) != 1 || loaded.TrustProxy || loaded.TrustedProxyHops != 0 {
		t.Fatalf("loaded = %+v", loaded)
	}
	// Clearing zone + sites removes the zone entirely.
	empty := []panel.SiteView{}
	result, err = store.ApplyConfig(panel.ConfigPatch{Zone: strptr(""), Sites: &empty})
	if err != nil {
		t.Fatal(err)
	}
	if result.Config.Zone != "" || len(result.Config.Sites) != 0 {
		t.Fatalf("cleared zone = %+v", result.Config)
	}
}

func TestConfigStoreSymlinkAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	link := filepath.Join(dir, "yingshield.json")
	if err := os.WriteFile(target, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	store := newConfigStore(link, testStoreConfig())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			level := "low"
			if i%2 == 0 {
				level = "high"
			}
			if _, err := store.ApplyConfig(panel.ConfigPatch{Level: strptr(level)}); err != nil {
				t.Error(err)
			}
			_ = store.Config()
		}(i)
	}
	wg.Wait()
	// The symlink survives and its target carries a valid config.
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config symlink replaced: %v %v", info, err)
	}
	if _, err := config.Load(link); err != nil {
		t.Fatalf("config through symlink does not load: %v", err)
	}
}

// End to end: buildHandlers wires System/Endpoints/Config into the
// panel; Geo stays honestly not-wired, and a CSRF-guarded POST
// persists through the store with restart_required.
func TestPanelProvidersWiredEndToEnd(t *testing.T) {
	t.Setenv("YINGSHIELD_LOCAL_MODEL_PATH", "/nonexistent/yingshield-test/model.onnx")
	t.Setenv("YINGSHIELD_LOCAL_MODEL_VOCAB_PATH", "/nonexistent/yingshield-test/vocab.txt")
	dir := t.TempDir()
	path := filepath.Join(dir, "yingshield.json")
	cfg := testStoreConfig()
	cfg.PanelToken = "" // loopback panel in this test
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	_, panelHandler, _, err := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"), path)
	if err != nil {
		t.Fatal(err)
	}
	get := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+target, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		panelHandler.ServeHTTP(rec, req)
		return rec
	}

	rec := get("/api/stats")
	if rec.Code != http.StatusOK {
		t.Fatalf("stats code=%d body=%q", rec.Code, rec.Body.String())
	}
	var stats struct {
		System panel.SystemStatus   `json:"system"`
		Geo    panel.GeoSnapshot    `json:"geo"`
		Config panel.ConfigSnapshot `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if !stats.System.Configured || stats.System.Version != version ||
		stats.System.Listen != cfg.Listen || stats.System.PanelListen != cfg.PanelListen ||
		stats.System.OwnRuleCount != len(rules.DefaultRules()) ||
		stats.System.CRSRuleCount == 0 || stats.System.CRSVersion != crsdata.CRSVersion ||
		stats.System.RateLimitPerWindow != presetFor(cfg.Level).rateLimit ||
		stats.System.EventCapacity != events.DefaultCapacity {
		t.Fatalf("system not wired: %+v", stats.System)
	}
	if stats.Geo.Configured || len(stats.Geo.Origins) != 0 {
		t.Fatalf("geo must stay honestly not-wired: %+v", stats.Geo)
	}
	if !stats.Config.Configured || stats.Config.Zone != "example.com" {
		t.Fatalf("config not wired: %+v", stats.Config)
	}
	if strings.Contains(rec.Body.String(), "test-cloud-key") ||
		strings.Contains(rec.Body.String(), "test-challenge-secret") {
		t.Fatal("stats leaked a secret")
	}

	rec = get("/api/endpoints")
	var endpoints panel.EndpointSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &endpoints); err != nil {
		t.Fatal(err)
	}
	if !endpoints.Configured {
		t.Fatalf("endpoints not wired with AI on: %s", rec.Body.String())
	}

	// POST without CSRF is refused; with the dashboard token it
	// persists and reports restart_required.
	post := func(csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/config",
			strings.NewReader(`{"level":"under_attack"}`))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set("X-YingShield-CSRF", csrf)
		}
		rec := httptest.NewRecorder()
		panelHandler.ServeHTTP(rec, req)
		return rec
	}
	if rec := post(""); rec.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF code=%d, want 403", rec.Code)
	}
	dash := get("/")
	m := regexp.MustCompile(`name="yingshield-csrf" content="([^"]+)"`).FindStringSubmatch(dash.Body.String())
	if m == nil {
		t.Fatal("dashboard carries no CSRF token")
	}
	rec = post(m[1])
	if rec.Code != http.StatusOK {
		t.Fatalf("POST code=%d body=%q", rec.Code, rec.Body.String())
	}
	var result panel.ConfigApplyResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.RestartRequired || result.Config.Level != "under_attack" {
		t.Fatalf("apply result = %+v", result)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Level != core.LevelUnderAttack {
		t.Fatalf("persisted level = %q", loaded.Level)
	}
}

// With AI off there is no registry, so the endpoint provider stays
// unwired (configured=false) rather than an empty configured list;
// with no config path the panel is read-only.
func TestPanelInventoryAvailableWhenAIOff(t *testing.T) {
	cfg := config.Defaults()
	cfg.AIDefense.Enabled = false
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: "http://127.0.0.1:1"}},
	}}
	_, panelHandler, _, err := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"), "")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/endpoints", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	panelHandler.ServeHTTP(rec, req)
	var endpoints panel.EndpointSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &endpoints); err != nil {
		t.Fatal(err)
	}
	if !endpoints.Configured {
		t.Fatalf("endpoint inventory unavailable with AI off: %+v", endpoints)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/config", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec = httptest.NewRecorder()
	panelHandler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"configured":false`) {
		t.Fatalf("config must be read-only without a path: %s", rec.Body.String())
	}
}
