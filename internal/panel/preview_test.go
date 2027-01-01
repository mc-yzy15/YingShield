package panel

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

// TestGeneratePreview renders self-contained dashboard previews
// (light and dark) with clearly-labelled sample data, for design
// review before wiring. It only runs when YS_PANEL_PREVIEW_DIR is
// set:
//
//	YS_PANEL_PREVIEW_DIR=~/workspace/yingshield/panel-preview \
//	  go test ./internal/panel/ -run TestGeneratePreview
//
// The preview inlines the embedded CSS/JS/vendor assets and forces
// one colour scheme by transforming the stylesheet; the shipped
// panel itself always follows the system appearance with no toggle.
func TestGeneratePreview(t *testing.T) {
	dir := os.Getenv("YS_PANEL_PREVIEW_DIR")
	if dir == "" {
		t.Skip("YS_PANEL_PREVIEW_DIR not set")
	}
	now := time.Now().UTC().Truncate(time.Hour)
	events := make([]Event, 0, 40)
	paths := []struct{ method, path, action, module, rule string }{
		{"GET", "/.env", "block", "rules", "probe-dotenv"},
		{"GET", "/wp-admin/install.php", "block", "crs", "942100"},
		{"POST", "/api/login", "challenge", "detect", "automation-chain"},
		{"GET", "/api/users?id=1%20OR%201=1", "block", "crs", "942110"},
		{"GET", "/", "allow", "", ""},
		{"GET", "/api/products", "allow", "", ""},
		{"POST", "/api/orders", "rate_limit", "ratelimit", ""},
		{"GET", "/.git/config", "block", "rules", "probe-git"},
	}
	for i := 0; i < 40; i++ {
		p := paths[i%len(paths)]
		events = append(events, Event{
			Time:     now.Add(-time.Duration(i*17) * time.Minute),
			Host:     "api.example.com",
			ClientIP: "203.0.113." + string(rune('0'+i%10)) + "7",
			Method:   p.method, Path: p.path, Action: p.action,
			Module: p.module, RuleID: p.rule,
			Reason: "sample event", Score: 40 + i%55, StatusCode: 200 + (i%4)*100,
		})
	}
	buckets := make([]SeriesBucket, 24)
	for i := range buckets {
		total := int64(900 + (i*i)%700 + i*35)
		buckets[i] = SeriesBucket{
			Time: now.Add(time.Duration(i-23) * time.Hour), Total: total,
			Allowed: total * 82 / 100, Blocked: total * 11 / 100,
			Challenged: total * 5 / 100, RateLimited: total * 2 / 100,
		}
	}
	store := &fakeConfig{snap: ConfigSnapshot{
		Configured: true, Level: "medium", Ruleset: "filtered",
		Zone: "example.com", MaxSites: MaxSites,
		Sites: []SiteView{
			{Host: "www.example.com", Upstream: "http://127.0.0.1:8080"},
			{Host: "api.example.com", Upstream: "http://127.0.0.1:9000"},
			{Host: "blog.example.com", Upstream: "http://127.0.0.1:2368"},
		},
		AIEnabled: true, AIMode: "local", AIModelTier: "classifier",
		EndpointDiscovery: true, UnknownAPIPolicy: "challenge",
		BodyInspectLimitKB: 64,
	}}
	h := &handler{deps: Deps{
		Stats:  fakeStats{Stats{TotalRequests: 128430, Allowed: 105312, Blocked: 14120, Challenged: 6420, RateLimited: 2578, Logged: 0, UniqueIPs: 8934}},
		Events: &fakeEvents{events: events},
		Runtime: fakeRuntime{RuntimeSnapshot{
			AI: AIStatus{
				Enabled: true, Mode: "local", Provider: "local heuristic fallback",
				Model: "classifier", Degraded: true,
				DegradedReason:   "local heuristic fallback (BERT engine not yet wired)",
				FailMode:         "fail_challenge",
				UnknownAPIPolicy: "challenge",
				EndpointCount:    42, ShadowEndpointCount: 3,
				ResourceSummary: "Estimated resource use (local classifier): ~439 MB one-time model download, ~700 MB memory while loaded, capped at 1 CPU core (estimate).",
				Triggered:       3210, Calls: 1980, CacheHits: 1230, BudgetRejected: 12,
				Errors: 4, Timeouts: 2, Blocks: 640, Challenges: 890,
			},
			Series:      buckets,
			SeriesWired: true,
			Geo: GeoSnapshot{
				Configured:  true,
				Source:      "offline GeoIP database (sample)",
				ServerKnown: true, ServerLabel: "样例服务器 · 北京",
				ServerLat: 39.9, ServerLon: 116.4, UnknownCount: 137,
				Origins: []GeoOrigin{
					{Country: "United States", CountryCode: "US", Lat: 39.8, Lon: -98.6, Count: 4210},
					{Country: "Russia", CountryCode: "RU", Lat: 60.0, Lon: 90.0, Count: 2980},
					{Country: "Netherlands", CountryCode: "NL", Lat: 52.2, Lon: 5.3, Count: 1875},
					{Country: "Germany", CountryCode: "DE", Lat: 51.1, Lon: 10.4, Count: 1240},
					{Country: "Vietnam", CountryCode: "VN", Lat: 14.1, Lon: 108.3, Count: 860},
					{Country: "Brazil", CountryCode: "BR", Lat: -14.2, Lon: -51.9, Count: 540},
					{Country: "India", CountryCode: "IN", Lat: 21.1, Lon: 78.4, Count: 430},
				},
			},
			System: SystemStatus{
				Version: "v0.1.0-preview", UptimeSeconds: 3*86400 + 5*3600,
				Listen: ":8080", PanelListen: "127.0.0.1:8081",
				Ruleset: "filtered", OwnRuleCount: 38, CRSRuleCount: 124, CRSVersion: crsVersion,
				RateLimitPerWindow: 300, RateWindowSeconds: 60, ChallengeDifficulty: 18,
				EventCapacity: 10000, EventRetained: 6420, EventDropped: 0,
			},
		}},
		Inventory: fakeInventory{InventorySnapshot{
			Endpoints: EndpointSnapshot{
				Endpoints: []EndpointView{
					{Method: "GET", Path: "/api/products", Source: "openapi", Observations: 5210, LastSeen: now},
					{Method: "POST", Path: "/api/orders", Source: "learned", Observations: 1830, LastSeen: now},
					{Method: "POST", Path: "/api/login", Source: "openapi", Observations: 940, LastSeen: now},
				},
				Candidates: []CandidateView{
					{Method: "GET", Path: "/api/internal/metrics", Count: 17, Sources: 2, LastSeen: now},
				},
			},
			Certificates: CertificateSnapshot{Configured: true, Certificates: []CertificateView{
				{Domains: []string{"example.com", "www.example.com"}, Issuer: "Sample CA", Source: "acme",
					NotBefore: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(60 * 24 * time.Hour)},
				{Domains: []string{"api.example.com"}, Issuer: "Sample CA", Source: "acme",
					NotBefore: now.Add(-80 * 24 * time.Hour), NotAfter: now.Add(10 * 24 * time.Hour)},
			}},
		}},
		Config:  store,
		Zone:    "example.com",
		Level:   "medium",
		Version: "v0.1.0-preview",
	}, csrfToken: "preview"}

	data := h.data()
	data.SampleData = true
	release := modstate.Release{ID: "sample-rules", Version: "1.0.0", Object: modtrust.Sum([]byte("sample package")), Manifest: modtrust.Sum([]byte("sample manifest"))}
	data.SignedModules = SignedModulesView{Writable: true, Status: modstate.Status{Trust: modtrust.Wired, PolicySequence: 12,
		Staged: []modstate.Release{release}, Audit: []modstate.AuditRecord{{At: now, Operation: "import", Actor: "panel: administrator credentials", Release: release, PolicySequence: 12}}}}
	data.Decoys = DecoysView{Wired: true, Writable: true, CanaryReady: true, ReceiverHost: "api.example.com", ReceiverWritable: true,
		Hosts: []DecoyHostView{{Host: "api.example.com", Zone: "example.com", Mode: decoy.Active, RouteStatus: "真实路由与端点清单冲突校验通过",
			Entries:         []decoy.Entry{{Path: "/catalog", TemplateID: "ai-tools-v1", Kind: decoy.CanaryKind}},
			ReceiverEnabled: true, ReceiverStatus: "enabled（本机已绑定；未探测外部可达性）", ReceiverPath: "/example-receiver",
			Batches: []decoy.BatchStatus{{Batch: "00000000000000000000000000000001", State: "active", Scope: decoy.Scope{Template: "ai-tools-v1"}}},
			Events:  []Event{{Time: now, Method: "GET", Path: "/catalog", Template: "ai-tools-v1", RuleID: "presented", Reason: "样例：返回合成响应"}}}}}
	var buf bytes.Buffer
	if err := dashboardTemplate.Execute(&buf, data); err != nil {
		t.Fatal(err)
	}
	page := buf.String()

	for _, theme := range []string{"light", "dark"} {
		out := inlinePreview(page, theme)
		// Regression guard: no inlined script may sit in <head>,
		// where it would run before <body> exists.
		head := out[:strings.Index(out, "</head>")]
		if strings.Contains(head, "<script") {
			t.Fatalf("%s preview inlines a script in <head>", theme)
		}
		if strings.Index(out, "document.body.classList") <
			strings.Index(out, "<body>") {
			t.Fatalf("%s preview runs panel.js before <body>", theme)
		}
		for _, want := range []string{
			"geoNaturalEarth1", "YingShieldLand110m", "attack-map",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s preview missing %q", theme, want)
			}
		}
		path := filepath.Join(dir, "dashboard-"+theme+".html")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%d bytes)", path, len(out))
	}
}

// inlinePreview makes the page self-contained and forces a theme.
// Light: drop the dark media blocks. Dark: unwrap the dark token
// block so its variables win, and pin color-scheme to dark.
func inlinePreview(page, theme string) string {
	css := string(panelCSS)
	if theme == "light" {
		css = stripMediaBlocks(css, "prefers-color-scheme: dark")
		css = strings.Replace(css, "color-scheme: light dark", "color-scheme: light", 1)
	} else {
		css = unwrapMediaBlock(css, "@media (prefers-color-scheme: dark)")
		css = strings.Replace(css, "color-scheme: light dark", "color-scheme: dark", 1)
	}
	page = strings.Replace(page,
		`<link rel="stylesheet" href="/static/panel.css">`,
		"<style>\n"+css+"\n</style>", 1)
	// The shipped page loads every script with `defer`: they run
	// after the document is parsed, in tag order. An inline script
	// ignores `defer` and runs where it sits, so inlining in <head>
	// executed panel.js before <body> existed (document.body null,
	// whole script aborted, attack map never drawn). Strip the
	// deferred tags and re-emit the bodies, in the same order,
	// just before </body> to reproduce defer semantics.
	var scripts strings.Builder
	for _, name := range []string{
		"d3-array.min.js", "d3-geo.min.js",
		"topojson-client.min.js", "land-110m.js",
	} {
		tag := `<script src="/static/vendor/` + name + `" defer></script>`
		if !strings.Contains(page, tag) {
			panic("preview: vendor script tag not found: " + name)
		}
		page = strings.Replace(page, tag, "", 1)
		scripts.WriteString("<script>\n")
		scripts.Write(vendorAssets[name])
		scripts.WriteString("\n</script>\n")
	}
	const panelTag = `<script src="/static/panel.js" defer></script>`
	if !strings.Contains(page, panelTag) {
		panic("preview: panel script tag not found")
	}
	page = strings.Replace(page, panelTag, "", 1)
	scripts.WriteString("<script>\n")
	scripts.Write(panelJS)
	scripts.WriteString("\n</script>\n")
	if !strings.Contains(page, "</body>") {
		panic("preview: no </body> to attach inlined scripts to")
	}
	return strings.Replace(page, "</body>", scripts.String()+"</body>", 1)
}

// stripMediaBlocks removes every @media block whose prelude
// contains needle, brace-matched.
func stripMediaBlocks(css, needle string) string {
	for {
		i := strings.Index(css, "@media")
		found := -1
		for i >= 0 {
			open := strings.Index(css[i:], "{")
			if open < 0 {
				break
			}
			if strings.Contains(css[i:i+open], needle) {
				found = i
				break
			}
			next := strings.Index(css[i+open:], "@media")
			if next < 0 {
				break
			}
			i = i + open + next
		}
		if found < 0 {
			return css
		}
		end := matchBrace(css, found)
		css = css[:found] + css[end:]
	}
}

// unwrapMediaBlock replaces "@media ... { BODY }" with BODY for
// the first block whose prelude starts with prefix.
func unwrapMediaBlock(css, prefix string) string {
	i := strings.Index(css, prefix)
	if i < 0 {
		return css
	}
	open := i + strings.Index(css[i:], "{")
	end := matchBrace(css, i)
	return css[:i] + css[open+1:end-1] + css[end:]
}

// matchBrace returns the index just past the closing brace of the
// block starting at the first "{" at or after start.
func matchBrace(s string, start int) int {
	open := start + strings.Index(s[start:], "{")
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}
