package endpoint

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Adversarial retest round 2: residual learning-poisoning and
// API-shape bypasses found by probing the previous round's
// multi-source promotion bar and static-disguise fixes.

// One host must not look multi-source through address spellings:
// IPv6 aliases, v4-mapped forms, zone/port/bracket forms, IPv6
// rotation inside one /64, or garbage ClientIP strings all used
// to count as distinct sources and promote a lone prober.
func TestSourceAliasesNeverPromote(t *testing.T) {
	groups := []struct {
		name string
		ips  []string
	}{
		{"ipv6 aliases", []string{"::1", "0:0:0:0:0:0:0:1", "0::1", "[::1]", "::1%lo"}},
		{"v4 mapped alias", []string{"::ffff:192.0.2.1", "192.0.2.1", "192.0.2.1:8443", " 192.0.2.1 ", "192.0.2.1"}},
		{"ipv6 /64 rotation", []string{
			"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::9",
			"2001:0db8:0001:0002::3", "2001:db8:1:2::4",
		}},
		{"garbage strings", []string{"x1", "x2", "x3", "1.2.3.4.5", "not-an-ip"}},
		{"empty and garbage", []string{"", "x1", "", "x2", "x3"}},
	}
	for _, g := range groups {
		r := NewRegistry(Config{}) // threshold 5
		for i, ip := range g.ips {
			if r.Observe(apiReqFrom(ip, "POST", "/api/admin/delete")) {
				t.Fatalf("%s: observation %d (%q) promoted a single source", g.name, i, ip)
			}
		}
		// More of the same, indefinitely.
		for i := 0; i < 20; i++ {
			if r.Observe(apiReqFrom(g.ips[i%len(g.ips)], "POST", "/api/admin/delete")) {
				t.Fatalf("%s: repeated single-source traffic promoted", g.name)
			}
		}
		if ep := r.Match("POST", "/api/admin/delete"); ep != nil {
			t.Fatalf("%s: poisoned endpoint matches: %+v", g.name, ep)
		}
		cands := r.Candidates()
		if len(cands) != 1 || cands[0].Sources != 1 {
			t.Fatalf("%s: Candidates = %+v, want one candidate from 1 source", g.name, cands)
		}
	}
	// Distinct IPv6 /64s and distinct IPv4s still count apart.
	r := NewRegistry(Config{LearnThreshold: 3})
	r.Observe(apiReqFrom("2001:db8:1:2::1", "GET", "/api/widgets"))
	r.Observe(apiReqFrom("2001:db8:1:3::1", "GET", "/api/widgets"))
	if !r.Observe(apiReqFrom("192.0.2.1", "GET", "/api/widgets")) {
		t.Fatal("three genuinely distinct sources should promote")
	}
}

// Disguise/sensitive shapes and static-costume tails must never
// be learned, however many sources repeat them. A scanner fleet
// repeating /.env.css used to mint a learned endpoint.
func TestDisguiseShapesNeverLearned(t *testing.T) {
	paths := []string{
		"/.env.css", "/.env", "/shell.php.png", "/db.sql.css",
		"/credentials.json", "/config.yml", "/app.js.bak",
		"/etc/passwd", "/proc/self/environ", "/auth.json",
		"/appsettings.Production.json", "/api/admin/delete.css",
		"/api/logo.png", "/api/users;.css", "/api/users;foo",
		"/shell.php/foo.css", "/.git/config",
	}
	for _, p := range paths {
		r := NewRegistry(Config{LearnThreshold: 3})
		for i := 1; i <= 6; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i)
			if r.Observe(apiReqFrom(ip, "GET", p)) {
				t.Errorf("%s: disguise shape promoted", p)
			}
		}
		if len(r.Candidates()) != 0 || r.Len() != 0 {
			t.Errorf("%s: learned/candidate state = %+v len %d, want none",
				p, r.Candidates(), r.Len())
		}
	}
	// Plausible endpoints near the line still learn.
	for _, p := range []string{"/api/config.json", "/config/users", "/api/users.json", "/api/widgets"} {
		r := NewRegistry(Config{LearnThreshold: 3})
		promoted := false
		for i := 1; i <= 3; i++ {
			promoted = r.Observe(apiReqFrom(fmt.Sprintf("192.0.2.%d", i), "GET", p))
		}
		if !promoted {
			t.Errorf("%s: plausible endpoint no longer learns", p)
		}
	}
	// A declared endpoint with a static path still bumps.
	r := NewRegistry(Config{})
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/logo.png"}); err != nil {
		t.Fatal(err)
	}
	r.Observe(apiReq("GET", "/api/logo.png"))
	if ep := r.Match("GET", "/api/logo.png"); ep == nil || ep.Observations != 1 {
		t.Fatalf("declared static endpoint observations = %+v", ep)
	}
}

// 405/410 join 404/403 as non-samples: the method is not
// implemented or the resource is gone.
func TestObserveWithStatusIgnores405And410(t *testing.T) {
	for _, status := range []int{405, 410} {
		r := NewRegistry(Config{LearnThreshold: 3})
		for i := 1; i <= 5; i++ {
			if r.ObserveWithStatus(apiReqFrom(fmt.Sprintf("192.0.2.%d", i), "POST", "/api/admin/delete"), status) {
				t.Fatalf("status %d promoted", status)
			}
		}
		if len(r.Candidates()) != 0 {
			t.Fatalf("status %d became candidates: %+v", status, r.Candidates())
		}
	}
}

// A single-source flood of unique paths must not evict a
// near-promotion multi-source candidate.
func TestCandidateFloodKeepsMultiSourceCandidate(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 5, MaxCandidates: 4})
	// Legit candidate: count 4, sources 2 — one observation short
	// of the count, already multi-source.
	r.Observe(apiReqFrom("192.0.2.1", "GET", "/api/legit"))
	r.Observe(apiReqFrom("192.0.2.2", "GET", "/api/legit"))
	r.Observe(apiReqFrom("192.0.2.1", "GET", "/api/legit"))
	r.Observe(apiReqFrom("192.0.2.2", "GET", "/api/legit"))
	for i := 0; i < 20; i++ {
		r.Observe(apiReqFrom("198.51.100.9", "GET", fmt.Sprintf("/api/flood%d", i)))
	}
	found := false
	for _, c := range r.Candidates() {
		if c.Path == "/api/legit" {
			found = true
			if c.Count != 4 || c.Sources != 2 {
				t.Fatalf("legit candidate = %+v, want count 4 sources 2", c)
			}
		}
	}
	if !found {
		t.Fatalf("multi-source candidate evicted by flood: %+v", r.Candidates())
	}
	// And it can still promote with a third source.
	if !r.Observe(apiReqFrom("192.0.2.3", "GET", "/api/legit")) {
		t.Fatal("surviving candidate should promote on third source")
	}
}

// API-shape signals classify treated as strong but IsAPIShaped
// missed, plus case-sensitivity and headless-UA spoofs.
func TestIsAPIShapedResidualSignals(t *testing.T) {
	browserUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
	headless := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0 Safari/537.36"
	cases := []struct {
		name string
		rc   *core.RequestContext
		want bool
	}{
		{"curl json ext", &core.RequestContext{Method: "GET", Path: "/admin/users.json", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl ndjson ext", &core.RequestContext{Method: "GET", Path: "/events.ndjson", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl trpc", &core.RequestContext{Method: "GET", Path: "/trpc/users", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl ajax", &core.RequestContext{Method: "GET", Path: "/ajax/users", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl openapi.json", &core.RequestContext{Method: "GET", Path: "/openapi.json", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"api host curl", &core.RequestContext{Method: "GET", Path: "/users", Host: "api.example.com", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"shell.php.png", &core.RequestContext{Method: "GET", Path: "/shell.php.png", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"db.sql.css browser", &core.RequestContext{Method: "GET", Path: "/db.sql.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, true},
		{"app.js.bak browser", &core.RequestContext{Method: "GET", Path: "/app.js.bak", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, true},
		{"shell.php/foo.css", &core.RequestContext{Method: "GET", Path: "/shell.php/foo.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, true},
		{"proc environ", &core.RequestContext{Method: "GET", Path: "/proc/self/environ", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl xml accept caps", &core.RequestContext{Method: "GET", Path: "/users", UserAgent: "curl/8", Headers: http.Header{"Accept": {"Application/XML"}}}, true},
		{"headless api docs html", &core.RequestContext{Method: "GET", Path: "/api/docs", UserAgent: headless, Headers: http.Header{"Accept": {"text/html"}}}, true},
		{"grpc post css", &core.RequestContext{Method: "POST", Path: "/pkg.Service/Method.css", ContentType: "application/grpc", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, true},
		{"sec-fetch cors", &core.RequestContext{Method: "GET", Path: "/admin/users", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}, "Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"}}}, true},
		// Guards: ordinary traffic stays unshaped.
		{"browser page", &core.RequestContext{Method: "GET", Path: "/about", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, false},
		{"browser api docs", &core.RequestContext{Method: "GET", Path: "/api/docs", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, false},
		{"static asset", &core.RequestContext{Method: "GET", Path: "/assets/app.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, false},
		{"secretary css", &core.RequestContext{Method: "GET", Path: "/secretary.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, false},
		{"index.php path info browser", &core.RequestContext{Method: "GET", Path: "/index.php/about", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, false},
	}
	for _, c := range cases {
		if got := IsAPIShaped(c.rc); got != c.want {
			t.Errorf("%s: IsAPIShaped = %v, want %v", c.name, got, c.want)
		}
	}
}
