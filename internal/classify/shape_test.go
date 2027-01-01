package classify

import (
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// TestShapeAPIContract pins the endpoint-learning API-shape contract
// on the new single owner. endpoint.IsAPIShaped is a thin adapter over
// ShapeOf, so these cases exercise the shared verdict directly.
func TestShapeAPIContract(t *testing.T) {
	browserUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
	headless := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0 Safari/537.36"
	cases := []struct {
		name string
		rc   *core.RequestContext
		want bool
	}{
		{"json post", &core.RequestContext{Method: "POST", Path: "/api/orders", ContentType: "application/json"}, true},
		{"api docs navigation", &core.RequestContext{Method: "GET", Path: "/api/docs", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html,application/xhtml+xml"}}}, false},
		{"page navigation", &core.RequestContext{Method: "GET", Path: "/about", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, false},
		{"static js", &core.RequestContext{Method: "GET", Path: "/static/app.js", UserAgent: browserUA, Headers: http.Header{"Accept": {"*/*"}}}, false},
		{"static suffix under api", &core.RequestContext{Method: "GET", Path: "/api/logo.png", UserAgent: browserUA, Headers: http.Header{"Accept": {"image/png"}}}, true},
		{"env in css costume", &core.RequestContext{Method: "GET", Path: "/.env.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, true},
		{"credentials any suffix", &core.RequestContext{Method: "GET", Path: "/credentials.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, true},
		{"secretary is not secrets", &core.RequestContext{Method: "GET", Path: "/secretary.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, false},
		{"accept json", &core.RequestContext{Method: "GET", Path: "/users", UserAgent: browserUA, Headers: http.Header{"Accept": {"application/vnd.acme.v2+json"}}}, true},
		{"versioned path", &core.RequestContext{Method: "GET", Path: "/v2/users", UserAgent: browserUA, Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"xhr", &core.RequestContext{Method: "GET", Path: "/users", UserAgent: browserUA, Headers: http.Header{"X-Requested-With": {"XMLHttpRequest"}, "Accept": {"*/*"}}}, true},
		{"api key header", &core.RequestContext{Method: "GET", Path: "/users", Headers: http.Header{"X-Api-Key": {"secret"}}}, true},
		{"bearer token", &core.RequestContext{Method: "GET", Path: "/users", Headers: http.Header{"Authorization": {"Bearer abc"}}}, true},
		{"json body no content type", &core.RequestContext{Method: "POST", Path: "/submit", Body: []byte(" {\"a\":1}")}, true},
		{"curl plain", &core.RequestContext{Method: "GET", Path: "/users", UserAgent: "curl/8.0", Headers: http.Header{"Accept": {"*/*"}}}, false},
		{"curl xml accept", &core.RequestContext{Method: "GET", Path: "/users", UserAgent: "curl/8.0", Headers: http.Header{"Accept": {"application/xml"}}}, true},
		{"empty ua no accept", &core.RequestContext{Method: "GET", Path: "/users"}, false},
		{"form post browser", &core.RequestContext{Method: "POST", Path: "/login", UserAgent: browserUA, ContentType: "application/x-www-form-urlencoded", Headers: http.Header{"Accept": {"text/html"}}}, false},
		{"nil", nil, false},
		{"curl json ext", &core.RequestContext{Method: "GET", Path: "/admin/users.json", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl ndjson ext", &core.RequestContext{Method: "GET", Path: "/events.ndjson", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
		{"curl trpc", &core.RequestContext{Method: "GET", Path: "/trpc/users", UserAgent: "curl/8", Headers: http.Header{"Accept": {"*/*"}}}, true},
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
		{"static asset", &core.RequestContext{Method: "GET", Path: "/assets/app.css", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/css"}}}, false},
		{"index.php path info browser", &core.RequestContext{Method: "GET", Path: "/index.php/about", UserAgent: browserUA, Headers: http.Header{"Accept": {"text/html"}}}, false},
	}
	for _, c := range cases {
		if got := ShapeOf(c.rc).APIShaped; got != c.want {
			t.Errorf("%s: ShapeOf.APIShaped = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestShapeDisguiseNeverLearned pins the learning contract: disguise
// shapes never become inventory candidates, plausible endpoints do.
func TestShapeDisguiseNeverLearned(t *testing.T) {
	for _, p := range []string{
		"/.env.css", "/.env", "/shell.php.png", "/db.sql.css",
		"/credentials.json", "/config.yml", "/app.js.bak",
		"/etc/passwd", "/proc/self/environ", "/auth.json",
		"/appsettings.Production.json", "/api/admin/delete.css",
		"/api/logo.png", "/shell.php/foo.css", "/.git/config",
	} {
		sh := ShapeOf(&core.RequestContext{Method: "GET", Path: p})
		if !sh.Disguise && !sh.StaticAsset {
			t.Errorf("%s: shape = %+v, want disguise or static asset", p, sh)
		}
	}
	for _, p := range []string{"/api/config.json", "/config/users", "/api/users.json", "/api/widgets"} {
		sh := ShapeOf(&core.RequestContext{Method: "GET", Path: p})
		if sh.Disguise || sh.StaticAsset {
			t.Errorf("%s: plausible endpoint marked non-learnable: %+v", p, sh)
		}
	}
}

// TestProbePathContract pins detect's sensitive/static verdicts on the
// shared ProbePath/ShapeFromPath owner.
func TestProbePathContract(t *testing.T) {
	sensitive := []string{"/.env", "/.git/config", "/wp-admin/", "/phpmyadmin/", "/backup.sql"}
	for _, p := range sensitive {
		cat, sens, norm := ProbePath(p)
		if cat == ProbeNone || !sens {
			t.Errorf("ProbePath(%q) = cat %v sensitive %v norm %q, want sensitive category", p, cat, sens, norm)
		}
	}
	for _, p := range []string{"/.env.css", "/.git/config.js", "/wp-admin/x.png", "/phpmyadmin/y.svg", "/backup.sql.css"} {
		cat, sens, _ := ProbePath(p)
		if cat == ProbeNone || !sens {
			t.Errorf("ProbePath(%q) = cat %v sensitive %v, want static-suffix probe categorised", p, cat, sens)
		}
	}
	for _, p := range []string{"/%252eenv", "/.env;x", "/foo/../.env", "\\.env"} {
		cat, sens, norm := ProbePath(p)
		if cat == ProbeNone || !sens {
			t.Errorf("ProbePath(%q) = cat %v sensitive %v norm %q, want encoded/evasion probe", p, cat, sens, norm)
		}
	}
	for _, p := range []string{"/assets/app.css", "/static/logo.png", "/js/file-1.js"} {
		cat, sens, norm := ProbePath(p)
		if cat != ProbeNone || sens || !ShapeFromPath(norm).StaticAsset {
			t.Errorf("ProbePath(%q) = cat %v sensitive %v norm %q static %v, want clean static", p, cat, sens, norm, ShapeFromPath(norm).StaticAsset)
		}
	}
}
