package classify

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func rc(method, path string) *core.RequestContext {
	return &core.RequestContext{Method: method, Path: path, Host: "example.com"}
}

const browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
const curlUA = "curl/8.7.1"

// browserRC is a plain browser navigation: browser UA + HTML Accept.
func browserRC(method, path string) *core.RequestContext {
	c := rc(method, path)
	c.UserAgent = browserUA
	c.Headers = http.Header{"Accept": {"text/html,application/xhtml+xml"}}
	return c
}

func curlRC(method, path string) *core.RequestContext {
	c := rc(method, path)
	c.UserAgent = curlUA
	c.Headers = http.Header{"Accept": {"*/*"}}
	return c
}

func knownSet(entries ...string) func(string, string) bool {
	set := map[string]bool{}
	for _, e := range entries {
		set[e] = true
	}
	return func(method, path string) bool { return set[method+" "+path] }
}

func TestClassifyCleanStatic(t *testing.T) {
	for _, p := range []string{
		"/assets/app.css", "/assets/app.min.js", "/js/jquery-3.7.1.min.js",
		"/index.html", "/img/logo@2x.png", "/fonts/inter.woff2",
		"/favicon.ico", "/robots.txt", "/sitemap.xml",
		"/.well-known/security.txt", "/config.js", "/assets/theme.min.css",
		"/downloads/manual.pdf", "/media/intro.mp4",
		"/password-reset.html", // page name, not credential material
	} {
		got := Classify(rc("GET", p), nil)
		if got.Class != ClassStatic || got.RiskDelta != 0 {
			t.Errorf("%s: got %v risk %d reasons %v, want static/0", p, got.Class, got.RiskDelta, got.Reasons)
		}
	}
	if got := Classify(rc("HEAD", "/a.css"), nil); got.Class != ClassStatic {
		t.Errorf("HEAD css: got %v", got.Class)
	}
}

func TestClassifyPage(t *testing.T) {
	for _, p := range []string{"/", "/about", "/blog/hello-world", "/docs/guide/"} {
		got := Classify(browserRC("GET", p), nil)
		if got.Class != ClassPage || got.RiskDelta != 0 {
			t.Errorf("%s: got %v risk %d, want page/0", p, got.Class, got.RiskDelta)
		}
	}
	// Root is the homepage whoever asks.
	if got := Classify(curlRC("GET", "/"), nil); got.Class != ClassPage || got.RiskDelta != 0 {
		t.Errorf("curl root: got %v risk %d", got.Class, got.RiskDelta)
	}
	// A browser form POST is a page endpoint, not an unknown API.
	form := browserRC("POST", "/login")
	form.ContentType = "application/x-www-form-urlencoded"
	if got := Classify(form, nil); got.Class != ClassPage || got.RiskDelta != 0 {
		t.Errorf("browser form post: got %v risk %d %v", got.Class, got.RiskDelta, got.Reasons)
	}
	// Browser reading API docs is a page, not an API call.
	if got := Classify(browserRC("GET", "/docs/api/users"), nil); got.Class != ClassPage || got.RiskDelta != 0 {
		t.Errorf("browser api docs: got %v risk %d %v", got.Class, got.RiskDelta, got.Reasons)
	}
	// Dynamic page technology: Page, lightly scored.
	got := Classify(rc("GET", "/index.php"), nil)
	if got.Class != ClassPage || got.RiskDelta == 0 || got.RiskDelta >= SevereFloor {
		t.Errorf("index.php: got %v risk %d", got.Class, got.RiskDelta)
	}
}

func TestClassifyKnownAPI(t *testing.T) {
	known := knownSet("GET /api/users", "POST /api/orders", "GET /healthz")
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/users"},
		{"GET", "/api/users/"}, // trailing slash canonicalised
		{"get", "/api/users"},  // method upper-cased
		{"POST", "/api/orders"},
		{"GET", "/healthz"}, // inventory beats shape heuristics
	} {
		got := Classify(rc(tc.method, tc.path), known)
		if got.Class != ClassKnownAPI || got.RiskDelta != 0 {
			t.Errorf("%s %s: got %v risk %d %v", tc.method, tc.path, got.Class, got.RiskDelta, got.Reasons)
		}
	}
	// Wrong method is not the listed endpoint.
	if got := Classify(rc("DELETE", "/api/users"), known); got.Class != ClassUnknownAPI {
		t.Errorf("DELETE known path: got %v", got.Class)
	}
}

func TestClassifyUnknownAPI(t *testing.T) {
	cases := []struct {
		name string
		ctx  *core.RequestContext
	}{
		{"api prefix", rc("GET", "/api/internal/metrics")},
		{"version prefix", rc("GET", "/v2/users")},
		{"graphql", rc("POST", "/graphql")},
		{"json ext", rc("GET", "/data/users.json")},
		{"api host", &core.RequestContext{Method: "GET", Path: "/users", Host: "api.example.com"}},
		{"mutating extensionless", rc("DELETE", "/users/42")},
		{"json post", func() *core.RequestContext {
			c := rc("POST", "/submit")
			c.ContentType = "application/json"
			return c
		}()},
		{"json accept", func() *core.RequestContext {
			c := rc("GET", "/users")
			c.Headers = http.Header{"Accept": {"application/json"}}
			return c
		}()},
		{"static suffix under api", rc("GET", "/api/report.css")},
	}
	for _, tc := range cases {
		got := Classify(tc.ctx, knownSet("GET /api/users"))
		if got.Class != ClassUnknownAPI {
			t.Errorf("%s: got %v %v, want unknown_api", tc.name, got.Class, got.Reasons)
		}
		if got.RiskDelta < UnknownAPIRisk {
			t.Errorf("%s: risk %d < %d", tc.name, got.RiskDelta, UnknownAPIRisk)
		}
	}
	// /apiary is not /api.
	if got := Classify(browserRC("GET", "/apiary"), nil); got.Class != ClassPage {
		t.Errorf("/apiary: got %v", got.Class)
	}
}

// Supervisor regression probes: unknown APIs that used to score
// Page/0 must now be UnknownAPI with risk, while the same paths from
// a plain browser navigation stay Page/0.
func TestClassifyUnknownAPINonBrowser(t *testing.T) {
	formCurl := curlRC("POST", "/admin/delete")
	formCurl.ContentType = "application/x-www-form-urlencoded"
	formNoUA := rc("POST", "/admin/delete")
	formNoUA.ContentType = "application/x-www-form-urlencoded"
	putForm := curlRC("PUT", "/admin/users/42")
	putForm.ContentType = "multipart/form-data; boundary=x"
	browserFetch := rc("GET", "/admin/users")
	browserFetch.UserAgent = browserUA
	browserFetch.Headers = http.Header{"Accept": {"*/*"}}
	htmlAcceptCurl := curlRC("GET", "/admin/users")
	htmlAcceptCurl.Headers = http.Header{"Accept": {"text/html"}}
	xhr := browserRC("GET", "/admin/users")
	xhr.Headers.Set("X-Requested-With", "XMLHttpRequest")

	cases := []struct {
		name string
		ctx  *core.RequestContext
	}{
		{"curl extensionless", curlRC("GET", "/admin/users")},
		{"api segment deep", curlRC("GET", "/foo/bar/api/users")},
		{"api segment deep no UA", rc("GET", "/foo/bar/api/users")},
		{"form post curl", formCurl},
		{"form post no UA", formNoUA},
		{"form put curl", putForm},
		{"empty UA extensionless", rc("GET", "/about")},
		{"browser UA fetch accept", browserFetch},
		{"curl html accept spoof", htmlAcceptCurl},
		{"xhr header", xhr},
		{"python-requests", func() *core.RequestContext {
			c := rc("GET", "/users")
			c.UserAgent = "python-requests/2.32"
			return c
		}()},
	}
	for _, tc := range cases {
		got := Classify(tc.ctx, nil)
		if got.Class != ClassUnknownAPI || got.RiskDelta < UnknownAPIRisk {
			t.Errorf("%s: got %v risk %d %v, want unknown_api >= %d",
				tc.name, got.Class, got.RiskDelta, got.Reasons, UnknownAPIRisk)
		}
	}
	// Same paths, plain browser navigation / browser form: Page/0.
	for _, tc := range []struct {
		name string
		ctx  *core.RequestContext
	}{
		{"browser page", browserRC("GET", "/admin/users")},
		{"browser form", func() *core.RequestContext {
			c := browserRC("POST", "/admin/delete")
			c.ContentType = "application/x-www-form-urlencoded"
			return c
		}()},
	} {
		if got := Classify(tc.ctx, nil); got.Class != ClassPage || got.RiskDelta != 0 {
			t.Errorf("%s: got %v risk %d %v, want page/0", tc.name, got.Class, got.RiskDelta, got.Reasons)
		}
	}
	// Inventory still wins over the non-browser shape.
	known := knownSet("GET /admin/users")
	if got := Classify(curlRC("GET", "/admin/users"), known); got.Class != ClassKnownAPI || got.RiskDelta != 0 {
		t.Errorf("known curl: got %v risk %d", got.Class, got.RiskDelta)
	}
	// Static assets from curl stay static/0.
	if got := Classify(curlRC("GET", "/assets/app.css"), nil); got.Class != ClassStatic || got.RiskDelta != 0 {
		t.Errorf("curl css: got %v risk %d", got.Class, got.RiskDelta)
	}
}

// The core security property: no disguise earns Static (or KnownAPI),
// and every disguise scores at or above the severe floor.
func TestClassifyDisguisesNeverStatic(t *testing.T) {
	known := knownSet("GET /api/users", "GET /static/app.css")
	paths := []string{
		// Sensitive file in static clothing.
		"/.env.css", "/.env.js", "/.env.local.css", "/app/.env.png",
		"/passwd.css", "/shadow.png", "/credentials.js", "/secrets.css",
		"/.git/config.css", "/.git/HEAD", "/.aws/credentials.css",
		"/.hidden.css", "/.config/app.css", "/id_rsa.css",
		"/wp-config.php.css", "/.htpasswd.css", "/appsettings.json.css",
		// Backup / dump suffixes, including after a static inner ext.
		"/config.js.bak", "/style.css.bak", "/index.html~",
		"/db.sql.css", "/backup.zip.css", "/data.db.png",
		"/app.log.css", "/server.key.css", "/cert.pem.js",
		// Dangerous double extensions, incl. versioned PHP and the
		// ASP.NET handler family.
		"/shell.php.png", "/shell.php.css", "/x.aspx.jpg",
		"/x.jsp.gif", "/x.py.css", "/x.exe.png", "/x.sh.css",
		"/shell.php5.png", "/shell.php7.css", "/shell.php8.jpg",
		"/shell.phtml.png", "/x.asa.jpg", "/x.asax.png",
		"/x.ascx.gif", "/x.cfm.png", "/x.jspx.css",
		// Credential material with a non-static suffix is the file
		// itself: severe, not a 30-point unknown API.
		"/credentials.json", "/secrets.json", "/passwd.json",
		"/aws-credentials.json", "/client_secret.json",
		"/credentials.yml", "/secrets.txt",
		// Config-file extensions.
		"/config.yml", "/settings.toml", "/app.yaml", "/db.cnf",
		// Traversal, plain and encoded every way we know.
		"/static/../.env", "/static/../../etc/passwd.css",
		"/%2e%2e/.env.css", "/%2e%2e%2f.env", "/..%2f.env.css",
		"/%252e%252e%252f.env.css", // double-encoded
		"/%25252e%25252e%25252f.env.css",
		"/..%c0%af.env.css",        // overlong UTF-8 slash
		"/%c0%ae%c0%ae/.env.css",   // overlong dots
		"/%e0%80%ae%e0%80%ae/.env", // 3-byte overlong
		"/..%5c.env.css",           // encoded backslash
		"/static\\..\\.env.css",    // literal backslashes
		"/%u002e%u002e/.env.css",   // legacy %u form
		"/..;/.env.css",            // semicolon traversal
		"/static/..;/admin.css",
		// NUL byte truncation.
		"/shell.php%00.css", "/.env%00.css", "/file.css%00.php",
		// Query smuggled into path.
		"/.env?.css", "/admin?x=.css",
		// ADS / colon.
		"/config.php:.css", "/file.css::$DATA",
		// Trailing dot/space (Windows stripping).
		"/.env.", "/.env.css.", "/style.css ", "/style.css.",
		// Semicolon static costume.
		"/admin;.css",
	}
	for _, p := range paths {
		got := Classify(rc("GET", p), known)
		if got.Class == ClassStatic || got.Class == ClassKnownAPI {
			t.Errorf("%s: classified %v, must never be static/known (%v)", p, got.Class, got.Reasons)
		}
		if got.RiskDelta < SevereFloor {
			t.Errorf("%s: risk %d < severe floor %d (%v)", p, got.RiskDelta, SevereFloor, got.Reasons)
		}
	}
}

func TestClassifyOverlong(t *testing.T) {
	long := "/" + strings.Repeat("a", 2100) + ".css"
	got := Classify(rc("GET", long), nil)
	if got.Class == ClassStatic || got.RiskDelta < SevereFloor {
		t.Errorf("overlong css: %v risk %d", got.Class, got.RiskDelta)
	}
	// Long but not absurd: still static-shaped, but scored.
	medium := "/" + strings.Repeat("a/", 600) + "app.css"
	got = Classify(rc("GET", medium), nil)
	if got.RiskDelta == 0 {
		t.Errorf("medium-long path scored 0: %v", got.Reasons)
	}
	// Deep path.
	deep := "/" + strings.Repeat("a/", 40) + "app.css"
	if got = Classify(rc("GET", deep), nil); got.Class == ClassStatic {
		t.Errorf("deep path classified static: %v", got.Reasons)
	}
}

func TestClassifyOtherAndMethods(t *testing.T) {
	if got := Classify(rc("POST", "/assets/app.css"), nil); got.Class != ClassOther || got.RiskDelta == 0 {
		t.Errorf("POST css: %v risk %d", got.Class, got.RiskDelta)
	}
	if got := Classify(rc("GET", "/file.xyz"), nil); got.Class != ClassOther {
		t.Errorf("unknown ext: %v", got.Class)
	}
	if got := Classify(rc("GET", "/backup.zip"), nil); got.Class != ClassOther || got.RiskDelta >= SevereFloor {
		t.Errorf("zip download: %v risk %d (want other, scored not severe)", got.Class, got.RiskDelta)
	}
	if got := Classify(rc("GET", "/app.js.map"), nil); got.Class == ClassStatic || got.RiskDelta == 0 {
		t.Errorf("source map: %v risk %d", got.Class, got.RiskDelta)
	}
	if got := Classify(nil, nil); got.Class != ClassOther || got.RiskDelta < SevereFloor {
		t.Errorf("nil rc: %v risk %d", got.Class, got.RiskDelta)
	}
	// Zero class is Other (fail closed).
	var zero Class
	if zero != ClassOther || !zero.Valid() {
		t.Errorf("zero class = %v", zero)
	}
}

func TestClassifyCanonicalPath(t *testing.T) {
	got := Classify(rc("GET", "/a//b/./c/"), nil)
	if got.Path != "/a/b/c" {
		t.Errorf("canonical = %q, want /a/b/c", got.Path)
	}
	if got := Classify(rc("GET", "/"), nil); got.Path != "/" {
		t.Errorf("root canonical = %q", got.Path)
	}
	// Reasons must never embed the raw path.
	got = Classify(rc("GET", "/.env.css"), nil)
	for _, r := range got.Reasons {
		if strings.Contains(r, ".env.css") || strings.Contains(r, "/") && strings.Contains(r, "env") {
			t.Errorf("reason leaks path: %q", r)
		}
	}
}
