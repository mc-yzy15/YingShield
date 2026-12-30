package classify

import (
	"net/http"
	"testing"
)

// Adversarial retest round 2: residual bypasses found by probing
// the previous round's fixes (PATH_INFO intermediate segments,
// OS credential paths, environment-variant config names, header
// signals that spoofed a browser navigation). Every severe case
// must never classify Static/KnownAPI and must clear SevereFloor
// for both a browser-shaped and a curl-shaped request.

// A dangerous/sensitive file as a non-final segment with a static
// tail used to classify Static/0: only the basename chain was
// inspected.
func TestClassifyIntermediateSegmentDisguise(t *testing.T) {
	paths := []string{
		"/shell.php/foo.css", "/config.php/foo.css",
		"/wp-config.php/x.png", "/credentials.json/foo.css",
		"/db.sql/foo.css", "/backup.zip/foo.css",
		"/server.key/foo.css", "/id_rsa/foo.css",
		"/shell.php5/foo.css", "/x.aspx/foo.jpg",
		"/settings.toml/foo.css", "/app.js.bak/foo.css",
		"/credentials/app.css", "/secrets/app.css",
		"/auth.json/foo.css", "/.env/foo.css",
		"/index.html~/foo.css",
		// Credential file as prefix is severe whatever the tail.
		"/credentials.json/foo", "/wp-config.php/foo",
		"/id_rsa/foo", "/auth.json/foo",
	}
	for _, p := range paths {
		for _, got := range []Result{
			Classify(browserRC("GET", p), nil),
			Classify(curlRC("GET", p), nil),
		} {
			if got.Class == ClassStatic || got.Class == ClassKnownAPI {
				t.Errorf("%s: classified %v, must never be static/known (%v)", p, got.Class, got.Reasons)
			}
			if got.RiskDelta < SevereFloor {
				t.Errorf("%s: risk %d < severe floor %d (%v)", p, got.RiskDelta, SevereFloor, got.Reasons)
			}
		}
	}
}

// PATH_INFO execution shape with an extensionless tail is scored,
// not condemned: legitimate PHP routing looks the same.
func TestClassifyPathInfoScoredNotSevere(t *testing.T) {
	got := Classify(browserRC("GET", "/shell.php/foo"), nil)
	if got.RiskDelta == 0 || got.RiskDelta >= SevereFloor {
		t.Errorf("shell.php/foo: %v risk %d, want scored below severe", got.Class, got.RiskDelta)
	}
	// Conventional entry points and archive prefixes score lightly.
	for _, p := range []string{"/index.php/about", "/index.php/2026/hello", "/archive.zip/extract"} {
		got := Classify(browserRC("GET", p), nil)
		if got.Class != ClassPage || got.RiskDelta == 0 || got.RiskDelta > 15 {
			t.Errorf("%s: %v risk %d, want page lightly scored", p, got.Class, got.RiskDelta)
		}
	}
	// Clean intermediate segments stay clean.
	for _, p := range []string{
		"/v1.2/users", "/files/report.pdf/download",
		"/redirect/example.com/foo.css", "/credentials/list",
		"/js/jquery-3.7.1.min.js/foo.css",
	} {
		got := Classify(browserRC("GET", p), nil)
		if got.RiskDelta >= SevereFloor {
			t.Errorf("%s: risk %d severe, want clean-ish (%v)", p, got.RiskDelta, got.Reasons)
		}
	}
	if got := Classify(browserRC("GET", "/credentials/list"), nil); got.Class != ClassPage || got.RiskDelta != 0 {
		t.Errorf("credentials/list page: %v risk %d", got.Class, got.RiskDelta)
	}
}

// OS credential/process paths used to score Page/0 (browser) or
// Static/0 (static suffix).
func TestClassifyOSCredentialPaths(t *testing.T) {
	for _, p := range []string{
		"/etc/passwd", "/etc/shadow", "/etc/sudoers",
		"/proc/self/environ", "/proc/self/cmdline",
		"/proc/self/environ.css", "/proc/1/environ",
		"/proc/thread-self/maps", "/windows/system32/config/sam",
		"/winnt/system32/drivers/etc/hosts",
	} {
		got := Classify(browserRC("GET", p), nil)
		if got.Class == ClassStatic || got.Class == ClassPage || got.RiskDelta < SevereFloor {
			t.Errorf("%s: %v risk %d, want severe (%v)", p, got.Class, got.RiskDelta, got.Reasons)
		}
	}
}

// Environment-variant config names and credential stems that used
// to score only as a 30-point unknown JSON API.
func TestClassifyCredentialFileNames(t *testing.T) {
	for _, p := range []string{
		"/appsettings.Development.json", "/appsettings.Production.json",
		"/appsettings.Staging.json.css", "/auth.json", "/auth.json.css",
		"/apikey.json", "/api_key.json", "/api-key.json",
		"/access_token.json", "/refresh_token.json",
		"/private_key.json", "/service-account.json",
		"/service_account_key.json", "/my-service-account-prod.json",
		"/wallet.json", "/keystore.json",
		"/authorized_keys", "/known_hosts", "/.ssh/authorized_keys",
		"/file.bkp", "/dump.rdb", "/x.svc.css",
		// Space around the dot and zero-width splitting.
		"/shell.php%20.css", "/credentials%20.json",
		"/credentials%e2%80%8b.json", "/shell.php%e2%80%8b.css",
	} {
		got := Classify(browserRC("GET", p), nil)
		if got.Class == ClassStatic || got.Class == ClassKnownAPI || got.RiskDelta < SevereFloor {
			t.Errorf("%s: %v risk %d, want severe (%v)", p, got.Class, got.RiskDelta, got.Reasons)
		}
	}
	// Frontend modules with similar names stay clean.
	for _, p := range []string{"/auth.js", "/wallet.js", "/appsettings.js", "/web.css", "/config.js"} {
		got := Classify(browserRC("GET", p), nil)
		if got.Class != ClassStatic || got.RiskDelta != 0 {
			t.Errorf("%s: %v risk %d, want static/0 (%v)", p, got.Class, got.RiskDelta, got.Reasons)
		}
	}
	// Bidirectional control in the path is severe spoofing.
	got := Classify(browserRC("GET", "/shell%E2%80%AEgnp.php"), nil)
	if got.RiskDelta < SevereFloor {
		t.Errorf("bidi path: %v risk %d, want severe", got.Class, got.RiskDelta)
	}
}

// Header signals that used to spoof a browser navigation (Page/0)
// or lose the API media type entirely.
func TestClassifyUnknownAPIHeaderSignals(t *testing.T) {
	probes := []struct {
		name  string
		build func() (method, path string, headers http.Header, ct string)
	}{
		{"sec-fetch cors html accept", func() (string, string, http.Header, string) {
			return "GET", "/admin/users", http.Header{
				"Accept":         {"text/html"},
				"Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"},
			}, ""
		}},
		{"websocket upgrade html accept", func() (string, string, http.Header, string) {
			return "GET", "/ws", http.Header{
				"Accept": {"text/html"}, "Upgrade": {"websocket"},
			}, ""
		}},
		{"method override form post", func() (string, string, http.Header, string) {
			return "POST", "/admin/delete", http.Header{
				"Accept": {"text/html"}, "X-Http-Method-Override": {"DELETE"},
			}, "application/x-www-form-urlencoded"
		}},
		{"json content-type header only", func() (string, string, http.Header, string) {
			return "GET", "/admin/users", http.Header{
				"Accept": {"text/html"}, "Content-Type": {"application/json"},
			}, ""
		}},
		{"grpc body static suffix", func() (string, string, http.Header, string) {
			return "POST", "/pkg.Service/Method.css", http.Header{
				"Accept": {"text/html"},
			}, "application/grpc"
		}},
		{"protobuf accept", func() (string, string, http.Header, string) {
			return "GET", "/admin/users", http.Header{
				"Accept": {"application/protobuf"},
			}, ""
		}},
		{"ndjson extension", func() (string, string, http.Header, string) {
			return "GET", "/events.ndjson", http.Header{"Accept": {"text/html"}}, ""
		}},
		{"graphql extension", func() (string, string, http.Header, string) {
			return "GET", "/query.graphql", http.Header{"Accept": {"text/html"}}, ""
		}},
	}
	for _, tc := range probes {
		method, path, headers, ct := tc.build()
		c := browserRC(method, path)
		c.Headers = headers
		c.ContentType = ct
		got := Classify(c, nil)
		if got.Class != ClassUnknownAPI || got.RiskDelta < UnknownAPIRisk {
			t.Errorf("%s: %v risk %d %v, want unknown_api >= %d",
				tc.name, got.Class, got.RiskDelta, got.Reasons, UnknownAPIRisk)
		}
	}
	// A real navigation (Sec-Fetch-Mode: navigate) stays Page/0.
	nav := browserRC("GET", "/admin/users")
	nav.Headers.Set("Sec-Fetch-Mode", "navigate")
	nav.Headers.Set("Sec-Fetch-Dest", "document")
	if got := Classify(nav, nil); got.Class != ClassPage || got.RiskDelta != 0 {
		t.Errorf("real navigation: %v risk %d", got.Class, got.RiskDelta)
	}
}
