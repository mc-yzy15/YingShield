package endpoint

import (
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// apiReq is one API-shaped request from a fixed client IP.
// Learning promotion needs multi-source evidence, so tests that
// expect promotion must spread observations over apiReqFrom IPs.
func apiReq(method, p string) *core.RequestContext {
	return apiReqFrom("192.0.2.1", method, p)
}

func apiReqFrom(ip, method, p string) *core.RequestContext {
	return &core.RequestContext{
		Method:      method,
		Path:        p,
		ClientIP:    ip,
		ContentType: "application/json",
		Headers:     http.Header{"Accept": {"application/json"}},
		UserAgent:   "curl/8.0",
	}
}

func TestNormalizePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/api/users/42", "/api/users/{id}"},
		{"/api/users/007/orders/1001", "/api/users/{id}/orders/{id}"},
		{"/api/users/550e8400-e29b-41d4-a716-446655440000", "/api/users/{id}"},
		{"/api/users/550E8400-E29B-41D4-A716-446655440000", "/api/users/{id}"},
		{"/api/files/507f1f77bcf86cd799439011", "/api/files/{id}"},     // ObjectId, 24 hex
		{"/api/files/deadbeefcafebabe1234", "/api/files/{id}"},         // long hex
		{"/api/events/01ARZ3NDEKTSV4RRFFQ69G5FAV", "/api/events/{id}"}, // ULID
		{"/api/reports/2026-12-30", "/api/reports/{id}"},
		{"/api/v1/users", "/api/v1/users"}, // version segment survives
		{"/blog/getting-started-guide", "/blog/getting-started-guide"},
		{"/api/tags/deadbeef", "/api/tags/deadbeef"}, // short hex word survives
		{"/api/users/42?full=true", "/api/users/{id}"},
		{"//api//users//42/", "/api/users/{id}"},
		{"/", "/"},
		{"", "/"},
	}
	for _, c := range cases {
		if got := NormalizePath(c.in); got != c.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsAPIShaped(t *testing.T) {
	browserUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
	cases := []struct {
		name string
		rc   *core.RequestContext
		want bool
	}{
		{"json post", apiReq("POST", "/submit"), true},
		{"api path browser fetch", &core.RequestContext{
			Method: "GET", Path: "/api/users", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"*/*"}},
		}, true},
		{"api docs navigation", &core.RequestContext{
			Method: "GET", Path: "/api/docs", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"text/html,application/xhtml+xml"}},
		}, false},
		{"page navigation", &core.RequestContext{
			Method: "GET", Path: "/about", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"text/html"}},
		}, false},
		{"static js", &core.RequestContext{
			Method: "GET", Path: "/static/app.js", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"*/*"}},
		}, false},
		{"static asset", &core.RequestContext{
			Method: "GET", Path: "/assets/logo.png", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"image/png"}},
		}, false},
		// A static suffix never overrides a strong signal: the
		// /api/ segment (or a JSON Accept) wins over ".css".
		{"static suffix under api", &core.RequestContext{
			Method: "GET", Path: "/api/logo.png", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"image/png"}},
		}, true},
		{"api path css suffix json accept", &core.RequestContext{
			Method: "GET", Path: "/api/users.css", UserAgent: "curl/8.0",
			Headers: http.Header{"Accept": {"application/json"}},
		}, true},
		{"env in css costume", &core.RequestContext{
			Method: "GET", Path: "/.env.css", UserAgent: "curl/8.0",
			Headers: http.Header{"Accept": {"*/*"}},
		}, true},
		{"env in css costume browser", &core.RequestContext{
			Method: "GET", Path: "/.env.css", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"text/html"}},
		}, true},
		{"credentials any suffix", &core.RequestContext{
			Method: "GET", Path: "/credentials.css", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"text/css"}},
		}, true},
		{"secretary is not secrets", &core.RequestContext{
			Method: "GET", Path: "/secretary.css", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"text/css"}},
		}, false},
		{"accept json", &core.RequestContext{
			Method: "GET", Path: "/users", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"application/vnd.acme.v2+json"}},
		}, true},
		{"versioned path", &core.RequestContext{
			Method: "GET", Path: "/v2/users", UserAgent: browserUA,
			Headers: http.Header{"Accept": {"*/*"}},
		}, true},
		{"graphql", &core.RequestContext{Method: "POST", Path: "/graphql"}, true},
		{"xhr", &core.RequestContext{
			Method: "GET", Path: "/users", UserAgent: browserUA,
			Headers: http.Header{"X-Requested-With": {"XMLHttpRequest"}, "Accept": {"*/*"}},
		}, true},
		{"api key header", &core.RequestContext{
			Method: "GET", Path: "/users",
			Headers: http.Header{"X-Api-Key": {"secret"}},
		}, true},
		{"bearer token", &core.RequestContext{
			Method: "GET", Path: "/users",
			Headers: http.Header{"Authorization": {"Bearer abc"}},
		}, true},
		{"json body no content type", &core.RequestContext{
			Method: "POST", Path: "/submit", Body: []byte(` {"a":1}`),
		}, true},
		{"curl plain", &core.RequestContext{
			Method: "GET", Path: "/users", UserAgent: "curl/8.0",
			Headers: http.Header{"Accept": {"*/*"}},
		}, false},
		{"curl xml accept", &core.RequestContext{
			Method: "GET", Path: "/users", UserAgent: "curl/8.0",
			Headers: http.Header{"Accept": {"application/xml"}},
		}, true},
		{"empty ua no accept", &core.RequestContext{
			Method: "GET", Path: "/users",
		}, false}, // weak signals only: 1 (UA) + 1 (Accept) < 3
		{"form post browser", &core.RequestContext{
			Method: "POST", Path: "/login", UserAgent: browserUA,
			ContentType: "application/x-www-form-urlencoded",
			Headers:     http.Header{"Accept": {"text/html"}},
		}, false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := IsAPIShaped(c.rc); got != c.want {
			t.Errorf("%s: IsAPIShaped = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestMatch(t *testing.T) {
	r := NewRegistry(Config{})
	mustAdd := func(ep Endpoint) {
		t.Helper()
		if err := r.Add(ep); err != nil {
			t.Fatalf("Add(%+v): %v", ep, err)
		}
	}
	mustAdd(Endpoint{Method: "GET", Path: "/api/users/{id}"})
	mustAdd(Endpoint{Method: "GET", Path: "/api/users/me"})
	mustAdd(Endpoint{Method: "POST", Path: "/api/users"})
	mustAdd(Endpoint{Method: "", Path: "/health"}) // any method
	mustAdd(Endpoint{Method: "GET", Path: "/files/{name}.json"})

	cases := []struct {
		method, path, wantPath string // wantPath "" means nil
	}{
		{"GET", "/api/users/42", "/api/users/{id}"},
		{"get", "/api/users/42/", "/api/users/{id}"},       // case + trailing slash
		{"GET", "/api/users/me", "/api/users/me"},          // static beats placeholder
		{"GET", "/api/users/%6de", "/api/users/me"},        // percent-decoded segment
		{"GET", "/api/users/42?full=1", "/api/users/{id}"}, // query stripped
		{"POST", "/api/users", "/api/users"},
		{"DELETE", "/api/users/42", ""},                     // method mismatch
		{"GET", "/api/users", ""},                           // only POST registered
		{"DELETE", "/health", "/health"},                    // any-method endpoint
		{"", "/api/users/42", "/api/users/{id}"},            // any-method query
		{"GET", "/files/report.json", "/files/{name}.json"}, // embedded placeholder
		{"GET", "/files/.json", ""},                         // placeholder needs a char
		{"GET", "/api/users/42/orders", ""},                 // segment count differs
		{"GET", "/nope", ""},
	}
	for _, c := range cases {
		got := r.Match(c.method, c.path)
		if c.wantPath == "" {
			if got != nil {
				t.Errorf("Match(%q,%q) = %q, want nil", c.method, c.path, got.Path)
			}
			continue
		}
		if got == nil || got.Path != c.wantPath {
			t.Errorf("Match(%q,%q) = %v, want %q", c.method, c.path, got, c.wantPath)
		}
	}
}

func TestAddValidationAndCopyIsolation(t *testing.T) {
	r := NewRegistry(Config{})
	for _, ep := range []Endpoint{
		{Method: "GET", Path: "api/users"},        // no leading slash
		{Method: "GET", Path: "/api/users?x=1"},   // query in template
		{Method: "GET", Path: "/api/users/{}"},    // empty placeholder
		{Method: "GET", Path: "/api/users/{id"},   // unbalanced
		{Method: "GET", Path: "/api/users/{i d}"}, // bad placeholder name
		{Method: "GE T", Path: "/api/users"},      // bad method
		{Method: "GET", Path: "/api/users", Source: Source("bogus")},
	} {
		if err := r.Add(ep); err == nil {
			t.Errorf("Add(%+v) succeeded, want error", ep)
		}
	}
	ep := Endpoint{
		Method: "get", Path: "/api/users/{id}",
		Schema: Schema{Params: []Param{{Name: "id", In: ParamPath, Type: "integer", Required: true}}},
	}
	if err := r.Add(ep); err != nil {
		t.Fatal(err)
	}
	got := r.Match("GET", "/api/users/1")
	if got == nil || got.Method != "GET" || got.Source != SourceManual {
		t.Fatalf("Match = %+v, want normalized manual GET endpoint", got)
	}
	got.Schema.Params[0].Name = "mutated"
	if again := r.Match("GET", "/api/users/1"); again.Schema.Params[0].Name != "id" {
		t.Fatal("mutating a returned Endpoint leaked into the registry")
	}
}

func TestObserveLearningAndPromotion(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 3})
	// Non-API traffic is never learned.
	page := &core.RequestContext{Method: "GET", Path: "/about",
		Headers:   http.Header{"Accept": {"text/html"}},
		UserAgent: "Mozilla/5.0 Chrome/120.0 Safari/537.36"}
	for i := 0; i < 10; i++ {
		r.Observe(page)
	}
	if got := r.Candidates(); len(got) != 0 {
		t.Fatalf("page views became candidates: %+v", got)
	}

	// API-shaped pattern below threshold: shadow candidate, no match.
	for i, id := range []string{"1", "2"} {
		if r.Observe(apiReqFrom(fmt.Sprintf("192.0.2.%d", i+1), "GET", "/api/users/"+id)) {
			t.Fatalf("observation %d promoted early", i)
		}
	}
	if r.Match("GET", "/api/users/9") != nil {
		t.Fatal("shadow candidate must not match")
	}
	cands := r.Candidates()
	if len(cands) != 1 || cands[0].Path != "/api/users/{id}" || cands[0].Count != 2 || cands[0].Sources != 2 {
		t.Fatalf("Candidates = %+v, want one /api/users/{id} x2 from 2 sources", cands)
	}

	// Third sighting, from a third client, promotes; afterwards
	// it matches and counts.
	if !r.Observe(apiReqFrom("192.0.2.3", "GET", "/api/users/3")) {
		t.Fatal("third observation from a third source should promote")
	}
	ep := r.Match("GET", "/api/users/99")
	if ep == nil || ep.Source != SourceLearned || ep.Path != "/api/users/{id}" {
		t.Fatalf("Match after promotion = %+v", ep)
	}
	if ep.Observations != 3 {
		t.Fatalf("Observations = %d, want 3", ep.Observations)
	}
	if len(r.Candidates()) != 0 {
		t.Fatal("promoted candidate should leave the shadow list")
	}
	r.Observe(apiReq("GET", "/api/users/4"))
	if ep := r.Match("GET", "/api/users/4"); ep.Observations != 4 {
		t.Fatalf("Observations after match-observe = %d, want 4", ep.Observations)
	}
	if st := r.Stats(); st.Promoted != 1 || st.Endpoints != 1 {
		t.Fatalf("Stats = %+v", st)
	}
}

func TestObserveLearnsParameterSummary(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 3})
	mk := func(ip, query string, body string) *core.RequestContext {
		rc := apiReqFrom(ip, "POST", "/api/orders")
		rc.Query = query
		rc.Body = []byte(body)
		return rc
	}
	r.Observe(mk("192.0.2.1", "limit=10&debug=true", `{"item":"book","qty":2}`))
	r.Observe(mk("192.0.2.2", "limit=20", `{"item":"pen","qty":1.5,"gift":true}`))
	r.Observe(mk("192.0.2.3", "limit=30", `{"item":"mug","qty":3}`))

	ep := r.Match("POST", "/api/orders")
	if ep == nil {
		t.Fatal("endpoint not promoted")
	}
	byName := map[string]Param{}
	for _, p := range ep.Schema.Params {
		byName[string(p.In)+"/"+p.Name] = p
	}
	checks := []struct {
		key, typ string
		required bool
	}{
		{"query/limit", "integer", true},
		{"query/debug", "boolean", false},
		{"body/item", "string", true},
		{"body/qty", "number", true}, // integer widened by 1.5
		{"body/gift", "boolean", false},
	}
	for _, c := range checks {
		p, ok := byName[c.key]
		if !ok {
			t.Errorf("param %s missing from %+v", c.key, ep.Schema.Params)
			continue
		}
		if p.Type != c.typ || p.Required != c.required {
			t.Errorf("param %s = %+v, want type %s required %v", c.key, p, c.typ, c.required)
		}
	}
	if len(ep.Schema.ContentTypes) != 1 || ep.Schema.ContentTypes[0] != "application/json" {
		t.Errorf("ContentTypes = %v", ep.Schema.ContentTypes)
	}
}

func TestObserveKnownEndpointNotCandidate(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 2})
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/users/{userId}", Source: SourceOpenAPI}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if r.Observe(apiReq("GET", fmt.Sprintf("/api/users/%d", i))) {
			t.Fatal("known endpoint must not re-promote")
		}
	}
	if len(r.Candidates()) != 0 || r.Len() != 1 {
		t.Fatalf("candidates=%v len=%d, want none/1", r.Candidates(), r.Len())
	}
	if ep := r.Match("GET", "/api/users/1"); ep.Observations != 5 || ep.Source != SourceOpenAPI {
		t.Fatalf("endpoint = %+v", ep)
	}
}

func TestCandidateCapEvictsLRU(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 100, MaxCandidates: 3})
	for _, p := range []string{"/api/a", "/api/b", "/api/c"} {
		r.Observe(apiReq("GET", p))
	}
	r.Observe(apiReq("GET", "/api/a")) // refresh a; b is now LRU
	r.Observe(apiReq("GET", "/api/d")) // evicts b
	got := map[string]bool{}
	for _, c := range r.Candidates() {
		got[c.Path] = true
	}
	if len(got) != 3 || got["/api/b"] || !got["/api/a"] || !got["/api/d"] {
		t.Fatalf("candidates after eviction = %v, want a,c,d", got)
	}
	// Flood: cap holds.
	for i := 0; i < 1000; i++ {
		r.Observe(apiReq("GET", fmt.Sprintf("/api/flood%d", i)))
	}
	if n := len(r.Candidates()); n > 3 {
		t.Fatalf("candidates grew to %d past cap 3", n)
	}
}

func TestEndpointCapEvictsLearnedProtectsManual(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 1, MaxEndpoints: 2})
	// Even at threshold 1, promotion needs multi-source evidence.
	for _, p := range []string{"/api/learned-a", "/api/learned-b"} {
		for i := 1; i <= 3; i++ {
			r.Observe(apiReqFrom(fmt.Sprintf("192.0.2.%d", i), "GET", p))
		}
	}
	if r.Len() != 2 {
		t.Fatalf("Len = %d, want 2", r.Len())
	}
	// Manual add evicts the LRU learned endpoint.
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/manual"}); err != nil {
		t.Fatal(err)
	}
	if r.Match("GET", "/api/learned-a") != nil {
		t.Fatal("LRU learned endpoint should have been evicted")
	}
	if r.Match("GET", "/api/manual") == nil || r.Match("GET", "/api/learned-b") == nil {
		t.Fatal("manual / recent learned endpoint missing")
	}
	// Fill with manual; further adds and promotions are refused,
	// existing endpoints untouched.
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/manual-2"}); err != nil {
		t.Fatal(err) // evicts learned-b
	}
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/manual-3"}); err != ErrRegistryFull {
		t.Fatalf("Add past cap = %v, want ErrRegistryFull", err)
	}
	for i := 1; i <= 3; i++ {
		if r.Observe(apiReqFrom(fmt.Sprintf("192.0.2.%d", i), "GET", "/api/new-thing")) {
			t.Fatal("promotion into a full manual registry must not happen")
		}
	}
	if r.Len() != 2 || r.Match("GET", "/api/manual") == nil {
		t.Fatal("protected endpoints were disturbed")
	}
	// The unpromotable pattern stays a shadow candidate.
	if c := r.Candidates(); len(c) != 1 || c[0].Path != "/api/new-thing" {
		t.Fatalf("Candidates = %+v", c)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 5, MaxEndpoints: 64, MaxCandidates: 64})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ip := fmt.Sprintf("192.0.2.%d", g+1) // one client per goroutine
			for i := 0; i < 200; i++ {
				r.Observe(apiReqFrom(ip, "GET", fmt.Sprintf("/api/things/%d", i)))
				r.Observe(apiReqFrom(ip, "GET", fmt.Sprintf("/api/unique-%d-%d", g, i)))
				_ = r.Match("GET", "/api/things/1")
				_ = r.Endpoints()
				_ = r.Candidates()
				_ = r.Stats()
			}
		}(g)
	}
	wg.Wait()
	if r.Match("GET", "/api/things/123") == nil {
		t.Fatal("hot pattern should have been learned under concurrency")
	}
	if st := r.Stats(); st.Endpoints > 64 || st.Candidates > 64 {
		t.Fatalf("caps exceeded under concurrency: %+v", st)
	}
}
