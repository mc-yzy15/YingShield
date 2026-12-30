package endpoint

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Regression tests for the supervisor-group1 endpoint findings:
// learning poisoning, static-suffix disguise, %2f placeholder
// matching, unbounded config, and ignored OpenAPI servers.

// A single prober repeating a request must never mint a learned
// endpoint, however many times it asks (the original P0: 5
// identical POSTs promoted /api/admin/delete).
func TestSingleSourceNeverPromotes(t *testing.T) {
	r := NewRegistry(Config{}) // threshold 5
	for i := 0; i < 50; i++ {
		if r.Observe(apiReq("POST", "/api/admin/delete")) {
			t.Fatalf("observation %d: single source promoted", i)
		}
	}
	if ep := r.Match("POST", "/api/admin/delete"); ep != nil {
		t.Fatalf("poisoned endpoint matches: %+v", ep)
	}
	cands := r.Candidates()
	if len(cands) != 1 || cands[0].Count != 50 || cands[0].Sources != 1 {
		t.Fatalf("Candidates = %+v, want one x50 from 1 source", cands)
	}
	// Empty ClientIP is one shared unknown source, not many.
	r2 := NewRegistry(Config{})
	for i := 0; i < 20; i++ {
		rc := apiReqFrom("", "POST", "/api/admin/delete")
		if r2.Observe(rc) {
			t.Fatal("empty-IP traffic promoted")
		}
	}
	if r2.Match("POST", "/api/admin/delete") != nil {
		t.Fatal("empty-IP poisoning matched")
	}
}

// Two sources in a burst are still not enough; the third distinct
// source (with the count at threshold) promotes.
func TestMultiSourcePromotion(t *testing.T) {
	r := NewRegistry(Config{}) // threshold 5
	ips := []string{"192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.2", "192.0.2.1"}
	for i, ip := range ips {
		if r.Observe(apiReqFrom(ip, "GET", "/api/widgets")) {
			t.Fatalf("observation %d from 2 sources promoted in a burst", i)
		}
	}
	if !r.Observe(apiReqFrom("192.0.2.3", "GET", "/api/widgets")) {
		t.Fatal("third distinct source at threshold should promote")
	}
	ep := r.Match("GET", "/api/widgets")
	if ep == nil || ep.Source != SourceLearned {
		t.Fatalf("Match after multi-source promotion = %+v", ep)
	}
}

// Two sources observed over at least ten minutes promote; one
// source over any span never does.
func TestSpanPromotionNeedsTwoSources(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 3})
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }

	r.Observe(apiReqFrom("192.0.2.1", "GET", "/api/slow"))
	r.Observe(apiReqFrom("192.0.2.2", "GET", "/api/slow"))
	now = now.Add(9 * time.Minute)
	if r.Observe(apiReqFrom("192.0.2.1", "GET", "/api/slow")) {
		t.Fatal("9-minute span from 2 sources promoted early")
	}
	now = now.Add(2 * time.Minute) // 11 minutes first→last
	if !r.Observe(apiReqFrom("192.0.2.2", "GET", "/api/slow")) {
		t.Fatal("2 sources over 11 minutes at threshold should promote")
	}

	// Same span, single source: never.
	r.Observe(apiReqFrom("192.0.2.9", "GET", "/api/lone"))
	now = now.Add(time.Hour)
	for i := 0; i < 10; i++ {
		if r.Observe(apiReqFrom("192.0.2.9", "GET", "/api/lone")) {
			t.Fatal("single source promoted on span alone")
		}
	}
	if r.Match("GET", "/api/lone") != nil {
		t.Fatal("single-source span poisoning matched")
	}
}

// 404/403 responses are not learning samples, even multi-source;
// a 2xx pattern from several clients still learns.
func TestObserveWithStatusIgnores404And403(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 3})
	for _, status := range []int{404, 403} {
		for i := 1; i <= 5; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i)
			if r.ObserveWithStatus(apiReqFrom(ip, "POST", "/api/admin/delete"), status) {
				t.Fatalf("status %d promoted", status)
			}
		}
	}
	if len(r.Candidates()) != 0 {
		t.Fatalf("404/403 probing became candidates: %+v", r.Candidates())
	}
	if r.Match("POST", "/api/admin/delete") != nil {
		t.Fatal("404/403 poisoning matched")
	}
	for i := 1; i <= 3; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		promoted := r.ObserveWithStatus(apiReqFrom(ip, "GET", "/api/real"), 200)
		if promoted != (i == 3) {
			t.Fatalf("200 observation %d promoted=%v", i, promoted)
		}
	}
}

// An encoded slash must not satisfy a placeholder, and a
// traversal-shaped path must not be learned into a template.
func TestEncodedSlashDoesNotMatchPlaceholder(t *testing.T) {
	r := NewRegistry(Config{})
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/files/{id}"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/api/files/..%2f..%2f.env",
		"/api/files/..%2F..%2F.env",
		"/api/files/a%5cb",
		"/api/files/%2e%2e",
		"/api/files/%2e",
	} {
		if ep := r.Match("GET", p); ep != nil {
			t.Errorf("Match(%q) = %q, want nil", p, ep.Path)
		}
	}
	if ep := r.Match("GET", "/api/files/report"); ep == nil {
		t.Fatal("ordinary segment no longer matches placeholder")
	}
	r2 := NewRegistry(Config{LearnThreshold: 1})
	for i := 1; i <= 3; i++ {
		r2.Observe(apiReqFrom(fmt.Sprintf("192.0.2.%d", i), "GET", "/api/files/..%2f..%2f.env"))
	}
	if len(r2.Candidates()) != 0 || r2.Len() != 0 {
		t.Fatalf("traversal probe learned: candidates=%+v len=%d", r2.Candidates(), r2.Len())
	}
}

// Config values are clamped to hard caps; stored schema strings
// are bounded in count and length.
func TestConfigAndSchemaBounds(t *testing.T) {
	r := NewRegistry(Config{LearnThreshold: 1 << 30, MaxEndpoints: 1 << 30, MaxCandidates: 1 << 30})
	if r.cfg.MaxEndpoints != maxConfigEndpoints ||
		r.cfg.MaxCandidates != maxConfigCandidates ||
		r.cfg.LearnThreshold != maxConfigThreshold {
		t.Fatalf("config not clamped: %+v", r.cfg)
	}
	ep := Endpoint{Method: "GET", Path: "/api/x"}
	for i := 0; i < 100; i++ {
		ep.Schema.ContentTypes = append(ep.Schema.ContentTypes, strings.Repeat("a", 500))
		ep.Schema.Params = append(ep.Schema.Params, Param{
			Name: strings.Repeat("n", 500), In: ParamLocation(strings.Repeat("q", 100)),
			Type: strings.Repeat("t", 200), Format: strings.Repeat("f", 200),
		})
	}
	if err := r.Add(ep); err != nil {
		t.Fatal(err)
	}
	got := r.Match("GET", "/api/x")
	if len(got.Schema.ContentTypes) > 16 {
		t.Fatalf("content types unbounded: %d", len(got.Schema.ContentTypes))
	}
	for _, ct := range got.Schema.ContentTypes {
		if len(ct) > 128 {
			t.Fatalf("content type length unbounded: %d", len(ct))
		}
	}
	for _, p := range got.Schema.Params {
		if len(p.Name) > maxParamNameLen || len(p.Type) > 64 || len(p.Format) > 64 || len(p.In) > 32 {
			t.Fatalf("param strings unbounded: %+v", p)
		}
	}
}

// servers[0].url is the base path for every imported operation.
func TestImportOpenAPIServersBasePath(t *testing.T) {
	cases := []struct {
		name, servers, want string
	}{
		{"relative", `[{"url": "/api/v1"}]`, "/api/v1/users"},
		{"absolute", `[{"url": "https://api.example.com/v2/"}]`, "/v2/users"},
		{"variable default", `[{"url": "/api/{ver}", "variables": {"ver": {"default": "v3"}}}]`, "/api/v3/users"},
		{"root", `[{"url": "/"}]`, "/users"},
		{"none", `[]`, "/users"},
		{"second ignored", `[{"url": "/api/v1"}, {"url": "/other"}]`, "/api/v1/users"},
	}
	for _, c := range cases {
		doc := fmt.Sprintf(`{"openapi":"3.0.3","servers":%s,
			"paths":{"/users":{"get":{"responses":{"200":{"description":"ok"}}}}}}`, c.servers)
		r := NewRegistry(Config{})
		if _, err := r.ImportOpenAPIJSON([]byte(doc)); err != nil {
			t.Errorf("%s: import: %v", c.name, err)
			continue
		}
		if ep := r.Match("GET", c.want); ep == nil {
			t.Errorf("%s: Match(%q) = nil, endpoints %+v", c.name, c.want, r.Endpoints())
		}
	}
	// Trailing data after the document is rejected.
	r := NewRegistry(Config{})
	if _, err := r.ImportOpenAPIJSON([]byte(`{"openapi":"3.0.3","paths":{}} {"x":1}`)); err == nil {
		t.Fatal("trailing JSON data accepted")
	}
}
