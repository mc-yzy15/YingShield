package rules

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func inspect(e *Engine, rc *core.RequestContext) core.Decision {
	return e.Inspect(context.Background(), rc)
}

func TestNoMatchAllows(t *testing.T) {
	e := Default()
	d := inspect(e, &core.RequestContext{Method: "GET", Path: "/products", Query: "page=2", UserAgent: "Mozilla/5.0"})
	if d.Action != core.ActionAllow || d.Score != 0 || d.Module != "rules" || d.RuleID != "" {
		t.Fatalf("expected clean allow, got %+v", d)
	}
}

func TestEmptyAndNil(t *testing.T) {
	if d := inspect(New(nil), &core.RequestContext{Path: "/.env"}); d.Action != core.ActionAllow {
		t.Fatalf("empty engine should allow, got %+v", d)
	}
	if d := inspect(Default(), nil); d.Action != core.ActionAllow {
		t.Fatalf("nil request should allow, got %+v", d)
	}
	var nilEngine *Engine
	if d := inspect(nilEngine, &core.RequestContext{Path: "/.env"}); d.Action != core.ActionAllow {
		t.Fatalf("nil engine should allow, got %+v", d)
	}
}

func TestCaseInsensitiveMatching(t *testing.T) {
	e := New([]Rule{
		{ID: "t1", Name: "case", Action: core.ActionBlock, Score: 10, PathContains: "/SeCrEt", UserAgentContains: "BadBot", Method: "post"},
	})
	d := inspect(e, &core.RequestContext{Method: "POST", Path: "/a/SECRET/b", UserAgent: "xx badbot yy"})
	if d.Action != core.ActionBlock || d.RuleID != "t1" || d.Reason != "case" || d.Score != 10 {
		t.Fatalf("expected block t1, got %+v", d)
	}
	// Method differs: AND semantics mean no match.
	d = inspect(e, &core.RequestContext{Method: "GET", Path: "/a/secret/b", UserAgent: "badbot"})
	if d.Action != core.ActionAllow {
		t.Fatalf("method mismatch should allow, got %+v", d)
	}
}

func TestPathPrefixAndQuery(t *testing.T) {
	e := New([]Rule{
		{ID: "p", Action: core.ActionChallenge, Score: 5, PathPrefix: "/API/Internal"},
		{ID: "q", Action: core.ActionBlock, Score: 5, QueryContains: "Debug=TRUE"},
	})
	if d := inspect(e, &core.RequestContext{Path: "/api/internal/users"}); d.RuleID != "p" {
		t.Fatalf("prefix rule should match, got %+v", d)
	}
	if d := inspect(e, &core.RequestContext{Path: "/x/api/internal"}); d.Action != core.ActionAllow {
		t.Fatalf("prefix must anchor at start, got %+v", d)
	}
	if d := inspect(e, &core.RequestContext{Path: "/", Query: "a=1&debug=true"}); d.RuleID != "q" {
		t.Fatalf("query rule should match, got %+v", d)
	}
}

func TestHeaderMatching(t *testing.T) {
	e := New([]Rule{
		{ID: "h", Action: core.ActionBlock, Score: 9, HeaderName: "x-forwarded-for", HeaderContains: "10.0.0."},
		{ID: "presence", Action: core.ActionLog, Score: 3, HeaderName: "X-Debug"},
		{ID: "orphan", Action: core.ActionBlock, Score: 99, HeaderContains: "anything"},
	})
	h := http.Header{}
	h.Add("X-Forwarded-For", "203.0.113.7")
	h.Add("X-Forwarded-For", "10.0.0.9")
	if d := inspect(e, &core.RequestContext{Path: "/", Headers: h}); d.RuleID != "h" {
		t.Fatalf("second header value should match, got %+v", d)
	}
	h2 := http.Header{"X-Debug": []string{"1"}}
	if d := inspect(e, &core.RequestContext{Path: "/", Headers: h2}); d.RuleID != "presence" {
		t.Fatalf("presence rule should match, got %+v", d)
	}
	// HeaderContains without a name never matches; nil headers are safe.
	if d := inspect(e, &core.RequestContext{Path: "/"}); d.Action != core.ActionAllow {
		t.Fatalf("orphan header rule must not match, got %+v", d)
	}
}

func TestHighestSeverityWins(t *testing.T) {
	e := New([]Rule{
		{ID: "log-high-score", Action: core.ActionLog, Score: 100, PathContains: "/x"},
		{ID: "challenge", Action: core.ActionChallenge, Score: 10, PathContains: "/x"},
		{ID: "block-low-score", Action: core.ActionBlock, Score: 1, PathContains: "/x"},
		{ID: "rate", Action: core.ActionRateLimit, Score: 50, PathContains: "/x"},
	})
	d := inspect(e, &core.RequestContext{Path: "/x"})
	if d.RuleID != "block-low-score" || d.Action != core.ActionBlock {
		t.Fatalf("block should win over higher scores, got %+v", d)
	}

	// Same severity: higher score wins; equal score keeps first.
	e2 := New([]Rule{
		{ID: "first", Action: core.ActionChallenge, Score: 10, PathContains: "/x"},
		{ID: "second", Action: core.ActionChallenge, Score: 20, PathContains: "/x"},
		{ID: "third", Action: core.ActionChallenge, Score: 20, PathContains: "/x"},
	})
	if d := inspect(e2, &core.RequestContext{Path: "/x"}); d.RuleID != "second" {
		t.Fatalf("tie-break by score then order failed, got %+v", d)
	}
}

func TestDefaultRules(t *testing.T) {
	e := Default()
	cases := []struct {
		name   string
		rc     *core.RequestContext
		action core.Action
	}{
		{"env probe", &core.RequestContext{Path: "/.env"}, core.ActionBlock},
		{"env variant", &core.RequestContext{Path: "/.ENV.production"}, core.ActionBlock},
		{"git probe", &core.RequestContext{Path: "/.git/config"}, core.ActionBlock},
		{"traversal", &core.RequestContext{Path: "/static/../../etc/passwd"}, core.ActionBlock},
		{"traversal query", &core.RequestContext{Path: "/dl", Query: "f=../../secret"}, core.ActionBlock},
		{"encoded traversal", &core.RequestContext{Path: "/%2e%2e/%2e%2e/etc/passwd"}, core.ActionBlock},
		{"union select", &core.RequestContext{Path: "/search", Query: "q=1 UNION SELECT password"}, core.ActionBlock},
		{"script tag", &core.RequestContext{Path: "/c", Query: "x=<SCRIPT>alert(1)"}, core.ActionBlock},
		{"sqlmap ua", &core.RequestContext{Path: "/", UserAgent: "sqlmap/1.8"}, core.ActionBlock},
		{"nikto ua", &core.RequestContext{Path: "/", UserAgent: "Mozilla/5.00 (Nikto/2.5)"}, core.ActionBlock},
		{"admin scored not blocked", &core.RequestContext{Path: "/admin/login"}, core.ActionLog},
		{"wp-admin scored", &core.RequestContext{Path: "/wp-admin/"}, core.ActionLog},
		{"phpmyadmin challenged", &core.RequestContext{Path: "/phpmyadmin/index.php"}, core.ActionChallenge},
		{"normal page", &core.RequestContext{Path: "/about", UserAgent: "Mozilla/5.0"}, core.ActionAllow},
		{"normal api", &core.RequestContext{Method: "POST", Path: "/v1/chat", Query: "model=x"}, core.ActionAllow},
	}
	for _, tc := range cases {
		d := inspect(e, tc.rc)
		if d.Action != tc.action {
			t.Errorf("%s: action = %v, want %v (decision %+v)", tc.name, d.Action, tc.action, d)
		}
		if tc.action != core.ActionAllow && (d.RuleID == "" || d.Score <= 0 || d.Reason == "") {
			t.Errorf("%s: match must carry rule id, score and reason, got %+v", tc.name, d)
		}
	}
}

func TestDefaultRulesFreshSliceAndUniqueIDs(t *testing.T) {
	a, b := DefaultRules(), DefaultRules()
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("unexpected default rule count %d/%d", len(a), len(b))
	}
	seen := map[string]bool{}
	for _, r := range a {
		if r.ID == "" || seen[r.ID] {
			t.Fatalf("duplicate or empty rule ID %q", r.ID)
		}
		seen[r.ID] = true
	}
	a[0].ID = "mutated"
	if b[0].ID == "mutated" {
		t.Fatal("DefaultRules must return a fresh slice each call")
	}
}

func TestConcurrentInspect(t *testing.T) {
	e := Default()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				inspect(e, &core.RequestContext{Path: "/.env", UserAgent: "sqlmap"})
			}
		}()
	}
	wg.Wait()
}
