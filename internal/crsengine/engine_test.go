package crsengine

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func rc() *core.RequestContext {
	return &core.RequestContext{
		Method: "POST", Path: "/search", Query: "q=union+select&lang=zh",
		Host: "example.com", ClientIP: "203.0.113.7",
		UserAgent:   "Mozilla/5.0",
		Headers:     http.Header{"X-Custom": {"Evil%20Value"}, "Cookie": {"session=abc; theme=dark"}},
		Body:        []byte("name=%3Cscript%3E&comment=hello"),
		ContentType: "application/x-www-form-urlencoded",
	}
}

func mustEngine(t *testing.T, rules []Rule, opts ...Option) *Engine {
	t.Helper()
	e, err := New(rules, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRxOnArgsWithTransforms(t *testing.T) {
	e := mustEngine(t, []Rule{{
		ID: "942100", Variables: []Variable{{Name: "ARGS"}},
		Operator:        Operator{Type: "rx", Argument: `union\s+select`},
		Transformations: []string{"urlDecode", "lowercase", "compressWhitespace"},
		Score:           5, Severity: "critical",
	}})
	res := e.Evaluate(rc())
	if res.Score != 5 || len(res.MatchedRules) != 1 {
		t.Fatalf("score=%d rules=%v", res.Score, res.MatchedRules)
	}
	if d := e.Inspect(context.Background(), rc()); d.Action != core.ActionBlock || d.Score != 50 {
		t.Fatalf("decision=%+v", d)
	}
}

func TestScoreOncePerRuleAccumulatesAcrossRules(t *testing.T) {
	r := rc()
	r.Query = "a=evil&b=evil&c=evil"
	e := mustEngine(t, []Rule{
		{ID: "1", Variables: []Variable{{Name: "ARGS"}}, Operator: Operator{Type: "contains", Argument: "evil"}, Score: 3},
		{ID: "2", Variables: []Variable{{Name: "ARGS_GET"}}, Operator: Operator{Type: "pm", Argument: "evil bad"}, Score: 2},
	}, WithBlockThreshold(0))
	res := e.Evaluate(r)
	if res.Score != 5 {
		t.Fatalf("score=%d, want 5 (once per rule)", res.Score)
	}
	if len(res.Matches) != 6 {
		t.Fatalf("matches=%d, want 6 value matches", len(res.Matches))
	}
	if d := e.Inspect(context.Background(), r); d.Action != core.ActionLog {
		t.Fatalf("score-only mode decision=%+v", d)
	}
}

func TestKeyedExcludeAndCountVariables(t *testing.T) {
	e := mustEngine(t, []Rule{
		{ID: "keyed", Variables: []Variable{{Name: "ARGS", Key: "q"}},
			Operator: Operator{Type: "streq", Argument: "union select"}, Score: 5},
		{ID: "excluded", Variables: []Variable{{Name: "ARGS", Exclude: []string{"q", "lang", "name", "comment"}}},
			Operator: Operator{Type: "rx", Argument: "."}, Score: 5},
		{ID: "count", Variables: []Variable{{Name: "ARGS", Count: true}},
			Operator: Operator{Type: "gt", Argument: "3"}, Score: 2},
		{ID: "header", Variables: []Variable{{Name: "REQUEST_HEADERS", Key: "x-custom"}},
			Operator:        Operator{Type: "contains", Argument: "evil value"},
			Transformations: []string{"urlDecode", "lowercase"}, Score: 4},
		{ID: "cookie", Variables: []Variable{{Name: "REQUEST_COOKIES", Key: "theme"}},
			Operator: Operator{Type: "streq", Argument: "dark"}, Score: 1},
	})
	res := e.Evaluate(rc())
	want := map[string]bool{"keyed": true, "count": true, "header": true, "cookie": true}
	if len(res.MatchedRules) != len(want) {
		t.Fatalf("matched=%v", res.MatchedRules)
	}
	for _, id := range res.MatchedRules {
		if !want[id] {
			t.Fatalf("unexpected match %s (exclusion failed?)", id)
		}
	}
}

func TestBodyJSONAndURI(t *testing.T) {
	r := rc()
	r.Body = []byte(`{"user":{"name":"<script>alert(1)</script>"},"n":42}`)
	r.ContentType = "application/json"
	e := mustEngine(t, []Rule{
		{ID: "json", Variables: []Variable{{Name: "ARGS_POST", Key: "user.name"}},
			Operator: Operator{Type: "contains", Argument: "<script>"}, Score: 5},
		{ID: "body", Variables: []Variable{{Name: "REQUEST_BODY"}},
			Operator: Operator{Type: "contains", Argument: "alert"}, Score: 2},
		{ID: "uri", Variables: []Variable{{Name: "REQUEST_URI"}},
			Operator: Operator{Type: "beginsWith", Argument: "/search?q="}, Score: 1},
		{ID: "method", Variables: []Variable{{Name: "REQUEST_METHOD"}},
			Operator: Operator{Type: "streq", Argument: "GET"}, Score: 5},
	})
	res := e.Evaluate(r)
	if res.Score != 8 || len(res.MatchedRules) != 3 {
		t.Fatalf("score=%d matched=%v", res.Score, res.MatchedRules)
	}
}

func TestNegatedOperator(t *testing.T) {
	e := mustEngine(t, []Rule{{
		ID: "ua", Variables: []Variable{{Name: "HTTP_USER_AGENT"}},
		Operator: Operator{Type: "rx", Argument: `(?i)mozilla`, Negated: true}, Score: 3,
	}})
	if res := e.Evaluate(rc()); res.Score != 0 {
		t.Fatalf("browser UA matched negated rule: %+v", res)
	}
	r := rc()
	r.UserAgent = "sqlmap/1.0"
	if res := e.Evaluate(r); res.Score != 3 {
		t.Fatalf("scanner UA did not match: %+v", res)
	}
}

func TestTransforms(t *testing.T) {
	cases := []struct {
		list []string
		in   string
		want string
	}{
		{[]string{"urlDecode"}, "a%20b+c%zz", "a b c%zz"},
		{[]string{"urlDecodeUni"}, "%u003cscript%u003e", "<script>"},
		{[]string{"removeNulls"}, "a\x00b\x00", "ab"},
		{[]string{"compressWhitespace"}, "a \t\n  b", "a b"},
		{[]string{"htmlEntityDecode"}, "&#106;avascript&#x3a;", "javascript:"},
		{[]string{"jsDecode"}, `\u0061lert\x28\141\51`, "alert(a)"},
		{[]string{"cssDecode"}, `\61 lert\28`, "alert("},
		{[]string{"lowercase", "none", "trim"}, "  ABC  ", "ABC"},
		{[]string{"normalizePath"}, `/a//b/../c\.\d`, "/a/c/d"},
		{[]string{"htmlEntityDecode", "lowercase"}, "&LT;SCRIPT&GT;", "<script>"},
	}
	for _, c := range cases {
		if got := applyTransforms(c.list, c.in); got != c.want {
			t.Errorf("%v on %q = %q, want %q", c.list, c.in, got, c.want)
		}
	}
}

func TestNewRejectsBadRules(t *testing.T) {
	bad := []Rule{
		{ID: "pcre", Variables: []Variable{{Name: "ARGS"}}, Operator: Operator{Type: "rx", Argument: `a(?=b)`}},
		{ID: "var", Variables: []Variable{{Name: "NOPE"}}, Operator: Operator{Type: "contains", Argument: "x"}},
		{ID: "tf", Variables: []Variable{{Name: "ARGS"}}, Operator: Operator{Type: "contains", Argument: "x"}, Transformations: []string{"base64Decode"}},
		{ID: "op", Variables: []Variable{{Name: "ARGS"}}, Operator: Operator{Type: "detectSQLi"}},
	}
	if _, err := New(bad); err == nil || !strings.Contains(err.Error(), "pcre") {
		t.Fatalf("expected aggregated error, got %v", err)
	}
}

func TestCleanRequestAllows(t *testing.T) {
	e := mustEngine(t, []Rule{{
		ID: "1", Variables: []Variable{{Name: "ARGS"}},
		Operator: Operator{Type: "rx", Argument: `union\s+select`}, Score: 5,
	}})
	r := rc()
	r.Query = "q=hello"
	r.Body = nil
	if d := e.Inspect(context.Background(), r); d.Action != core.ActionAllow || !d.Valid() {
		t.Fatalf("decision=%+v", d)
	}
}

func TestConcurrentEvaluate(t *testing.T) {
	e := mustEngine(t, []Rule{{
		ID: "1", Variables: []Variable{{Name: "ARGS"}, {Name: "REQUEST_HEADERS"}},
		Operator:        Operator{Type: "rx", Argument: `(?i)union|evil`},
		Transformations: []string{"urlDecode", "lowercase"}, Score: 5,
	}})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if res := e.Evaluate(rc()); res.Score != 5 {
					t.Errorf("score=%d", res.Score)
					return
				}
			}
		}()
	}
	wg.Wait()
}
