package crsengine

// Tests for the required-literal prefilter and the recalibrated
// budget: benign filler must skip the regex, payloads must still
// match (including parked in a cookie flood and behind a header
// flood), and the prefilter must never prove a matching value
// impossible.

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestRequiredLiteralExtraction(t *testing.T) {
	cases := []struct {
		pattern string
		lits    []string
		fold    bool
		ok      bool
	}{
		{`union\s+select`, []string{"select"}, false, true}, // longest segment wins
		{`(?i)union\s+select`, []string{"select"}, true, true},
		{`<script[^>]*>`, []string{"<script"}, false, true},
		{`(?:<script|javascript:)`, []string{"<script", "javascript:"}, false, true},
		{`(?:eval|alert)\(`, []string{"eval", "alert"}, false, true},
		{`\.\./`, []string{"../"}, false, true},
		{`a+b`, []string{"a"}, false, true},
		{`x*`, nil, false, false},
		{`[0-9]{4}`, nil, false, false},
		{`(?i)ABCdef`, []string{"abcdef"}, true, true},
		{`^/admin/`, []string{"/admin/"}, false, true},
		{`\bselect\b`, []string{"select"}, false, true},
		{`(?:eval|[0-9]+)`, nil, false, false}, // silent branch voids the set
	}
	for _, c := range cases {
		lits, fold, ok := requiredLiterals(c.pattern)
		if ok != c.ok || (ok && (!slices.Equal(lits, c.lits) || fold != c.fold)) {
			t.Errorf("%q: got (%q,%v,%v), want (%q,%v,%v)",
				c.pattern, lits, fold, ok, c.lits, c.fold, c.ok)
		}
	}
}

// Soundness: whenever the regex matches a value, the prefilter
// must pass it. Exercised over pattern/value pairs chosen to hit
// the tricky corners (fold partners, alternation, repetition).
func TestPrefilterNeverBlocksAMatch(t *testing.T) {
	cases := []struct{ pattern, value string }{
		{`(?i)union\s+select`, "UNION SELECT"},
		{`(?i)union\s+select`, "union\tselect"},
		{`(?i)select`, "ſelect"}, // ſ is a fold partner of s
		{`(?i)kelvin`, "Kelvin"}, // K folds to k
		{`(?:union|unions)`, "unions"},
		{`a+b`, "aaab"},
		{`xa+y`, "xaaay"},
		{`<[^>]*\balert\b`, "<x alert"},
		{`(?i)<script`, "<SCRIPT"},
		{`\.\./\.\./`, "../../"},
		{`(?:<script|javascript:)`, "javascript:alert(1)"},
		{`[a-z]+@[a-z]+`, "a@b"},
		{`(?i)ABCdef`, "aBcDeF"},
		{`foo|foobar`, "foobar"},
		{`(ab)+c`, "ababc"},
		{`x{2,3}y`, "xxy"},
	}
	for _, c := range cases {
		re := regexp.MustCompile(c.pattern)
		if !re.MatchString(c.value) {
			t.Fatalf("test bug: %q does not match %q", c.pattern, c.value)
		}
		lits, fold, ok := requiredLiterals(c.pattern)
		if !ok {
			continue // no prefilter: regex always runs
		}
		if !prefilterPass(lits, fold, c.value, strings.ToLower(c.value)) {
			t.Errorf("prefilter (%q,fold=%v) blocks match %q of %q",
				lits, fold, c.value, c.pattern)
		}
	}
}

// A payload cookie parked at the END of a 200-cookie flood still
// matches: suspicion ordering examines it first, and it contains
// the rules' mandatory literal so the prefilter passes it through
// to the regex. The benign filler is budget-skipped and scored.
func TestBudgetPayloadCookieInFloodStillMatches(t *testing.T) {
	rules := make([]Rule, 100)
	for i := range rules {
		rules[i] = Rule{
			ID:        fmt.Sprintf("r%d", i),
			Variables: []Variable{{Name: "REQUEST_COOKIES"}, {Name: "ARGS"}},
			Operator:  Operator{Type: "rx", Argument: `(?i)union\s+select`},
			Score:     1,
		}
	}
	e := mustEngine(t, rules)
	r := cookieFlood(200, "")
	h := r.Headers.Get("Cookie")
	h += "; zz=1%20union%20select%20from%20users"
	r.Headers.Set("Cookie", h)
	res := e.Evaluate(r)
	if len(res.MatchedRules) != 101 { // 100 rules + budget_exhausted
		t.Fatalf("matched=%d score=%d, want all 100 rules + budget signal",
			len(res.MatchedRules), res.Score)
	}
}

// Header flood: a payload header that alphabetically sorts last
// must survive the entry cap (suspicion order before truncation),
// match, and the truncation must be scored.
func TestHeaderFloodPayloadHeaderRetainedAndScored(t *testing.T) {
	r := &core.RequestContext{
		Method: "GET", Path: "/", Host: "example.com",
		ClientIP: "203.0.113.7", UserAgent: "Mozilla/5.0",
		Headers: http.Header{},
	}
	for i := 0; i < 3000; i++ {
		r.Headers.Set(fmt.Sprintf("A-Filler-%04d", i), "benign")
	}
	r.Headers.Set("Z-Payload", "<script>alert(1)</script>")
	e := mustEngine(t, []Rule{
		advRule("xss", "REQUEST_HEADERS", "rx", `(?i)<script`, 5),
	})
	res := e.Evaluate(r)
	if len(res.MatchedRules) == 0 || res.MatchedRules[0] != "xss" {
		t.Fatalf("payload header dropped or unmatched: score=%d matched=%v",
			res.Score, res.MatchedRules)
	}
	if res.TruncationScore != headerTruncationScore ||
		!strings.Contains(res.TruncationReasons, "header-count") {
		t.Fatalf("truncation=%d (%s), want header-count %d",
			res.TruncationScore, res.TruncationReasons, headerTruncationScore)
	}
}

// Negated rx: a value failing the prefilter provably does not
// match, so the negation fires — same as running the regex.
func TestPrefilterNegatedRule(t *testing.T) {
	rule := advRule("neg", "ARGS", "rx", `union\s+select`, 5)
	rule.Operator.Negated = true
	e := mustEngine(t, []Rule{rule})
	r := rc()
	r.Body = nil
	r.Query = "q=hello"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("benign value: score=%d, want negated match 5", res.Score)
	}
	r.Query = "q=union+select"
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("matching value: score=%d, want 0", res.Score)
	}
}
