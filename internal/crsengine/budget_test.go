package crsengine

// Adversarial tests for the H1/H3 fixes and the H2 score wiring:
// @pm case-insensitivity (ModSecurity semantics), the per-request
// CPU budget with fair per-rule shares and value prioritisation,
// extraction-truncation scoring (args.Result.Score) and
// transformation-truncation scoring (transform.Signal.Score).

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// --- H3: @pm case-insensitivity -------------------------------------------

// The review's SSRF bypass: 934110/934190 carry t:none only, so an
// uppercase scheme/host must still match the lowercase phrases.
func TestPmUppercaseSSRFMatches(t *testing.T) {
	rule := advRule("934110-like", "ARGS", "pm",
		"http://169.254.169.254/latest/ http://metadata.google.internal/computeMetadata/v1/", 5)
	rule.Transformations = []string{"none"}
	e := mustEngine(t, []Rule{rule})
	r := rc()
	r.Body = nil
	for _, q := range []string{
		"u=http://169.254.169.254/latest/",
		"u=HTTP://169.254.169.254/LATEST/",
		"u=Http://169.254.169.254/Latest/",
		"u=HTTP://METADATA.GOOGLE.INTERNAL/COMPUTEMETADATA/V1/",
	} {
		r.Query = q
		if res := e.Evaluate(r); res.Score != 5 {
			t.Errorf("%s: score=%d, want 5", q, res.Score)
		}
	}
	r.Query = "u=http://example.com/latest/"
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("benign URL: score=%d, want 0", res.Score)
	}
}

// 932160's dead phrases: t:cmdline lowercases the value while the
// phrase list contains uppercase entries (${HOME}). With
// case-insensitive @pm both spellings match.
func TestPmUppercasePhraseWithCmdlineTransform(t *testing.T) {
	rule := advRule("932160-like", "ARGS", "pm", "${HOME} ${PATH} /etc/passwd", 5)
	rule.Transformations = []string{"none", "cmdline", "normalizePath"}
	e := mustEngine(t, []Rule{rule})
	r := rc()
	r.Body = nil
	for _, q := range []string{"q=${HOME}", "q=${home}", "q=${Home}", "q=x${PATH}y"} {
		r.Query = q
		if res := e.Evaluate(r); res.Score != 5 {
			t.Errorf("%s: score=%d, want 5", q, res.Score)
		}
	}
}

// pmf/pmFromFile spellings take the same inlined phrase list and
// the same case-insensitive automaton.
func TestPmFromFileSpellings(t *testing.T) {
	for _, op := range []string{"pm", "pmf", "pmFromFile", "PM"} {
		e := mustEngine(t, []Rule{advRule("p", "ARGS", op, "sqlmap nikto", 5)})
		r := rc()
		r.Body = nil
		r.Query = "q=SQLMAP/1.0"
		if res := e.Evaluate(r); res.Score != 5 {
			t.Errorf("operator %q: score=%d, want 5", op, res.Score)
		}
	}
}

// A phrase list past the automaton bounds is rejected at load,
// fail-closed, instead of degrading to a slow scan.
func TestPmOversizedPhraseListRejected(t *testing.T) {
	long := strings.Repeat("x", 2048)
	if _, err := New([]Rule{advRule("p", "ARGS", "pm", long, 5)}); err == nil {
		t.Fatal("pm phrase over automaton cap accepted")
	}
}

// --- H1: CPU budget ---------------------------------------------------------

// cookieFlood builds the review's shape: n cookies, distinct
// 100-byte benign values, plus an optional query.
func cookieFlood(n int, query string) *core.RequestContext {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteString("; ")
		}
		fmt.Fprintf(&sb, "c%d=%s%04d", i, strings.Repeat("a", 96), i)
	}
	return &core.RequestContext{
		Method: "GET", Path: "/", Query: query, Host: "example.com",
		ClientIP: "203.0.113.7", UserAgent: "Mozilla/5.0",
		Headers: http.Header{"Cookie": {sb.String()}},
	}
}

// manyCookieRules mimics the CRS shape: many rules all selecting
// cookies + argument names + args, in SecRule listing order
// (cookies first).
func manyCookieRules(n int, needle string) []Rule {
	rules := make([]Rule, n)
	for i := range rules {
		rules[i] = Rule{
			ID: fmt.Sprintf("r%d", i),
			Variables: []Variable{
				{Name: "REQUEST_COOKIES"}, {Name: "REQUEST_COOKIES_NAMES"},
				{Name: "ARGS_NAMES"}, {Name: "ARGS"},
			},
			Operator: Operator{Type: "contains", Argument: needle},
			Score:    1,
		}
	}
	return rules
}

// Padding cookies must not starve ARGS inspection: values are
// examined in priority order under a fair per-rule share, so every
// rule still sees the argument payload. The unexamined cookie tail
// is counted and scored, not silently cleared.
func TestBudgetCookieFloodDoesNotStarveArgs(t *testing.T) {
	e := mustEngine(t, manyCookieRules(100, "evil"))
	res := e.Evaluate(cookieFlood(200, "q=evil"))
	if len(res.MatchedRules) != 101 { // 100 rules + budget_exhausted
		t.Fatalf("matched=%d (%v...), want all 100 rules + budget signal",
			len(res.MatchedRules), res.MatchedRules[:3])
	}
	if !res.BudgetExhausted || res.SkippedChecks == 0 {
		t.Fatalf("budgetExhausted=%v skipped=%d, want exhausted with skips",
			res.BudgetExhausted, res.SkippedChecks)
	}
	if res.Score != 100+budgetExhaustedScore {
		t.Fatalf("score=%d, want 100 rules + %d budget", res.Score, budgetExhaustedScore)
	}
	if res.MatchedRules[100] != BudgetExhaustedRuleID {
		t.Fatalf("last matched=%q, want %q", res.MatchedRules[100], BudgetExhaustedRuleID)
	}
}

// A payload parked in a late cookie, past every rule's share, does
// not match — but the request is scored for the unexamined tail
// instead of passing clean. Padding is a signal, not a free pass.
func TestBudgetLateCookiePayloadScoresBudget(t *testing.T) {
	e := mustEngine(t, manyCookieRules(100, "evil"))
	r := cookieFlood(200, "")
	// Rewrite cookie 150's value to carry the needle.
	h := r.Headers.Get("Cookie")
	h = strings.Replace(h, "c150="+strings.Repeat("a", 96)+"0150",
		"c150=evil"+strings.Repeat("a", 92)+"0150", 1)
	r.Headers.Set("Cookie", h)
	res := e.Evaluate(r)
	if !res.BudgetExhausted || res.Score != budgetExhaustedScore {
		t.Fatalf("score=%d exhausted=%v matched=%v, want budget score only",
			res.Score, res.BudgetExhausted, res.MatchedRules)
	}
}

// The same payload in an early cookie is examined and matches.
func TestBudgetEarlyCookiePayloadMatches(t *testing.T) {
	e := mustEngine(t, manyCookieRules(100, "evil"))
	r := cookieFlood(200, "")
	h := r.Headers.Get("Cookie")
	h = strings.Replace(h, "c0="+strings.Repeat("a", 96)+"0000",
		"c0=evil"+strings.Repeat("a", 92)+"0000", 1)
	r.Headers.Set("Cookie", h)
	res := e.Evaluate(r)
	if res.Score != 100+budgetExhaustedScore {
		t.Fatalf("score=%d matched=%d, want all rules + budget", res.Score, len(res.MatchedRules))
	}
}

// Ordinary requests never touch the budget.
func TestBudgetNormalRequestUnaffected(t *testing.T) {
	e := mustEngine(t, manyCookieRules(100, "evil"))
	res := e.Evaluate(cookieFlood(10, "q=hello"))
	if res.BudgetExhausted || res.SkippedChecks != 0 || res.Score != 0 {
		t.Fatalf("normal request: %+v", res)
	}
}

// Every rule examines at least its highest-priority value, even
// when that one value alone exceeds the rule's share: a single
// oversized argument cannot starve rules entirely.
func TestBudgetFirstValueAlwaysExamined(t *testing.T) {
	e := mustEngine(t, manyCookieRules(200, "evil"))
	r := cookieFlood(0, "q=evil"+strings.Repeat("a", maxValueBytes))
	res := e.Evaluate(r)
	matched := 0
	for _, id := range res.MatchedRules {
		if strings.HasPrefix(id, "r") {
			matched++
		}
	}
	if matched != 200 {
		t.Fatalf("matched rules=%d, want 200 (first value always examined)", matched)
	}
}

// Inspect stops once the verdict and pipeline score are settled;
// Evaluate still reports the full picture.
func TestInspectEarlyStop(t *testing.T) {
	var rules []Rule
	for i := 0; i < 20; i++ {
		rules = append(rules, advRule(fmt.Sprintf("r%d", i), "ARGS", "contains", "evil", 5))
	}
	e := mustEngine(t, rules, WithBlockThreshold(10))
	r := rc()
	r.Query = "q=evil"
	r.Body = nil
	if res := e.Evaluate(r); res.Score != 100 || len(res.MatchedRules) != 20 {
		t.Fatalf("Evaluate: score=%d matched=%d, want full 100/20", res.Score, len(res.MatchedRules))
	}
	d := e.Inspect(context.Background(), r)
	if d.Action != core.ActionBlock || d.Score != 100 {
		t.Fatalf("Inspect: %+v, want Block/100", d)
	}
	if d.RuleID != "r0,r1" {
		t.Fatalf("Inspect RuleID=%q, want early-stopped r0,r1", d.RuleID)
	}
}

// Transform-cache isolation: the same value under different chains
// must not leak transformed output across chains.
func TestTransformCacheChainIsolation(t *testing.T) {
	lower := advRule("lower", "ARGS", "pm", "cat", 5)
	lower.Transformations = []string{"lowercase"}
	rawUpper := advRule("raw-upper", "ARGS", "streq", "CAT", 3)
	rawLower := advRule("raw-lower", "ARGS", "streq", "cat", 7)
	e := mustEngine(t, []Rule{lower, rawUpper, rawLower})
	r := rc()
	r.Query = "q=CAT"
	r.Body = nil
	res := e.Evaluate(r)
	if res.Score != 8 || len(res.MatchedRules) != 2 {
		t.Fatalf("score=%d matched=%v, want lower+raw-upper only", res.Score, res.MatchedRules)
	}
}

// Minimum-length skipping must not change semantics, including
// under negation (a too-short value cannot match, so !@rx fires).
func TestMinLengthSkipSemantics(t *testing.T) {
	r := rc()
	r.Body = nil
	r.Query = "q=uni"
	e := mustEngine(t, []Rule{advRule("rx", "ARGS", "rx", `union\s+select`, 5)})
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("short value matched long regex: %d", res.Score)
	}
	neg := advRule("rx", "ARGS", "rx", `union\s+select`, 5)
	neg.Operator.Negated = true
	e = mustEngine(t, []Rule{neg})
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("negated short value: score=%d, want 5", res.Score)
	}
	r.Query = "q=union+select"
	e = mustEngine(t, []Rule{advRule("rx", "ARGS", "rx", `union\s+select`, 5)})
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("full value: score=%d, want 5", res.Score)
	}
}

// --- H2 wiring: truncation scores are consumed ------------------------------

// A body that arrived truncated (proxy cap) is not re-scored by
// CRS: plain body truncation is owned by the rules module and
// encoded/partial truncation by the proxy, and args.Result.Score
// deliberately contributes 0 for it so one blindness fact is not
// stacked by three layers. CRS scoring it again would double
// count in the pipeline.
func TestTruncationBodyNotRescoredByCRS(t *testing.T) {
	e := mustEngine(t, []Rule{advRule("x", "ARGS", "contains", "evil", 5)},
		WithBlockThreshold(10))
	r := rc()
	r.Query = "q=hello"
	r.Body = []byte("name=hello")
	r.BodyTruncated = true
	res := e.Evaluate(r)
	if res.TruncationScore != 0 || res.Score != 0 {
		t.Fatalf("score=%d truncation=%d (%s) matched=%v, want no CRS body-truncation score",
			res.Score, res.TruncationScore, res.TruncationReasons, res.MatchedRules)
	}
	if d := e.Inspect(context.Background(), r); d.Action != core.ActionAllow {
		t.Fatalf("Inspect: %+v, want Allow (body truncation scored elsewhere)", d)
	}
}

// Padding past the retention cap: the suspicious tail argument is
// retained by the extractor and matches, and the dropped filler
// scores. Six hundred benign parameters cannot hide the payload
// (the review's H2 shape) nor pass for free.
func TestTruncationPaddingPayloadStillCaughtAndScored(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&sb, "p%d=benign&", i)
	}
	sb.WriteString("q=union+select")
	e := mustEngine(t, []Rule{advRule("sqli", "ARGS", "rx", `union\s+select`, 5)})
	r := rc()
	r.Query = sb.String()
	r.Body = nil
	r.Headers = http.Header{}
	res := e.Evaluate(r)
	if len(res.MatchedRules) == 0 || res.MatchedRules[0] != "sqli" {
		t.Fatalf("padded payload not caught: score=%d matched=%v", res.Score, res.MatchedRules)
	}
	if res.TruncationScore == 0 {
		t.Fatalf("padding not scored: %+v", res)
	}
}

// A payload at the tail of an oversized value survives window
// truncation and matches; the truncation itself scores +2.
func TestTruncationOversizedValueTailPayload(t *testing.T) {
	e := mustEngine(t, []Rule{advRule("sqli", "ARGS", "rx", `union\s+select`, 5)})
	r := rc()
	r.Query = "q=" + strings.Repeat("a", 9000) + "+union+select"
	r.Body = nil
	r.Headers = http.Header{}
	res := e.Evaluate(r)
	if len(res.MatchedRules) == 0 || res.MatchedRules[0] != "sqli" {
		t.Fatalf("tail payload not caught: score=%d matched=%v", res.Score, res.MatchedRules)
	}
	if res.TruncationScore != 2 {
		t.Fatalf("truncation=%d (%s), want value-bytes 2", res.TruncationScore, res.TruncationReasons)
	}
}

// t:base64decode with a dropped tail: the decoded head still
// matches, and the unseen tail scores once per request no matter
// how many rules decode the same value.
func TestTransformSignalTailDroppedScoredOnce(t *testing.T) {
	mk := func(id string) Rule {
		rule := advRule(id, "ARGS", "contains", "union", 5)
		rule.Transformations = []string{"base64Decode"}
		return rule
	}
	e := mustEngine(t, []Rule{mk("b1"), mk("b2"), mk("b3")})
	r := rc()
	r.Query = "q=dW5pb24=trailingpayload"
	r.Body = nil
	r.Headers = http.Header{}
	res := e.Evaluate(r)
	if res.TransformScore != 2 || res.Score != 17 {
		t.Fatalf("score=%d transform=%d matched=%v, want 15 rules + 2 once",
			res.Score, res.TransformScore, res.MatchedRules)
	}
	last := res.MatchedRules[len(res.MatchedRules)-1]
	if last != TransformTruncationRuleID {
		t.Fatalf("last matched=%q, want %q", last, TransformTruncationRuleID)
	}
	// Clean base64: no signal.
	r.Query = "q=dW5pb24="
	res = e.Evaluate(r)
	if res.TransformScore != 0 || res.Score != 15 {
		t.Fatalf("clean base64: score=%d transform=%d, want 15/0", res.Score, res.TransformScore)
	}
}

// A dropped base64 tail with no rule hit scores nothing: CRS
// 934100/934160 decode every value, and plain text produces
// dropped tails on ordinary requests. It corroborates, it does
// not accuse alone.
func TestTransformSignalTailAloneNotScored(t *testing.T) {
	rule := advRule("b", "ARGS", "contains", "eval(", 5)
	rule.Transformations = []string{"base64Decode"}
	e := mustEngine(t, []Rule{rule})
	r := rc()
	r.Query = "q=hello+world&lang=en"
	r.Body = nil
	r.Headers = http.Header{}
	res := e.Evaluate(r)
	if res.Score != 0 || res.TransformScore != 0 {
		t.Fatalf("plain text: score=%d transform=%d matched=%v, want clean",
			res.Score, res.TransformScore, res.MatchedRules)
	}
}
