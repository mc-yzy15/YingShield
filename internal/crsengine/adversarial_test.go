package crsengine

// Adversarial tests: attacker-shaped input and hostile/malformed rule
// sets. The properties under test are boundedness (no ReDoS, no
// memory/CPU amplification from oversized bodies or parameter floods),
// the exact empty-value semantics of negated operators (a classic CRS
// footgun), count variables, chain (AND) nesting, pm phrase matching,
// t:none transform-chain resets, and load-time rejection of malformed
// rules by New.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// advRule builds a one-variable rule with the given operator.
func advRule(id, variable, opType, arg string, score int) Rule {
	return Rule{
		ID:        id,
		Variables: []Variable{{Name: variable}},
		Operator:  Operator{Type: opType, Argument: arg},
		Score:     score,
	}
}

// advEvalWithin evaluates in a goroutine so a hypothetical
// backtracking blow-up fails the test fast instead of hanging the
// whole suite until the global test timeout.
func advEvalWithin(t *testing.T, e *Engine, r *core.RequestContext, budget time.Duration) Result {
	t.Helper()
	done := make(chan Result, 1)
	go func() { done <- e.Evaluate(r) }()
	select {
	case res := <-done:
		return res
	case <-time.After(budget):
		t.Fatalf("Evaluate did not finish within %v (possible ReDoS / unbounded scan)", budget)
		return Result{}
	}
}

// --- ReDoS-shaped regexes -------------------------------------------------

// Classic catastrophic-backtracking shapes must stay linear under RE2:
// near-miss inputs thousands of bytes long complete in well under a
// second and (correctly) do not match, while matching inputs still do.
func TestAdversarialReDoSPatternsDoNotHang(t *testing.T) {
	cases := []struct {
		pattern string
		near    string // near-miss: would explode a backtracker
		hit     string
	}{
		{`^(a+)+$`, strings.Repeat("a", 6000) + "!", strings.Repeat("a", 6000)},
		{`^(a|aa)+$`, strings.Repeat("a", 6000) + "!", strings.Repeat("a", 6000)},
		{`^(a|a?)+$`, strings.Repeat("a", 6000) + "!", strings.Repeat("a", 6000)},
		{`^([a-zA-Z]+)*$`, strings.Repeat("a", 6000) + "1", strings.Repeat("a", 6000)},
		{`^(x+x+)+y$`, strings.Repeat("x", 6000), strings.Repeat("x", 6000) + "y"},
		{`^(\w+\s?)*$`, strings.Repeat("word ", 1500) + "!", strings.Repeat("word ", 1500)},
		{`^((a|b)+)+$`, strings.Repeat("ab", 3000) + "!", strings.Repeat("ab", 3000)},
		{`^(a(b(c)+)+)+$`, strings.Repeat("abc", 2000) + "!", strings.Repeat("abc", 2000)},
		{`^([0-9]+)+\.txt$`, strings.Repeat("9", 6000) + ".exe", strings.Repeat("9", 6000) + ".txt"},
	}
	start := time.Now()
	for _, c := range cases {
		e := mustEngine(t, []Rule{advRule("redos", "HTTP_USER_AGENT", "rx", c.pattern, 5)})
		r := rc()
		r.UserAgent = c.near
		if res := advEvalWithin(t, e, r, 5*time.Second); res.Score != 0 {
			t.Errorf("pattern %q matched near-miss input", c.pattern)
		}
		r.UserAgent = c.hit
		if res := advEvalWithin(t, e, r, 5*time.Second); res.Score != 5 {
			t.Errorf("pattern %q failed to match matching input", c.pattern)
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("ReDoS battery took %v, want well under 5s", elapsed)
	}
}

// Many evil rules against one max-size value: total work stays linear
// in rules x value size, matches stay capped.
func TestAdversarialManyEvilRulesBounded(t *testing.T) {
	var rules []Rule
	for i := 0; i < 64; i++ {
		rules = append(rules, advRule(fmt.Sprintf("r%d", i), "HTTP_USER_AGENT", "rx", `^(a+)+$`, 1))
	}
	e := mustEngine(t, rules)
	r := rc()
	r.UserAgent = strings.Repeat("a", maxValueBytes-1) + "!" // exactly maxValueBytes, near-miss
	start := time.Now()
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 0 {
		t.Fatalf("score=%d, want 0", res.Score)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("64 evil rules took %v", elapsed)
	}
}

// A huge alternation compiles once at load (or is rejected); it must
// not hang New or evaluation.
func TestAdversarialHugeRegexArgument(t *testing.T) {
	pattern := strings.Repeat("a|", 10000) + "needle"
	start := time.Now()
	e, err := New([]Rule{advRule("big", "ARGS", "rx", pattern, 5)})
	if err != nil {
		t.Logf("huge regex rejected at load (acceptable): %v", err)
		return
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("compiling huge regex took %v", elapsed)
	}
	r := rc()
	r.Query = "q=needle"
	if res := advEvalWithin(t, e, r, 5*time.Second); res.Score != 5 {
		t.Fatalf("huge regex did not match: %+v", res)
	}
}

// --- Oversized body / parameter floods ------------------------------------

// REQUEST_BODY is truncated to maxValueBytes: a needle beyond the cap
// (or straddling it) is invisible, one ending exactly at the cap is
// seen, and recorded match values are truncated to matchValueBytes.
func TestAdversarialOversizedBodyBounded(t *testing.T) {
	e := mustEngine(t, []Rule{advRule("body", "REQUEST_BODY", "contains", "needle", 5)})

	r := rc()
	r.ContentType = "text/plain"
	r.Body = []byte("needle" + strings.Repeat("a", 2<<20))
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 5 {
		t.Fatalf("needle at body head not matched: %+v", res)
	}
	if len(res.Matches) != 1 || len(res.Matches[0].Value) > matchValueBytes {
		t.Fatalf("match value not truncated: %d matches, value len %d",
			len(res.Matches), len(res.Matches[0].Value))
	}

	r.Body = []byte(strings.Repeat("a", 100000) + "needle")
	if res := advEvalWithin(t, e, r, 5*time.Second); res.Score != 0 {
		t.Fatalf("needle beyond %d-byte cap matched REQUEST_BODY", maxValueBytes)
	}

	// Straddling the cap: only "ne" survives truncation.
	r.Body = []byte(strings.Repeat("a", maxValueBytes-2) + "needle")
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("needle straddling cap matched")
	}
	// Ending exactly at the cap: fully visible.
	r.Body = []byte(strings.Repeat("a", maxValueBytes-len("needle")) + "needle")
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("needle ending exactly at cap not matched")
	}
}

// A form body with one giant value: the value is window-truncated
// (and the truncation scored, +2), later arguments are still
// parsed, and recorded matches stay small.
func TestAdversarialGiantFormValueBounded(t *testing.T) {
	e := mustEngine(t, []Rule{
		advRule("x", "ARGS_POST", "contains", "a", 1),
		{ID: "y", Variables: []Variable{{Name: "ARGS_POST", Key: "y"}},
			Operator: Operator{Type: "streq", Argument: "evil"}, Score: 5},
	})
	r := rc()
	r.Query = ""
	r.Body = []byte("x=" + strings.Repeat("a", 1<<20) + "&y=evil")
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 8 || res.TruncationScore != 2 ||
		!strings.Contains(res.TruncationReasons, "value-bytes") {
		t.Fatalf("score=%d truncation=%d (%s) matched=%v, want both rules + truncation 2",
			res.Score, res.TruncationScore, res.TruncationReasons, res.MatchedRules)
	}
	for _, m := range res.Matches {
		if len(m.Value) > matchValueBytes {
			t.Fatalf("match value len %d > %d", len(m.Value), matchValueBytes)
		}
	}
}

// Parameter flood: extraction caps retained entries, per-rule
// values cap at maxValuesPerRule, recorded matches cap, the rule
// scores exactly once, and the dropped filler is scored as
// truncation (arg-count 3 + dropped-volume 3) instead of vanishing.
func TestAdversarialParameterFloodBounded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "p%d=evil&", i)
	}
	r := rc()
	r.Query = b.String()
	r.Body = nil

	rd := extractRequest(r)
	if got := len(rd.collections["ARGS_GET"]); got > maxEntries {
		t.Fatalf("ARGS_GET entries=%d > cap %d", got, maxEntries)
	}
	if got := len(rd.values([]Variable{{Name: "ARGS"}, {Name: "ARGS_GET"}, {Name: "REQUEST_HEADERS"}})); got > maxValuesPerRule {
		t.Fatalf("per-rule values=%d > cap %d", got, maxValuesPerRule)
	}

	e := mustEngine(t, []Rule{advRule("flood", "ARGS", "contains", "evil", 5)})
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 9 || res.TruncationScore != 4 ||
		len(res.MatchedRules) != 2 || res.MatchedRules[0] != "flood" ||
		res.MatchedRules[1] != TruncationRuleID {
		t.Fatalf("score=%d truncation=%d matched=%v, want rule once + truncation 4 (args.MaxScore cap)",
			res.Score, res.TruncationScore, res.MatchedRules)
	}
	if len(res.Matches) > maxMatches {
		t.Fatalf("matches=%d > cap %d", len(res.Matches), maxMatches)
	}
}

// Header flood: collection capped (least suspicious dropped),
// count reflects the cap, matches capped, and the truncation is
// scored — the dropped tail was not inspected.
func TestAdversarialHeaderFloodBounded(t *testing.T) {
	r := rc()
	r.Headers = http.Header{}
	for i := 0; i < 3000; i++ {
		r.Headers.Set(fmt.Sprintf("X-H-%d", i), "evil")
	}
	e := mustEngine(t, []Rule{
		advRule("h", "REQUEST_HEADERS", "contains", "evil", 5),
		{ID: "hc", Variables: []Variable{{Name: "REQUEST_HEADERS", Count: true}},
			Operator: Operator{Type: "eq", Argument: fmt.Sprint(maxEntries)}, Score: 2},
	})
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 7+headerTruncationScore {
		t.Fatalf("score=%d matched=%v, want header rule + capped count %d + header truncation %d",
			res.Score, res.MatchedRules, maxEntries, headerTruncationScore)
	}
	if res.TruncationScore != headerTruncationScore ||
		!strings.Contains(res.TruncationReasons, "header-count") {
		t.Fatalf("truncation=%d (%s), want header-count %d",
			res.TruncationScore, res.TruncationReasons, headerTruncationScore)
	}
	if len(res.Matches) > maxMatches {
		t.Fatalf("matches=%d > cap %d", len(res.Matches), maxMatches)
	}
}

// The match cap must not stop scoring: with more matching rules than
// maxMatches, every rule still contributes its score.
func TestAdversarialMatchCapDoesNotStopScoring(t *testing.T) {
	var rules []Rule
	for i := 0; i < 200; i++ {
		rules = append(rules, advRule(fmt.Sprintf("r%d", i), "ARGS", "contains", "evil", 1))
	}
	e := mustEngine(t, rules)
	r := rc()
	r.Query = "a=evil&b=evil&c=evil"
	r.Body = nil
	res := e.Evaluate(r)
	if res.Score != 200 || len(res.MatchedRules) != 200 {
		t.Fatalf("score=%d matched=%d, want 200/200", res.Score, len(res.MatchedRules))
	}
	if len(res.Matches) != maxMatches {
		t.Fatalf("matches=%d, want cap %d", len(res.Matches), maxMatches)
	}
}

// Hostile JSON bodies: huge arrays cap like parameters (truncation
// scored); absurd nesting depth yields no ARGS_POST leaves but the
// raw REQUEST_BODY is still inspectable and the depth/parse damage
// is scored, without crashing.
func TestAdversarialHostileJSONBody(t *testing.T) {
	e := mustEngine(t, []Rule{
		advRule("args", "ARGS_POST", "contains", "evil", 5),
		advRule("raw", "REQUEST_BODY", "contains", "[[[[", 1),
	})
	r := rc()
	r.Query = ""
	r.ContentType = "application/json"

	r.Body = []byte(`["` + strings.Repeat(`evil","`, 20000) + `evil"]`)
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 9 || res.TruncationScore != 4 || len(res.Matches) > maxMatches {
		t.Fatalf("huge JSON array: score=%d truncation=%d matches=%d",
			res.Score, res.TruncationScore, len(res.Matches))
	}

	r.Body = []byte(strings.Repeat("[", 50000))
	res = advEvalWithin(t, e, r, 5*time.Second)
	if res.TruncationScore == 0 || len(res.MatchedRules) != 2 ||
		res.MatchedRules[0] != "raw" || res.MatchedRules[1] != TruncationRuleID {
		t.Fatalf("deep JSON: score=%d truncation=%d (%s) matched=%v, want raw + truncation",
			res.Score, res.TruncationScore, res.TruncationReasons, res.MatchedRules)
	}
}

// Binary garbage (NULs, invalid UTF-8) in values must not crash
// extraction, transforms or matching.
func TestAdversarialBinaryGarbageValues(t *testing.T) {
	e := mustEngine(t, []Rule{
		advRule("bin", "ARGS", "contains", "evil", 5),
		{ID: "nul", Variables: []Variable{{Name: "ARGS"}},
			Operator:        Operator{Type: "contains", Argument: "ab"},
			Transformations: []string{"removeNulls"}, Score: 2},
		advRule("rx", "REQUEST_BODY", "rx", `(?s).`, 1),
	})
	r := rc()
	r.Query = "q=\xff\xfeevil&r=a\x00b"
	r.Body = []byte{0x00, 0xff, 0xfe, 'x'}
	res := advEvalWithin(t, e, r, 5*time.Second)
	if res.Score != 8 {
		t.Fatalf("score=%d matched=%v, want all three", res.Score, res.MatchedRules)
	}
}

// Nil / zero-value inputs are safe.
func TestAdversarialNilAndZeroInputs(t *testing.T) {
	var nilEngine *Engine
	if res := nilEngine.Evaluate(rc()); res.Score != 0 {
		t.Fatalf("nil engine scored %d", res.Score)
	}
	if d := nilEngine.Inspect(context.Background(), rc()); d.Action != core.ActionAllow {
		t.Fatalf("nil engine decision=%+v", d)
	}
	e := mustEngine(t, nil)
	if e.Rules() != 0 {
		t.Fatalf("empty rule set Rules()=%d", e.Rules())
	}
	if res := e.Evaluate(nil); res.Score != 0 {
		t.Fatalf("nil request scored %d", res.Score)
	}
	if res := e.Evaluate(&core.RequestContext{}); res.Score != 0 {
		t.Fatalf("zero request scored %d", res.Score)
	}
	if d := e.Inspect(context.Background(), &core.RequestContext{}); d.Action != core.ActionAllow {
		t.Fatalf("zero request decision=%+v", d)
	}
}

// --- Negated operator, empty-value semantics ------------------------------

// The critical asymmetry: a negated operator over an EMPTY COLLECTION
// (no values at all, or a missing key) never fires — there is no value
// to invert. A negated operator over an empty SCALAR does fire,
// because scalars always yield exactly one (possibly empty) value.
// "Required field" rules therefore need &ARGS eq 0, not !@rx.
func TestAdversarialNegatedEmptyCollectionVsScalar(t *testing.T) {
	neg := func(id, variable, op, arg string) Rule {
		r := advRule(id, variable, op, arg, 5)
		r.Operator.Negated = true
		return r
	}
	empty := rc()
	empty.Query = ""
	empty.Body = nil
	empty.UserAgent = ""

	cases := []struct {
		name string
		rule Rule
		req  *core.RequestContext
		want int
	}{
		{"neg rx on missing ARGS", neg("a", "ARGS", "rx", `.+`), empty, 0},
		{"neg contains on missing ARGS", neg("a", "ARGS", "contains", "x"), empty, 0},
		{"neg streq empty on missing ARGS", neg("a", "ARGS", "streq", ""), empty, 0},
		{"neg rx on missing key", neg("a", "ARGS", "rx", `.+`), func() *core.RequestContext {
			r := rc()
			r.Query = "a=1"
			r.Body = nil
			return r
		}(), 0},
		{"neg rx on empty scalar UA", neg("a", "HTTP_USER_AGENT", "rx", `mozilla`), empty, 5},
		{"neg streq empty on empty scalar", neg("a", "HTTP_USER_AGENT", "streq", ""), empty, 0},
		{"neg contains empty needle on empty scalar", neg("a", "HTTP_USER_AGENT", "contains", ""), empty, 0},
		{"contains empty needle always true", advRule("a", "HTTP_USER_AGENT", "contains", "", 5), empty, 5},
		{"streq empty on empty scalar", advRule("a", "HTTP_USER_AGENT", "streq", "", 5), empty, 5},
	}
	// Fix up the missing-key case to actually select a key.
	cases[3].rule.Variables[0].Key = "id"

	for _, c := range cases {
		e := mustEngine(t, []Rule{c.rule})
		if res := e.Evaluate(c.req); res.Score != c.want {
			t.Errorf("%s: score=%d, want %d", c.name, res.Score, c.want)
		}
	}
}

// Per-value negation: the rule fires if ANY value fails the test. One
// present-but-empty parameter is enough, and a benign sibling value
// makes !@contains fire even when another value contains the needle.
func TestAdversarialNegatedPerValueSemantics(t *testing.T) {
	negContains := advRule("n", "ARGS", "contains", "x", 5)
	negContains.Operator.Negated = true
	e := mustEngine(t, []Rule{negContains})

	r := rc()
	r.Body = nil
	r.Query = "q=" // one empty value: does not contain x -> fires
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("empty value: score=%d, want 5", res.Score)
	}
	r.Query = "q=x&r=y" // r=y fails the test -> fires despite q=x
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("mixed values: score=%d, want 5", res.Score)
	}
	r.Query = "q=x&r=xyz" // every value contains x -> no fire
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("all values contain: score=%d, want 0", res.Score)
	}
}

// Negated numeric / within on unparseable or empty values: the base
// test is false, so the negation is true. @within additionally guards
// the empty value explicitly.
func TestAdversarialNegatedNumericAndWithin(t *testing.T) {
	mk := func(op, arg string, negated bool) *Engine {
		r := advRule("n", "ARGS", op, arg, 5)
		r.Operator.Negated = negated
		return mustEngine(t, []Rule{r})
	}
	r := rc()
	r.Body = nil

	r.Query = "q=abc"
	if res := mk("eq", "5", true).Evaluate(r); res.Score != 5 {
		t.Fatalf("neg eq on non-numeric: score=%d, want 5", res.Score)
	}
	if res := mk("eq", "5", false).Evaluate(r); res.Score != 0 {
		t.Fatalf("eq on non-numeric: score=%d, want 0", res.Score)
	}
	r.Query = "q=5"
	if res := mk("eq", "5", true).Evaluate(r); res.Score != 0 {
		t.Fatalf("neg eq on equal: score=%d, want 0", res.Score)
	}
	r.Query = "q=6"
	if res := mk("eq", "5", true).Evaluate(r); res.Score != 5 {
		t.Fatalf("neg eq on unequal: score=%d, want 5", res.Score)
	}

	ua := rc()
	ua.UserAgent = ""
	within := advRule("w", "HTTP_USER_AGENT", "within", "abc", 5)
	if res := mustEngine(t, []Rule{within}).Evaluate(ua); res.Score != 0 {
		t.Fatalf("within on empty value: score=%d, want 0 (explicit guard)", res.Score)
	}
	within.Operator.Negated = true
	if res := mustEngine(t, []Rule{within}).Evaluate(ua); res.Score != 5 {
		t.Fatalf("neg within on empty scalar: score=%d, want 5", res.Score)
	}
	ua.UserAgent = "b"
	within.Operator.Negated = false
	if res := mustEngine(t, []Rule{within}).Evaluate(ua); res.Score != 5 {
		t.Fatalf("within substring: score=%d, want 5", res.Score)
	}
	ua.UserAgent = "abcd" // longer than the argument: not within
	if res := mustEngine(t, []Rule{within}).Evaluate(ua); res.Score != 0 {
		t.Fatalf("within superstring: score=%d, want 0", res.Score)
	}
}

// --- Count variables --------------------------------------------------------

// Count always yields exactly one numeric value — including 0 for an
// empty collection, which is the correct "required field" idiom that
// negated operators cannot express (see above).
func TestAdversarialCountVariables(t *testing.T) {
	countRule := func(id string, v Variable, op, arg string) Rule {
		v.Count = true
		return Rule{ID: id, Variables: []Variable{v},
			Operator: Operator{Type: op, Argument: arg}, Score: 5}
	}
	empty := rc()
	empty.Query = ""
	empty.Body = nil
	empty.UserAgent = ""

	cases := []struct {
		name string
		rule Rule
		req  *core.RequestContext
		want int
	}{
		{"count empty ARGS eq 0", countRule("c", Variable{Name: "ARGS"}, "eq", "0"), empty, 5},
		{"count empty ARGS gt 0", countRule("c", Variable{Name: "ARGS"}, "gt", "0"), empty, 0},
		{"count empty scalar eq 0", countRule("c", Variable{Name: "HTTP_USER_AGENT"}, "eq", "0"), empty, 5},
		{"count present scalar eq 1", countRule("c", Variable{Name: "REQUEST_METHOD"}, "eq", "1"), empty, 5},
	}
	r := rc()
	r.Body = nil
	r.Query = "q=1&q=2&q=3&lang=zh"
	cases = append(cases,
		struct {
			name string
			rule Rule
			req  *core.RequestContext
			want int
		}{"count duplicate keys", countRule("c", Variable{Name: "ARGS_GET", Key: "q"}, "eq", "3"), r, 5},
		struct {
			name string
			rule Rule
			req  *core.RequestContext
			want int
		}{"count with exclusion", countRule("c", Variable{Name: "ARGS_GET", Exclude: []string{"q"}}, "eq", "1"), r, 5},
		struct {
			name string
			rule Rule
			req  *core.RequestContext
			want int
		}{"count missing key eq 0", countRule("c", Variable{Name: "ARGS_GET", Key: "nope"}, "eq", "0"), r, 5},
	)
	for _, c := range cases {
		e := mustEngine(t, []Rule{c.rule})
		if res := e.Evaluate(c.req); res.Score != c.want {
			t.Errorf("%s: score=%d, want %d", c.name, res.Score, c.want)
		}
	}

	// Count reflects the retained set: 5000 parameters retain the
	// args.MaxArgs (512) most suspicious; the dropped remainder is
	// scored as truncation (arg-count 3 + dropped-volume 3).
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&b, "p%d=v&", i)
	}
	flood := rc()
	flood.Query = b.String()
	flood.Body = nil
	e := mustEngine(t, []Rule{countRule("c", Variable{Name: "ARGS_GET"}, "eq", "512")})
	if res := e.Evaluate(flood); res.Score != 9 || res.TruncationScore != 4 {
		t.Fatalf("capped count: score=%d truncation=%d matched=%v, want count==512 + truncation 4 (args.MaxScore cap)",
			res.Score, res.TruncationScore, res.MatchedRules)
	}
}

// Numeric operator boundaries and argument spellings, exercised via a
// count of exactly 3.
func TestAdversarialNumericOperatorBoundaries(t *testing.T) {
	r := rc()
	r.Query = "a=1&b=2&c=3"
	r.Body = nil
	cases := []struct {
		op, arg string
		want    int
	}{
		{"eq", "3", 5}, {"eq", "3.0", 5}, {"eq", " 3 ", 5}, {"eq", "+3", 5}, {"eq", "3e0", 5},
		{"ge", "3", 5}, {"le", "3", 5}, {"gt", "2", 5}, {"lt", "4", 5},
		{"gt", "3", 0}, {"lt", "3", 0}, {"eq", "4", 0}, {"ge", "3.5", 0}, {"le", "2.5", 0},
	}
	for _, c := range cases {
		rule := Rule{ID: "n", Variables: []Variable{{Name: "ARGS_GET", Count: true}},
			Operator: Operator{Type: c.op, Argument: c.arg}, Score: 5}
		e := mustEngine(t, []Rule{rule})
		if res := e.Evaluate(r); res.Score != c.want {
			t.Errorf("count=3 %s %q: score=%d, want %d", c.op, c.arg, res.Score, c.want)
		}
	}
}

// --- Chain (AND) nesting ----------------------------------------------------

// Parent + child + grandchild must ALL match; only the parent's score
// counts, child scores are ignored.
func TestAdversarialChainNestedAND(t *testing.T) {
	parent := advRule("parent", "ARGS", "contains", "union", 5)
	child := advRule("child", "REQUEST_HEADERS", "contains", "Evil", 100)
	grandchild := advRule("grandchild", "REQUEST_METHOD", "streq", "POST", 100)
	child.Children = []Rule{grandchild}
	parent.Children = []Rule{child}
	e := mustEngine(t, []Rule{parent})

	if res := e.Evaluate(rc()); res.Score != 5 || len(res.MatchedRules) != 1 || res.MatchedRules[0] != "parent" {
		t.Fatalf("full chain: score=%d matched=%v, want parent score only", res.Score, res.MatchedRules)
	}

	// Grandchild veto: method differs.
	r := rc()
	r.Method = "GET"
	res := e.Evaluate(r)
	if res.Score != 0 || len(res.MatchedRules) != 0 {
		t.Fatalf("grandchild veto: score=%d matched=%v, want suppressed", res.Score, res.MatchedRules)
	}
	// Current behaviour, pinned deliberately: the parent's value match
	// is recorded in Matches before the chain check vetoes scoring.
	// Score/MatchedRules are correct; consumers of Matches alone
	// would see a phantom hit.
	if len(res.Matches) == 0 {
		t.Log("note: chain-vetoed parent no longer leaves a Matches entry (behaviour improved)")
	}

	// Child veto: header absent.
	r = rc()
	r.Headers = http.Header{}
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("child veto: score=%d, want 0", res.Score)
	}
	// Parent itself misses: children cannot rescue it.
	r = rc()
	r.Query = "q=hello"
	r.Body = nil
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("parent miss: score=%d, want 0", res.Score)
	}
}

// Multiple children are ANDed; a negated child works; child transforms
// apply to the child only.
func TestAdversarialChainMultipleAndNegatedChildren(t *testing.T) {
	parent := advRule("p", "ARGS", "contains", "union", 5)
	okChild := advRule("c1", "HTTP_USER_AGENT", "contains", "mozilla", 0)
	okChild.Transformations = []string{"lowercase"}
	negChild := advRule("c2", "HTTP_USER_AGENT", "contains", "sqlmap", 0)
	negChild.Operator.Negated = true
	parent.Children = []Rule{okChild, negChild}
	e := mustEngine(t, []Rule{parent})
	if res := e.Evaluate(rc()); res.Score != 5 {
		t.Fatalf("both children pass: score=%d, want 5", res.Score)
	}
	r := rc()
	r.UserAgent = "Mozilla sqlmap"
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("negated child veto: score=%d, want 0", res.Score)
	}
	r.UserAgent = "curl"
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("first child veto: score=%d, want 0", res.Score)
	}
}

// Deep chains evaluate recursively without blowing up; a failure at
// the deepest level vetoes the whole chain.
func TestAdversarialChainDeepNesting(t *testing.T) {
	build := func(depth int, leafArg string) Rule {
		rule := advRule(fmt.Sprintf("level-%d", depth), "REQUEST_METHOD", "streq", leafArg, 5)
		for i := depth - 1; i >= 0; i-- {
			parent := advRule(fmt.Sprintf("level-%d", i), "REQUEST_METHOD", "streq", "POST", 5)
			parent.Children = []Rule{rule}
			rule = parent
		}
		return rule
	}
	e := mustEngine(t, []Rule{build(32, "POST")})
	if res := advEvalWithin(t, e, rc(), 5*time.Second); res.Score != 5 {
		t.Fatalf("32-deep chain: score=%d, want 5 (root score only)", res.Score)
	}
	e = mustEngine(t, []Rule{build(32, "DELETE")})
	if res := advEvalWithin(t, e, rc(), 5*time.Second); res.Score != 0 {
		t.Fatalf("32-deep chain with failing leaf: score=%d, want 0", res.Score)
	}
}

// --- pm phrases ---------------------------------------------------------------

// pm is substring (Aho-Corasick in ModSecurity), NOT word-boundary:
// "cat" matches inside "concatenate". Matching is case-insensitive,
// as ModSecurity @pm is: CRS pm rules carry no t:lowercase, so a
// case-sensitive implementation missed uppercase payloads outright
// (H3) and left uppercase phrases permanently dead.
func TestAdversarialPmSubstringSemantics(t *testing.T) {
	e := mustEngine(t, []Rule{advRule("pm", "ARGS", "pm", "cat dog", 5)})
	r := rc()
	r.Body = nil
	r.Query = "q=concatenate"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("pm substring: score=%d, want 5", res.Score)
	}
	r.Query = "q=CAT"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("pm case-insensitive: score=%d, want 5", res.Score)
	}
	r.Query = "q=HotDOG"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("pm mixed-case value: score=%d, want 5", res.Score)
	}
	r.Query = "q=hotdog"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("pm second phrase: score=%d, want 5", res.Score)
	}
	r.Query = "q=bird"
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("pm no phrase: score=%d, want 0", res.Score)
	}

	folded := advRule("pm", "ARGS", "pm", "cat dog", 5)
	folded.Transformations = []string{"lowercase"}
	e = mustEngine(t, []Rule{folded})
	r.Query = "q=CAT"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("pm with lowercase transform: score=%d, want 5", res.Score)
	}
}

// Phrases split on ANY whitespace run, so a multi-word phrase cannot be
// expressed: pm "union select" is two phrases and fires on "select"
// alone. Tabs/newlines/repeated spaces in the argument are separators.
func TestAdversarialPmPhraseSplitting(t *testing.T) {
	e := mustEngine(t, []Rule{advRule("pm", "ARGS", "pm", "  union\t select\n\nfrom  ", 5)})
	r := rc()
	r.Body = nil
	for _, q := range []string{"q=union", "q=select", "q=from", "q=xxselectxx"} {
		r.Query = q
		if res := e.Evaluate(r); res.Score != 5 {
			t.Errorf("%s: score=%d, want 5 (split phrases)", q, res.Score)
		}
	}
	r.Query = "q=where"
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("non-phrase: score=%d, want 0", res.Score)
	}
}

// A very long phrase list scans in bounded time whether the needle is
// last or absent.
func TestAdversarialPmManyPhrasesBounded(t *testing.T) {
	var phrases []string
	for i := 0; i < 5000; i++ {
		phrases = append(phrases, fmt.Sprintf("phrase%d", i))
	}
	phrases = append(phrases, "needle")
	e := mustEngine(t, []Rule{advRule("pm", "ARGS", "pm", strings.Join(phrases, " "), 5)})
	r := rc()
	r.Body = nil
	r.Query = "q=" + strings.Repeat("z", 4000) + "needle"
	if res := advEvalWithin(t, e, r, 5*time.Second); res.Score != 5 {
		t.Fatalf("needle last of 5001 phrases: score=%d", res.Score)
	}
	r.Query = "q=" + strings.Repeat("z", 4000)
	if res := advEvalWithin(t, e, r, 5*time.Second); res.Score != 0 {
		t.Fatalf("needle absent: score=%d", res.Score)
	}
}

// --- Transform chain / t:none reset -------------------------------------------

// t:none discards every transform accumulated before it (and only
// those); transforms after it still apply, in order. Name matching is
// case/space-insensitive.
func TestAdversarialTransformNoneReset(t *testing.T) {
	cases := []struct {
		list []string
		in   string
		want string
	}{
		{[]string{"lowercase", "none"}, "AbC", "AbC"},
		{[]string{"none", "lowercase"}, "AbC", "abc"},
		{[]string{"none"}, "  AbC  ", "  AbC  "},
		{[]string{"lowercase", "none", "uppercase", "none", "trim"}, "  AbC  ", "AbC"},
		{[]string{" NONE ", "LOWERCASE"}, "AbC", "abc"},
		{[]string{"None", "Trim"}, "  AbC  ", "AbC"},
		{[]string{"urlDecode", "none", "urlDecode"}, "%2520", "%20"}, // reset kills first decode
		{[]string{"urlDecode", "urlDecode"}, "%2520", " "},           // double-decode without reset
		{[]string{"lowercase", "none", "length"}, "ABCD", "4"},
		{[]string{"none", "none", "none"}, "AbC", "AbC"},
	}
	for _, c := range cases {
		if got := applyTransforms(c.list, c.in); got != c.want {
			t.Errorf("%v on %q = %q, want %q", c.list, c.in, got, c.want)
		}
	}

	// Engine level: inherited lowercase wiped by t:none means the
	// case-sensitive operator sees the original value.
	rule := advRule("t", "ARGS", "streq", "AbC", 5)
	rule.Transformations = []string{"lowercase", "none"}
	e := mustEngine(t, []Rule{rule})
	r := rc()
	r.Query = "q=AbC"
	r.Body = nil
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("t:none reset at engine level: score=%d, want 5", res.Score)
	}
	rule.Transformations = []string{"lowercase"}
	e = mustEngine(t, []Rule{rule})
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("without reset lowercase applies: score=%d, want 0", res.Score)
	}
}

// --- Malformed rules: New must reject, fail-closed ----------------------------

func TestAdversarialNewRejectsMalformedRules(t *testing.T) {
	base := func() Rule { return advRule("bad", "ARGS", "contains", "x", 5) }
	cases := []struct {
		name   string
		mutate func(*Rule)
		wantIn string
	}{
		{"no variables", func(r *Rule) { r.Variables = nil }, "no variables"},
		{"unknown variable", func(r *Rule) { r.Variables[0].Name = "TX" }, "unknown variable"},
		{"empty variable name", func(r *Rule) { r.Variables[0].Name = "" }, "unknown variable"},
		{"whitespace variable name", func(r *Rule) { r.Variables[0].Name = "  " }, "unknown variable"},
		{"unknown transform", func(r *Rule) { r.Transformations = []string{"rot13"} }, "unknown transformation"},
		{"empty transform", func(r *Rule) { r.Transformations = []string{""} }, "unknown transformation"},
		{"unknown operator", func(r *Rule) { r.Operator.Type = "detectXSS" }, "unknown operator"},
		{"empty operator", func(r *Rule) { r.Operator.Type = "" }, "unknown operator"},
		{"rx lookahead (PCRE-only)", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `a(?=b)`} }, "rx does not compile"},
		{"rx lookbehind (PCRE-only)", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `(?<=a)b`} }, "rx does not compile"},
		{"rx backreference (PCRE-only)", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `(a)\1`} }, "rx does not compile"},
		{"rx unbalanced bracket", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `[a-`} }, "rx does not compile"},
		{"rx dangling quantifier", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `*a`} }, "rx does not compile"},
		{"rx inverted repeat", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `a{2,1}`} }, "rx does not compile"},
		{"rx repeat over RE2 cap", func(r *Rule) { r.Operator = Operator{Type: "rx", Argument: `a{1001}`} }, "rx does not compile"},
		{"pm no phrases", func(r *Rule) { r.Operator = Operator{Type: "pm", Argument: ""} }, "pm with no phrases"},
		{"pm whitespace only", func(r *Rule) { r.Operator = Operator{Type: "pm", Argument: " \t\n "} }, "pm with no phrases"},
		{"numeric arg not a number", func(r *Rule) { r.Operator = Operator{Type: "gt", Argument: "many"} }, "numeric operator"},
		{"numeric arg empty", func(r *Rule) { r.Operator = Operator{Type: "eq", Argument: ""} }, "numeric operator"},
		{"numeric arg overflow", func(r *Rule) { r.Operator = Operator{Type: "gt", Argument: "1e999"} }, "numeric operator"},
		{"negative score", func(r *Rule) { r.Score = -1 }, "negative score"},
		{"malformed chain child", func(r *Rule) {
			child := advRule("kid", "NOPE", "contains", "x", 0)
			r.Children = []Rule{child}
		}, "chain child"},
		{"malformed chain grandchild", func(r *Rule) {
			grandchild := advRule("gk", "ARGS", "rx", `a(?=b)`, 0)
			child := advRule("kid", "ARGS", "contains", "x", 0)
			child.Children = []Rule{grandchild}
			r.Children = []Rule{child}
		}, "chain child"},
	}
	for _, c := range cases {
		rule := base()
		c.mutate(&rule)
		e, err := New([]Rule{rule})
		if err == nil {
			t.Errorf("%s: New accepted malformed rule", c.name)
			continue
		}
		if e != nil {
			t.Errorf("%s: New returned engine alongside error (must fail closed)", c.name)
		}
		if !strings.Contains(err.Error(), c.wantIn) {
			t.Errorf("%s: error %q does not contain %q", c.name, err, c.wantIn)
		}
	}
}

// Aggregation: every bad rule is reported in one error, and one bad
// rule poisons the whole set (no partial engine silently dropping it).
func TestAdversarialNewAggregatesAndFailsClosed(t *testing.T) {
	good := advRule("good", "ARGS", "contains", "x", 5)
	badVar := advRule("bad-var", "NOPE", "contains", "x", 5)
	badRx := advRule("bad-rx", "ARGS", "rx", `[`, 5)

	e, err := New([]Rule{good, badVar, badRx})
	if err == nil || e != nil {
		t.Fatalf("mixed set: engine=%v err=%v, want nil engine + error", e, err)
	}
	for _, id := range []string{"bad-var", "bad-rx"} {
		if !strings.Contains(err.Error(), id) {
			t.Errorf("aggregated error %q missing %s", err, id)
		}
	}
}

// Permissive edges that are NOT errors, pinned so a future tightening
// is a deliberate change: duplicate IDs, empty ID, zero score (matches
// but Inspect still allows), and case-insensitive variable/operator/
// transform names.
func TestAdversarialPermissiveRuleShapes(t *testing.T) {
	e := mustEngine(t, []Rule{
		advRule("dup", "ARGS", "contains", "evil", 2),
		advRule("dup", "ARGS", "contains", "evil", 3),
		advRule("", "ARGS", "contains", "evil", 1),
	})
	r := rc()
	r.Query = "q=evil"
	r.Body = nil
	if res := e.Evaluate(r); res.Score != 6 || len(res.MatchedRules) != 3 {
		t.Fatalf("duplicate/empty IDs: score=%d matched=%v", res.Score, res.MatchedRules)
	}

	zero := mustEngine(t, []Rule{advRule("zero", "ARGS", "contains", "evil", 0)})
	if res := zero.Evaluate(r); len(res.MatchedRules) != 1 || res.Score != 0 {
		t.Fatalf("zero-score rule: %+v", res)
	}
	if d := zero.Inspect(context.Background(), r); d.Action != core.ActionAllow {
		t.Fatalf("zero-score Inspect=%+v, want Allow", d)
	}

	ci := advRule("ci", "args", "RX", `union`, 5)
	ci.Transformations = []string{"LOWERCASE"}
	e = mustEngine(t, []Rule{ci})
	r.Query = "q=UNION"
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("case-insensitive names: score=%d", res.Score)
	}
	for _, op := range []string{"beginsWith", "BEGINSWITH", "beginswith"} {
		e = mustEngine(t, []Rule{advRule("bw", "REQUEST_URI", op, "/search", 5)})
		if res := e.Evaluate(rc()); res.Score != 5 {
			t.Errorf("operator spelling %q: score=%d", op, res.Score)
		}
	}
}

// Numeric arguments NaN/+Inf parse successfully and are accepted by
// New; comparisons against NaN are always false (so a negated NaN rule
// always fires on a present value). Pinned as current behaviour — a
// rule author writing @gt NaN gets a silently dead (or, negated,
// always-on) rule rather than a load error.
func TestAdversarialNumericNaNArgument(t *testing.T) {
	r := rc()
	r.Query = "q=5"
	r.Body = nil
	e := mustEngine(t, []Rule{advRule("nan", "ARGS", "gt", "NaN", 5)})
	if res := e.Evaluate(r); res.Score != 0 {
		t.Fatalf("gt NaN: score=%d, want 0", res.Score)
	}
	neg := advRule("nan", "ARGS", "gt", "NaN", 5)
	neg.Operator.Negated = true
	e = mustEngine(t, []Rule{neg})
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("neg gt NaN: score=%d, want 5", res.Score)
	}
	e = mustEngine(t, []Rule{advRule("inf", "ARGS", "lt", "+Inf", 5)})
	if res := e.Evaluate(r); res.Score != 5 {
		t.Fatalf("lt +Inf: score=%d, want 5", res.Score)
	}
}
