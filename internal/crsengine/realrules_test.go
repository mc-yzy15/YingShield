package crsengine_test

// End-to-end checks against the real embedded CRS subset: the
// review's H3 uppercase-SSRF bypass, 932160's dead uppercase
// phrases, and the H1/H2 flood shapes.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

func realEngineT(t *testing.T) *crsengine.Engine {
	t.Helper()
	rules, err := crsdata.Rules()
	if err != nil {
		t.Fatal(err)
	}
	e, err := crsengine.New(rules, crsengine.WithBlockThreshold(10))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func containsID(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// H3: u=HTTP://169.254.169.254/LATEST/ was allowed while the
// lowercase form blocked. 934110 is @pm with t:none; ModSecurity
// @pm is case-insensitive, so both must hit now.
func TestRealRulesUppercaseSSRF(t *testing.T) {
	e := realEngineT(t)
	for _, q := range []string{
		"u=http://169.254.169.254/latest/",
		"u=HTTP://169.254.169.254/LATEST/",
	} {
		r := simpleRequest()
		r.Query = q
		res := e.Evaluate(r)
		if !containsID(res.MatchedRules, "934110") {
			t.Errorf("%s: matched=%v score=%d, want 934110", q, res.MatchedRules, res.Score)
		}
		if d := e.Inspect(context.Background(), r); d.Action != core.ActionBlock {
			t.Errorf("%s: Inspect=%+v, want Block", q, d)
		}
	}
}

// H3: 932160's uppercase phrases (${HOME} etc.) were dead because
// t:cmdline lowercases the value. Both spellings must hit now.
func TestRealRulesCmdlineUppercasePhrase(t *testing.T) {
	e := realEngineT(t)
	for _, q := range []string{"q=${HOME}", "q=${home}"} {
		r := simpleRequest()
		r.Query = q
		res := e.Evaluate(r)
		if !containsID(res.MatchedRules, "932160") {
			t.Errorf("%s: matched=%v score=%d, want 932160", q, res.MatchedRules, res.Score)
		}
	}
}

// H1+H2: the 200-cookie flood is budget-capped and scored, and
// evaluates far below the pre-fix ~170 ms/op measured on this
// machine (see BenchmarkEvaluate200Cookies for the precise
// number; this bound only guards against order-of-magnitude
// regressions, so it stays loose for race builds and loaded
// machines — the old engine needs seconds under -race).
func TestRealRules200CookieFloodBounded(t *testing.T) {
	e := realEngineT(t)
	r := cookieFloodRequest()
	_ = e.Evaluate(r) // warm caches/allocator
	start := time.Now()
	res := e.Evaluate(r)
	elapsed := time.Since(start)
	t.Logf("200-cookie Evaluate: %v, skipped=%d", elapsed, res.SkippedChecks)
	if !res.BudgetExhausted || res.SkippedChecks == 0 {
		t.Fatalf("exhausted=%v skipped=%d, want budget signal", res.BudgetExhausted, res.SkippedChecks)
	}
	if elapsed > time.Second {
		t.Fatalf("200-cookie Evaluate took %v, want well under pre-fix ~170ms (non-race)", elapsed)
	}
}

// H2: SSRF payload behind 600 benign parameters. The extractor
// retains the suspicious argument, the rules catch it, and the
// dropped filler scores as truncation.
func TestRealRulesPaddedSSRF(t *testing.T) {
	e := realEngineT(t)
	var sb strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&sb, "p%d=benign&", i)
	}
	sb.WriteString("u=http://169.254.169.254/latest/")
	r := simpleRequest()
	r.Query = sb.String()
	r.Headers = http.Header{}
	res := e.Evaluate(r)
	if !containsID(res.MatchedRules, "934110") {
		t.Fatalf("padded SSRF: matched=%v score=%d, want 934110", res.MatchedRules, res.Score)
	}
	if res.TruncationScore == 0 {
		t.Fatalf("padding not scored: %+v", res)
	}
	if d := e.Inspect(context.Background(), r); d.Action != core.ActionBlock {
		t.Fatalf("padded SSRF Inspect=%+v, want Block", d)
	}
}
