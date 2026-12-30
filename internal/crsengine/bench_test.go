package crsengine_test

// Benchmarks against the real embedded CRS subset (124 rules), not a
// toy rule set: the H1 CPU-amplification finding was measured with
// the production ruleset, so the regression benchmark must use it
// too. External test package because crsdata imports crsengine.

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

func realEngine(b *testing.B) *crsengine.Engine {
	b.Helper()
	rules, err := crsdata.Rules()
	if err != nil {
		b.Fatal(err)
	}
	e, err := crsengine.New(rules, crsengine.WithBlockThreshold(10))
	if err != nil {
		b.Fatal(err)
	}
	return e
}

// cookieFloodRequest is the review's H1 shape: 200 cookies with
// distinct 100-byte benign values (~20 KB Cookie header). Distinct
// values so deduplication cannot flatter the numbers.
func cookieFloodRequest() *core.RequestContext {
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		if i > 0 {
			sb.WriteString("; ")
		}
		// 100-byte value, benign alphanumeric filler, distinct per cookie.
		fmt.Fprintf(&sb, "c%d=%s%04d", i, strings.Repeat("a", 96), i)
	}
	return &core.RequestContext{
		Method: "GET", Path: "/", Host: "example.com",
		ClientIP: "203.0.113.7", UserAgent: "Mozilla/5.0",
		Headers: http.Header{"Cookie": {sb.String()}},
	}
}

func simpleRequest() *core.RequestContext {
	return &core.RequestContext{
		Method: "GET", Path: "/search", Query: "q=hello+world&lang=zh",
		Host: "example.com", ClientIP: "203.0.113.7",
		UserAgent: "Mozilla/5.0",
		Headers:   http.Header{"Cookie": {"session=abc123; theme=dark"}},
	}
}

func BenchmarkEvaluate200Cookies(b *testing.B) {
	e := realEngine(b)
	r := cookieFloodRequest()
	// Benign values match no CRS rule, but the flood exceeds the
	// inspection budget: the result must say so (and score the
	// shape) instead of silently clearing unexamined cookies.
	if res := e.Evaluate(r); !res.BudgetExhausted || res.SkippedChecks == 0 {
		b.Fatalf("benign cookie flood: budgetExhausted=%v skipped=%d score=%d, want exhausted with skips",
			res.BudgetExhausted, res.SkippedChecks, res.Score)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Evaluate(r)
	}
}

func BenchmarkEvaluateSimpleGET(b *testing.B) {
	e := realEngine(b)
	r := simpleRequest()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Evaluate(r)
	}
}

// BenchmarkEvaluate512Params is the review's second H1 shape: 512
// query parameters of 100 bytes each.
func BenchmarkEvaluate512Params(b *testing.B) {
	e := realEngine(b)
	var sb strings.Builder
	for i := 0; i < 512; i++ {
		if i > 0 {
			sb.WriteByte('&')
		}
		fmt.Fprintf(&sb, "p%d=%s%04d", i, strings.Repeat("b", 96), i)
	}
	r := simpleRequest()
	r.Query = sb.String()
	r.Headers = http.Header{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Evaluate(r)
	}
}
