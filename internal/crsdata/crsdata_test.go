package crsdata_test

import (
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

// TestEmbeddedRulesDecode checks the embedded CRS subset decodes and
// is structurally sane: exactly the pinned 131 rules, unique
// top-level IDs, and a positive anomaly score on every rule (chain
// children included). The exact count is deliberate: regenerating
// rules.json to a different size must update this test consciously,
// never drift silently (H4).
func TestEmbeddedRulesDecode(t *testing.T) {
	rules, err := crsdata.Rules()
	if err != nil {
		t.Fatalf("Rules() error: %v", err)
	}
	if len(rules) != 131 {
		t.Fatalf("embedded CRS subset has %d rules, want exactly 131 (pinned CRS %s subset)",
			len(rules), crsdata.CRSVersion)
	}
	t.Logf("embedded CRS subset: %d rules (CRS %s)", len(rules), crsdata.CRSVersion)

	// Top-level IDs must be unique. Chain children intentionally
	// reuse their parent's ID in CRS, so uniqueness is only
	// asserted at the top level.
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r.ID == "" {
			t.Errorf("rule with empty ID: %+v", r)
			continue
		}
		if seen[r.ID] {
			t.Errorf("duplicate top-level rule ID %s", r.ID)
		}
		seen[r.ID] = true
		checkScores(t, r)
	}
}

func checkScores(t *testing.T, r crsengine.Rule) {
	t.Helper()
	if r.Score <= 0 {
		t.Errorf("rule %s has Score %d, want > 0", r.ID, r.Score)
	}
	for _, child := range r.Children {
		checkScores(t, child)
	}
}

// browserRequest is an ordinary browser-like GET request; tests
// mutate Query to turn it into an attack sample.
func browserRequest() *core.RequestContext {
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	return &core.RequestContext{
		Method:    "GET",
		Path:      "/search",
		Query:     "q=hello+world&lang=en",
		Host:      "example.com",
		ClientIP:  "203.0.113.7",
		UserAgent: ua,
		Headers: http.Header{
			"User-Agent":      {ua},
			"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			"Accept-Language": {"en-US,en;q=0.9"},
			"Accept-Encoding": {"gzip, deflate, br"},
			"Connection":      {"keep-alive"},
		},
	}
}

// TestEngineBuildsAndScores checks Engine(10) builds over the
// embedded subset, a known SQLi sample (UNION SELECT in the query)
// scores above zero, and a normal browser request scores zero.
func TestEngineBuildsAndScores(t *testing.T) {
	engine, err := crsdata.Engine(10)
	if err != nil {
		t.Fatalf("Engine(10) error: %v", err)
	}
	if engine == nil {
		t.Fatal("Engine(10) returned nil engine")
	}
	if got := engine.Rules(); got != 131 {
		t.Fatalf("Engine(10) compiled %d rules, want exactly 131", got)
	}
	t.Logf("Engine(10) compiled %d rules", engine.Rules())

	attack := browserRequest()
	attack.Query = "q=1+UNION+SELECT+password+FROM+users"
	res := engine.Evaluate(attack)
	t.Logf("attack sample: score=%d matched=%v", res.Score, res.MatchedRules)
	if res.Score <= 0 {
		t.Errorf("UNION SELECT attack sample scored %d, want > 0 (matched %v)",
			res.Score, res.MatchedRules)
	}
	if len(res.MatchedRules) == 0 {
		t.Errorf("UNION SELECT attack sample matched no rules")
	}

	normal := engine.Evaluate(browserRequest())
	t.Logf("normal request: score=%d matched=%v", normal.Score, normal.MatchedRules)
	if normal.Score != 0 {
		t.Errorf("normal browser request scored %d, want 0 (matched %v)",
			normal.Score, normal.MatchedRules)
	}
}
