package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// TestActionString pins the wire/log spelling of every Action. Panel,
// events and commercial modules key off these strings; renaming one
// is a breaking change and must fail here first.
func TestActionString(t *testing.T) {
	cases := []struct {
		action core.Action
		want   string
	}{
		{core.ActionAllow, "allow"},
		{core.ActionBlock, "block"},
		{core.ActionChallenge, "challenge"},
		{core.ActionRateLimit, "rate_limit"},
		{core.ActionLog, "log"},
		{core.Action(99), "unknown"},
		{core.Action(-1), "unknown"},
	}
	for _, tc := range cases {
		if got := tc.action.String(); got != tc.want {
			t.Errorf("Action(%d).String() = %q, want %q", int(tc.action), got, tc.want)
		}
	}
}

// TestTotalScore pins score aggregation: empty is zero, contributions
// sum across modules, and zero-score decisions do not move the total.
func TestTotalScore(t *testing.T) {
	rc := &core.RequestContext{}
	if got := rc.TotalScore(); got != 0 {
		t.Errorf("empty TotalScore = %d, want 0", got)
	}
	rc.Decisions = []core.Decision{
		{Action: core.ActionLog, Module: "detect", Score: 30},
		{Action: core.ActionAllow, Module: "rules", Score: 0},
		{Action: core.ActionChallenge, Module: "detect", Score: 45},
	}
	if got := rc.TotalScore(); got != 75 {
		t.Errorf("TotalScore = %d, want 75", got)
	}
}

// TestProtectionLevelValues pins the coarse CE knob spellings used in
// config files.
func TestProtectionLevelValues(t *testing.T) {
	cases := map[core.ProtectionLevel]string{
		core.LevelLow:         "low",
		core.LevelMedium:      "medium",
		core.LevelHigh:        "high",
		core.LevelUnderAttack: "under_attack",
	}
	for level, want := range cases {
		if string(level) != want {
			t.Errorf("ProtectionLevel = %q, want %q", string(level), want)
		}
	}
}

// TestFakeModuleContract checks the fakes honour the Module contract:
// name reported, module name backfilled, calls counted, default allow.
func TestFakeModuleContract(t *testing.T) {
	rc := &core.RequestContext{Host: "www.example.com", Path: "/"}

	allow := AllowModule("allow")
	if d := allow.Inspect(context.Background(), rc); d.Action != core.ActionAllow || d.Module != "allow" {
		t.Errorf("AllowModule decision = %+v", d)
	}

	block := BlockModule("rules", "probe-env", ".env probe", 80)
	d := block.Inspect(context.Background(), rc)
	if d.Action != core.ActionBlock || d.Module != "rules" || d.RuleID != "probe-env" || d.Score != 80 {
		t.Errorf("BlockModule decision = %+v", d)
	}
	if block.Calls() != 1 {
		t.Errorf("BlockModule calls = %d, want 1", block.Calls())
	}
}

// TestRunModulesSemantics pins pipeline contract semantics with fakes:
// Log/Allow continue, terminal verdicts stop, decisions accumulate
// in order and scores sum.
func TestRunModulesSemantics(t *testing.T) {
	rc := &core.RequestContext{Host: "www.example.com", Path: "/.env"}
	never := AllowModule("never-reached")
	final := RunModules(context.Background(), rc, []core.Module{
		LogModule("detect", "scanner-ua", "scanner user agent", 30),
		BlockModule("rules", "probe-env", ".env probe", 80),
		never,
	})
	if final.Action != core.ActionBlock {
		t.Errorf("final = %v, want block", final.Action)
	}
	if never.Calls() != 0 {
		t.Errorf("module after terminal verdict ran %d times, want 0", never.Calls())
	}
	if len(rc.Decisions) != 2 {
		t.Errorf("decisions = %d, want 2", len(rc.Decisions))
	}
	if got := rc.TotalScore(); got != 110 {
		t.Errorf("TotalScore = %d, want 110", got)
	}

	rc2 := &core.RequestContext{Host: "www.example.com", Path: "/"}
	final = RunModules(context.Background(), rc2, []core.Module{
		AllowModule("a"),
		LogModule("b", "note", "observed", 5),
	})
	if final.Action != core.ActionAllow {
		t.Errorf("log-only pipeline final = %v, want allow", final.Action)
	}
}

// TestNewRequestContext checks request-context construction: port
// stripping, verified-cookie detection, header isolation.
func TestNewRequestContext(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://api.example.com:8443/v1/models?x=1", nil)
	req.RemoteAddr = "203.0.113.7:54321"
	req.Header.Set("User-Agent", "test-agent")
	req.AddCookie(&http.Cookie{Name: VerifiedCookie, Value: "1"})

	rc := NewRequestContext(req, "example.com")
	if rc.Host != "api.example.com" || rc.Zone != "example.com" {
		t.Errorf("host/zone = %q/%q", rc.Host, rc.Zone)
	}
	if rc.ClientIP != "203.0.113.7" {
		t.Errorf("client IP = %q", rc.ClientIP)
	}
	if rc.Path != "/v1/models" || rc.Query != "x=1" || rc.Method != http.MethodGet {
		t.Errorf("method/path/query = %q %q %q", rc.Method, rc.Path, rc.Query)
	}
	if !rc.Verified {
		t.Error("Verified = false with valid challenge cookie")
	}
	rc.Headers.Set("User-Agent", "mutated")
	if req.UserAgent() != "test-agent" {
		t.Error("RequestContext headers alias the live request headers")
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	if NewRequestContext(req2, "example.com").Verified {
		t.Error("Verified = true without challenge cookie")
	}
	if !strings.HasPrefix(rc.ID, "test-") {
		t.Errorf("ID = %q, want test- prefix", rc.ID)
	}
}
