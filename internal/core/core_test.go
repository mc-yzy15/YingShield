package core_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

var allActions = []core.Action{
	core.ActionAllow, core.ActionBlock, core.ActionChallenge,
	core.ActionRateLimit, core.ActionLog,
}

func TestActionStringAndParseRoundTrip(t *testing.T) {
	want := map[core.Action]string{
		core.ActionAllow:     "allow",
		core.ActionBlock:     "block",
		core.ActionChallenge: "challenge",
		core.ActionRateLimit: "rate_limit",
		core.ActionLog:       "log",
	}
	seen := map[string]core.Action{}
	for _, a := range allActions {
		if got := a.String(); got != want[a] {
			t.Errorf("%d.String() = %q, want %q", int(a), got, want[a])
		}
		if prev, dup := seen[a.String()]; dup {
			t.Errorf("String collision: %d and %d both %q", int(prev), int(a), a.String())
		}
		seen[a.String()] = a
		if !a.Valid() {
			t.Errorf("%q.Valid() = false", a)
		}
		parsed, err := core.ParseAction(a.String())
		if err != nil || parsed != a {
			t.Errorf("ParseAction(%q) = %v, %v; want %v", a.String(), parsed, err, a)
		}
	}
}

func TestActionInvalidValues(t *testing.T) {
	for _, a := range []core.Action{-1, 5, 99, core.Action(math.MaxInt), core.Action(math.MinInt)} {
		if a.Valid() {
			t.Errorf("Action(%d).Valid() = true", int(a))
		}
		if a.String() != "unknown" {
			t.Errorf("Action(%d).String() = %q, want unknown", int(a), a.String())
		}
		if a.Terminal() {
			t.Errorf("Action(%d).Terminal() = true for invalid action", int(a))
		}
	}
	for _, s := range []string{"", "unknown", "Allow", "ALLOW", " allow", "allow ", "rate-limit", "ratelimit"} {
		if _, err := core.ParseAction(s); err == nil {
			t.Errorf("ParseAction(%q) succeeded, want error", s)
		}
	}
}

func TestActionTerminal(t *testing.T) {
	want := map[core.Action]bool{
		core.ActionAllow:     false,
		core.ActionLog:       false,
		core.ActionBlock:     true,
		core.ActionChallenge: true,
		core.ActionRateLimit: true,
	}
	for a, terminal := range want {
		if a.Terminal() != terminal {
			t.Errorf("%q.Terminal() = %v, want %v", a, a.Terminal(), terminal)
		}
	}
}

func TestZeroDecisionIsAllowButInvalid(t *testing.T) {
	var d core.Decision
	// Pins the documented hazard: the zero value reads as allow, so
	// Valid must reject it (no module attribution).
	if d.Action != core.ActionAllow {
		t.Fatalf("zero Decision.Action = %q, want allow (documented zero value)", d.Action)
	}
	if d.Valid() {
		t.Fatal("zero Decision.Valid() = true, want false")
	}
}

func TestDecisionValid(t *testing.T) {
	cases := []struct {
		name string
		d    core.Decision
		want bool
	}{
		{"explicit allow", core.Decision{Action: core.ActionAllow, Module: "rules"}, true},
		{"block with score", core.Decision{Action: core.ActionBlock, Module: "rules", RuleID: "r1", Score: 80}, true},
		{"no module", core.Decision{Action: core.ActionBlock, Score: 80}, false},
		{"negative score", core.Decision{Action: core.ActionLog, Module: "detect", Score: -1}, false},
		{"invalid action", core.Decision{Action: core.Action(42), Module: "x"}, false},
	}
	for _, tc := range cases {
		if got := tc.d.Valid(); got != tc.want {
			t.Errorf("%s: Valid() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTotalScore(t *testing.T) {
	var nilRC *core.RequestContext
	if got := nilRC.TotalScore(); got != 0 {
		t.Errorf("nil.TotalScore() = %d, want 0", got)
	}
	if got := (&core.RequestContext{}).TotalScore(); got != 0 {
		t.Errorf("empty TotalScore() = %d, want 0", got)
	}
	rc := &core.RequestContext{Decisions: []core.Decision{
		{Action: core.ActionLog, Module: "a", Score: 25},
		{Action: core.ActionAllow, Module: "b", Score: 0},
		{Action: core.ActionLog, Module: "c", Score: 35},
	}}
	if got := rc.TotalScore(); got != 60 {
		t.Errorf("TotalScore() = %d, want 60", got)
	}
	// A negative contribution must not cancel earlier risk.
	rc.Decisions = append(rc.Decisions, core.Decision{Action: core.ActionAllow, Module: "evil", Score: -1000})
	if got := rc.TotalScore(); got != 60 {
		t.Errorf("TotalScore() with negative = %d, want 60 (negatives ignored)", got)
	}
}

func TestTotalScoreSaturatesInsteadOfOverflowing(t *testing.T) {
	rc := &core.RequestContext{Decisions: []core.Decision{
		{Module: "a", Score: math.MaxInt - 10},
		{Module: "b", Score: 100},
		{Module: "c", Score: math.MaxInt},
	}}
	if got := rc.TotalScore(); got != math.MaxInt {
		t.Errorf("TotalScore() = %d, want saturated math.MaxInt", got)
	}
}

func TestProtectionLevel(t *testing.T) {
	for _, l := range []core.ProtectionLevel{
		core.LevelLow, core.LevelMedium, core.LevelHigh, core.LevelUnderAttack,
	} {
		if !l.Valid() {
			t.Errorf("%q.Valid() = false", l)
		}
		if l.String() != string(l) {
			t.Errorf("%q.String() = %q", l, l.String())
		}
		parsed, err := core.ParseProtectionLevel(string(l))
		if err != nil || parsed != l {
			t.Errorf("ParseProtectionLevel(%q) = %q, %v", l, parsed, err)
		}
	}
	// Zero value and near-misses are invalid, never silently a preset.
	for _, s := range []string{"", "LOW", "medium ", " under_attack", "under-attack", "off", "paranoid"} {
		l := core.ProtectionLevel(s)
		if l.Valid() {
			t.Errorf("ProtectionLevel(%q).Valid() = true", s)
		}
		if l.String() != "unknown" {
			t.Errorf("ProtectionLevel(%q).String() = %q, want unknown", s, l.String())
		}
		if _, err := core.ParseProtectionLevel(s); err == nil {
			t.Errorf("ParseProtectionLevel(%q) succeeded, want error", s)
		}
	}
}

func TestZoneConfigJSONRoundTrip(t *testing.T) {
	in := core.ZoneConfig{
		Zone: "example.com.cn",
		Sites: []core.Site{
			{Host: "example.com.cn", Upstream: "http://127.0.0.1:8080"},
			{Host: "api.example.com.cn", Upstream: "http://127.0.0.1:8081"},
		},
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	// Pin the on-disk field names: config files depend on them.
	for _, field := range []string{`"zone"`, `"sites"`, `"host"`, `"upstream"`} {
		if !json.Valid(data) || !strings.Contains(string(data), field) {
			t.Errorf("marshalled %s missing field %s", data, field)
		}
	}
	var out core.ZoneConfig
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out.Zone != in.Zone || len(out.Sites) != len(in.Sites) ||
		out.Sites[1].Host != in.Sites[1].Host ||
		out.Sites[1].Upstream != in.Sites[1].Upstream {
		t.Errorf("round trip = %+v, want %+v", out, in)
	}
}

// --- Fuzz targets ---

func FuzzActionString(f *testing.F) {
	for _, a := range allActions {
		f.Add(int(a))
	}
	f.Add(-1)
	f.Add(5)
	f.Add(math.MaxInt)
	f.Fuzz(func(t *testing.T, n int) {
		a := core.Action(n)
		s := a.String()
		if s == "" {
			t.Fatalf("Action(%d).String() is empty", n)
		}
		if a.Valid() {
			if s == "unknown" {
				t.Fatalf("valid Action(%d) stringifies as unknown", n)
			}
			parsed, err := core.ParseAction(s)
			if err != nil || parsed != a {
				t.Fatalf("round trip Action(%d) via %q = %v, %v", n, s, parsed, err)
			}
		} else {
			if s != "unknown" {
				t.Fatalf("invalid Action(%d).String() = %q, want unknown", n, s)
			}
			if a.Terminal() {
				t.Fatalf("invalid Action(%d) is Terminal", n)
			}
		}
	})
}

func FuzzParseAction(f *testing.F) {
	for _, s := range []string{"allow", "block", "challenge", "rate_limit", "log", "", "unknown"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := core.ParseAction(s)
		if err != nil {
			return // any rejection is fine
		}
		// Anything accepted must be a defined action whose canonical
		// name is exactly the input (no aliases, no case folding).
		if !a.Valid() || a.String() != s {
			t.Fatalf("ParseAction(%q) = %q (valid=%v), want canonical round trip", s, a, a.Valid())
		}
	})
}

func FuzzProtectionLevel(f *testing.F) {
	for _, s := range []string{"low", "medium", "high", "under_attack", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, err := core.ParseProtectionLevel(s)
		if err != nil {
			if core.ProtectionLevel(s).Valid() {
				t.Fatalf("ParseProtectionLevel(%q) rejected a valid level", s)
			}
			return
		}
		if !l.Valid() || string(l) != s || l.String() != s {
			t.Fatalf("ParseProtectionLevel(%q) = %q, want exact round trip", s, l)
		}
	})
}

// FuzzTotalScore feeds arbitrary score sequences (including negative
// and overflow-sized values) and pins the invariants: never negative,
// negatives never subtract, appending never lowers the total.
func FuzzTotalScore(f *testing.F) {
	f.Add([]byte{0, 10, 20, 30})
	f.Add([]byte{255, 255, 255, 255})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		rc := &core.RequestContext{}
		prev := 0
		for _, b := range data {
			// Spread bytes across negative, small and huge scores.
			score := int(b) - 128
			if b == 255 {
				score = math.MaxInt
			}
			rc.Decisions = append(rc.Decisions, core.Decision{Module: "fuzz", Score: score})
			total := rc.TotalScore()
			if total < 0 {
				t.Fatalf("TotalScore() = %d after score %d, want >= 0", total, score)
			}
			if total < prev {
				t.Fatalf("TotalScore() dropped %d -> %d after appending score %d", prev, total, score)
			}
			prev = total
		}
	})
}
