package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type fakeModule struct {
	name     string
	decision core.Decision
	ran      *int
}

func (m fakeModule) Name() string { return m.name }

func (m fakeModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	if m.ran != nil {
		*m.ran++
	}
	return m.decision
}

func allow(name string, score int) fakeModule {
	return fakeModule{name: name, decision: core.Decision{Action: core.ActionAllow, Module: name, Score: score}}
}

func TestAllowRunsAllModulesInOrder(t *testing.T) {
	rc := &core.RequestContext{}
	p := New(allow("a", 10), allow("b", 20), allow("c", 0))
	got := p.Inspect(context.Background(), rc)
	if got.Action != core.ActionAllow || got.Module != "pipeline" {
		t.Fatalf("got %+v, want pipeline allow", got)
	}
	if len(rc.Decisions) != 3 {
		t.Fatalf("decisions = %d, want 3", len(rc.Decisions))
	}
	for i, want := range []string{"a", "b", "c"} {
		if rc.Decisions[i].Module != want {
			t.Fatalf("decision %d module = %q, want %q", i, rc.Decisions[i].Module, want)
		}
	}
	if rc.TotalScore() != 30 {
		t.Fatalf("total score = %d, want 30", rc.TotalScore())
	}
}

func TestShortCircuitsOnEnforcingActions(t *testing.T) {
	for _, action := range []core.Action{core.ActionBlock, core.ActionChallenge, core.ActionRateLimit} {
		ran := 0
		after := allow("after", 0)
		after.ran = &ran
		rc := &core.RequestContext{}
		p := New(
			allow("before", 5),
			fakeModule{name: "enforcer", decision: core.Decision{Action: action, Module: "enforcer", RuleID: "r1", Reason: "nope"}},
			after,
		)
		got := p.Inspect(context.Background(), rc)
		if got.Action != action || got.Module != "enforcer" {
			t.Fatalf("action %v: got %+v", action, got)
		}
		if ran != 0 {
			t.Fatalf("action %v: module after enforcer ran %d times, want 0", action, ran)
		}
		if len(rc.Decisions) != 2 {
			t.Fatalf("action %v: decisions = %d, want 2", action, len(rc.Decisions))
		}
	}
}

func TestScoreThresholdDefault(t *testing.T) {
	rc := &core.RequestContext{}
	p := New(allow("a", 60), allow("b", 40))
	got := p.Inspect(context.Background(), rc)
	if got.Action != core.ActionChallenge || got.Module != "pipeline" {
		t.Fatalf("got %+v, want pipeline challenge at score 100", got)
	}
	if len(rc.Decisions) != 3 || rc.Decisions[2].Module != "pipeline" {
		t.Fatalf("decisions = %+v, want threshold decision appended", rc.Decisions)
	}

	rc = &core.RequestContext{}
	got = New(allow("a", 99)).Inspect(context.Background(), rc)
	if got.Action != core.ActionAllow {
		t.Fatalf("score 99: got %+v, want allow", got)
	}
}

func TestScoreThresholdConfigurableAndDisableable(t *testing.T) {
	rc := &core.RequestContext{}
	p := New(allow("a", 50)).WithOptions(WithScoreThreshold(50))
	if got := p.Inspect(context.Background(), rc); got.Action != core.ActionChallenge {
		t.Fatalf("custom threshold: got %+v, want challenge", got)
	}
	if p.ScoreThreshold() != 50 {
		t.Fatalf("ScoreThreshold = %d, want 50", p.ScoreThreshold())
	}

	rc = &core.RequestContext{}
	p = New(allow("a", 10000)).WithOptions(WithScoreThreshold(0))
	if got := p.Inspect(context.Background(), rc); got.Action != core.ActionAllow {
		t.Fatalf("disabled threshold: got %+v, want allow", got)
	}
}

func TestObservationModeConvertsAndKeepsRunning(t *testing.T) {
	ran := 0
	after := allow("after", 0)
	after.ran = &ran
	rc := &core.RequestContext{}
	p := New(
		fakeModule{name: "blocker", decision: core.Decision{Action: core.ActionBlock, Module: "blocker", Reason: "bad path", Score: 30}},
		after,
		fakeModule{name: "limiter", decision: core.Decision{Action: core.ActionRateLimit, Module: "limiter", Reason: "too fast"}},
	).WithOptions(ObservationMode())

	got := p.Inspect(context.Background(), rc)
	if got.Action != core.ActionLog || got.Module != "blocker" {
		t.Fatalf("got %+v, want first observed decision as log", got)
	}
	if !strings.Contains(got.Reason, "would block") || !strings.Contains(got.Reason, "bad path") {
		t.Fatalf("reason = %q, want original action and reason preserved", got.Reason)
	}
	if ran != 1 {
		t.Fatalf("module after blocker ran %d times, want 1 in observation mode", ran)
	}
	if len(rc.Decisions) != 3 {
		t.Fatalf("decisions = %d, want all 3 collected", len(rc.Decisions))
	}
	for _, d := range rc.Decisions {
		if d.Action == core.ActionBlock || d.Action == core.ActionRateLimit || d.Action == core.ActionChallenge {
			t.Fatalf("enforcing decision leaked in observation mode: %+v", d)
		}
	}
	if rc.TotalScore() != 30 {
		t.Fatalf("total score = %d, want score preserved at 30", rc.TotalScore())
	}
	if !p.IsObservationMode() {
		t.Fatal("IsObservationMode = false, want true")
	}
}

func TestObservationModeScoreThresholdBecomesLog(t *testing.T) {
	rc := &core.RequestContext{}
	p := New(allow("a", 100)).WithOptions(WithObservationMode(true))
	got := p.Inspect(context.Background(), rc)
	if got.Action != core.ActionLog || got.Module != "pipeline" {
		t.Fatalf("got %+v, want pipeline log", got)
	}
	if !strings.Contains(got.Reason, "would challenge") {
		t.Fatalf("reason = %q, want would-challenge noted", got.Reason)
	}
}

func TestObservationModeCleanRequestAllows(t *testing.T) {
	rc := &core.RequestContext{}
	p := New(allow("a", 1)).WithOptions(ObservationMode())
	if got := p.Inspect(context.Background(), rc); got.Action != core.ActionAllow {
		t.Fatalf("got %+v, want allow", got)
	}
}

func TestEmptyPipelineAndNilHandling(t *testing.T) {
	rc := &core.RequestContext{}
	if got := New(nil).Inspect(context.Background(), rc); got.Action != core.ActionAllow {
		t.Fatalf("empty pipeline: got %+v, want allow", got)
	}
	if got := New().Inspect(context.Background(), nil); got.Action != core.ActionAllow {
		t.Fatalf("nil rc: got %+v, want allow", got)
	}
}

func TestModuleNameFilledWhenDecisionOmitsIt(t *testing.T) {
	rc := &core.RequestContext{}
	p := New(fakeModule{name: "nameless", decision: core.Decision{Action: core.ActionLog, Reason: "seen"}})
	p.Inspect(context.Background(), rc)
	if len(rc.Decisions) != 1 || rc.Decisions[0].Module != "nameless" {
		t.Fatalf("decisions = %+v, want module name filled", rc.Decisions)
	}
}
