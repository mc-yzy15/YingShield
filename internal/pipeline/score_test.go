package pipeline

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// scoreAggModule is a fixed-decision module that counts how often it
// ran, so tests can prove whether aggregation short-circuited.
type scoreAggModule struct {
	name     string
	decision core.Decision
	runs     *int
}

func (m scoreAggModule) Name() string { return m.name }

func (m scoreAggModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	if m.runs != nil {
		*m.runs++
	}
	return m.decision
}

func scoreAgg(name string, action core.Action, score int) scoreAggModule {
	return scoreAggModule{
		name:     name,
		decision: core.Decision{Action: action, Module: name, Score: score},
	}
}

// scoreAggPanicModule panics with a fixed value instead of deciding.
type scoreAggPanicModule struct {
	name  string
	value any
	runs  *int
}

func (m scoreAggPanicModule) Name() string { return m.name }

func (m scoreAggPanicModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	if m.runs != nil {
		*m.runs++
	}
	panic(m.value)
}

// scoreAggNamePanicModule panics in both Inspect and Name, so the
// pipeline cannot even attribute the failure to it by name.
type scoreAggNamePanicModule struct{}

func (scoreAggNamePanicModule) Name() string { panic("name exploded") }

func (scoreAggNamePanicModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	panic("inspect exploded")
}

func TestScoreAggSumsAcrossModules(t *testing.T) {
	// A high threshold keeps the verdict Allow so the test isolates
	// pure accumulation: Allow and Log contributions both count, a
	// zero contribution changes nothing, and order is preserved.
	rc := &core.RequestContext{}
	p := New(
		scoreAgg("a", core.ActionAllow, 10),
		scoreAgg("b", core.ActionLog, 25),
		scoreAgg("c", core.ActionAllow, 0),
		scoreAgg("d", core.ActionLog, 35),
	).WithOptions(WithScoreThreshold(1000))

	got := p.Inspect(context.Background(), rc)
	if got.Action != core.ActionAllow || got.Module != "pipeline" {
		t.Fatalf("got %+v, want pipeline allow below threshold", got)
	}
	if len(rc.Decisions) != 4 {
		t.Fatalf("decisions = %d, want exactly the 4 module decisions (no pipeline decision appended)", len(rc.Decisions))
	}
	wantScores := []int{10, 25, 0, 35}
	for i, want := range wantScores {
		if rc.Decisions[i].Score != want {
			t.Fatalf("decision %d score = %d, want %d (decisions %+v)", i, rc.Decisions[i].Score, want, rc.Decisions)
		}
	}
	if rc.TotalScore() != 70 {
		t.Fatalf("total score = %d, want 10+25+0+35 = 70", rc.TotalScore())
	}
}

func TestScoreAggThresholdChallengeBoundary(t *testing.T) {
	// Split contributions straddling the default threshold (100):
	// only the sum matters, and reaching it exactly already
	// challenges. The challenge is issued by the pipeline itself,
	// after every module has run.
	for _, tc := range []struct {
		name      string
		scores    []int
		wantTotal int
		want      core.Action
	}{
		{"just below", []int{40, 59}, 99, core.ActionAllow},
		{"exactly at", []int{40, 60}, 100, core.ActionChallenge},
		{"just above", []int{40, 61}, 101, core.ActionChallenge},
		{"many small reach it", []int{10, 20, 30, 40}, 100, core.ActionChallenge},
		{"many small miss it", []int{10, 20, 30, 39}, 99, core.ActionAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs := 0
			modules := make([]core.Module, 0, len(tc.scores))
			for i, score := range tc.scores {
				m := scoreAgg(fmt.Sprintf("m%d", i), core.ActionLog, score)
				m.runs = &runs
				modules = append(modules, m)
			}
			rc := &core.RequestContext{}
			got := New(modules...).Inspect(context.Background(), rc)

			if got.Action != tc.want {
				t.Fatalf("scores %v: got %+v, want action %v", tc.scores, got, tc.want)
			}
			if runs != len(tc.scores) {
				t.Fatalf("modules ran %d times, want all %d before any threshold verdict", runs, len(tc.scores))
			}
			if rc.TotalScore() != tc.wantTotal {
				t.Fatalf("total score = %d, want %d", rc.TotalScore(), tc.wantTotal)
			}
			if tc.want == core.ActionChallenge {
				if got.Module != "pipeline" || got.RuleID != "score_threshold" {
					t.Fatalf("got %+v, want pipeline score_threshold challenge", got)
				}
				wantReason := fmt.Sprintf("risk score %d reached threshold %d", tc.wantTotal, DefaultScoreThreshold)
				if got.Reason != wantReason {
					t.Fatalf("reason = %q, want %q", got.Reason, wantReason)
				}
				last := rc.Decisions[len(rc.Decisions)-1]
				if last.Action != core.ActionChallenge || last.Module != "pipeline" || last.RuleID != "score_threshold" {
					t.Fatalf("last decision = %+v, want appended pipeline challenge", last)
				}
				if len(rc.Decisions) != len(tc.scores)+1 {
					t.Fatalf("decisions = %d, want %d module decisions + 1 pipeline challenge", len(rc.Decisions), len(tc.scores))
				}
			} else if len(rc.Decisions) != len(tc.scores) {
				t.Fatalf("decisions = %d, want %d (no pipeline decision below threshold)", len(rc.Decisions), len(tc.scores))
			}
		})
	}

	// The boundary follows the configured threshold, not the default.
	rc := &core.RequestContext{}
	p := New(
		scoreAgg("a", core.ActionLog, 20),
		scoreAgg("b", core.ActionLog, 29),
	).WithOptions(WithScoreThreshold(50))
	if got := p.Inspect(context.Background(), rc); got.Action != core.ActionAllow {
		t.Fatalf("49 against threshold 50: got %+v, want allow", got)
	}
	rc = &core.RequestContext{}
	p = New(
		scoreAgg("a", core.ActionLog, 20),
		scoreAgg("b", core.ActionLog, 30),
	).WithOptions(WithScoreThreshold(50))
	got := p.Inspect(context.Background(), rc)
	if got.Action != core.ActionChallenge || !strings.Contains(got.Reason, "risk score 50 reached threshold 50") {
		t.Fatalf("50 against threshold 50: got %+v, want challenge naming score and threshold", got)
	}
}

func TestScoreAggBlockShortCircuitsAggregation(t *testing.T) {
	afterRuns := 0
	after := scoreAgg("after", core.ActionLog, 500)
	after.runs = &afterRuns
	blocker := scoreAggModule{
		name: "blocker",
		decision: core.Decision{
			Action: core.ActionBlock, Module: "blocker",
			RuleID: "bad_path", Reason: "matched", Score: 40,
		},
	}
	rc := &core.RequestContext{}
	got := New(scoreAgg("before", core.ActionLog, 30), blocker, after).Inspect(context.Background(), rc)

	if got.Action != core.ActionBlock || got.Module != "blocker" || got.RuleID != "bad_path" || got.Reason != "matched" {
		t.Fatalf("got %+v, want the blocker's own decision verbatim", got)
	}
	if afterRuns != 0 {
		t.Fatalf("module after blocker ran %d times, want 0 (short-circuit)", afterRuns)
	}
	if len(rc.Decisions) != 2 {
		t.Fatalf("decisions = %d, want 2 (before + blocker, no threshold decision)", len(rc.Decisions))
	}
	if rc.TotalScore() != 70 {
		t.Fatalf("total score = %d, want 30+40 = 70 (the un-run module's 500 must not count)", rc.TotalScore())
	}

	// A Block wins even when earlier modules already crossed the
	// score threshold: the threshold is only evaluated after the
	// whole chain, so it must not downgrade a Block to a Challenge.
	afterRuns = 0
	rc = &core.RequestContext{}
	got = New(scoreAgg("loud", core.ActionLog, 150), blocker, after).Inspect(context.Background(), rc)
	if got.Action != core.ActionBlock || got.Module != "blocker" {
		t.Fatalf("got %+v, want block, not a threshold challenge", got)
	}
	if afterRuns != 0 || len(rc.Decisions) != 2 {
		t.Fatalf("afterRuns = %d, decisions = %d, want 0 and 2", afterRuns, len(rc.Decisions))
	}
	for _, d := range rc.Decisions {
		if d.RuleID == "score_threshold" {
			t.Fatalf("threshold decision appended despite block: %+v", rc.Decisions)
		}
	}
}

func TestScoreAggUnknownActionFailsClosed(t *testing.T) {
	for _, action := range []core.Action{core.Action(5), core.Action(99), core.Action(-1)} {
		afterRuns := 0
		after := scoreAgg("after", core.ActionAllow, 0)
		after.runs = &afterRuns
		rc := &core.RequestContext{}
		got := New(
			scoreAgg("before", core.ActionLog, 10),
			scoreAgg("garbage", action, 10),
			after,
		).Inspect(context.Background(), rc)

		if got.Action != core.ActionBlock || got.Module != "garbage" {
			t.Fatalf("action %d: got %+v, want block attributed to the offending module", action, got)
		}
		if got.RuleID != "invalid_action" {
			t.Fatalf("action %d: rule = %q, want invalid_action", action, got.RuleID)
		}
		if !strings.Contains(got.Reason, "unknown action") || !strings.Contains(got.Reason, "failing closed") {
			t.Fatalf("action %d: reason = %q, want unknown-action fail-closed explanation", action, got.Reason)
		}
		if afterRuns != 0 {
			t.Fatalf("action %d: module after unknown action ran %d times, want 0", action, afterRuns)
		}
		if len(rc.Decisions) != 2 || rc.Decisions[1].Action != core.ActionBlock {
			t.Fatalf("action %d: decisions = %+v, want before + converted block", action, rc.Decisions)
		}
	}

	// A module-supplied RuleID survives the conversion, and the score
	// is still clamped like any other decision's.
	rc := &core.RequestContext{}
	got := New(scoreAggModule{
		name: "garbage",
		decision: core.Decision{
			Action: core.Action(42), Module: "garbage",
			RuleID: "custom_rule", Reason: "trust me", Score: -50,
		},
	}).Inspect(context.Background(), rc)
	if got.Action != core.ActionBlock || got.RuleID != "custom_rule" {
		t.Fatalf("got %+v, want block keeping the module's RuleID", got)
	}
	if got.Score != 0 || rc.TotalScore() != 0 {
		t.Fatalf("score = %d, total = %d, want negative score clamped to 0", got.Score, rc.TotalScore())
	}
}

func TestScoreAggPanickingModuleFailsClosed(t *testing.T) {
	afterRuns := 0
	after := scoreAgg("after", core.ActionAllow, 0)
	after.runs = &afterRuns
	rc := &core.RequestContext{}
	got := New(
		scoreAgg("before", core.ActionLog, 30),
		scoreAggPanicModule{name: "boom", value: "secret panic detail"},
		after,
	).Inspect(context.Background(), rc)

	if got.Action != core.ActionBlock || got.Module != "boom" || got.RuleID != "module_panic" {
		t.Fatalf("got %+v, want block/module_panic attributed to the panicking module", got)
	}
	if strings.Contains(got.Reason, "secret panic detail") {
		t.Fatalf("panic value leaked into reason: %q", got.Reason)
	}
	if afterRuns != 0 {
		t.Fatalf("module after panic ran %d times, want 0", afterRuns)
	}
	if len(rc.Decisions) != 2 {
		t.Fatalf("decisions = %d, want 2 (before + panic block)", len(rc.Decisions))
	}
	if rc.TotalScore() != 30 {
		t.Fatalf("total score = %d, want prior 30 preserved, panic contributes 0", rc.TotalScore())
	}

	// Non-string panic values fail closed the same way.
	got = New(scoreAggPanicModule{name: "boom", value: 12345}).
		Inspect(context.Background(), &core.RequestContext{})
	if got.Action != core.ActionBlock || got.RuleID != "module_panic" {
		t.Fatalf("non-string panic: got %+v, want block/module_panic", got)
	}

	// Even a module whose Name() also panics must not crash the
	// pipeline or slip through: it blocks as "unknown".
	got = New(scoreAggNamePanicModule{}).Inspect(context.Background(), &core.RequestContext{})
	if got.Action != core.ActionBlock || got.Module != "unknown" || got.RuleID != "module_panic" {
		t.Fatalf("name-panicking module: got %+v, want block/module_panic as unknown", got)
	}
}

func TestScoreAggNegativeScoreDoesNotOffset(t *testing.T) {
	// 90 + (-10000) + 20 must still challenge: the negative score is
	// clamped to 0 in the recorded decision, never subtracted.
	rc := &core.RequestContext{}
	got := New(
		scoreAgg("a", core.ActionLog, 90),
		scoreAgg("evil", core.ActionAllow, -10000),
		scoreAgg("c", core.ActionLog, 20),
	).Inspect(context.Background(), rc)
	if got.Action != core.ActionChallenge || got.RuleID != "score_threshold" {
		t.Fatalf("got %+v, want threshold challenge (90+20 >= 100, negative ignored)", got)
	}
	if rc.Decisions[1].Score != 0 {
		t.Fatalf("negative decision stored with score %d, want clamped to 0", rc.Decisions[1].Score)
	}
	if rc.TotalScore() != 110 {
		t.Fatalf("total score = %d, want 110", rc.TotalScore())
	}

	// A negative score cannot pull an already-crossed total back
	// under a custom threshold either.
	rc = &core.RequestContext{}
	got = New(
		scoreAgg("a", core.ActionLog, 60),
		scoreAgg("evil", core.ActionAllow, -60),
	).WithOptions(WithScoreThreshold(50)).Inspect(context.Background(), rc)
	if got.Action != core.ActionChallenge {
		t.Fatalf("got %+v, want challenge (60 >= 50, -60 must not cancel)", got)
	}
	if rc.TotalScore() != 60 {
		t.Fatalf("total score = %d, want 60", rc.TotalScore())
	}

	// All-negative input totals exactly 0 and allows: no negative
	// total, no phantom challenge.
	rc = &core.RequestContext{}
	got = New(
		scoreAgg("a", core.ActionAllow, -50),
		scoreAgg("b", core.ActionLog, -1),
	).Inspect(context.Background(), rc)
	if got.Action != core.ActionAllow {
		t.Fatalf("got %+v, want allow", got)
	}
	if rc.TotalScore() != 0 {
		t.Fatalf("total score = %d, want 0", rc.TotalScore())
	}
	for i, d := range rc.Decisions {
		if d.Score != 0 {
			t.Fatalf("decision %d score = %d, want clamped to 0", i, d.Score)
		}
	}
}

func TestScoreAggPerModuleScoreClampedToMax(t *testing.T) {
	// One module's contribution is capped at MaxDecisionScore, so a
	// single huge score is recorded as the cap, not the raw value.
	rc := &core.RequestContext{}
	got := New(scoreAgg("loud", core.ActionLog, MaxDecisionScore+5000)).
		WithOptions(WithScoreThreshold(MaxDecisionScore+1)).
		Inspect(context.Background(), rc)
	if got.Action != core.ActionAllow {
		t.Fatalf("got %+v, want allow (clamped %d below threshold %d)", got, MaxDecisionScore, MaxDecisionScore+1)
	}
	if len(rc.Decisions) != 1 || rc.Decisions[0].Score != MaxDecisionScore {
		t.Fatalf("decisions = %+v, want single decision clamped to %d", rc.Decisions, MaxDecisionScore)
	}
	if rc.TotalScore() != MaxDecisionScore {
		t.Fatalf("total score = %d, want %d", rc.TotalScore(), MaxDecisionScore)
	}
}
