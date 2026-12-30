package crscorpus_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/rules"
	crscorpus "github.com/mc-yzy15/YingShield/tests/crs"
)

// TestCorpusRates is the hand-written rules baseline: the same
// corpus, fed through the shared Evaluate entry point any other
// core.Module can use. The catch rate is reported, not asserted
// (the CRS import is expected to raise it; update expectations
// only with measured numbers). The one hard assertion is zero
// false positives on the legitimate corpus.
func TestCorpusRates(t *testing.T) {
	rep := crscorpus.Evaluate(context.Background(), rules.Default())

	for _, c := range rep.FalsePositiveCases() {
		p := c.Payload
		t.Errorf("false positive: %s (%s %s?%s) -> %s via %s",
			p.Name, p.Method, p.Path, p.Query, c.Decision.Action, c.Decision.RuleID)
	}
	t.Log("\n" + rep.String())

	if rep.AttackTotal < 60 || rep.LegitTotal < 60 {
		t.Fatalf("corpus too small: attack=%d legit=%d, want >=60 each",
			rep.AttackTotal, rep.LegitTotal)
	}
	if rep.FalsePositives != 0 {
		t.Fatalf("legit corpus must have zero false positives, got %d", rep.FalsePositives)
	}
	// Borderline traffic is measured and logged above, never
	// asserted: stopping some of it is a tuning signal, not a
	// false-positive failure.
	if rep.BorderlineTotal != len(crscorpus.BorderlineLegitCorpus()) || rep.BorderlineTotal < 20 {
		t.Fatalf("borderline corpus not measured: total=%d corpus=%d, want equal and >=20",
			rep.BorderlineTotal, len(crscorpus.BorderlineLegitCorpus()))
	}
}

// fakeModule is a scripted core.Module for pinning Evaluate's
// accounting independently of any real ruleset.
type fakeModule struct {
	name   string
	decide func(rc *core.RequestContext) core.Decision
}

func (f fakeModule) Name() string { return f.name }
func (f fakeModule) Inspect(_ context.Context, rc *core.RequestContext) core.Decision {
	return f.decide(rc)
}

func fixedModule(name string, d core.Decision) fakeModule {
	d.Module = name
	return fakeModule{name: name, decide: func(*core.RequestContext) core.Decision { return d }}
}

// TestEvaluateAccounting pins the reusable entry point: an
// allow-all module catches nothing and breaks nothing, a
// block-all module catches everything and breaks everything, and
// a log/score-only module is scored-only, never caught.
func TestEvaluateAccounting(t *testing.T) {
	attack, legit := len(crscorpus.AttackCorpus()), len(crscorpus.LegitCorpus())
	borderline := len(crscorpus.BorderlineLegitCorpus())

	allow := crscorpus.Evaluate(context.Background(),
		fixedModule("allow-all", core.Decision{Action: core.ActionAllow}))
	if allow.AttackCaught != 0 || allow.FalsePositives != 0 || allow.CatchRate() != 0 {
		t.Errorf("allow-all: caught=%d fp=%d rate=%v, want 0/0/0",
			allow.AttackCaught, allow.FalsePositives, allow.CatchRate())
	}
	if len(allow.Missed()) != attack || len(allow.Cases) != attack+legit {
		t.Errorf("allow-all: missed=%d cases=%d, want %d/%d",
			len(allow.Missed()), len(allow.Cases), attack, attack+legit)
	}
	if allow.BorderlineTotal != borderline || allow.BorderlineStopped != 0 ||
		len(allow.BorderlineCases) != borderline {
		t.Errorf("allow-all borderline: total=%d stopped=%d cases=%d, want %d/0/%d",
			allow.BorderlineTotal, allow.BorderlineStopped, len(allow.BorderlineCases),
			borderline, borderline)
	}

	block := crscorpus.Evaluate(context.Background(),
		fixedModule("block-all", core.Decision{Action: core.ActionBlock, RuleID: "test/block"}))
	if block.AttackCaught != attack || block.CatchRate() != 1 {
		t.Errorf("block-all: caught=%d/%d rate=%v, want all/1",
			block.AttackCaught, attack, block.CatchRate())
	}
	if block.FalsePositives != legit || block.FalsePositiveRate() != 1 ||
		len(block.FalsePositiveCases()) != legit {
		t.Errorf("block-all: fp=%d/%d rate=%v, want all/1",
			block.FalsePositives, legit, block.FalsePositiveRate())
	}
	// Even block-all must not fold borderline stops into the
	// false-positive count.
	if block.BorderlineStopped != borderline || block.BorderlineStopRate() != 1 ||
		len(block.BorderlineStoppedCases()) != borderline {
		t.Errorf("block-all borderline: stopped=%d/%d rate=%v, want all/1",
			block.BorderlineStopped, borderline, block.BorderlineStopRate())
	}

	scored := crscorpus.Evaluate(context.Background(),
		fixedModule("log-only", core.Decision{Action: core.ActionLog, Score: 5, RuleID: "test/log"}))
	if scored.AttackCaught != 0 || scored.AttackScoredOnly != attack || scored.FalsePositives != 0 {
		t.Errorf("log-only: caught=%d scored=%d fp=%d, want 0/%d/0",
			scored.AttackCaught, scored.AttackScoredOnly, scored.FalsePositives, attack)
	}

	// Per-category stats must partition the attack corpus.
	total, caught := 0, 0
	for _, st := range block.Categories {
		total += st.Total
		caught += st.Caught
		if st.CatchRate() != 1 {
			t.Errorf("block-all category %s: rate=%v, want 1", st.Category, st.CatchRate())
		}
	}
	if total != attack || caught != attack {
		t.Errorf("categories sum total=%d caught=%d, want %d/%d", total, caught, attack, attack)
	}
	for i := 1; i < len(block.Categories); i++ {
		if block.Categories[i-1].Category >= block.Categories[i].Category {
			t.Errorf("categories not sorted: %q >= %q",
				block.Categories[i-1].Category, block.Categories[i].Category)
		}
	}

	// A module returning the zero Decision is a bug and must be
	// counted as invalid, not silently read as a clean allow.
	invalid := crscorpus.Evaluate(context.Background(),
		fakeModule{name: "zero", decide: func(*core.RequestContext) core.Decision {
			return core.Decision{}
		}})
	if invalid.InvalidDecisions != attack+legit+borderline {
		t.Errorf("zero-decision module: invalid=%d, want %d",
			invalid.InvalidDecisions, attack+legit+borderline)
	}
}

func TestEvaluateNilModulePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Evaluate(nil module) did not panic")
		}
	}()
	crscorpus.Evaluate(context.Background(), nil)
}

// TestCorpusCopyIsolation: mutating a returned corpus must not
// poison later evaluations.
func TestCorpusCopyIsolation(t *testing.T) {
	corpus := crscorpus.AttackCorpus()
	orig := corpus[0].Name
	corpus[0].Name = "mutated"
	if got := crscorpus.AttackCorpus()[0].Name; got != orig {
		t.Fatalf("AttackCorpus not copy-isolated: got %q, want %q", got, orig)
	}
	borderline := crscorpus.BorderlineLegitCorpus()
	orig = borderline[0].Name
	borderline[0].Name = "mutated"
	if got := crscorpus.BorderlineLegitCorpus()[0].Name; got != orig {
		t.Fatalf("BorderlineLegitCorpus not copy-isolated: got %q, want %q", got, orig)
	}
}

// ExampleEvaluate shows the integrator entry point: feed any
// core.Module the shared corpus and read the rates back.
func ExampleEvaluate() {
	allowAll := fixedModule("allow-all", core.Decision{Action: core.ActionAllow})
	rep := crscorpus.Evaluate(context.Background(), allowAll)
	fmt.Printf("module=%s catch=%.1f%% false-positives=%.1f%% categories=%d\n",
		rep.Module, 100*rep.CatchRate(), 100*rep.FalsePositiveRate(), len(rep.Categories))
	// Output: module=allow-all catch=0.0% false-positives=0.0% categories=16
}
