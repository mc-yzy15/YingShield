package crscorpus

import (
	"context"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/rules"
)

// combinedModule mirrors cmd wiring: own rules + CRS subset, worst
// action wins, scores add.
type combinedModule struct{ modules []core.Module }

func (c combinedModule) Name() string { return "combined" }
func (c combinedModule) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	worst := core.Decision{Action: core.ActionAllow, Module: "combined"}
	for _, m := range c.modules {
		d := m.Inspect(ctx, rc)
		worst.Score += d.Score
		if d.Action == core.ActionBlock {
			return d
		}
		if d.Action == core.ActionChallenge || d.Action == core.ActionLog {
			worst.Action = d.Action
			worst.RuleID = d.RuleID
			worst.Reason = d.Reason
		}
	}
	// Pipeline threshold is 60 at medium; corpus "caught" means the
	// module flagged it (block/challenge/log with score).
	return worst
}

func TestCRSSubsetCorpus(t *testing.T) {
	engine, err := crsdata.Engine(10)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("CRS subset rules: %d (CRS %s)", engine.Rules(), crsdata.CRSVersion)
	rep := Evaluate(context.Background(), engine)
	t.Log("\nCRS subset alone:\n" + rep.String())
	if rep.FalsePositives != 0 {
		t.Fatalf("CRS subset false positives: %v", rep.FalsePositiveCases())
	}
	combined := Evaluate(context.Background(), combinedModule{
		modules: []core.Module{rules.Default(), engine},
	})
	t.Log("\nown rules + CRS subset:\n" + combined.String())
	// Legit traffic must also stay below the medium pipeline
	// challenge threshold (60), not merely avoid terminal blocks.
	for _, c := range combined.Cases {
		if !c.Attack && c.Decision.Score >= 60 {
			t.Errorf("legit %q scored %d via %s (would challenge at medium)",
				c.Payload.Name, c.Decision.Score, c.Decision.RuleID)
		}
	}
	if combined.FalsePositives != 0 {
		t.Fatalf("combined false positives: %v", combined.FalsePositiveCases())
	}
	// Borderline legitimate traffic is measured only: log what
	// the combined module does with it, never fail on it.
	for _, c := range combined.BorderlineCases {
		if c.Caught || c.ScoredOnly() {
			t.Logf("borderline %q -> %s score=%d via %s (measured only)",
				c.Payload.Name, c.Decision.Action, c.Decision.Score, c.Decision.RuleID)
		}
	}
}
