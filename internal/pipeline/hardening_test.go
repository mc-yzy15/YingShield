package pipeline

import (
	"context"
	"math"
	"sync"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type stubModule struct {
	name string
	fn   func() core.Decision
}

func (m stubModule) Name() string { return m.name }
func (m stubModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	return m.fn()
}

type ptrModule struct{ name string }

func (m *ptrModule) Name() string { return m.name }
func (m *ptrModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

func TestUnknownActionFailsClosed(t *testing.T) {
	for _, action := range []core.Action{core.Action(99), core.Action(-1)} {
		p := New(stubModule{"bad", func() core.Decision { return core.Decision{Action: action} }})
		if got := p.Inspect(context.Background(), &core.RequestContext{}); got.Action != core.ActionBlock {
			t.Fatalf("action %d: got %v, want block", action, got.Action)
		}
	}
	// Observation mode must still never enforce, even for garbage.
	p := New(stubModule{"bad", func() core.Decision { return core.Decision{Action: core.Action(99)} }}).
		WithOptions(ObservationMode())
	if got := p.Inspect(context.Background(), &core.RequestContext{}); got.Action != core.ActionLog {
		t.Fatalf("observation unknown action: got %v, want log", got.Action)
	}
}

func TestPanickingModuleFailsClosed(t *testing.T) {
	p := New(stubModule{"boom", func() core.Decision { panic("secret detail") }})
	got := p.Inspect(context.Background(), &core.RequestContext{})
	if got.Action != core.ActionBlock || got.RuleID != "module_panic" {
		t.Fatalf("got %+v, want block/module_panic", got)
	}
	if got.Reason == "secret detail" {
		t.Fatal("panic value leaked into reason")
	}
	p = New(stubModule{"boom", func() core.Decision { panic("x") }}).WithOptions(ObservationMode())
	if got := p.Inspect(context.Background(), &core.RequestContext{}); got.Action != core.ActionLog {
		t.Fatalf("observation panic: got %v, want log", got.Action)
	}
}

func TestNegativeScoreCannotCancelFindings(t *testing.T) {
	p := New(
		stubModule{"a", func() core.Decision { return core.Decision{Action: core.ActionLog, Score: 90} }},
		stubModule{"b", func() core.Decision { return core.Decision{Action: core.ActionAllow, Score: -10000} }},
		stubModule{"c", func() core.Decision { return core.Decision{Action: core.ActionLog, Score: 20} }},
	)
	if got := p.Inspect(context.Background(), &core.RequestContext{}); got.Action != core.ActionChallenge {
		t.Fatalf("got %v, want challenge (90+20 >= 100)", got.Action)
	}
}

func TestHugeScoreCannotOverflowThreshold(t *testing.T) {
	p := New(stubModule{"a", func() core.Decision {
		return core.Decision{Action: core.ActionLog, Score: math.MaxInt}
	}})
	rc := &core.RequestContext{Decisions: []core.Decision{{Action: core.ActionLog, Score: math.MaxInt}}}
	if got := p.Inspect(context.Background(), rc); got.Action != core.ActionChallenge {
		t.Fatalf("got %v, want challenge", got.Action)
	}
}

func TestTypedNilModuleIgnoredAndNilPipelineBlocks(t *testing.T) {
	var typedNil *ptrModule
	p := New(typedNil)
	if len(p.Modules()) != 0 {
		t.Fatalf("typed nil module kept: %v", p.Modules())
	}
	var nilPipe *Pipeline
	if got := nilPipe.Inspect(context.Background(), &core.RequestContext{}); got.Action != core.ActionBlock {
		t.Fatalf("nil pipeline: got %v, want block", got.Action)
	}
}

func TestCancelledContextFailsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	p := New(stubModule{"a", func() core.Decision { ran = true; return core.Decision{Action: core.ActionAllow} }})
	if got := p.Inspect(ctx, &core.RequestContext{}); got.Action != core.ActionBlock {
		t.Fatalf("got %v, want block", got.Action)
	}
	if ran {
		t.Fatal("module ran despite cancelled context")
	}
}

func TestConcurrentInspectAndOptions(t *testing.T) {
	p := New(stubModule{"a", func() core.Decision { return core.Decision{Action: core.ActionLog, Score: 10} }})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				p.Inspect(context.Background(), &core.RequestContext{})
				p.WithOptions(WithScoreThreshold(50+n), WithObservationMode(n%2 == 0))
				_ = p.ScoreThreshold()
				_ = p.IsObservationMode()
			}
		}(i)
	}
	wg.Wait()
}
