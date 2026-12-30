// Package pipeline runs detection modules in order and turns their
// individual decisions into one final verdict for a request.
//
// Modules run sequentially. Every module decision is appended to
// RequestContext.Decisions, so later modules (and the event log) can
// see what earlier modules concluded and what risk score accumulated.
//
// A Block, Challenge or RateLimit decision short-circuits the pipeline:
// remaining modules do not run. Otherwise, once all modules have run,
// if the accumulated risk score reaches the configured threshold the
// pipeline itself issues a Challenge. Anything else is allowed.
//
// Observation mode is for the free observation 体检: nothing is ever
// blocked or challenged. Enforcing decisions are converted to Log
// (the original action is preserved in the reason), the pipeline keeps
// running so the report collects every module's findings, and the
// final verdict is Log if anything would have been enforced.
package pipeline

import (
	"context"
	"fmt"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// DefaultScoreThreshold is the accumulated risk score at which the
// pipeline issues a Challenge when no module enforced anything itself.
const DefaultScoreThreshold = 100

// Pipeline is an ordered chain of detection modules. It is safe for
// concurrent use as long as its modules are; each request must use its
// own RequestContext. Configure options before first use.
type Pipeline struct {
	modules         []core.Module
	scoreThreshold  int
	observationMode bool
}

// Option configures a Pipeline. Apply options with WithOptions.
type Option func(*Pipeline)

// WithScoreThreshold sets the accumulated risk score that triggers a
// pipeline-issued Challenge. A non-positive threshold disables the
// score check entirely.
func WithScoreThreshold(threshold int) Option {
	return func(p *Pipeline) { p.scoreThreshold = threshold }
}

// WithObservationMode enables or disables observation mode, in which
// Block, Challenge and RateLimit decisions are converted to Log and
// never enforced.
func WithObservationMode(enabled bool) Option {
	return func(p *Pipeline) { p.observationMode = enabled }
}

// ObservationMode enables observation mode. It is shorthand for
// WithObservationMode(true).
func ObservationMode() Option {
	return WithObservationMode(true)
}

// New returns a Pipeline that runs modules in the order given.
// Nil modules are ignored.
func New(modules ...core.Module) *Pipeline {
	p := &Pipeline{scoreThreshold: DefaultScoreThreshold}
	for _, m := range modules {
		if m != nil {
			p.modules = append(p.modules, m)
		}
	}
	return p
}

// WithOptions applies options and returns the pipeline, for chaining:
//
//	pipeline.New(mods...).WithOptions(
//		pipeline.WithScoreThreshold(50),
//		pipeline.ObservationMode(),
//	)
func (p *Pipeline) WithOptions(opts ...Option) *Pipeline {
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// Modules returns the modules in execution order.
func (p *Pipeline) Modules() []core.Module {
	return append([]core.Module(nil), p.modules...)
}

// ScoreThreshold returns the configured score threshold.
func (p *Pipeline) ScoreThreshold() int { return p.scoreThreshold }

// IsObservationMode reports whether observation mode is enabled.
func (p *Pipeline) IsObservationMode() bool { return p.observationMode }

// Inspect runs the pipeline against one request and returns the final
// verdict. Each module decision is appended to rc.Decisions.
func (p *Pipeline) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	if rc == nil {
		return core.Decision{Action: core.ActionAllow, Module: "pipeline", Reason: "no request context"}
	}

	var firstObserved *core.Decision
	for _, m := range p.modules {
		d := m.Inspect(ctx, rc)
		if d.Module == "" {
			d.Module = m.Name()
		}
		if isEnforcing(d.Action) {
			if !p.observationMode {
				rc.Decisions = append(rc.Decisions, d)
				return d
			}
			d = observe(d)
			rc.Decisions = append(rc.Decisions, d)
			if firstObserved == nil {
				observed := d
				firstObserved = &observed
			}
			continue
		}
		rc.Decisions = append(rc.Decisions, d)
	}

	if p.scoreThreshold > 0 && rc.TotalScore() >= p.scoreThreshold {
		d := core.Decision{
			Action: core.ActionChallenge,
			Module: "pipeline",
			RuleID: "score_threshold",
			Reason: fmt.Sprintf("risk score %d reached threshold %d", rc.TotalScore(), p.scoreThreshold),
		}
		if p.observationMode {
			d = observe(d)
			rc.Decisions = append(rc.Decisions, d)
			if firstObserved != nil {
				return *firstObserved
			}
			return d
		}
		rc.Decisions = append(rc.Decisions, d)
		return d
	}

	if firstObserved != nil {
		return *firstObserved
	}
	return core.Decision{Action: core.ActionAllow, Module: "pipeline", Reason: "no module enforced an action"}
}

func isEnforcing(a core.Action) bool {
	switch a {
	case core.ActionBlock, core.ActionChallenge, core.ActionRateLimit:
		return true
	default:
		return false
	}
}

// observe converts an enforcing decision to Log, preserving the
// original action and reason so observation reports stay informative.
// The score contribution is kept, so TotalScore still reflects risk.
func observe(d core.Decision) core.Decision {
	original := d.Action
	d.Action = core.ActionLog
	if d.Reason != "" {
		d.Reason = fmt.Sprintf("observation: would %s: %s", original, d.Reason)
	} else {
		d.Reason = fmt.Sprintf("observation: would %s", original)
	}
	return d
}
