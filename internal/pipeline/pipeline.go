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
// Module order is the caller's responsibility and is a security
// property: expensive inspection (e.g. the CRS engine) belongs
// behind the rate limiter, so a rate-limited request short-circuits
// before it can consume that CPU (review H1). cmd/yingshield's
// assembleModules fixes the production order.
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
	"reflect"
	"sync/atomic"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// DefaultScoreThreshold is the accumulated risk score at which the
// pipeline issues a Challenge when no module enforced anything itself.
const DefaultScoreThreshold = 100

// MaxDecisionScore caps one module's score contribution. Scores are
// clamped into [0, MaxDecisionScore]: a negative score must never
// cancel other modules' findings, and a huge score must never
// overflow the accumulated total past the threshold check.
const MaxDecisionScore = 1000

// Pipeline is an ordered chain of detection modules. It is safe for
// concurrent use as long as its modules are; each request must use its
// own RequestContext. Options may be applied while serving (they are
// stored atomically), but the module list is fixed at New.
type Pipeline struct {
	modules         []core.Module
	scoreThreshold  atomic.Int64
	observationMode atomic.Bool
}

// Option configures a Pipeline. Apply options with WithOptions.
type Option func(*Pipeline)

// WithScoreThreshold sets the accumulated risk score that triggers a
// pipeline-issued Challenge. A non-positive threshold disables the
// score check entirely.
func WithScoreThreshold(threshold int) Option {
	return func(p *Pipeline) { p.scoreThreshold.Store(int64(threshold)) }
}

// WithObservationMode enables or disables observation mode, in which
// Block, Challenge and RateLimit decisions are converted to Log and
// never enforced.
func WithObservationMode(enabled bool) Option {
	return func(p *Pipeline) { p.observationMode.Store(enabled) }
}

// ObservationMode enables observation mode. It is shorthand for
// WithObservationMode(true).
func ObservationMode() Option {
	return WithObservationMode(true)
}

// New returns a Pipeline that runs modules in the order given.
// Nil modules are ignored.
func New(modules ...core.Module) *Pipeline {
	p := &Pipeline{}
	p.scoreThreshold.Store(DefaultScoreThreshold)
	for _, m := range modules {
		if !isNilModule(m) {
			p.modules = append(p.modules, m)
		}
	}
	return p
}

// isNilModule reports whether m is nil, including a typed nil
// ((*T)(nil)) hiding inside the interface, which would panic on use.
func isNilModule(m core.Module) bool {
	if m == nil {
		return true
	}
	v := reflect.ValueOf(m)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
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
func (p *Pipeline) ScoreThreshold() int { return int(p.scoreThreshold.Load()) }

// IsObservationMode reports whether observation mode is enabled.
func (p *Pipeline) IsObservationMode() bool { return p.observationMode.Load() }

// Policy selects how module decisions are enforced. The module list
// and its order are identical across policies; only the enforcement
// rules differ.
type Policy int

const (
	// PolicyStandard is the default: Block, Challenge and RateLimit
	// short-circuit, and the accumulated score threshold can issue
	// a Challenge.
	PolicyStandard Policy = iota

	// PolicyVerified is for clients holding a valid challenge cookie.
	// Solving a PoW proves CPU was spent, not that the client is
	// benign: Block and RateLimit still enforce, while Challenge
	// verdicts are treated as satisfied (no re-challenge loop), the
	// behaviour-chain module ("detect") is skipped, and the score
	// threshold does not issue a Challenge. A verified client over
	// its rate limit is still rejected before CRS spends CPU.
	PolicyVerified
)

// Inspect runs the pipeline against one request and returns the final
// verdict. Each module decision is appended to rc.Decisions.
//
// Fail-closed rules: an unknown Action, a panicking module, or a
// cancelled context all become Block (Log in observation mode, which
// must never enforce). A buggy or hostile module must not be able to
// wave a request through by returning garbage.
func (p *Pipeline) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	return p.InspectWithPolicy(ctx, rc, PolicyStandard)
}

// InspectWithPolicy runs the pipeline under the given policy. See
// PolicyVerified for the narrowed enforcement used for clients that
// solved a challenge.
func (p *Pipeline) InspectWithPolicy(ctx context.Context, rc *core.RequestContext, policy Policy) core.Decision {
	if rc == nil {
		return core.Decision{Action: core.ActionAllow, Module: "pipeline", Reason: "no request context"}
	}
	if p == nil {
		return core.Decision{Action: core.ActionBlock, Module: "pipeline", RuleID: "nil_pipeline", Reason: "pipeline not configured"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	observation := p.observationMode.Load()
	threshold := int(p.scoreThreshold.Load())
	if policy == PolicyVerified {
		threshold = 0
	}

	var firstObserved *core.Decision
	enforce := func(d core.Decision) (core.Decision, bool) {
		// Returns (verdict, stop). In observation mode enforcing
		// decisions become Log and the pipeline keeps running.
		if !observation {
			rc.Decisions = append(rc.Decisions, d)
			return d, true
		}
		d = observe(d)
		rc.Decisions = append(rc.Decisions, d)
		if firstObserved == nil {
			observed := d
			firstObserved = &observed
		}
		return d, false
	}

	for _, m := range p.modules {
		if policy == PolicyVerified && safeName(m) == "detect" {
			continue
		}
		if ctx.Err() != nil {
			d := core.Decision{Action: core.ActionBlock, Module: "pipeline", RuleID: "context_cancelled", Reason: "request context cancelled"}
			if verdict, stop := enforce(d); stop {
				return verdict
			}
			break
		}
		d := inspectModule(ctx, m, rc)
		d.Score = clampScore(d.Score)
		if !validAction(d.Action) {
			d.Action = core.ActionBlock
			if d.RuleID == "" {
				d.RuleID = "invalid_action"
			}
			d.Reason = "module returned an unknown action; failing closed"
		}
		if policy == PolicyVerified && d.Action == core.ActionChallenge {
			// A verified client just solved a challenge; rule-level
			// Challenge actions are treated as satisfied and only
			// recorded.
			rc.Decisions = append(rc.Decisions, d)
			continue
		}
		if isEnforcing(d.Action) {
			if verdict, stop := enforce(d); stop {
				return verdict
			}
			continue
		}
		rc.Decisions = append(rc.Decisions, d)
	}

	if threshold > 0 && totalScore(rc) >= threshold {
		d := core.Decision{
			Action: core.ActionChallenge,
			Module: "pipeline",
			RuleID: "score_threshold",
			Reason: fmt.Sprintf("risk score %d reached threshold %d", totalScore(rc), threshold),
		}
		if observation {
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
	if policy == PolicyVerified {
		return core.Decision{Action: core.ActionAllow, Module: "challenge", Reason: "verified cookie (rules and rate limit still applied)"}
	}
	return core.Decision{Action: core.ActionAllow, Module: "pipeline", Reason: "no module enforced an action"}
}

// inspectModule runs one module, converting a panic into a Block
// decision. The panic value is deliberately not copied into the
// reason: it may contain secrets, and it reaches logs and the panel.
func inspectModule(ctx context.Context, m core.Module, rc *core.RequestContext) (d core.Decision) {
	defer func() {
		if recover() != nil {
			d = core.Decision{
				Action: core.ActionBlock,
				Module: safeName(m),
				RuleID: "module_panic",
				Reason: "module panicked; failing closed",
			}
		}
	}()
	d = m.Inspect(ctx, rc)
	if d.Module == "" {
		d.Module = m.Name()
	}
	return d
}

func safeName(m core.Module) (name string) {
	defer func() {
		if recover() != nil || name == "" {
			name = "unknown"
		}
	}()
	return m.Name()
}

func validAction(a core.Action) bool {
	switch a {
	case core.ActionAllow, core.ActionBlock, core.ActionChallenge, core.ActionRateLimit, core.ActionLog:
		return true
	default:
		return false
	}
}

func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > MaxDecisionScore {
		return MaxDecisionScore
	}
	return score
}

// totalScore sums decision scores with saturation, so pre-populated
// or extreme scores cannot overflow int and wrap below the threshold.
func totalScore(rc *core.RequestContext) int {
	total := 0
	for _, d := range rc.Decisions {
		s := clampScore(d.Score)
		if total > MaxDecisionScore*1024-s {
			return MaxDecisionScore * 1024
		}
		total += s
	}
	return total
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
