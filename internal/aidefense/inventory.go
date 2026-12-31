package aidefense

// Deterministic classification and endpoint-inventory policy. This
// module never touches a model provider: it owns request shape
// classification, schema validation, unknown-endpoint policy,
// trigger-signal collection and status-aware endpoint learning. It
// is always wired into the pipeline, whether or not AI inspection
// is enabled; the narrow AI-check stage consumes its Assessment.

import (
	"strings"

	"github.com/mc-yzy15/YingShield/internal/classify"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/detect"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
)

// Assessment is the deterministic verdict for one request before
// model inspection and post-response chain scoring.
type Assessment struct {
	Class     classify.Class
	Score     int
	Reasons   []string
	Signals   []string
	Unknown   bool
	Candidate bool
	// Block is set when deterministic policy already decides the
	// request before the AI stage runs.
	Block *core.Decision
}

// Inventory is the classification + endpoint-inventory module. It
// is constructed independently of any AI provider so turning AI
// defense off never disables classification or endpoint learning.
type Inventory struct {
	cfg      config.AIDefenseConfig
	registry *endpoint.Registry
}

func NewInventory(cfg config.AIDefenseConfig, registry *endpoint.Registry) *Inventory {
	if registry == nil {
		registry = endpoint.NewRegistry(endpoint.DefaultConfig())
	}
	return &Inventory{cfg: cfg, registry: registry}
}

// Registry exposes the endpoint inventory (OpenAPI import, stats,
// panel).
func (inv *Inventory) Registry() *endpoint.Registry {
	if inv == nil {
		return nil
	}
	return inv.registry
}

// Assess runs the deterministic layers: classify (with inventory
// trust), known-API schema validation, unknown/candidate endpoint
// policy and the AI trigger signals. It never learns endpoints:
// learning needs the final status and runs in Observe.
func (inv *Inventory) Assess(rc *core.RequestContext) Assessment {
	res := classify.ClassifyState(rc, func(method, path string) classify.InventoryState {
		switch inv.registry.CandidateTrust(method, path) {
		case endpoint.TrustKnown:
			return classify.InventoryKnown
		case endpoint.TrustWarming:
			return classify.InventoryCandidate
		default:
			return classify.InventoryUnknown
		}
	})
	// Severe disguise / sensitive file: block outright.
	if res.RiskDelta >= 70 {
		d := core.Decision{Action: core.ActionBlock, Score: res.RiskDelta,
			Module: "aidefense", Reason: "classify: " + strings.Join(res.Reasons, "; ")}
		return Assessment{Class: res.Class, Score: res.RiskDelta,
			Reasons: append([]string{}, res.Reasons...), Block: &d}
	}
	score := res.RiskDelta
	reasons := append([]string{}, res.Reasons...)
	// Known API: positive-security schema validation.
	if res.Class == classify.ClassKnownAPI {
		if ep := inv.registry.Match(strings.ToUpper(rc.Method), res.Path); ep != nil && len(ep.Schema.Params) > 0 {
			spec := classify.EndpointSpec{}
			for _, p := range ep.Schema.Params {
				spec.Params = append(spec.Params, classify.ParamSpec{
					Name: p.Name, Type: classify.ParamType(p.Type), Required: p.Required,
					Location: classify.ParamLocation(p.In),
				})
			}
			v := classify.ValidateParams(rc, spec)
			score += v.RiskDelta
			reasons = append(reasons, v.Reasons...)
		}
	}
	unknown := res.Class == classify.ClassUnknownAPI
	candidate := res.Class == classify.ClassCandidateAPI
	// An explicit strict policy outranks probation: under
	// UnknownAPIBlock a candidate is still unlisted, so it
	// blocks exactly like an unknown endpoint. Under the
	// default/score policies a candidate gets neither the +30
	// unknown bonus nor the forced challenge below; its base
	// score (30) still routes it to AI inspection.
	if candidate && inv.cfg.UnknownAPIPolicy == config.UnknownAPIBlock {
		d := core.Decision{Action: core.ActionBlock, Score: 90, Module: "aidefense",
			Reason: "candidate API endpoint not yet listed (policy block)"}
		return Assessment{Class: res.Class, Score: score, Reasons: reasons,
			Unknown: unknown, Candidate: true, Block: &d}
	}
	if unknown {
		switch inv.cfg.UnknownAPIPolicy {
		case config.UnknownAPIBlock:
			d := core.Decision{Action: core.ActionBlock, Score: 90, Module: "aidefense",
				Reason: "unknown API endpoint (policy block)"}
			return Assessment{Class: res.Class, Score: score, Reasons: reasons,
				Unknown: true, Block: &d}
		case config.UnknownAPIScore:
			// Score-only: classify's base UnknownAPIRisk (30)
			// is the score. Adding another +30 here stacked to
			// exactly the medium threshold (60), so the score
			// policy challenged every unknown API anyway and
			// endpoint learning only ever saw the WAF's own
			// challenge page. Now a benign unknown API reaches
			// the upstream, is learned from its real status,
			// and only additional signals push it over.
		default: // challenge
			score += 30
		}
	}
	signals := triggerSignals(rc, res.Class, score, unknown)
	return Assessment{
		Class: res.Class, Score: score, Reasons: reasons,
		Signals: signals, Unknown: unknown, Candidate: candidate,
	}
}

// Observe records status-aware endpoint learning for a completed
// request. WAF-generated responses never teach the registry, and
// endpoint_discovery:false disables learning entirely.
func (inv *Inventory) Observe(rc *core.RequestContext, status int) {
	if inv == nil || rc == nil || inv.registry == nil ||
		!inv.cfg.EndpointDiscovery || wafEnforced(rc) {
		return
	}
	inv.registry.ObserveWithStatus(rc, status)
}

// EndpointKnowledge classifies rc's route against the inventory.
// An empty inventory yields Unknown (the off-inventory signal
// disables itself) rather than declaring every route guessed;
// a non-empty inventory that lacks the route is positive evidence.
func (inv *Inventory) EndpointKnowledge(rc *core.RequestContext) detect.EndpointKnowledge {
	if inv == nil || inv.registry == nil {
		return detect.EndpointInventoryUnknown
	}
	if inv.registry.Match(strings.ToUpper(rc.Method), rc.Path) != nil {
		return detect.EndpointKnown
	}
	if inv.registry.Stats().Endpoints > 0 {
		return detect.EndpointNotInInventory
	}
	return detect.EndpointInventoryUnknown
}
