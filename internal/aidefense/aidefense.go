// Package aidefense wires the AI-defense layers into one pipeline
// module: endpoint inventory + request classification + schema
// validation + AI inspection of unusual requests.
//
// Honest status: the local BERT inference engine is not yet wired
// (see internal/localmodel ENGINE.md); local mode currently runs
// the labelled heuristic fallback, confidence-capped so it can
// never block on its own. Cloud mode calls the Yingguang-provided
// endpoint only; there is no user-supplied endpoint.
package aidefense

import (
	"context"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/aicheck"
	"github.com/mc-yzy15/YingShield/internal/classify"
	"github.com/mc-yzy15/YingShield/internal/cloudmodel"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/localmodel"
)

// Module is the pipeline module.
type Module struct {
	cfg      config.AIDefenseConfig
	registry *endpoint.Registry
	ai       *aicheck.Module
	provider string
}

// New builds the module from config. Returns nil when disabled.
func New(cfg config.AIDefenseConfig) *Module {
	if !cfg.Enabled || cfg.Mode == config.AIModeOff {
		return nil
	}
	m := &Module{cfg: cfg, registry: endpoint.NewRegistry(endpoint.DefaultConfig())}
	var provider aicheck.Provider
	switch cfg.Mode {
	case config.AIModeCloud:
		cp, err := cloudmodel.New(cloudmodel.Config{APIKey: cfg.CloudAPIKey})
		if err != nil {
			provider = &localAdapter{p: localmodel.NewHeuristicProvider()}
			m.provider = "local heuristic fallback (cloud config invalid)"
		} else {
			provider = &cloudAdapter{p: cp}
			m.provider = "cloud (Yingguang-provided)"
		}
		m.provider = "cloud (Yingguang-provided)"
	default:
		provider = &localAdapter{p: localmodel.NewHeuristicProvider()}
		m.provider = "local heuristic fallback (BERT engine not yet wired)"
	}
	m.ai = aicheck.New(aicheck.Config{
		Provider: provider,
		Trigger: func(rc *core.RequestContext) (bool, []string) {
			return true, nil // trigger decision made in Inspect
		},
		FailMode: aicheck.FailChallenge,
	})
	return m
}

func (m *Module) Name() string { return "aidefense" }

// ProviderName describes the active inspection provider for logs.
func (m *Module) ProviderName() string { return m.provider }

// Registry exposes the endpoint inventory (OpenAPI import, stats).
func (m *Module) Registry() *endpoint.Registry { return m.registry }

// AIStats returns AI inspection counters for the panel.
func (m *Module) AIStats() aicheck.Stats { return m.ai.Stats() }

func (m *Module) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	known := func(method, path string) bool {
		return m.registry.Match(method, path) != nil
	}
	res := classify.Classify(rc, known)
	if m.cfg.EndpointDiscovery {
		m.registry.Observe(rc)
	}
	// Severe disguise / sensitive file: block outright.
	if res.RiskDelta >= 70 {
		return core.Decision{Action: core.ActionBlock, Score: res.RiskDelta,
			Module: m.Name(), Reason: "classify: " + strings.Join(res.Reasons, "; ")}
	}
	score := res.RiskDelta
	reasons := append([]string{}, res.Reasons...)
	// Known API: positive-security schema validation.
	if res.Class == classify.ClassKnownAPI {
		if ep := m.registry.Match(strings.ToUpper(rc.Method), res.Path); ep != nil && len(ep.Schema.Params) > 0 {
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
	if unknown {
		switch m.cfg.UnknownAPIPolicy {
		case config.UnknownAPIBlock:
			return core.Decision{Action: core.ActionBlock, Score: 90, Module: m.Name(),
				Reason: "unknown API endpoint (policy block)"}
		case config.UnknownAPIScore:
			score += 30
		default: // challenge
			score += 30
		}
	}
	// AI inspection for unknown APIs and otherwise unusual shapes.
	if unknown || score >= 30 {
		d := m.ai.Inspect(ctx, rc)
		if d.Action == core.ActionBlock || d.Action == core.ActionChallenge {
			d.Score += score
			if d.Score > 100 {
				d.Score = 100
			}
			return d
		}
		score += d.Score
		if d.Reason != "" {
			reasons = append(reasons, d.Reason)
		}
	}
	if unknown && m.cfg.UnknownAPIPolicy == config.UnknownAPIChallenge {
		return core.Decision{Action: core.ActionChallenge, Score: max(score, 60), Module: m.Name(),
			Reason: "unknown API endpoint: " + strings.Join(reasons, "; ")}
	}
	if score >= 90 {
		return core.Decision{Action: core.ActionBlock, Score: score, Module: m.Name(),
			Reason: strings.Join(reasons, "; ")}
	}
	if score > 0 {
		return core.Decision{Action: core.ActionLog, Score: score, Module: m.Name(),
			Reason: strings.Join(reasons, "; ")}
	}
	return core.Decision{Action: core.ActionAllow, Module: m.Name()}
}

// localAdapter caps heuristic confidence at 0.85 so the fallback
// can trigger a challenge but never block alone.
type localAdapter struct{ p *localmodel.HeuristicProvider }

func (a *localAdapter) Name() string { return "local-heuristic-fallback" }
func (a *localAdapter) Classify(ctx context.Context, in aicheck.Input) (aicheck.Verdict, error) {
	v, err := a.p.Classify(ctx, localmodel.Input{
		Method: in.Method, Path: in.Path, Query: in.Query,
		ContentType: in.ContentType, UserAgent: in.UserAgent,
		Body: in.Body, Signals: in.Signals,
	})
	if err != nil {
		return aicheck.Verdict{}, err
	}
	conf := v.Confidence
	if conf > 0.85 {
		conf = 0.85
	}
	return aicheck.Verdict{Malicious: v.Malicious, Confidence: conf,
		Category: v.Category, Reason: v.Reason}, nil
}

type cloudAdapter struct{ p *cloudmodel.Provider }

func (a *cloudAdapter) Name() string { return "cloud-yingguang" }
func (a *cloudAdapter) Classify(ctx context.Context, in aicheck.Input) (aicheck.Verdict, error) {
	v, err := a.p.Classify(ctx, cloudmodel.Input{
		Method: in.Method, Path: in.Path, Query: in.Query,
		ContentType: in.ContentType, UserAgent: in.UserAgent,
		Body: in.Body, Signals: in.Signals,
	})
	if err != nil {
		return aicheck.Verdict{}, err
	}
	return aicheck.Verdict{Malicious: v.Malicious, Confidence: v.Confidence,
		Category: v.Category, Reason: v.Reason}, nil
}
