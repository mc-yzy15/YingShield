// Package aidefense wires the AI-defense layers into one pipeline
// module: endpoint inventory + request classification + schema
// validation + AI inspection of unusual requests, plus
// post-response pentest chain tracking fed by the data plane
// through PostResponseHook (see postresponse.go).
//
// Honest status: local mode goes through
// localmodel.NewOrHeuristic — a real ONNX-backed classifier only
// when the binary was built with -tags yingshield_ort and a model
// plus vocab are present at the configured paths; otherwise the
// labelled heuristic fallback, confidence-capped so it can never
// block on its own, with the degradation reason in the provider
// name (see localClassifier). Cloud mode calls the
// Yingguang-provided endpoint only; there is no user-supplied
// endpoint. If the cloud provider cannot be constructed, the
// module falls back to the same local path and reports itself
// degraded — it never claims cloud while serving local.
package aidefense

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/aicheck"
	"github.com/mc-yzy15/YingShield/internal/classify"
	"github.com/mc-yzy15/YingShield/internal/cloudmodel"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/detect"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/localmodel"
	"github.com/mc-yzy15/YingShield/internal/modeldl"
)

// Module is the pipeline module.
type Module struct {
	cfg      config.AIDefenseConfig
	registry *endpoint.Registry
	ai       *aicheck.Module
	provider string
	// tracker + pentest implement post-response chain scoring
	// (see postresponse.go). Both are always present on a
	// constructed module; they simply stay empty until the data
	// plane wires PostResponse.
	tracker *detect.PentestTracker
	pentest *pentestState
	// now is the injectable time source for tests.
	now func() time.Time
}

// cloudModelName is the vendor-issued model name on the
// Yingguang-provided cloud channel. Like cloudmodel's endpoint
// constant it is baked in by the vendor, not user-configurable:
// Community Edition has no custom-model field, and a config naming
// one is rejected as an unknown field. Replace together with the
// endpoint when the real channel is issued.
const cloudModelName = "yingshield-cloud-classifier"

const (
	envLocalModelPath = "YINGSHIELD_LOCAL_MODEL_PATH"
	envLocalVocabPath = "YINGSHIELD_LOCAL_MODEL_VOCAB_PATH"
)

// localClassifier builds the local inspection provider through
// localmodel.NewOrHeuristic: the real ONNX classifier when it can
// actually run (yingshield_ort build, model + vocab present,
// shared library loadable), otherwise the labelled heuristic
// fallback whose Name carries the degradation reason.
func localClassifier(cfg config.AIDefenseConfig) (localmodel.Classifier, error) {
	if cfg.ModelTier == config.AIModelSmallLLM {
		return localmodel.NewOrHeuristic("", localmodel.Options{}), nil
	}
	status, err := modeldl.ClassifierStatus(cfg.LocalModelDir)
	if err != nil {
		return nil, fmt.Errorf("local model verification: %w", err)
	}
	if !status.Ready {
		return localmodel.NewOrHeuristic("", localmodel.Options{}), nil
	}
	return localmodel.NewOrHeuristic(status.ModelPath, localmodel.Options{VocabPath: status.VocabPath, Labels: localmodel.DefaultLabels}), nil
}

// New builds the module from config. Returns nil when disabled.
func New(cfg config.AIDefenseConfig) *Module {
	module, err := NewChecked(cfg, endpoint.NewRegistry(endpoint.DefaultConfig()))
	if err != nil {
		slog.Error("cannot initialize AI defense", "error", err)
	}
	return module
}

func NewChecked(cfg config.AIDefenseConfig, registry *endpoint.Registry) (*Module, error) {
	if !cfg.Enabled || cfg.Mode == config.AIModeOff {
		return nil, nil
	}
	m := &Module{
		cfg:      cfg,
		registry: registry,
		tracker:  detect.NewPentestTracker(detect.PentestConfig{}),
		pentest:  newPentestState(),
		now:      time.Now,
	}
	var provider aicheck.Provider
	switch cfg.Mode {
	case config.AIModeCloud:
		cp, err := cloudmodel.New(cloudmodel.Config{
			APIKey: cfg.CloudAPIKey,
			Model:  cloudModelName,
		})
		if err != nil {
			// Degraded, and labelled as such in every surface
			// (ProviderName, aicheck stats, panel): cloud was
			// configured but is not what serves inspections.
			local, err := localClassifier(cfg)
			if err != nil {
				return nil, err
			}
			// aicheck truncates provider names to 64 runes in
			// stats, so the adapter name is a short label with
			// both markers up front; ProviderName keeps the
			// full detail for logs and the panel.
			serving := local.Name()
			if strings.Contains(serving, "heuristic") {
				serving = "local-heuristic-fallback"
			}
			provider = &localAdapter{p: local,
				name: "degraded: cloud unavailable; serving " + serving}
			m.provider = "degraded: cloud model unavailable (invalid cloud config); serving " + local.Name()
		} else {
			provider = &cloudAdapter{p: cp}
			m.provider = "cloud (Yingguang-provided)"
		}
	default:
		local, err := localClassifier(cfg)
		if err != nil {
			return nil, err
		}
		provider = &localAdapter{p: local}
		m.provider = local.Name()
	}
	m.ai = aicheck.New(aicheck.Config{
		Provider: provider,
		Trigger: func(rc *core.RequestContext) (bool, []string) {
			return true, nil // trigger decision made in Inspect
		},
		FailMode:          aicheck.FailChallenge,
		MaxCallsPerMinute: callsPerMinute(cfg),
	})
	return m, nil
}

func callsPerMinute(cfg config.AIDefenseConfig) int {
	if cfg.Mode == config.AIModeCloud {
		return cfg.CloudCallsPerMinute
	}
	if cfg.LocalCallsPerMinute == 0 {
		return -1
	}
	return cfg.LocalCallsPerMinute
}

func (m *Module) Name() string { return "aidefense" }

// ProviderName describes the active inspection provider for logs.
func (m *Module) ProviderName() string { return m.provider }

// Registry exposes the endpoint inventory (OpenAPI import, stats).
func (m *Module) Registry() *endpoint.Registry { return m.registry }

// AIStats returns AI inspection counters for the panel.
func (m *Module) AIStats() aicheck.Stats { return m.ai.Stats() }

func (m *Module) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	// Graduated inventory lookup: a listed endpoint is known, a
	// probation candidate (repeated multi-source demand with
	// multi-source upstream success) is candidate, everything
	// else unknown. Candidate is a challenge-downgrade signal
	// only — it never skips inspection or grants schema trust.
	res := classify.ClassifyState(rc, func(method, path string) classify.InventoryState {
		switch m.registry.CandidateTrust(method, path) {
		case endpoint.TrustKnown:
			return classify.InventoryKnown
		case endpoint.TrustWarming:
			return classify.InventoryCandidate
		default:
			return classify.InventoryUnknown
		}
	})
	// Endpoint learning deliberately does not happen here:
	// Inspect is status-blind, so learning here would count
	// 404/403 probes as endpoint samples. PostResponse learns
	// via registry.ObserveWithStatus once the final status is
	// known (the data plane wires it whenever this module
	// exists; see postresponse.go).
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
	candidate := res.Class == classify.ClassCandidateAPI
	// An explicit strict policy outranks probation: under
	// UnknownAPIBlock a candidate is still unlisted, so it
	// blocks exactly like an unknown endpoint. Under the
	// default/score policies a candidate gets neither the +30
	// unknown bonus nor the forced challenge below; its base
	// score (30) still routes it to AI inspection.
	if candidate && m.cfg.UnknownAPIPolicy == config.UnknownAPIBlock {
		return core.Decision{Action: core.ActionBlock, Score: 90, Module: m.Name(),
			Reason: "candidate API endpoint not yet listed (policy block)"}
	}
	if unknown {
		switch m.cfg.UnknownAPIPolicy {
		case config.UnknownAPIBlock:
			return core.Decision{Action: core.ActionBlock, Score: 90, Module: m.Name(),
				Reason: "unknown API endpoint (policy block)"}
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
	// AI inspection for unknown APIs, otherwise unusual shapes,
	// requests earlier modules scored but did not stop, and
	// score-0 requests whose parameter shape is suspicious
	// (see trigger.go). The verdict can only add risk; a benign
	// verdict leaves the score exactly as it was.
	if signals := triggerSignals(rc, res.Class, score, unknown); signals != nil {
		d := m.ai.InspectWithSignals(ctx, rc, signals)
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
	// Post-response chain score from this client's earlier
	// requests (enumeration/retry/oracle behaviour). Capped by
	// the tracker, so it can push a request to challenge
	// territory in combination but never blocks alone.
	if chain, reason := m.pentestContribution(rc); chain > 0 {
		score += chain
		reasons = append(reasons, reason)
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

// localAdapter adapts a localmodel.Classifier (real ONNX model
// or labelled heuristic degradation) to aicheck.Provider. Name
// defaults to the classifier's own name so stats and the panel
// report exactly what serves; the cloud-failure path overrides
// it with a degraded label. Heuristic confidence is capped at
// 0.85 so the fallback can trigger a challenge but never block
// alone; a real model's confidence is passed through uncapped.
type localAdapter struct {
	p    localmodel.Classifier
	name string // empty: use p.Name()
}

func (a *localAdapter) Name() string {
	if a.name != "" {
		return a.name
	}
	return a.p.Name()
}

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
	if conf > 0.85 && strings.Contains(a.p.Name(), "heuristic") {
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
