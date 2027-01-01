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
	"github.com/mc-yzy15/YingShield/internal/cloudmodel"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/localmodel"
	"github.com/mc-yzy15/YingShield/internal/modeldl"
)

// Module is the always-wired classification/inventory stage plus
// an optional narrow AI-check stage. The deterministic Inventory
// exists even when AI defense is disabled; the ai stage is built
// only when AI inspection is active.
type Module struct {
	cfg       config.AIDefenseConfig
	inventory *Inventory
	ai        *aiStage // nil when AI inspection is disabled/off
	provider  string   // empty when AI inspection is disabled/off
	// now is the injectable time source for tests.
	now func() time.Time
}

// cloudModelName is the vendor-issued model name on the
// Yingguang-provided cloud channel. Like cloudmodel's endpoint
// channel it is baked in by the vendor, not user-configurable:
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
func NewLocalClassifier(cfg config.AIDefenseConfig) (localmodel.Classifier, error) {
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

// New builds the module from config. The returned module is always
// non-nil: deterministic classification and endpoint inventory stay
// wired even when AI inspection is off. It returns nil only when an
// active AI provider cannot be constructed.
func New(cfg config.AIDefenseConfig) *Module {
	module, err := NewChecked(cfg, endpoint.NewRegistry(endpoint.DefaultConfig()))
	if err != nil {
		slog.Error("cannot initialize AI defense", "error", err)
	}
	return module
}

func NewChecked(cfg config.AIDefenseConfig, registry *endpoint.Registry) (*Module, error) {
	return NewWithLocalClassifier(cfg, registry, NewLocalClassifier)
}

func NewWithLocalClassifier(cfg config.AIDefenseConfig, registry *endpoint.Registry, localFactory func(config.AIDefenseConfig) (localmodel.Classifier, error)) (*Module, error) {
	m := &Module{
		cfg:       cfg,
		inventory: NewInventory(cfg, registry),
		now:       time.Now,
	}
	if !cfg.Active() {
		// AI inspection is off, but classification and endpoint
		// inventory remain wired.
		return m, nil
	}
	var provider aicheck.Provider
	switch cfg.Mode {
	case config.AIModeCloud:
		cp, err := cloudmodel.New(cloudmodel.Config{
			APIKey: cfg.CloudAPIKey,
			Model:  cloudModelName,
		})
		if err != nil {
			return nil, err
		}
		provider = &cloudAdapter{p: cp}
		m.provider = "cloud (Yingguang-provided)"
	default:
		local, err := localFactory(cfg)
		if err != nil {
			return nil, err
		}
		provider = &localAdapter{p: local}
		m.provider = local.Name()
	}
	check := aicheck.New(aicheck.Config{
		Provider: provider,
		Trigger: func(rc *core.RequestContext) (bool, []string) {
			return true, nil // trigger decision made in Module.Inspect
		},
		FailMode:          aicheck.FailChallenge,
		MaxCallsPerMinute: callsPerMinute(cfg),
	})
	m.ai = newAIStage(check)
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
func (m *Module) Registry() *endpoint.Registry { return m.inventory.Registry() }

// AIStats returns AI inspection counters for the panel.
func (m *Module) AIStats() aicheck.Stats {
	if m.ai == nil {
		return aicheck.Stats{}
	}
	return m.ai.stats()
}

func (m *Module) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	// Deterministic classification + inventory policy runs even
	// when AI inspection is off.
	a := m.inventory.Assess(rc)
	if a.Block != nil {
		return *a.Block
	}
	score := a.Score
	reasons := append([]string{}, a.Reasons...)
	// AI inspection for unknown APIs, otherwise unusual shapes,
	// requests earlier modules scored but did not stop, and
	// score-0 requests whose parameter shape is suspicious
	// (see trigger.go). The verdict can only add risk; a benign
	// verdict leaves the score exactly as it was.
	if m.ai != nil && a.Signals != nil {
		d := m.ai.inspect(ctx, rc, a.Signals)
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
	if m.ai != nil {
		if chain, reason := m.ai.contribution(rc, m.now()); chain > 0 {
			score += chain
			reasons = append(reasons, reason)
		}
	}
	if a.Unknown && m.cfg.UnknownAPIPolicy == config.UnknownAPIChallenge {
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
