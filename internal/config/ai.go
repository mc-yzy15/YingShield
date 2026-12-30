package config

import (
	"fmt"
	"strings"
)

// AIMode is the coarse Community Edition choice of where AI inspection
// runs. There is deliberately no fine-grained model configuration in
// Community Edition: either a local model, the cloud model provided by
// Yingguang AI (瀛光AI), or no AI inspection. Custom endpoints,
// bring-your-own models and per-endpoint tuning are commercial
// features (bring-your-own model is negotiable on Enterprise plans).
type AIMode string

const (
	// AIModeOff disables AI inspection entirely.
	AIModeOff AIMode = "off"
	// AIModeLocal runs a downloaded model on this machine.
	AIModeLocal AIMode = "local"
	// AIModeCloud sends suspicious-request summaries to the cloud
	// model provided by Yingguang AI.
	AIModeCloud AIMode = "cloud"
)

// Valid reports whether m is a known AI mode.
func (m AIMode) Valid() bool {
	return m == AIModeOff || m == AIModeLocal || m == AIModeCloud
}

func (m AIMode) String() string { return string(m) }

// AIModelTier is the coarse Community Edition local-model size choice.
// Larger or custom models are a commercial feature.
type AIModelTier string

const (
	// AIModelClassifier is the default small classifier model:
	// measured ~181 MB download, ~320 MB memory, capped at 1 CPU
	// core, ~40 ms per inspection at seq 64 (2026-12-31; see
	// internal/modeldl).
	AIModelClassifier AIModelTier = "classifier"
	// AIModelSmallLLM is a small local language model: estimated
	// ~400 MB download, ~1 GB memory, capped at 1 CPU core,
	// 0.5-2 seconds per inspection, run asynchronously.
	AIModelSmallLLM AIModelTier = "small-llm"
)

// Valid reports whether t is a known model tier.
func (t AIModelTier) Valid() bool {
	return t == AIModelClassifier || t == AIModelSmallLLM
}

func (t AIModelTier) String() string { return string(t) }

// UnknownAPIPolicy is what happens to a request that looks like an API
// call but matches no known (imported or traffic-learned) endpoint.
// Static assets and known endpoints pass by default; only unknown
// API-shaped or otherwise unusual requests escalate to AI inspection,
// and this policy decides the outcome for them.
type UnknownAPIPolicy string

const (
	// UnknownAPIChallenge (default) puts the client through human
	// verification before the request proceeds.
	UnknownAPIChallenge UnknownAPIPolicy = "challenge"
	// UnknownAPIScore only scores and records the request; it is
	// allowed through.
	UnknownAPIScore UnknownAPIPolicy = "score"
	// UnknownAPIBlock rejects the request outright.
	UnknownAPIBlock UnknownAPIPolicy = "block"
)

// Valid reports whether p is a known unknown-API policy.
func (p UnknownAPIPolicy) Valid() bool {
	return p == UnknownAPIChallenge || p == UnknownAPIScore || p == UnknownAPIBlock
}

func (p UnknownAPIPolicy) String() string { return string(p) }

// AIDefenseConfig is the coarse Community Edition AI-defense preset:
// an on/off switch and a few coarse tier choices, nothing fine-grained.
// Thresholds, per-endpoint rules, custom models and custom cloud
// endpoints are commercial features.
//
// There is deliberately no cloud endpoint field: in cloud mode the
// model is the one provided by Yingguang AI (瀛光AI) and nowhere
// else. A config file naming a custom cloud endpoint is rejected as
// an unknown field by Load. Bring-your-own model is negotiable on
// Enterprise plans only; other tiers cannot supply a third-party
// cloud model.
//
// Resource use is part of the preset and must be shown to the
// operator before a model is downloaded: see ResourceSummary.
type AIDefenseConfig struct {
	LocalModelDir       string `json:"local_model_dir,omitempty"`
	LocalCallsPerMinute int    `json:"local_calls_per_minute,omitempty"`
	CloudCallsPerMinute int    `json:"cloud_calls_per_minute,omitempty"`
	// Enabled is the master switch for AI defense. When false, no
	// model is downloaded or run and no cloud calls are made,
	// whatever the other fields say.
	Enabled bool `json:"enabled"`
	// Mode selects where inspection runs: "local" (default, a model
	// on this machine, capped at 1 CPU core), "cloud" (the
	// Yingguang AI-provided cloud model; no local model resources,
	// billed per call, suspicious-request summaries leave this
	// machine) or "off". Empty means the default.
	Mode AIMode `json:"mode"`
	// ModelTier selects the local model size: "classifier"
	// (default; measured ~181 MB download, ~320 MB memory, ~40 ms
	// per inspection at seq 64) or "small-llm" (estimated
	// ~400 MB download, ~1 GB memory, 0.5-2 seconds per inspection,
	// asynchronous). Both are capped at 1 CPU core and only run on
	// unusual requests. Ignored in cloud and off modes. Empty means
	// the default.
	ModelTier AIModelTier `json:"model_tier"`
	// EndpointDiscovery (default on) learns the API endpoint
	// inventory from observed traffic so unknown API-shaped
	// requests can be told apart from known endpoints. It is a
	// lightweight in-memory inventory only: no model inference and
	// no extra download.
	EndpointDiscovery bool `json:"endpoint_discovery"`
	// UnknownAPIPolicy decides the outcome for unknown API-shaped
	// or otherwise unusual requests: "challenge" (default, human
	// verification), "score" (score and record only) or "block"
	// (reject). Empty means the default.
	UnknownAPIPolicy UnknownAPIPolicy `json:"unknown_api_policy"`
	// CloudAPIKey is the API key for the cloud model provided by
	// Yingguang AI (瀛光AI); required in cloud mode. It is not a
	// bring-your-own-model credential: there is no field for a
	// custom cloud endpoint, and supplying a third-party cloud
	// model is negotiable on Enterprise plans only.
	CloudAPIKey string `json:"cloud_api_key"`
}

// DefaultAIDefense returns the default AI-defense preset: enabled,
// local classifier model, endpoint discovery on, unknown API
// requests challenged. The local classifier's estimated cost is a
// ~181 MB one-time download and ~320 MB of memory, capped at 1 CPU
// core, triggered only by unusual requests; see ResourceSummary,
// which callers should surface to the operator before downloading.
func DefaultAIDefense() AIDefenseConfig {
	return AIDefenseConfig{
		Enabled:           true,
		Mode:              AIModeLocal,
		ModelTier:         AIModelClassifier,
		EndpointDiscovery: true,
		UnknownAPIPolicy:  UnknownAPIChallenge,
	}
}

// Active reports whether AI inspection will actually run: the master
// switch is on and the mode is not off.
func (a *AIDefenseConfig) Active() bool {
	return a != nil && a.Enabled && a.Mode != AIModeOff
}

// normalize trims whitespace, lowercases the enum fields and fills
// empty enums with their defaults, mirroring Config.normalize. The
// Enabled and EndpointDiscovery booleans cannot distinguish "omitted"
// from "false", so their defaults come from DefaultAIDefense being
// the decode base, exactly like Config defaults in Load.
func (a *AIDefenseConfig) normalize() {
	a.Mode = AIMode(strings.ToLower(strings.TrimSpace(string(a.Mode))))
	if a.Mode == "" {
		a.Mode = AIModeLocal
	}
	a.ModelTier = AIModelTier(strings.ToLower(strings.TrimSpace(string(a.ModelTier))))
	if a.ModelTier == "" {
		a.ModelTier = AIModelClassifier
	}
	a.UnknownAPIPolicy = UnknownAPIPolicy(strings.ToLower(strings.TrimSpace(string(a.UnknownAPIPolicy))))
	if a.UnknownAPIPolicy == "" {
		a.UnknownAPIPolicy = UnknownAPIChallenge
	}
	a.CloudAPIKey = strings.TrimSpace(a.CloudAPIKey)
}

// Validate checks the AI-defense preset against the coarse Community
// Edition choices. It normalizes first, so direct callers get the
// same canonicalisation Load applies to the rest of the config.
func (a *AIDefenseConfig) Validate() error {
	if a == nil {
		return fmt.Errorf("config: nil ai defense config")
	}
	a.normalize()
	if a.LocalCallsPerMinute < -1 || a.CloudCallsPerMinute < 0 {
		return fmt.Errorf("config: local_calls_per_minute must be >= -1 and cloud_calls_per_minute must be >= 0")
	}
	if !a.Mode.Valid() {
		return fmt.Errorf("config: invalid ai mode %q (want off, local or cloud; custom cloud endpoints and fine-grained AI settings require a commercial edition)", a.Mode)
	}
	if !a.ModelTier.Valid() {
		return fmt.Errorf("config: invalid ai model_tier %q (want classifier or small-llm; larger or custom models require a commercial edition)", a.ModelTier)
	}
	if !a.UnknownAPIPolicy.Valid() {
		return fmt.Errorf("config: invalid ai unknown_api_policy %q (want challenge, score or block; per-endpoint policies require a commercial edition)", a.UnknownAPIPolicy)
	}
	if a.Mode == AIModeCloud && a.CloudAPIKey == "" {
		return fmt.Errorf("config: ai cloud mode requires cloud_api_key (the key for the cloud model provided by Yingguang AI; a custom cloud endpoint or bring-your-own model is negotiable on Enterprise plans only)")
	}
	return nil
}

// ResourceSummary returns a human-readable estimate of what the
// configured AI defense will cost, for display to the operator
// before any model download or cloud billing starts. Figures are
// estimates, labelled as such.
func (a *AIDefenseConfig) ResourceSummary() string {
	if a == nil || !a.Enabled || a.Mode == AIModeOff {
		return "AI defense is off: no model download, no local CPU or memory use, and no cloud calls."
	}
	switch a.Mode {
	case AIModeCloud:
		return "Estimated resource use (cloud): no local model download, CPU or memory use; " +
			"inspection runs on the cloud model provided by Yingguang AI (瀛光AI) and is billed per call. " +
			"Only unusual or unknown-API requests are inspected, and a summary of each inspected " +
			"request leaves this machine for the cloud model."
	case AIModeLocal:
		switch a.ModelTier {
		case AIModelSmallLLM:
			return "Estimated resource use (local small-llm): ~400 MB one-time model download, " +
				"~1 GB memory while loaded, capped at 1 CPU core, ~0.5-2 seconds per inspection " +
				"run asynchronously off the request path. Only unusual or unknown-API requests " +
				"are inspected; ordinary traffic never reaches the model, and nothing leaves this machine."
		default: // classifier, including an unvalidated empty tier
			return "Resource use (local classifier, measured 2026-12-31): ~181 MB one-time model download, " +
				"~320 MB memory while loaded, capped at 1 CPU core, ~40 ms per " +
				"inspection. Only unusual or unknown-API requests are inspected; ordinary traffic " +
				"never reaches the model, and nothing leaves this machine."
		}
	default:
		return fmt.Sprintf("AI defense mode %q is not a known preset; run validation for the accepted values.", a.Mode)
	}
}
