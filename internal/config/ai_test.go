package config

import (
	"strings"
	"testing"
)

func TestDefaultAIDefense(t *testing.T) {
	a := DefaultAIDefense()
	if !a.Enabled || a.Mode != AIModeLocal || a.ModelTier != AIModelClassifier ||
		!a.EndpointDiscovery || a.UnknownAPIPolicy != UnknownAPIChallenge {
		t.Fatalf("unexpected AI defense defaults: %+v", a)
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	if !a.Active() {
		t.Fatal("defaults must be active")
	}
}

func TestAIDefenseValidateFillsDefaults(t *testing.T) {
	var a AIDefenseConfig
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Mode != AIModeLocal || a.ModelTier != AIModelClassifier ||
		a.UnknownAPIPolicy != UnknownAPIChallenge {
		t.Fatalf("empty enums must take defaults: %+v", a)
	}
	// The booleans cannot distinguish omitted from false; their
	// defaults come from DefaultAIDefense as the decode base.
	if a.Enabled || a.EndpointDiscovery {
		t.Fatalf("zero booleans must stay false: %+v", a)
	}
}

func TestAIDefenseValidateNormalizes(t *testing.T) {
	a := AIDefenseConfig{
		Enabled:          true,
		Mode:             " LOCAL ",
		ModelTier:        "Small-LLM",
		UnknownAPIPolicy: "BLOCK",
		CloudAPIKey:      "  test-key  ",
	}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Mode != AIModeLocal || a.ModelTier != AIModelSmallLLM ||
		a.UnknownAPIPolicy != UnknownAPIBlock || a.CloudAPIKey != "test-key" {
		t.Fatalf("not normalized: %+v", a)
	}
}

func TestAIDefenseValidateRejectsBadEnums(t *testing.T) {
	for name, mutate := range map[string]func(*AIDefenseConfig){
		"mode":   func(a *AIDefenseConfig) { a.Mode = "custom-endpoint" },
		"tier":   func(a *AIDefenseConfig) { a.ModelTier = "large-llm" },
		"policy": func(a *AIDefenseConfig) { a.UnknownAPIPolicy = "tarpit" },
	} {
		a := DefaultAIDefense()
		mutate(&a)
		err := a.Validate()
		if err == nil {
			t.Errorf("%s: invalid value must fail validation", name)
			continue
		}
		if !strings.Contains(err.Error(), "commercial edition") {
			t.Errorf("%s: error should point at the commercial edition, got %v", name, err)
		}
	}
}

func TestAIDefenseCloudRequiresKey(t *testing.T) {
	a := DefaultAIDefense()
	a.Mode = AIModeCloud
	if err := a.Validate(); err == nil ||
		!strings.Contains(err.Error(), "cloud_api_key") {
		t.Fatalf("cloud without key must fail naming cloud_api_key, got %v", err)
	}
	a.CloudAPIKey = "   "
	if err := a.Validate(); err == nil {
		t.Fatal("whitespace-only cloud key must fail")
	}
	a.CloudAPIKey = "test-key"
	if err := a.Validate(); err == nil || !strings.Contains(err.Error(), "not available in this build") {
		t.Fatalf("unprovisioned cloud mode must fail even with a key: %v", err)
	}
}

func TestAIDefenseOffAndDisabled(t *testing.T) {
	a := DefaultAIDefense()
	a.Mode = AIModeOff
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Active() {
		t.Fatal("mode off must not be active")
	}
	a = DefaultAIDefense()
	a.Enabled = false
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Active() {
		t.Fatal("disabled must not be active")
	}
	var nilCfg *AIDefenseConfig
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("nil config must fail validation")
	}
	if nilCfg.Active() {
		t.Fatal("nil config must not be active")
	}
}

func TestAIDefenseResourceSummary(t *testing.T) {
	cases := []struct {
		name string
		cfg  AIDefenseConfig
		want []string
	}{
		{"classifier", DefaultAIDefense(),
			[]string{"181 MB", "320 MB", "1 CPU core", "40 ms"}},
		{"small-llm", AIDefenseConfig{Enabled: true, Mode: AIModeLocal, ModelTier: AIModelSmallLLM},
			[]string{"400 MB", "1 GB", "1 CPU core", "0.5-2 seconds", "asynchronously"}},
		{"cloud", AIDefenseConfig{Enabled: true, Mode: AIModeCloud, CloudAPIKey: "k"},
			[]string{"no local", "billed per call", "leaves this machine"}},
		{"off", AIDefenseConfig{Enabled: true, Mode: AIModeOff},
			[]string{"off", "no model download"}},
		{"disabled", AIDefenseConfig{Enabled: false, Mode: AIModeLocal},
			[]string{"off", "no cloud calls"}},
	}
	for _, tc := range cases {
		s := tc.cfg.ResourceSummary()
		if strings.TrimSpace(s) == "" {
			t.Errorf("%s: summary must not be empty", tc.name)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(s, want) {
				t.Errorf("%s: summary %q must mention %q", tc.name, s, want)
			}
		}
	}
	var nilCfg *AIDefenseConfig
	if strings.TrimSpace(nilCfg.ResourceSummary()) == "" {
		t.Error("nil config summary must not be empty")
	}
}
