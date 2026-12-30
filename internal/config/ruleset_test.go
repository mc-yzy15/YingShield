package config

import "testing"

func TestRulesetAndBodyLimitDefaults(t *testing.T) {
	cfg := Defaults()
	if cfg.Ruleset != RulesetFiltered {
		t.Errorf("default ruleset = %q, want %q", cfg.Ruleset, RulesetFiltered)
	}
	if cfg.BodyInspectLimitKB != DefaultBodyInspectLimitKB || DefaultBodyInspectLimitKB != 64 {
		t.Errorf("default body_inspect_limit_kb = %d, want 64", cfg.BodyInspectLimitKB)
	}
	if got := cfg.BodyInspectLimitBytes(); got != 64*1024 {
		t.Errorf("BodyInspectLimitBytes() = %d, want %d", got, 64*1024)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}

	// Omitted fields in a config file keep the defaults.
	loaded, err := Load(writeConfig(t, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Ruleset != RulesetFiltered || loaded.BodyInspectLimitKB != 64 {
		t.Errorf("omitted fields: ruleset=%q body_inspect_limit_kb=%d, want filtered/64",
			loaded.Ruleset, loaded.BodyInspectLimitKB)
	}
}

func TestRulesetLoad(t *testing.T) {
	for _, tc := range []struct {
		body string
		want RulesetPreset
	}{
		{`{"ruleset": "filtered"}`, RulesetFiltered},
		{`{"ruleset": "off"}`, RulesetOff},
		{`{"ruleset": " OFF "}`, RulesetOff},
		{`{"ruleset": "Filtered"}`, RulesetFiltered},
		{`{"ruleset": ""}`, RulesetFiltered},
	} {
		cfg, err := Load(writeConfig(t, tc.body))
		if err != nil {
			t.Errorf("%s: %v", tc.body, err)
			continue
		}
		if cfg.Ruleset != tc.want {
			t.Errorf("%s: ruleset = %q, want %q", tc.body, cfg.Ruleset, tc.want)
		}
	}
}

func TestRulesetInvalidRejected(t *testing.T) {
	// Anything beyond the two coarse presets is fine tuning, which
	// Community Edition does not expose.
	for _, body := range []string{
		`{"ruleset": "full"}`,
		`{"ruleset": "paranoia2"}`,
		`{"ruleset": "on"}`,
		`{"ruleset": "filtered,off"}`,
	} {
		if _, err := Load(writeConfig(t, body)); err == nil {
			t.Errorf("%s: expected error", body)
		}
	}
	cfg := Defaults()
	cfg.Ruleset = "custom"
	if err := cfg.Validate(); err == nil {
		t.Error("Validate must reject unknown ruleset preset")
	}
}

func TestBodyInspectLimitLoad(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"body_inspect_limit_kb": 1}`, 1},
		{`{"body_inspect_limit_kb": 128}`, 128},
		{`{"body_inspect_limit_kb": 1024}`, MaxBodyInspectLimitKB},
		{`{"body_inspect_limit_kb": 0}`, DefaultBodyInspectLimitKB},
	} {
		cfg, err := Load(writeConfig(t, tc.body))
		if err != nil {
			t.Errorf("%s: %v", tc.body, err)
			continue
		}
		if cfg.BodyInspectLimitKB != tc.want {
			t.Errorf("%s: body_inspect_limit_kb = %d, want %d", tc.body, cfg.BodyInspectLimitKB, tc.want)
		}
		if got := cfg.BodyInspectLimitBytes(); got != tc.want*1024 {
			t.Errorf("%s: BodyInspectLimitBytes() = %d, want %d", tc.body, got, tc.want*1024)
		}
	}
}

func TestBodyInspectLimitOutOfRangeRejected(t *testing.T) {
	for _, body := range []string{
		`{"body_inspect_limit_kb": -1}`,
		`{"body_inspect_limit_kb": 1025}`,
		`{"body_inspect_limit_kb": 1048576}`,
	} {
		if _, err := Load(writeConfig(t, body)); err == nil {
			t.Errorf("%s: expected error", body)
		}
	}
	for _, kb := range []int{-64, MaxBodyInspectLimitKB + 1} {
		cfg := Defaults()
		cfg.BodyInspectLimitKB = kb
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate must reject body_inspect_limit_kb=%d", kb)
		}
	}
}

func TestBodyInspectLimitBytesClampsUnvalidated(t *testing.T) {
	var nilCfg *Config
	if got := nilCfg.BodyInspectLimitBytes(); got != DefaultBodyInspectLimitKB*1024 {
		t.Errorf("nil config: got %d, want default %d", got, DefaultBodyInspectLimitKB*1024)
	}
	cfg := &Config{BodyInspectLimitKB: 1 << 20}
	if got := cfg.BodyInspectLimitBytes(); got != MaxBodyInspectLimitKB*1024 {
		t.Errorf("oversized: got %d, want clamped %d", got, MaxBodyInspectLimitKB*1024)
	}
	cfg.BodyInspectLimitKB = -5
	if got := cfg.BodyInspectLimitBytes(); got != DefaultBodyInspectLimitKB*1024 {
		t.Errorf("negative: got %d, want default %d", got, DefaultBodyInspectLimitKB*1024)
	}
}

func TestRulesetOffStillValidatesBodyLimit(t *testing.T) {
	cfg, err := Load(writeConfig(t, `{"ruleset": "off", "body_inspect_limit_kb": 256}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Ruleset != RulesetOff || cfg.BodyInspectLimitKB != 256 {
		t.Errorf("ruleset=%q body_inspect_limit_kb=%d, want off/256", cfg.Ruleset, cfg.BodyInspectLimitKB)
	}
	if _, err := Load(writeConfig(t, `{"ruleset": "off", "body_inspect_limit_kb": 99999}`)); err == nil {
		t.Error("out-of-range body limit must be rejected even with ruleset off")
	}
}
