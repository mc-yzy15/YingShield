package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestStrictJSONRejectsAmbiguousShapes(t *testing.T) {
	bad := map[string]string{
		"top-level null":        `null`,
		"top-level array":       `[]`,
		"duplicate key":         `{"listen":":8080","listen":":8081"}`,
		"case variant key":      `{"Listen":":8080"}`,
		"nested case variant":   `{"ai_defense":{"Enabled":true}}`,
		"nested duplicate":      `{"zones":[{"zone":"a.com","sites":[{"host":"a.com","host":"b.com"}]}]}`,
		"null nested":           `{"ai_defense":null}`,
		"null array element":    `{"zones":[null]}`,
		"duplicate escaped key": `{"listen":":8080","\u006cisten":":8081"}`,
	}
	for name, data := range bad {
		if _, err := checkedConfigJSON([]byte(data), true); err == nil {
			t.Errorf("%s: expected error for %s", name, data)
		}
	}
	good := []string{
		`{}`,
		`{"listen":":8080","ai_defense":{"enabled":true}}`,
		`{"zones":[{"zone":"a.com","sites":[{"host":"a.com","upstream":"http://127.0.0.1:9000"}]}]}`,
		`{"unknown_future_field":{"nested":[1,2]}}`,
	}
	for _, data := range good {
		if _, err := checkedConfigJSON([]byte(data), true); err != nil {
			t.Errorf("unexpected error for %s: %v", data, err)
		}
	}
}

func TestSchemaDefaultsNormalizeAndRange(t *testing.T) {
	cfg := Defaults()
	if cfg.Listen != ":8080" || cfg.PanelListen != "127.0.0.1:8081" || cfg.Level != core.LevelMedium {
		t.Fatalf("core defaults = %+v", cfg)
	}
	if cfg.Ruleset != RulesetFiltered || cfg.BodyInspectLimitKB != DefaultBodyInspectLimitKB {
		t.Fatalf("ruleset/body defaults = %q/%d", cfg.Ruleset, cfg.BodyInspectLimitKB)
	}
	if !cfg.AIDefense.Enabled || cfg.AIDefense.Mode != AIModeLocal || cfg.AIDefense.ModelTier != AIModelClassifier ||
		!cfg.AIDefense.EndpointDiscovery || cfg.AIDefense.UnknownAPIPolicy != UnknownAPIChallenge {
		t.Fatalf("ai defaults = %+v", cfg.AIDefense)
	}
	if cfg.Geo.Provider != GeoProviderOffline {
		t.Fatalf("geo default = %q", cfg.Geo.Provider)
	}
	if cfg.ACME.CA != ACMELetsEncrypt || cfg.ACME.Challenge != ACMEChallengeHTTP01 ||
		cfg.ACME.CacheDir != DefaultACMECacheDir || cfg.ACME.RenewBeforeDays != DefaultACMERenewBeforeDays {
		t.Fatalf("acme defaults = %+v", cfg.ACME)
	}

	// Explicit values are trimmed/lowercased; empty fill fields fall
	// back to their defaults during Validate.
	n := Defaults()
	n.Level = " HIGH "
	n.Ruleset = " OFF "
	n.AIDefense.Mode = " LOCAL "
	n.AIDefense.ModelTier = " SMALL-LLM "
	n.AIDefense.UnknownAPIPolicy = " BLOCK "
	n.Geo.Provider = " OFF "
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	if n.Level != core.LevelHigh || n.Ruleset != RulesetOff || n.AIDefense.Mode != AIModeLocal ||
		n.AIDefense.ModelTier != AIModelSmallLLM || n.AIDefense.UnknownAPIPolicy != UnknownAPIBlock ||
		n.Geo.Provider != GeoProviderOff {
		t.Fatalf("normalize = level %q ruleset %q ai %+v geo %q", n.Level, n.Ruleset, n.AIDefense, n.Geo.Provider)
	}

	f := Defaults()
	f.Ruleset = ""
	f.BodyInspectLimitKB = 0
	f.AIDefense.Mode = ""
	f.AIDefense.ModelTier = ""
	f.AIDefense.UnknownAPIPolicy = ""
	f.Geo.Provider = ""
	f.ACME.CA = ""
	f.ACME.Challenge = ""
	f.ACME.CacheDir = ""
	f.ACME.RenewBeforeDays = 0
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	if f.Ruleset != RulesetFiltered || f.BodyInspectLimitKB != DefaultBodyInspectLimitKB ||
		f.AIDefense.Mode != AIModeLocal || f.AIDefense.ModelTier != AIModelClassifier ||
		f.AIDefense.UnknownAPIPolicy != UnknownAPIChallenge || f.Geo.Provider != GeoProviderOffline ||
		f.ACME.CA != ACMELetsEncrypt || f.ACME.Challenge != ACMEChallengeHTTP01 ||
		f.ACME.CacheDir != DefaultACMECacheDir || f.ACME.RenewBeforeDays != DefaultACMERenewBeforeDays {
		t.Fatalf("fill defaults = %+v %+v %+v", f, f.AIDefense, f.ACME)
	}

	// Fields without fill must not silently absorb an explicit empty
	// value: empty listen/level stay invalid.
	for name, mutate := range map[string]func(*Config){
		"empty listen":       func(c *Config) { c.Listen = "" },
		"empty panel listen": func(c *Config) { c.PanelListen = "" },
		"empty level":        func(c *Config) { c.Level = "" },
		"bad level":          func(c *Config) { c.Level = "extreme" },
		"bad ruleset":        func(c *Config) { c.Ruleset = "custom" },
		"body too big":       func(c *Config) { c.BodyInspectLimitKB = 2048 },
		"body negative":      func(c *Config) { c.BodyInspectLimitKB = -1 },
		"hops too many":      func(c *Config) { c.TrustProxy = true; c.TrustedProxyHops = 11 },
		"hops negative":      func(c *Config) { c.TrustProxy = true; c.TrustedProxyHops = -1 },
		"bad ai mode":        func(c *Config) { c.AIDefense.Mode = "bogus" },
		"bad ai tier":        func(c *Config) { c.AIDefense.ModelTier = "huge" },
		"bad unknown policy": func(c *Config) { c.AIDefense.UnknownAPIPolicy = "drop" },
		"bad geo provider":   func(c *Config) { c.Geo.Provider = "google" },
		"bad acme ca":        func(c *Config) { c.ACME.CA = "otherca" },
		"bad acme challenge": func(c *Config) { c.ACME.Challenge = "tls-alpn-01" },
		"acme renew range":   func(c *Config) { c.ACME.RenewBeforeDays = 61 },
		"ai local calls":     func(c *Config) { c.AIDefense.LocalCallsPerMinute = -2 },
		"ai cloud calls":     func(c *Config) { c.AIDefense.CloudCallsPerMinute = -1 },
		"alert window":       func(c *Config) { c.Alerts.WindowSeconds = 86401 },
	} {
		c := Defaults()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestStandaloneSchemaValidators(t *testing.T) {
	ai := DefaultAIDefense()
	ai.Mode = " OFF "
	ai.CloudAPIKey = ""
	if err := ai.Validate(); err != nil {
		t.Fatal(err)
	}
	if ai.Mode != AIModeOff {
		t.Fatalf("ai mode not normalized: %q", ai.Mode)
	}
	ai.Mode = "bogus"
	if err := ai.Validate(); err == nil {
		t.Fatal("bad standalone ai mode accepted")
	}

	var geo GeoConfig
	if err := geo.Validate(); err != nil {
		t.Fatal(err)
	}
	if geo.Provider != GeoProviderOffline {
		t.Fatalf("geo provider not filled: %q", geo.Provider)
	}
	geo.Provider = "google"
	if err := geo.Validate(); err == nil {
		t.Fatal("bad standalone geo provider accepted")
	}

	var acme ACMEConfig
	if err := acme.Validate(); err != nil {
		t.Fatal(err)
	}
	if acme.CA != ACMELetsEncrypt || acme.Challenge != ACMEChallengeHTTP01 ||
		acme.CacheDir != DefaultACMECacheDir || acme.RenewBeforeDays != DefaultACMERenewBeforeDays {
		t.Fatalf("acme standalone defaults = %+v", acme)
	}
	acme.Challenge = "tls-alpn-01"
	if err := acme.Validate(); err == nil {
		t.Fatal("bad standalone acme challenge accepted")
	}
}

func TestSecretFieldTargetsDerivedFromSchema(t *testing.T) {
	cfg := Defaults()
	cfg.ChallengeSecret = "challenge-value"
	cfg.PanelToken = "panel-value"
	cfg.AIDefense.CloudAPIKey = "cloud-value"
	cfg.Geo.APIKey = "geo-value"
	cfg.ACME.EABKeyID = "eab-id"
	cfg.ACME.EABHMACKey = "eab-hmac"
	cfg.ACME.DNS.WebhookURL = "dns-url"
	cfg.ACME.DNS.WebhookToken = "dns-token"
	cfg.Alerts.WebhookURL = "alerts-url"
	cfg.Alerts.WebhookToken = "alerts-token"

	want := map[string]string{
		"challenge_secret":         "challenge-value",
		"panel_token":              "panel-value",
		"ai_defense.cloud_api_key": "cloud-value",
		"geo.api_key":              "geo-value",
		"acme.eab_key_id":          "eab-id",
		"acme.eab_hmac_key":        "eab-hmac",
		"acme.dns.webhook_url":     "dns-url",
		"acme.dns.webhook_token":   "dns-token",
		"alerts.webhook_url":       "alerts-url",
		"alerts.webhook_token":     "alerts-token",
	}
	got := cfg.secretFieldTargets()
	if len(got) != len(want) {
		t.Fatalf("secret targets = %d, want %d: %v", len(got), len(want), got)
	}
	for path, value := range want {
		ptr := got[path]
		if ptr == nil {
			t.Errorf("missing secret target %q", path)
			continue
		}
		if *ptr != value {
			t.Errorf("%s = %q, want %q", path, *ptr, value)
		}
		*ptr = value + "-updated"
	}
	if cfg.ChallengeSecret != "challenge-value-updated" || cfg.Alerts.WebhookToken != "alerts-token-updated" ||
		cfg.ACME.DNS.WebhookURL != "dns-url-updated" {
		t.Fatal("secret target pointers do not address the config fields")
	}
}

func TestPanelViewClampsAndHidesSecrets(t *testing.T) {
	cfg := Defaults()
	cfg.BodyInspectLimitKB = -5
	cfg.TrustProxy = true
	cfg.TrustedProxyHops = 0
	cfg.ChallengeSecret = "super-secret-challenge-value"
	cfg.PanelToken = "super-secret-panel-token"
	cfg.AIDefense.CloudAPIKey = "super-secret-cloud-key"
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: "http://127.0.0.1:9000"}},
	}}
	cfg.Warnings = []string{"dropped one over-limit site"}

	snap := PanelView(cfg)
	if !snap.Configured || snap.Level != string(core.LevelMedium) || snap.Ruleset != string(RulesetFiltered) ||
		snap.MaxSites != MaxSites || snap.Zone != "example.com" || len(snap.Sites) != 1 {
		t.Fatalf("panel view = %+v", snap)
	}
	if snap.BodyInspectLimitKB != DefaultBodyInspectLimitKB {
		t.Fatalf("negative body limit not clamped to default: %d", snap.BodyInspectLimitKB)
	}
	if snap.TrustedProxyHops != DefaultTrustedProxyHops {
		t.Fatalf("trust proxy hops default = %d, want %d", snap.TrustedProxyHops, DefaultTrustedProxyHops)
	}
	if snap.AIMode != string(AIModeLocal) || snap.AIModelTier != string(AIModelClassifier) ||
		snap.UnknownAPIPolicy != string(UnknownAPIChallenge) || snap.GeoProvider != string(GeoProviderOffline) {
		t.Fatalf("panel view defaults = %+v", snap)
	}
	// PanelView must not mutate the caller's config.
	if cfg.BodyInspectLimitKB != -5 || cfg.TrustedProxyHops != 0 {
		t.Fatal("PanelView mutated its input config")
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"super-secret-challenge-value", "super-secret-panel-token", "super-secret-cloud-key"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("panel view leaked secret %q: %s", secret, data)
		}
	}

	big := Defaults()
	big.BodyInspectLimitKB = 5000
	if got := PanelView(big).BodyInspectLimitKB; got != MaxBodyInspectLimitKB {
		t.Fatalf("large body limit = %d, want clamp to %d", got, MaxBodyInspectLimitKB)
	}
	nilView := PanelView(nil)
	if !nilView.Configured || nilView.Level != string(core.LevelMedium) ||
		nilView.Ruleset != string(RulesetFiltered) || nilView.BodyInspectLimitKB != DefaultBodyInspectLimitKB {
		t.Fatalf("nil panel view = %+v", nilView)
	}
}

func TestApplyPatchIsolatesBaseAndPreservesSecrets(t *testing.T) {
	base := Defaults()
	base.ChallengeSecret = "challenge-secret-value"
	base.PanelToken = "panel-token-value"
	base.AIDefense.CloudAPIKey = "cloud-key-value"
	base.Geo.APIKey = ""
	base.TrustProxy = true
	base.TrustedProxyHops = 2
	base.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: "http://127.0.0.1:9000"}},
	}}

	sites := []PanelSite{
		{Host: "Example.com", Upstream: " http://127.0.0.1:9000 "},
		{Host: "WWW.example.com", Upstream: "http://127.0.0.1:9001"},
	}
	level := " HIGH "
	hires := 500
	falseVal := false
	hops := 2
	merged, err := ApplyPatch(base, PanelPatch{
		Level:              &level,
		Sites:              &sites,
		BodyInspectLimitKB: &hires,
		TrustProxy:         &falseVal,
		TrustedProxyHops:   &hops,
	})
	if err != nil {
		t.Fatal(err)
	}
	if merged.Level != core.LevelHigh || merged.BodyInspectLimitKB != 500 ||
		merged.TrustProxy || merged.TrustedProxyHops != 0 {
		t.Fatalf("merged scalar = level %q body %d trust %v hops %d",
			merged.Level, merged.BodyInspectLimitKB, merged.TrustProxy, merged.TrustedProxyHops)
	}
	if len(merged.Zones) != 1 || len(merged.Zones[0].Sites) != 2 ||
		merged.Zones[0].Sites[0].Host != "example.com" || merged.Zones[0].Sites[1].Host != "www.example.com" {
		t.Fatalf("merged zones = %+v", merged.Zones)
	}
	if merged.ChallengeSecret != base.ChallengeSecret || merged.PanelToken != base.PanelToken ||
		merged.AIDefense.CloudAPIKey != base.AIDefense.CloudAPIKey {
		t.Fatal("patch did not preserve secrets")
	}
	// base is untouched, including deep zones.
	if base.Level != core.LevelMedium || base.BodyInspectLimitKB != DefaultBodyInspectLimitKB ||
		!base.TrustProxy || base.TrustedProxyHops != 2 || len(base.Zones[0].Sites) != 1 {
		t.Fatalf("ApplyPatch mutated base: %+v", base)
	}
	merged.Zones[0].Sites[0].Host = "mutated.example.com"
	if base.Zones[0].Sites[0].Host != "example.com" {
		t.Fatal("merged zones share storage with base")
	}

	// Invalid patches are rejected without touching base.
	badLevel := "paranoid"
	if _, err := ApplyPatch(base, PanelPatch{Level: &badLevel}); err == nil {
		t.Fatal("invalid level accepted")
	}
	many := make([]PanelSite, 0, MaxSites+1)
	for i := 0; i <= MaxSites; i++ {
		many = append(many, PanelSite{Host: "s" + string(rune('a'+i)) + ".example.com", Upstream: "http://127.0.0.1:9000"})
	}
	if _, err := ApplyPatch(base, PanelPatch{Sites: &many}); err == nil || !strings.Contains(err.Error(), "existing sites are unchanged") {
		t.Fatalf("over-limit err = %v", err)
	}
	outside := []PanelSite{{Host: "other.example.net", Upstream: "http://127.0.0.1:9000"}}
	if _, err := ApplyPatch(base, PanelPatch{Sites: &outside}); err == nil {
		t.Fatal("site outside zone accepted")
	}
	zeroSites := []PanelSite{}
	emptyZone := ""
	cleared, err := ApplyPatch(base, PanelPatch{Zone: &emptyZone, Sites: &zeroSites})
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared.Zones) != 0 {
		t.Fatalf("cleared zones = %+v", cleared.Zones)
	}

	// Cloud mode without a key fails validation and says why.
	noKey := Defaults()
	noKey.AIDefense.CloudAPIKey = ""
	cloud := "cloud"
	if _, err := ApplyPatch(noKey, PanelPatch{AIMode: &cloud}); err == nil || !strings.Contains(err.Error(), "cloud_api_key") {
		t.Fatalf("cloud without key err = %v", err)
	}
}
