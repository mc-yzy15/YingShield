package config

import (
	"strings"
	"testing"
)

// Adversarial tests for the strict-JSON scan, placeholder-secret
// rejection and trusted-proxy hop validation. Each case is a config
// that used to load silently with a weaker meaning than written.

func loadErr(t *testing.T, content string) error {
	t.Helper()
	_, err := Load(writeConfig(t, content))
	if err == nil {
		t.Fatalf("expected load error for %s", content)
	}
	return err
}

func TestDuplicateJSONKeysRejected(t *testing.T) {
	for name, content := range map[string]string{
		// The review's headline case: the second panel_token used
		// to silently clear panel authentication.
		"panel_token cleared by duplicate": `{"panel_token": "0123456789abcdef0123", "panel_token": ""}`,
		"level overwritten":                `{"level": "low", "level": "under_attack"}`,
		"listen overwritten":               `{"listen": ":8080", "listen": ":9999"}`,
		"case variant duplicate":           `{"panel_token": "0123456789abcdef0123", "Panel_Token": ""}`,
		"escaped duplicate":                `{"panel_token": "0123456789abcdef0123", "panel\u005ftoken": ""}`,
		"nested zone duplicate":            `{"zones": [{"zone": "example.com", "zone": "other.com", "sites": []}]}`,
		"nested site duplicate":            `{"zones": [{"zone": "example.com", "sites": [{"host": "example.com", "host": "evil.example.com", "upstream": "http://127.0.0.1:3000"}]}]}`,
		"ai_defense duplicate":             `{"ai_defense": {"mode": "off", "mode": "cloud"}}`,
		"duplicate in rejected zone":       `{"zones": [{"zone": "*.example.com", "zone": "*.example.com", "sites": []}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := loadErr(t, content)
			if !strings.Contains(err.Error(), "duplicate key") {
				t.Fatalf("error should name the duplicate key, got: %v", err)
			}
		})
	}
}

func TestCaseVariantKeysRejected(t *testing.T) {
	for name, content := range map[string]string{
		"top level":  `{"LISTEN": ":9999"}`,
		"panel":      `{"Panel_Listen": "0.0.0.0:8081"}`,
		"nested":     `{"zones": [{"Zone": "example.com", "sites": []}]}`,
		"site field": `{"zones": [{"zone": "example.com", "sites": [{"Host": "example.com", "upstream": "http://127.0.0.1:3000"}]}]}`,
		"ai field":   `{"ai_defense": {"Mode": "off"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := loadErr(t, content)
			if !strings.Contains(err.Error(), "spelled exactly") {
				t.Fatalf("error should demand exact spelling, got: %v", err)
			}
		})
	}
}

func TestNullConfigRejected(t *testing.T) {
	for name, content := range map[string]string{
		// Whole file null used to start on defaults, zero zones.
		"whole file":        `null`,
		"level":             `{"level": null}`,
		"listen":            `{"listen": null}`,
		"panel_token":       `{"panel_listen": "0.0.0.0:8081", "panel_token": null}`,
		"challenge_secret":  `{"challenge_secret": null}`,
		"zones":             `{"zones": null}`,
		"zone entry":        `{"zones": [null]}`,
		"sites":             `{"zones": [{"zone": "example.com", "sites": null}]}`,
		"site entry":        `{"zones": [{"zone": "example.com", "sites": [null]}]}`,
		"site host":         `{"zones": [{"zone": "example.com", "sites": [{"host": null, "upstream": "http://127.0.0.1:3000"}]}]}`,
		"trust_proxy":       `{"trust_proxy": null}`,
		"hops":              `{"trust_proxy": true, "trusted_proxy_hops": null}`,
		"ai_defense":        `{"ai_defense": null}`,
		"ai enabled":        `{"ai_defense": {"enabled": null}}`,
		"body limit":        `{"body_inspect_limit_kb": null}`,
		"null after spaces": "  \n null \n",
	} {
		t.Run(name, func(t *testing.T) {
			err := loadErr(t, content)
			if !strings.Contains(err.Error(), "null") {
				t.Fatalf("error should mention null, got: %v", err)
			}
		})
	}
}

func TestNonObjectTopLevelRejected(t *testing.T) {
	for _, content := range []string{`[]`, `"config"`, `42`, `true`, `[{"listen": ":8080"}]`} {
		err := loadErr(t, content)
		if !strings.Contains(err.Error(), "must be a JSON object") {
			t.Fatalf("%s: error should demand an object, got: %v", content, err)
		}
	}
}

func TestDeeplyNestedJSONRejectedNotCrash(t *testing.T) {
	content := `{"zones": ` + strings.Repeat("[", 500) + strings.Repeat("]", 500) + `}`
	err := loadErr(t, content)
	if !strings.Contains(err.Error(), "nesting") {
		t.Fatalf("expected nesting error, got: %v", err)
	}
}

func TestPlaceholderChallengeSecretRejected(t *testing.T) {
	placeholders := []string{
		// Verbatim from this repository's docs/examples.
		"change-me-at-least-16-chars",
		"replace-with-a-long-random-secret",
		"replace-with-at-least-16-random-chars",
		// Variants an operator might tweak and still ship.
		"Change-Me-At-Least-16-Chars",
		"change_me_at_least_16_chars",
		"CHANGEMECHANGEMECHANGEME",
		"please-change-this-secret-now",
		"your-secret-here-1234567890",
		"placeholder-secret-value-01",
		"example-secret-do-not-use-1",
		"default-secret-value-123456",
		// Near-constant strings pass length but carry no entropy.
		"aaaaaaaaaaaaaaaa",
		"abababababababababab",
	}
	for _, secret := range placeholders {
		t.Run(secret, func(t *testing.T) {
			err := loadErr(t, `{"challenge_secret": "`+secret+`"}`)
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error must not echo the secret value: %v", err)
			}
			// Direct Validate callers get the same refusal.
			cfg := Defaults()
			cfg.ChallengeSecret = secret
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted placeholder %q", secret)
			}
		})
	}
}

func TestChallengeSecretControlCharsRejected(t *testing.T) {
	err := loadErr(t, `{"challenge_secret": "abcd\nefgh12345678"}`)
	if !strings.Contains(err.Error(), "control") {
		t.Fatalf("expected control-character error, got: %v", err)
	}
}

func TestRealChallengeSecretAccepted(t *testing.T) {
	cfg, err := Load(writeConfig(t,
		`{"challenge_secret": "9f2c41aa07b34d5e8c1f6a2b3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a"}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ChallengeSecret == "" {
		t.Fatal("secret lost in load")
	}
}

func TestTrustedProxyHopsValidation(t *testing.T) {
	for name, content := range map[string]string{
		// Negative used to be silently "corrected" to 1 by cmd,
		// turning a typo into enabled proxy trust.
		"negative with trust":    `{"trust_proxy": true, "trusted_proxy_hops": -5}`,
		"negative without trust": `{"trusted_proxy_hops": -1}`,
		"just over cap":          `{"trust_proxy": true, "trusted_proxy_hops": 11}`,
		"huge":                   `{"trust_proxy": true, "trusted_proxy_hops": 999999}`,
		// Set but trust off: used to be silently ignored while
		// the operator believed XFF was honoured.
		"hops without trust": `{"trusted_proxy_hops": 5}`,
		"one hop no trust":   `{"trust_proxy": false, "trusted_proxy_hops": 1}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := loadErr(t, content)
			if !strings.Contains(err.Error(), "trusted_proxy_hops") {
				t.Fatalf("error should name trusted_proxy_hops, got: %v", err)
			}
		})
	}

	// Direct Validate callers get the same checks.
	for _, hops := range []int{-1, MaxTrustedProxyHops + 1} {
		cfg := Defaults()
		cfg.TrustProxy = true
		cfg.TrustedProxyHops = hops
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate accepted hops=%d", hops)
		}
	}
	cfg := Defaults()
	cfg.TrustedProxyHops = 3 // trust_proxy off
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted hops>0 with trust_proxy off")
	}
}

func TestTrustedProxyHopsAcceptedAndDefaulted(t *testing.T) {
	// Omitted hops with trust on defaults to exactly one proxy,
	// resolved in config rather than by each caller.
	cfg, err := Load(writeConfig(t, `{"trust_proxy": true}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrustedProxyHops != DefaultTrustedProxyHops {
		t.Fatalf("hops = %d, want default %d", cfg.TrustedProxyHops, DefaultTrustedProxyHops)
	}
	// Boundary values.
	for _, content := range []string{
		`{"trust_proxy": true, "trusted_proxy_hops": 1}`,
		`{"trust_proxy": true, "trusted_proxy_hops": 10}`,
		`{"trust_proxy": false, "trusted_proxy_hops": 0}`,
		`{}`,
	} {
		if _, err := Load(writeConfig(t, content)); err != nil {
			t.Fatalf("%s should load: %v", content, err)
		}
	}
}
