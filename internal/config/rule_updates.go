package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

type RuleUpdateConfig struct {
	PublicKey     string `json:"public_key,omitempty"`
	Channel       string `json:"channel,omitempty"`
	CanaryPercent *int   `json:"canary_percent,omitempty"`
}

func (cfg RuleUpdateConfig) Key() (ed25519.PublicKey, error) {
	if cfg.PublicKey == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.Strict().DecodeString(cfg.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("rule_updates.public_key must be a standard base64 Ed25519 public key (32 decoded bytes)")
	}
	return key, nil
}

func (cfg RuleUpdateConfig) Stream() string {
	if cfg.Channel == "" {
		return "stable"
	}
	return cfg.Channel
}

func (cfg RuleUpdateConfig) Percent() int {
	if cfg.CanaryPercent == nil {
		return 0
	}
	return *cfg.CanaryPercent
}

func (cfg RuleUpdateConfig) validate(stateDir string) error {
	if _, err := cfg.Key(); err != nil {
		return err
	}
	if cfg.PublicKey != "" && stateDir == "-" {
		return fmt.Errorf("rule_updates requires a persistent state_dir")
	}
	switch cfg.Stream() {
	case "stable", "current", "fast":
	default:
		return fmt.Errorf("rule_updates.channel must be stable, current or fast")
	}
	if cfg.Percent() < 0 || cfg.Percent() > 100 {
		return fmt.Errorf("rule_updates.canary_percent must be between 0 and 100")
	}
	return nil
}
