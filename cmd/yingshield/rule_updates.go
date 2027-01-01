package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/ruleupdate"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

func ruleStore(cfg *config.Config, dir string) (ruleupdate.Store, error) {
	key, err := cfg.RuleUpdates.Key()
	return ruleupdate.Store{Dir: dir, Verifier: ruleupdate.Verifier{
		Key: key, Channel: cfg.RuleUpdates.Stream(), EngineVersion: version,
	}}, err
}

func runRulesCommand(cfg *config.Config, path, operation string, args []string, output io.Writer) error {
	if operation != "verify" && moduleTrustVerifier.Status() == modtrust.Wired {
		return moduleCLIError(modtrust.Incompatible, "legacy rule installation is disabled in signed-module mode")
	}
	store, err := ruleStore(cfg, resolveStateDir(cfg, path))
	if err != nil {
		return err
	}
	if len(store.Key) == 0 {
		return fmt.Errorf("rule updates disabled: configure rule_updates.public_key")
	}
	if operation == "rollback" {
		if len(args) != 0 {
			return fmt.Errorf("usage: yingshield rules rollback [-config PATH]")
		}
		lock, err := statefile.Lock(store.Dir)
		if err != nil {
			return err
		}
		defer lock.Close()
		sequence, err := store.Rollback()
		if err != nil {
			return err
		}
		slog.Info("signed rules rolled back", "channel", store.Channel, "sequence", sequence)
		return json.NewEncoder(output).Encode(map[string]uint64{"sequence": sequence})
	}
	if len(args) != 2 {
		return fmt.Errorf("usage: yingshield rules %s [-config PATH] PACK SIG", operation)
	}
	artifact, err := ruleupdate.ReadArtifact(args[0], args[1])
	if err != nil {
		return err
	}
	if operation == "verify" {
		verified, err := store.Verify(artifact)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(verified.Manifest)
	}
	lock, err := statefile.Lock(store.Dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	manifest, err := store.Import(artifact)
	if err != nil {
		return err
	}
	slog.Info("signed rules imported", "channel", store.Channel, "sequence", manifest.Sequence, "canary_percent", cfg.RuleUpdates.Percent())
	return json.NewEncoder(output).Encode(manifest)
}

func runtimeRules(cfg *config.Config, dir string, embedded core.Module) (core.Module, panel.RuleUpdateStatus, *ruleupdate.Manifest) {
	status := panel.RuleUpdateStatus{Status: "off"}
	if moduleTrustVerifier.Status() == modtrust.Wired {
		return embedded, status, nil
	}
	if cfg.RuleUpdates.PublicKey == "" {
		return embedded, status, nil
	}
	status.Enabled, status.Channel = true, cfg.RuleUpdates.Stream()
	if embedded == nil {
		status.Status = "ruleset_off"
		return nil, status, nil
	}
	store, err := ruleStore(cfg, dir)
	if err != nil {
		status.Status = "degraded"
		return embedded, status, nil
	}
	current, previous, restored, err := store.Load()
	status.Status = "embedded"
	if err != nil {
		status.Status = "degraded"
		slog.Warn("signed rules state rejected in whole or part; using verified rules only", "error", err)
	}
	if current == nil && previous == nil {
		if restored {
			status.Status = "rolled_back_to_embedded"
		}
		return embedded, status, nil
	}
	selected := current
	if selected == nil {
		selected = previous
	}
	manifest := selected.Manifest
	status.Sequence, status.Version, status.RuleCount = manifest.Sequence, manifest.Version, manifest.RuleCount
	status.ExpiresAt = &manifest.ExpiresAt
	if !time.Now().Before(manifest.ExpiresAt) {
		slog.Warn("signed rules package has expired; keeping protection active", "channel", store.Channel, "sequence", manifest.Sequence)
	}
	if current == nil {
		return previous.Engine, status, &manifest
	}
	if restored {
		status.Status, status.CanaryPercent = "rolled_back", 100
		return current.Engine, status, &manifest
	}
	percent := cfg.RuleUpdates.Percent()
	status.CanaryPercent = percent
	if err == nil {
		switch percent {
		case 0:
			status.Status = "staged"
		case 100:
			status.Status = "active"
		default:
			status.Status = "canary"
		}
	}
	if percent == 100 {
		return current.Engine, status, &manifest
	}
	baseline, info := embedded, &ruleupdate.Manifest{CRSVersion: crsdata.CRSVersion}
	if engine, ok := embedded.(interface{ Rules() int }); ok {
		info.RuleCount = engine.Rules()
	}
	if previous != nil {
		baseline, info = previous.Engine, &previous.Manifest
	}
	if percent == 0 {
		return baseline, status, info
	}
	return ruleupdate.Canary{Baseline: baseline, Candidate: current.Engine, Percent: percent}, status, info
}
