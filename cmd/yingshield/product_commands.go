package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/modeldl"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

func isProductCommand(name string) bool {
	return name == "model" || name == "openapi" || name == "rules" || name == "module" || name == "decoy"
}

func runProductCommand(args []string, stdout io.Writer) error {
	if args[0] == "module" {
		return runModuleCommand(args[1:], stdout)
	}
	if args[0] == "decoy" {
		return runDecoyCommand(args[1:], stdout)
	}
	if len(args) < 2 || args[1] == "-h" || args[1] == "--help" {
		fmt.Fprintln(stdout, "usage: yingshield model {download|status} [-config PATH]\n       yingshield openapi import [-config PATH] FILE")
		fmt.Fprintln(stdout, "       yingshield rules {verify|import} [-config PATH] PACK SIG\n       yingshield rules rollback [-config PATH]")
		return nil
	}
	command := args[0] + " " + args[1]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stdout)
	configPath := flags.String("config", defaultConfigPath, "path to JSON config file")
	if err := flags.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	explicit := false
	flags.Visit(func(option *flag.Flag) { explicit = explicit || option.Name == "config" })
	cfg, err := loadConfig(*configPath, explicit)
	if err != nil {
		return err
	}
	switch command {
	case "rules verify", "rules import", "rules rollback":
		return runRulesCommand(cfg, *configPath, args[1], flags.Args(), stdout)
	case "model download", "model status":
		if flags.NArg() != 0 {
			return fmt.Errorf("usage: yingshield %s [-config PATH]", command)
		}
		if cfg.AIDefense.ModelTier == config.AIModelSmallLLM {
			return fmt.Errorf("model tier small-llm is deferred: no download or inference is available")
		}
		var status modeldl.BundleStatus
		if command == "model download" {
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			slog.Info("installing pinned classifier", "download_bytes", modeldl.DefaultClassifier.SizeBytes+modeldl.DefaultClassifierVocab.SizeBytes,
				"memory_mb", modeldl.DefaultClassifier.Resources.MemoryMB, "cpu_cores", modeldl.DefaultClassifier.Resources.CPUCores)
			status, err = modeldl.DownloadClassifier(ctx, cfg.AIDefense.LocalModelDir)
		} else {
			status, err = modeldl.ClassifierStatus(cfg.AIDefense.LocalModelDir)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(status)
	case "openapi import":
		if flags.NArg() != 1 {
			return fmt.Errorf("usage: yingshield openapi import [-config PATH] FILE")
		}
		dir := resolveStateDir(cfg, *configPath)
		if dir == "" {
			return fmt.Errorf("offline OpenAPI import requires a persistent state_dir")
		}
		lock, err := statefile.Lock(dir)
		if err != nil {
			return fmt.Errorf("%w; use the panel to import into a running instance", err)
		}
		defer lock.Close()
		file, err := os.Open(flags.Arg(0))
		if err != nil {
			return err
		}
		defer file.Close()
		registry := endpoint.NewPersistentRegistry(endpoint.DefaultConfig(), dir)
		imported, err := registry.ImportOpenAPI(file)
		if err != nil {
			return err
		}
		return errors.Join(registry.Flush(), json.NewEncoder(stdout).Encode(map[string]int{"imported": imported}))
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}

type panelModels struct {
	dir       string
	mu        sync.Mutex
	running   bool
	lastError string
}

func newPanelModels(cfg config.AIDefenseConfig) panel.ModelManager {
	if cfg.ModelTier == config.AIModelSmallLLM {
		return nil
	}
	return &panelModels{dir: cfg.LocalModelDir}
}

func (m *panelModels) ModelStatus() panel.ModelStatus {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return panel.ModelStatus{Downloading: true}
	}
	lastError := m.lastError
	m.mu.Unlock()
	status, err := modeldl.ClassifierStatus(m.dir)
	if err != nil {
		lastError = err.Error()
	}
	return panel.ModelStatus{Ready: status.Ready, Error: lastError}
}

func (m *panelModels) StartModelDownload() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return false
	}
	m.running, m.lastError = true, ""
	go func() {
		_, err := modeldl.DownloadClassifier(context.Background(), m.dir)
		m.mu.Lock()
		defer m.mu.Unlock()
		if err != nil {
			m.lastError = err.Error()
		}
		m.running = false
	}()
	return true
}

func ruleExceptionsByID(exceptions []config.RuleException) map[string][]config.RuleException {
	byID := make(map[string][]config.RuleException)
	for _, exception := range exceptions {
		byID[exception.RuleID] = append(byID[exception.RuleID], exception)
	}
	return byID
}

func applyRuleExceptions(rc *core.RequestContext, exceptions map[string][]config.RuleException) {
	if len(exceptions) == 0 || (rc.EscapedPath != "" && rc.EscapedPath != rc.Path) {
		return
	}
	rc.RuleExcepted = func(module, ruleID string) bool {
		for _, exception := range exceptions[ruleID] {
			if exception.MatchesPath(rc.Path) {
				slog.Info("rule exception applied", "rule_id", ruleID, "module", module, "path_pattern", exception.PathPattern,
					"request_id", rc.ID, "host", rc.Host)
				return true
			}
		}
		return false
	}
}
