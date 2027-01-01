package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/internal/aidefense"
	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/detect"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/localmodel"
	"github.com/mc-yzy15/YingShield/internal/ratelimit"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

type runtimeState struct {
	dir            string
	lease          *statefile.Lease
	lifecycle      context.Context
	registry       *endpoint.Registry
	events         *events.MemoryStore
	decoyEvents    *events.DecoyStore
	decoyBudget    *decoy.Budget
	canaries       *decoy.Canaries
	receiverBudget *decoy.Budget
	challenge      *challenge.Challenger
	startedAt      time.Time
	observability  *observability
	panelToken     string
	limits         map[core.ProtectionLevel]*ratelimit.Limiter
	detector       core.Module
	classifiers    map[config.AIModelTier]localmodel.Classifier
	ai             *aidefense.Module
	aiConfig       config.AIDefenseConfig
}

func resolveStateDir(cfg *config.Config, configPath string) string {
	if cfg.StateDir == "-" {
		return ""
	}
	dir := cfg.StateDir
	if dir == "" {
		dir = "yingshield-state"
	}
	if filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(filepath.Dir(configPath), dir)
}

func newRuntimeState(cfg *config.Config, secret []byte, dir string) *runtimeState {
	difficulty := presetFor(cfg.Level).difficulty
	state := &runtimeState{dir: dir, startedAt: time.Now(), panelToken: cfg.PanelToken, detector: detect.New(),
		limits: make(map[core.ProtectionLevel]*ratelimit.Limiter), classifiers: make(map[config.AIModelTier]localmodel.Classifier)}
	if dir == "" {
		state.registry = endpoint.NewRegistry(endpoint.DefaultConfig())
		state.events = events.NewMemoryStore(0)
		state.challenge = challenge.New(secret, difficulty)
	} else {
		state.registry = endpoint.NewPersistentRegistry(endpoint.DefaultConfig(), dir)
		state.events = events.NewPersistentStore(dir, 0)
		state.challenge = challenge.NewPersistent(secret, difficulty, dir)
	}
	state.observability = &observability{store: state.events}
	state.decoyBudget = decoy.NewBudget()
	state.receiverBudget = decoy.NewBudget()
	state.decoyEvents = &events.DecoyStore{}
	return state
}

func (state *runtimeState) limiter(level core.ProtectionLevel) *ratelimit.Limiter {
	if limiter := state.limits[level]; limiter != nil {
		return limiter
	}
	preset := presetFor(level)
	limiter := ratelimit.New(preset.rateLimit, preset.rateWindow)
	state.limits[level] = limiter
	return limiter
}

func (state *runtimeState) aiModule(cfg config.AIDefenseConfig) (*aidefense.Module, error) {
	if state.ai != nil && state.aiConfig == cfg {
		return state.ai, nil
	}
	module, err := aidefense.NewWithLocalClassifier(cfg, state.registry, func(cfg config.AIDefenseConfig) (localmodel.Classifier, error) {
		if classifier := state.classifiers[cfg.ModelTier]; classifier != nil {
			return classifier, nil
		}
		classifier, err := aidefense.NewLocalClassifier(cfg)
		if err == nil {
			state.classifiers[cfg.ModelTier] = classifier
		}
		return classifier, err
	})
	if err == nil {
		state.ai, state.aiConfig = module, cfg
	}
	return module, err
}

func panelToken(cfg *config.Config, dir string) (string, error) {
	if cfg.PanelToken != "" || cfg.PanelListen == "" {
		return cfg.PanelToken, nil
	}
	if dir == "" {
		return "", fmt.Errorf("panel_token required without a state directory")
	}
	path := filepath.Join(dir, "panel-token")
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return "", fmt.Errorf("persisted panel token must be a regular 0600 file: %s", path)
		}
		data, err := io.ReadAll(io.LimitReader(file, 65))
		if err == nil && len(data) == 64 {
			if _, err := hex.DecodeString(string(data)); err == nil {
				return string(data), nil
			}
		}
		return "", fmt.Errorf("persisted panel token is invalid: %s", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read persisted panel token: %w", err)
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	token := hex.EncodeToString(random)
	if err := statefile.Replace(path, func(writer io.Writer) error {
		_, err := io.WriteString(writer, token)
		return err
	}); err != nil {
		return "", fmt.Errorf("persist panel token: %w", err)
	}
	slog.Info("generated panel token", "file", path)
	return token, nil
}

func challengeSecret(cfg *config.Config, dir string) ([]byte, error) {
	if cfg.ChallengeSecret != "" {
		return []byte(cfg.ChallengeSecret), nil
	}
	path := filepath.Join(dir, "challenge-secret")
	if dir != "" {
		file, err := os.Open(path)
		if err == nil {
			data, readErr := io.ReadAll(io.LimitReader(file, 65))
			file.Close()
			if readErr != nil {
				return nil, readErr
			}
			if len(data) == 64 {
				if _, decodeErr := hex.DecodeString(string(data)); decodeErr == nil {
					return data, nil
				}
			}
			slog.Warn("invalid persisted challenge secret, rotating it")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	secret := []byte(hex.EncodeToString(random))
	if dir == "" {
		slog.Warn("persistence disabled and challenge_secret unset; verified cookies reset on restart")
	} else if err := statefile.Replace(path, func(writer io.Writer) error {
		_, err := writer.Write(secret)
		return err
	}); err != nil {
		return nil, fmt.Errorf("persist challenge secret: %w", err)
	}
	return secret, nil
}

func keepEndpointState(ctx context.Context, registry *endpoint.Registry) func() error {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := registry.Flush(); err != nil {
					slog.Error("cannot persist endpoint learning", "error", err)
				}
			}
		}
	}()
	return func() error {
		cancel()
		<-done
		return registry.Flush()
	}
}
