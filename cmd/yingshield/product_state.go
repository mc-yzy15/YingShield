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
	"time"

	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

type runtimeState struct {
	registry  *endpoint.Registry
	events    *events.MemoryStore
	challenge *challenge.Challenger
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
	if dir == "" {
		return &runtimeState{endpoint.NewRegistry(endpoint.DefaultConfig()), events.NewMemoryStore(0), challenge.New(secret, difficulty)}
	}
	return &runtimeState{endpoint.NewPersistentRegistry(endpoint.DefaultConfig(), dir), events.NewPersistentStore(dir, 0), challenge.NewPersistent(secret, difficulty, dir)}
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
