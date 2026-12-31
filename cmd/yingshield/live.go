package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/mc-yzy15/YingShield/internal/certmgr"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/panel"
)

// newLiveHandlers wires the runtime module for one process: it builds
// and activates the initial generation, points the coarse config
// store's live-change hook at the runtime, and returns the stable
// proxy/panel handlers whose current generation is swapped atomically.
func newLiveHandlers(cfg *config.Config, secret []byte, path string, state *runtimeState, files certificateSource) (http.Handler, http.Handler, *certmgr.Manager, *configStore, error) {
	var store *configStore
	var panelStore panel.ConfigStore
	if path != "" {
		store = newConfigStore(path, cfg)
		panelStore = store
	}
	rt := newRuntime(secret, state, files, panelStore)
	if err := rt.start(cfg); err != nil {
		return nil, nil, nil, nil, err
	}
	if store != nil {
		store.prepare = rt.reload
	}
	return rt.ProxyHandler(), rt.PanelHandler(), rt.CertificateManager(), store, nil
}

func watchConfigReload(ctx context.Context, store *configStore) func() {
	requests := make(chan os.Signal, 1)
	signal.Notify(requests, syscall.SIGHUP)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-requests:
				if _, err := store.ReloadConfig(); err != nil {
					slog.Error("configuration reload failed; previous configuration retained", "error", err)
				} else {
					slog.Info("configuration reloaded", "source", "SIGHUP")
				}
			}
		}
	}()
	return func() {
		cancel()
		signal.Stop(requests)
		<-done
	}
}
