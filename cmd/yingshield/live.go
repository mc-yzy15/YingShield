package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"sync/atomic"
	"syscall"

	"github.com/mc-yzy15/YingShield/internal/certmgr"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/proxy"
)

type handlerGeneration struct {
	proxy http.Handler
	panel http.Handler
}

func newLiveHandlers(cfg *config.Config, secret []byte, path string, state *runtimeState, files panel.CertificateProvider) (http.Handler, http.Handler, *certmgr.Manager, *configStore, error) {
	var current atomic.Pointer[handlerGeneration]
	var store *configStore
	var panelStore panel.ConfigStore
	if path != "" {
		store = newConfigStore(path, cfg)
		panelStore = store
	}
	proxyHandler, panelHandler, certs, err := buildGeneration(cfg, secret, state, panelStore, nil, files)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	current.Store(&handlerGeneration{proxy: proxyHandler, panel: panelHandler})
	if store != nil {
		store.prepare = func(previous, next *config.Config) (func(), error) {
			if err := validateLiveChange(previous, next); err != nil {
				return nil, err
			}
			proxyHandler, panelHandler, _, err := buildGeneration(next, secret, state, panelStore, certs, files)
			if err != nil {
				return nil, err
			}
			return func() { current.Store(&handlerGeneration{proxy: proxyHandler, panel: panelHandler}) }, nil
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current.Load().proxy.ServeHTTP(w, r)
		}), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current.Load().panel.ServeHTTP(w, r)
		}), certs, store, nil
}

func validateLiveChange(old, next *config.Config) error {
	switch {
	case old.Listen != next.Listen || old.TLSListen != next.TLSListen || old.PanelListen != next.PanelListen:
		return fmt.Errorf("listener address changes require a restart")
	case old.StateDir != next.StateDir || old.ChallengeSecret != next.ChallengeSecret || old.PanelToken != next.PanelToken:
		return fmt.Errorf("state_dir, challenge_secret and panel_token changes require a restart")
	case old.ACME != next.ACME || old.TLSFiles != next.TLSFiles || old.PanelTLS != next.PanelTLS || !reflect.DeepEqual(old.TLS, next.TLS):
		return fmt.Errorf("ACME and TLS configuration changes require a restart")
	case old.Alerts != next.Alerts:
		return fmt.Errorf("alerts configuration changes require a restart")
	case old.AIDefense.LocalModelDir != next.AIDefense.LocalModelDir:
		return fmt.Errorf("local model directory changes require a restart")
	case !reflect.DeepEqual(old.Zones, next.Zones) && (len(old.Zones) != 0 || len(next.Zones) != 0) && (old.TLSListen != "" || old.ACME.Enabled):
		return fmt.Errorf("site changes with TLS or ACME enabled require a restart")
	case proxy.HTTPServerSettings(old.Zones) != proxy.HTTPServerSettings(next.Zones):
		return fmt.Errorf("site changes that affect listener timeouts or header limits require a restart")
	}
	return nil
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
