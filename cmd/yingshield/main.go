// Command yingshield is the YingShield Community Edition entrypoint:
// a single-binary, self-hosted WAF defending assets against
// AI-automated probing, scanning and attacks (including 0-days).
//
// Community Edition protects one zone with up to ten hostnames and
// exposes only coarse protection-level presets. Fine-grained settings
// and commercial modules live in a separate private repository and
// plug in through internal/core and internal/plugin contracts.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/detect"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/pipeline"
	"github.com/mc-yzy15/YingShield/internal/proxy"
	"github.com/mc-yzy15/YingShield/internal/ratelimit"
	"github.com/mc-yzy15/YingShield/internal/rules"
)

// version is overridden at release time via -ldflags -X main.version=...
var version = "0.1.0-dev"

const defaultConfigPath = "yingshield.json"

// levelPreset maps the coarse Community protection level to pipeline
// parameters. Fine-grained tuning is a commercial feature.
type levelPreset struct {
	scoreThreshold int
	rateLimit      int
	rateWindow     time.Duration
	difficulty     int
}

func presetFor(level core.ProtectionLevel) levelPreset {
	switch level {
	case core.LevelLow:
		return levelPreset{scoreThreshold: 80, rateLimit: 600, rateWindow: time.Minute, difficulty: 16}
	case core.LevelHigh:
		return levelPreset{scoreThreshold: 40, rateLimit: 180, rateWindow: time.Minute, difficulty: 20}
	case core.LevelUnderAttack:
		return levelPreset{scoreThreshold: 20, rateLimit: 60, rateWindow: time.Minute, difficulty: 22}
	default: // medium
		return levelPreset{scoreThreshold: 60, rateLimit: 300, rateWindow: time.Minute, difficulty: 18}
	}
}

// panelAdapter bridges events.MemoryStore to panel's small interfaces.
type panelAdapter struct{ store *events.MemoryStore }

func (a panelAdapter) Stats() panel.Stats {
	s := a.store.Stats()
	return panel.Stats{
		TotalRequests: int64(s.Recorded),
		Allowed:       int64(s.ByAction[core.ActionAllow.String()]),
		Blocked:       int64(s.ByAction[core.ActionBlock.String()]),
		Challenged:    int64(s.ByAction[core.ActionChallenge.String()]),
		RateLimited:   int64(s.ByAction[core.ActionRateLimit.String()]),
		Logged:        int64(s.ByAction[core.ActionLog.String()]),
	}
}

func (a panelAdapter) Events(limit int) []panel.Event {
	evts := a.store.Query(events.Filter{Limit: limit})
	out := make([]panel.Event, 0, len(evts))
	for i := len(evts) - 1; i >= 0; i-- { // newest first for the panel
		e := evts[i]
		out = append(out, panel.Event{
			Time: e.Time, Host: e.Host, ClientIP: e.IP, Method: e.Method,
			Path: e.Path, Action: e.Action.String(), Module: e.Module,
			RuleID: e.Rule, Reason: e.Reason, Score: e.Score,
		})
	}
	return out
}

// buildHandlers wires config into the proxy data plane and panel.
func buildHandlers(cfg *config.Config, secret []byte) (proxyHandler, panelHandler http.Handler) {
	preset := presetFor(cfg.Level)
	store := events.NewMemoryStore(0)
	challenger := challenge.New(secret, preset.difficulty)

	pipe := pipeline.New(
		rules.Default(),
		detect.New(),
		ratelimit.New(preset.rateLimit, preset.rateWindow),
	).WithOptions(pipeline.WithScoreThreshold(preset.scoreThreshold))

	inspect := func(ctx context.Context, rc *core.RequestContext) core.Decision {
		if cookie := cookieFromHeaders(rc.Headers); cookie != nil &&
			challenge.CheckCookie(secret, rc.Host, cookie) {
			rc.Verified = true
			decision := core.Decision{Action: core.ActionAllow, Module: "challenge", Reason: "verified cookie"}
			store.Record(rc, decision)
			return decision
		}
		decision := pipe.Inspect(ctx, rc)
		store.Record(rc, decision)
		return decision
	}

	proxyHandler = proxy.New(cfg.Zones, inspect, proxy.WithChallengeHandler(challenger))

	zone := ""
	if len(cfg.Zones) > 0 {
		zone = cfg.Zones[0].Zone
	}
	adapter := panelAdapter{store: store}
	panelHandler = panel.New(panel.Deps{
		Stats: adapter, Events: adapter, Zone: zone,
		Level: cfg.Level, Version: version,
	})
	return proxyHandler, panelHandler
}

func cookieFromHeaders(h http.Header) *http.Cookie {
	req := &http.Request{Header: h}
	cookie, err := req.Cookie(challenge.CookieName)
	if err != nil {
		return nil
	}
	return cookie
}

func loadConfig(path string, explicit bool) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			slog.Warn("no config file, using defaults with no protected zone", "path", path)
			return config.Defaults(), nil
		}
		return nil, err
	}
	return cfg, nil
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("yingshield", flag.ContinueOnError)
	fs.SetOutput(stdout)
	configPath := fs.String("config", defaultConfigPath, "path to JSON config file")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *showVersion {
		fmt.Fprintf(stdout, "yingshield %s\n", version)
		return nil
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})

	cfg, err := loadConfig(*configPath, explicit)
	if err != nil {
		return err
	}

	secret := []byte(cfg.ChallengeSecret)
	if len(secret) == 0 {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		secret = []byte(hex.EncodeToString(buf))
		slog.Warn("challenge_secret not set; generated ephemeral secret, verified cookies reset on restart")
	}

	proxyHandler, panelHandler := buildHandlers(cfg, secret)
	proxySrv := &http.Server{Addr: cfg.Listen, Handler: proxyHandler, ReadHeaderTimeout: 10 * time.Second}
	panelSrv := &http.Server{Addr: cfg.PanelListen, Handler: panelHandler, ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() {
		slog.Info("yingshield proxy listening", "addr", cfg.Listen, "level", cfg.Level, "zones", len(cfg.Zones), "version", version)
		errCh <- proxySrv.ListenAndServe()
	}()
	go func() {
		slog.Info("yingshield panel listening", "addr", cfg.PanelListen)
		errCh <- panelSrv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(shutdownCtx)
	_ = panelSrv.Shutdown(shutdownCtx)
	slog.Info("shutdown complete")
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "yingshield:", err)
		os.Exit(1)
	}
}
