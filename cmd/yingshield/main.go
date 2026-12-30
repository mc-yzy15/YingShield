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
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/internal/aidefense"
	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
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

	// Shared module instances: verified and unverified traffic draw
	// from the same rate-limit buckets, so solving a challenge does
	// not double a client's quota.
	// Ruleset preset: "filtered" (default) runs YingShield's own
	// rules plus the filtered OWASP CRS subset; "off" disables both.
	// CRS block threshold 10 anomaly points = mapped score 100
	// (docs/CRS-STRATEGY.md §5): a single critical scores 50 and
	// needs a second signal or behaviour-chain score to block.
	var ruleModules []core.Module
	if cfg.Ruleset != config.RulesetOff {
		ruleModules = append(ruleModules, rules.Default())
		if crsEngine, err := crsdata.Engine(10); err == nil {
			ruleModules = append(ruleModules, crsEngine)
		} else {
			// Embedded data failing to compile is a build defect;
			// fail loud in logs but keep serving with own rules.
			slog.Error("embedded CRS subset failed to load", "err", err)
		}
	}
	limiter := ratelimit.New(preset.rateLimit, preset.rateWindow)
	modules := append(append([]core.Module{}, ruleModules...), detect.New(), limiter)
	if ai := aidefense.New(cfg.AIDefense); ai != nil {
		modules = append(modules, ai)
		slog.Info("AI defense enabled", "provider", ai.ProviderName(),
			"resources", cfg.AIDefense.ResourceSummary())
	}
	pipe := pipeline.New(modules...).WithOptions(pipeline.WithScoreThreshold(preset.scoreThreshold))

	inspect := func(ctx context.Context, rc *core.RequestContext) core.Decision {
		if cookie := cookieFromHeaders(rc.Headers); cookie != nil &&
			challenge.CheckCookie(secret, rc.Host, cookie) {
			rc.Verified = true
			decision := inspectVerified(ctx, rc, ruleModules, limiter)
			store.Record(rc, decision)
			return decision
		}
		decision := pipe.Inspect(ctx, rc)
		store.Record(rc, decision)
		return decision
	}

	proxyOpts := []proxy.Option{
		proxy.WithChallengeHandler(challenger),
		proxy.WithMaxBodyInspectBytes(int64(cfg.BodyInspectLimitBytes())),
	}
	if cfg.TrustProxy {
		hops := cfg.TrustedProxyHops
		if hops <= 0 {
			hops = 1
		}
		proxyOpts = append(proxyOpts, proxy.WithTrustedProxyHops(hops))
	}
	proxyHandler = proxy.New(cfg.Zones, inspect, proxyOpts...)

	zone := ""
	if len(cfg.Zones) > 0 {
		zone = cfg.Zones[0].Zone
	}
	adapter := panelAdapter{store: store}
	panelHandler = panel.New(panel.Deps{
		Stats: adapter, Events: adapter, Zone: zone,
		Level: cfg.Level, Version: version, AuthToken: cfg.PanelToken,
	})
	return proxyHandler, panelHandler
}

// inspectVerified is the narrowed bypass for clients holding a valid
// challenge cookie. Solving a PoW proves CPU was spent, not that the
// client is benign, so a verified cookie must never be a free pass:
// hard rule blocks (e.g. .env probes, injection shapes) and rate
// limits still apply. What verification does skip is behaviour-chain
// scoring and score-threshold challenges — re-challenging a client
// that just solved one would loop — and rule-level Challenge actions
// are treated as satisfied. Rule Log/score decisions are recorded on
// rc for the event log but do not enforce.
func inspectVerified(ctx context.Context, rc *core.RequestContext, ruleModules []core.Module, limiter core.Module) core.Decision {
	for _, ruleEngine := range ruleModules {
		ruleDecision := ruleEngine.Inspect(ctx, rc)
		rc.Decisions = append(rc.Decisions, ruleDecision)
		if ruleDecision.Action == core.ActionBlock {
			return ruleDecision
		}
	}
	limitDecision := limiter.Inspect(ctx, rc)
	rc.Decisions = append(rc.Decisions, limitDecision)
	if limitDecision.Action == core.ActionRateLimit {
		return limitDecision
	}
	return core.Decision{Action: core.ActionAllow, Module: "challenge", Reason: "verified cookie (rules and rate limit still applied)"}
}

func cookieFromHeaders(h http.Header) *http.Cookie {
	req := &http.Request{Header: h}
	cookie, err := req.Cookie(challenge.CookieName)
	if err != nil {
		return nil
	}
	return cookie
}

// newServers builds the proxy and panel servers with slowloris
// defences. The proxy deliberately has no WriteTimeout and no
// whole-request ReadTimeout: it fronts streaming (SSE/LLM) and
// long-upload upstreams, and a fixed cap would sever legitimate
// traffic; header trickle and idle keep-alives — the cheap
// slowloris vectors — are bounded instead. The panel serves only
// small local pages, so it gets strict timeouts across the board.
// A nil panel server means the panel is disabled (empty
// panel_listen); it must never fall through to http.Server's
// default ":http" on all interfaces.
func newServers(cfg *config.Config, proxyHandler, panelHandler http.Handler) (proxySrv, panelSrv *http.Server) {
	proxySrv = &http.Server{
		Addr:              cfg.Listen,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    256 << 10,
	}
	if cfg.PanelListen == "" {
		return proxySrv, nil
	}
	panelSrv = &http.Server{
		Addr:              cfg.PanelListen,
		Handler:           panelHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return proxySrv, panelSrv
}

// isLoopbackListen reports whether addr binds only loopback. Empty
// host, wildcards, hostnames and non-loopback IPs are all treated as
// exposed: the panel has no authentication yet, so anything that is
// not provably loopback must be called out.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// serveServers binds every listener before serving any of them, so a
// bind failure (port taken, proxy/panel address collision that
// string comparison missed) fails startup cleanly instead of
// leaving a half-up process. On shutdown signal or a serve error it
// gracefully drains the rest, force-closing whatever outlives the
// drain deadline, and reports shutdown failures instead of
// swallowing them. A second signal during drain restores the
// default disposition via stop, so an impatient operator can kill.
func serveServers(ctx context.Context, stop context.CancelFunc, servers ...*http.Server) error {
	type bound struct {
		srv *http.Server
		ln  net.Listener
	}
	var boundServers []bound
	for _, srv := range servers {
		if srv == nil {
			continue
		}
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			for _, b := range boundServers {
				_ = b.ln.Close()
			}
			return fmt.Errorf("listen %s: %w", srv.Addr, err)
		}
		boundServers = append(boundServers, bound{srv, ln})
	}

	errCh := make(chan error, len(boundServers))
	for _, b := range boundServers {
		go func(b bound) { errCh <- b.srv.Serve(b.ln) }(b)
	}

	var serveErr error
	select {
	case <-ctx.Done():
		slog.Info("shutting down")
		stop() // second signal now terminates immediately
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, b := range boundServers {
		if err := b.srv.Shutdown(shutdownCtx); err != nil {
			slog.Warn("graceful shutdown incomplete, force-closing", "addr", b.srv.Addr, "err", err)
			_ = b.srv.Close()
		}
	}
	slog.Info("shutdown complete")
	return serveErr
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
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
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
	for _, warning := range cfg.Warnings {
		slog.Warn("community limit", "detail", warning)
	}
	warnConfigPermissions(*configPath)
	if len(cfg.Zones) == 0 {
		slog.Warn("no zone configured; proxy will 404 every host until a zone is added")
	}
	if cfg.PanelListen == "" {
		slog.Info("panel disabled (panel_listen is empty)")
	} else if !isLoopbackListen(cfg.PanelListen) {
		slog.Warn("panel is bound beyond loopback and has no authentication; anyone who can reach it can read stats and events", "addr", cfg.PanelListen)
	}

	secret := []byte(cfg.ChallengeSecret)
	if len(secret) > 0 && len(secret) < 32 {
		slog.Warn("challenge_secret is short; use at least 32 random characters — it signs verified cookies", "length", len(secret))
	}
	if len(secret) == 0 {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		secret = []byte(hex.EncodeToString(buf))
		slog.Warn("challenge_secret not set; generated ephemeral secret, verified cookies reset on restart")
	}

	proxyHandler, panelHandler := buildHandlers(cfg, secret)
	proxySrv, panelSrv := newServers(cfg, proxyHandler, panelHandler)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	slog.Info("yingshield starting", "proxy_addr", cfg.Listen, "panel_addr", cfg.PanelListen, "level", cfg.Level, "zones", len(cfg.Zones), "version", version)
	return serveServers(ctx, stop, proxySrv, panelSrv)
}

// warnConfigPermissions flags a group/world-readable config file: it
// may carry challenge_secret, and anyone who reads it can forge
// verified cookies.
func warnConfigPermissions(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return // missing default config already warned about
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		slog.Warn("config file is group/world-accessible; chmod 600 it if it contains challenge_secret", "path", path, "perm", perm.String())
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "yingshield:", err)
		os.Exit(1)
	}
}
