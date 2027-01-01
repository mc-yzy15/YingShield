// Command yingshield is the YingShield Community Edition entrypoint:
// a single-binary, self-hosted WAF defending assets against
// AI-automated probing, scanning and attacks (including 0-days).
//
// Community Edition protects one zone with up to ten hostnames and
// exposes only coarse protection-level presets. Fine-grained settings
// and commercial modules live in a separate private repository and
// plug in through internal/plugin and decoyplugin contracts.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/aidefense"
	"github.com/mc-yzy15/YingShield/internal/certmgr"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/proxy"
	"github.com/mc-yzy15/YingShield/internal/rules"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

// version is overridden at release time via -ldflags -X main.version=...
var version = "0.1.0-dev"

var runtimeDecoyTuning decoyplugin.DecoyTuningProvider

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
type panelAdapter struct {
	store  *events.MemoryStore
	decoys *events.DecoyStore
}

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
	decoys := a.decoys.Query(limit)
	out := make([]panel.Event, 0, len(evts)+len(decoys))
	for index := len(evts) - 1; index >= 0; index-- {
		out = append(out, panelEvent(evts[index]))
	}
	for index := len(decoys) - 1; index >= 0; index-- {
		event := decoys[index]
		item := panelEvent(event.Event)
		item.Template, item.Source, item.ShadowScore = event.Template, event.Source, event.ShadowScore
		item.Batch, item.Fingerprint = event.Batch, event.Fingerprint
		item.Priority, item.PersistenceFailed = event.Priority, event.PersistenceFailed
		out = append(out, item)
	}
	if len(decoys) > 0 {
		slices.SortStableFunc(out, func(first, second panel.Event) int { return second.Time.Compare(first.Time) })
		if limit > 0 && len(out) > limit {
			out = out[:limit]
		}
	}
	return out
}

func panelEvent(event events.Event) panel.Event {
	return panel.Event{
		Time: event.Time, RequestID: event.RequestID, Zone: event.Zone, Host: event.Host, ClientIP: event.IP,
		Method: event.Method, Path: event.Path, Action: event.Action.String(), Module: event.Module,
		RuleID: event.Rule, Reason: event.Reason, Score: event.Score,
	}
}

// aiStatusAdapter bridges the AI-defense module plus its config
// preset into the panel's runtime snapshot. It is always wired,
// even when AI inspection is off, so the panel reports an explicit
// "off" instead of "not wired". Safe for concurrent use: cfg is an
// immutable copy and the module's stats/registry reads are locked.
type aiStatusAdapter struct {
	cfg    config.AIDefenseConfig
	module *aidefense.Module // nil only when module construction failed
}

func (a aiStatusAdapter) AIStatus() panel.AIStatus {
	mode := a.cfg.Mode
	if mode == "" {
		mode = config.AIModeLocal // config.normalize default
	}
	status := panel.AIStatus{
		Configured:       true,
		Enabled:          a.cfg.Active(),
		Mode:             string(mode),
		UnknownAPIPolicy: string(a.cfg.UnknownAPIPolicy),
		ResourceSummary:  a.cfg.ResourceSummary(),
	}
	if a.module == nil || !a.cfg.Active() {
		return status // off: no provider, model or counters to report
	}
	stats := a.module.AIStats()
	status.Provider = a.module.ProviderName()
	status.FailMode = stats.FailMode
	status.Triggered = stats.Triggered
	status.Calls = stats.Calls
	status.CacheHits = stats.CacheHits
	status.BudgetRejected = stats.BudgetRejected
	status.Errors = stats.Errors
	status.Timeouts = stats.Timeouts
	status.Blocks = stats.Blocks
	status.Challenges = stats.Challenges
	status.CacheEntries = stats.CacheEntries
	endpoints := a.module.Registry().Stats()
	status.EndpointCount = endpoints.Endpoints
	status.ShadowEndpointCount = endpoints.Candidates

	switch mode {
	case config.AIModeCloud:
		// The cloud model is Yingguang-provided; its exact version
		// is provider-side, so it is honestly reported unpinned.
		status.Model = "Yingguang-provided cloud model"
	default: // local
		tier := a.cfg.ModelTier
		if tier == "" {
			tier = config.AIModelClassifier
		}
		// ModelPinned stays false: no local model is pinned or
		// downloaded yet (see Degraded below).
		status.Model = string(tier)
	}
	// Degraded is derived from the provider actually serving
	// inspections, not the configured mode: local mode runs the
	// real ONNX classifier only when the yingshield_ort build,
	// model and vocab are all present, and otherwise the labelled
	// heuristic fallback (localmodel.NewOrHeuristic bakes the
	// reason into the provider name). The panel must say degraded,
	// never "running" a model that is not there. The provider
	// name is the reason — it already states what serves and why.
	if strings.Contains(stats.Provider, "heuristic") ||
		strings.Contains(stats.Provider, "degraded") {
		status.Degraded = true
		// Full detail from ProviderName; stats.Provider is the
		// same name truncated to 64 runes by aicheck.
		status.DegradedReason = a.module.ProviderName()
		if strings.Contains(stats.Provider, "heuristic") {
			status.DegradedReason +=
				"; heuristic confidence is capped so it cannot block alone"
		}
	}
	return status
}

// loadRuleModules builds the own-rules and CRS modules for the
// configured ruleset preset: "filtered" (default) runs YingShield's
// own rules plus the filtered OWASP CRS subset; "off" disables both.
// CRS block threshold 10 anomaly points = mapped score 100
// (docs/CRS-STRATEGY.md §5): a single critical scores 50 and needs a
// second signal or behaviour-chain score to block.
//
// A CRS load failure is a startup failure (fail-closed): the
// embedded subset failing to load or compile is a build defect, and
// serving without the CRS layer the operator configured would
// silently gut protection. Only an explicit ruleset:"off" runs
// without CRS. loadCRS is a seam for tests; production passes
// crsdata.Engine adapted to also report the rule count.
func loadRuleModules(cfg *config.Config, loadCRS func() (core.Module, int, error)) (ownRules, crsModule core.Module, err error) {
	if cfg.Ruleset == config.RulesetOff {
		slog.Info("ruleset off: own rules and CRS subset disabled by config")
		return nil, nil, nil
	}
	crsModule, ruleCount, err := loadCRS()
	if err != nil {
		return nil, nil, fmt.Errorf("load embedded CRS subset (CRS %s): %w; refusing to start without it (set ruleset:\"off\" to run without CRS deliberately)", crsdata.CRSVersion, err)
	}
	slog.Info("embedded CRS subset loaded", "crs_version", crsdata.CRSVersion, "rules", ruleCount)
	return rules.Default(), crsModule, nil
}

// assembleModules fixes the pipeline execution order:
//
//	own rules -> detect -> rate limit -> CRS -> AI defense
//
// The rate limiter sits before CRS (and AI defense) so a
// rate-limited request is rejected before it can consume CRS CPU:
// CRS evaluation is the expensive step (124 rules over every
// variable value; ~20 KB of cookies cost ~140 ms in review H1), so
// every request that reaches it must first have paid a rate-limit
// token. That also means CRS-blocked or score-challenged requests
// now count against the quota — previously they short-circuited
// before the limiter, which left CRS CPU per source IP unbounded.
// Rejected requests still consume no tokens, and existing buckets
// keep their quota; only the excess request is refused.
//
// Own rules and detect stay ahead of the limiter: both are cheap
// and bounded (substring shapes; capped argument scan), own-rule
// hard blocks keep their exact 403 semantics without eating quota,
// and detect's behaviour chain must keep seeing flood traffic to
// score it. Within the limit every module still runs and scores
// exactly as before, so score-threshold challenges are unchanged;
// only over-limit requests change verdict (429 instead of whatever
// CRS/AI would have decided). Nil modules are dropped.
func assembleModules(ownRules, detector, limiter, crs, ai core.Module) []core.Module {
	modules := make([]core.Module, 0, 5)
	for _, m := range []core.Module{ownRules, detector, limiter, crs, ai} {
		if m != nil {
			modules = append(modules, m)
		}
	}
	return modules
}

func buildHandlers(cfg *config.Config, secret []byte, configPath string) (proxyHandler, panelHandler http.Handler, certs *certmgr.Manager, err error) {
	proxyHandler, panelHandler, certs, _, err = newLiveHandlers(cfg, secret, configPath, newRuntimeState(cfg, secret, ""), nil)
	return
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
func newServers(cfg *config.Config, proxyHandler, panelHandler http.Handler, proxyTLS, panelTLS *tls.Config) (proxySrv, tlsSrv, panelSrv *http.Server) {
	settings := proxy.HTTPServerSettings(cfg.Zones)
	proxySrv = &http.Server{
		Addr:              cfg.Listen,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    256 << 10,
	}
	if settings.ReadHeaderTimeout > 0 {
		proxySrv.ReadHeaderTimeout = settings.ReadHeaderTimeout
	}
	if settings.MaxHeaderBytes > 0 {
		proxySrv.MaxHeaderBytes = settings.MaxHeaderBytes
	}
	if settings.IdleTimeout > 0 {
		proxySrv.IdleTimeout = settings.IdleTimeout
	}
	if cfg.TLSListen != "" && proxyTLS != nil {
		tlsSrv = &http.Server{
			Addr:              cfg.TLSListen,
			Handler:           proxyHandler,
			TLSConfig:         proxy.TLSConfigForZones(cfg.Zones, proxyTLS),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    256 << 10,
		}
	}
	if cfg.PanelListen == "" {
		return proxySrv, tlsSrv, nil
	}
	panelSrv = &http.Server{
		Addr:              cfg.PanelListen,
		Handler:           panelHandler,
		TLSConfig:         panelTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return proxySrv, tlsSrv, panelSrv
}

// isLoopbackListen reports whether addr binds only loopback. Empty
// host, wildcards, hostnames and non-loopback IPs are all treated as
// exposed: anything that is not provably loopback must be called
// out (config.Validate additionally requires a panel_token there).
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
		go func(b bound) {
			if b.srv.TLSConfig != nil {
				errCh <- b.srv.ServeTLS(b.ln, "", "")
				return
			}
			errCh <- b.srv.Serve(b.ln)
		}(b)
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
	cfg, err := config.LoadWithDecoyTuning(path, runtimeDecoyTuning)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			slog.Warn("no config file, using defaults with no protected zone", "path", path)
			cfg = config.DefaultsWithDecoyTuning(runtimeDecoyTuning)
			return cfg, cfg.Validate()
		}
		return nil, err
	}
	return cfg, nil
}

func run(args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "migrate" {
		return runMigrate(args[1:], stdout)
	}
	if len(args) > 0 && isProductCommand(args[0]) {
		return runProductCommand(args, stdout)
	}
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
		if isProductCommand(fs.Arg(0)) {
			command := fs.Args()
			optionIndex := 2
			if fs.Arg(0) == "decoy" {
				optionIndex = 3
				if fs.Arg(1) == "receiver" && (len(command) == 2 || strings.HasPrefix(fs.Arg(2), "-")) {
					command = append([]string{"decoy", "receiver", "status"}, command[2:]...)
				}
			}
			if len(command) >= optionIndex && *configPath != defaultConfigPath {
				command = slices.Insert(slices.Clone(command), optionIndex, "-config="+*configPath)
			}
			return runProductCommand(command, stdout)
		}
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
	} else if !isLoopbackListen(cfg.PanelListen) && !cfg.PanelTLS.Enabled() {
		slog.Warn("panel is bound beyond loopback over plain HTTP: the panel_token will travel unencrypted; put the panel behind TLS or an SSH tunnel, or bind it to loopback", "addr", cfg.PanelListen)
	}

	dir := resolveStateDir(cfg, *configPath)
	var lease *statefile.Lease
	if dir != "" {
		lease, err = statefile.Acquire(dir)
		if err != nil {
			return err
		}
		defer lease.Close()
	}
	secret, err := challengeSecret(cfg, dir)
	if err != nil {
		return err
	}
	if len(secret) > 0 && len(secret) < 32 {
		slog.Warn("challenge_secret is short; use at least 32 random characters — it signs verified cookies", "length", len(secret))
	}
	state := newRuntimeState(cfg, secret, dir)
	state.lease = lease
	state.panelToken, err = panelToken(cfg, dir)
	if err != nil {
		return err
	}
	base := filepath.Dir(*configPath)
	policy := cfg.TLS.Policy()
	proxyTLS, leaf, err := loadFileTLS(cfg.TLSFiles, protectedHosts(cfg), policy, base)
	if err != nil {
		return fmt.Errorf("tls_files: %w", err)
	}
	panelTLS, _, err := loadFileTLS(cfg.PanelTLS, []string{cfg.PanelTLS.Hostname}, policy, base)
	if err != nil {
		return fmt.Errorf("panel_tls: %w", err)
	}
	var fileCerts certificateSource
	if leaf != nil {
		fileCerts = fileCertificate{leaf: leaf}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	state.lifecycle = ctx
	proxyHandler, panelHandler, certs, store, err := newLiveHandlers(cfg, secret, *configPath, state, fileCerts)
	if err != nil {
		return err
	}
	if certs != nil {
		proxyTLS = policy.ServerTLSConfig(certs.TLSConfig())
	}
	proxySrv, tlsSrv, panelSrv := newServers(cfg, proxyHandler, panelHandler, proxyTLS, panelTLS)

	stopReload := watchConfigReload(ctx, store)
	defer stopReload()
	flush := keepEndpointState(ctx, state.registry)
	go state.observability.runAlerts(ctx, cfg.Alerts)

	if certs != nil {
		// Issuance/renewal loop: immediate pass, then hourly;
		// per-host backoff inside the manager keeps failures from
		// hammering the CA.
		go certs.Run(ctx)
	}

	slog.Info("yingshield starting", "proxy_addr", cfg.Listen, "tls_addr", cfg.TLSListen, "panel_addr", cfg.PanelListen, "level", cfg.Level, "zones", len(cfg.Zones), "version", version)
	serveErr := serveServers(ctx, stop, proxySrv, tlsSrv, panelSrv)
	return errors.Join(serveErr, flush())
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
		slog.Warn("config file is group/world-accessible; use chmod 600 if it contains inline secrets", "path", path, "perm", perm.String())
	}
}

func main() {
	var err error
	moduleTrustVerifier, err = modtrust.EmbeddedVerifier()
	if err != nil {
		fmt.Fprintln(os.Stderr, "yingshield:", err)
		os.Exit(1)
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "yingshield:", err)
		os.Exit(1)
	}
}
