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
	"strings"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/internal/aidefense"
	"github.com/mc-yzy15/YingShield/internal/certmgr"
	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/nginxmig"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/pipeline"
	"github.com/mc-yzy15/YingShield/internal/proxy"
	"github.com/mc-yzy15/YingShield/internal/rules"
	"github.com/mc-yzy15/YingShield/internal/statefile"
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
			Time: e.Time, RequestID: e.RequestID, Zone: e.Zone, Host: e.Host, ClientIP: e.IP, Method: e.Method,
			Path: e.Path, Action: e.Action.String(), Module: e.Module,
			RuleID: e.Rule, Reason: e.Reason, Score: e.Score,
		})
	}
	return out
}

// aiStatusAdapter bridges the AI-defense module plus its config
// preset to panel.AIStatusProvider. It is always wired, even when
// AI defense is off (module nil), so the panel reports an explicit
// "off" instead of "not wired". Safe for concurrent use: cfg is an
// immutable copy and the module's stats/registry reads are locked.
type aiStatusAdapter struct {
	cfg    config.AIDefenseConfig
	module *aidefense.Module // nil when AI defense is disabled/off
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
	if a.module == nil {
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

func buildGeneration(cfg *config.Config, secret []byte, state *runtimeState, configDeps panel.ConfigStore, certs *certmgr.Manager, certificates panel.CertificateProvider, generation *handlerGeneration) (http.Handler, http.Handler, *certmgr.Manager, error) {
	preset := presetFor(cfg.Level)
	store, challenger := state.events, state.challenge

	// Shared module instances: verified and unverified traffic draw
	// from the same rate-limit buckets, so solving a challenge does
	// not double a client's quota.
	ownRules, crsModule, err := loadRuleModules(cfg, func() (core.Module, int, error) {
		engine, err := crsdata.Engine(10)
		if err != nil {
			return nil, 0, err
		}
		return engine, engine.Rules(), nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	crsModule, ruleStatus, signedBaseline := runtimeRules(cfg, state.dir, crsModule)
	generation.ruleUpdates = ruleStatus
	limiter := state.limiter(cfg.Level)
	ai, err := state.aiModule(cfg.AIDefense)
	if err != nil {
		return nil, nil, nil, err
	}
	var aiModule core.Module
	if ai != nil {
		aiModule = ai
		slog.Info("AI defense enabled", "provider", ai.ProviderName(),
			"resources", cfg.AIDefense.ResourceSummary())
	}
	modules := assembleModules(ownRules, state.detector, limiter, crsModule, aiModule)
	pipe := pipeline.New(modules...).WithOptions(pipeline.WithScoreThreshold(preset.scoreThreshold))
	exceptions := ruleExceptionsByID(cfg.RuleExceptions)

	inspect := func(ctx context.Context, rc *core.RequestContext) core.Decision {
		applyRuleExceptions(rc, exceptions)
		if cookie := cookieFromHeaders(rc.Headers); cookie != nil &&
			(!cfg.ChallengeBrowserSignals || !challenge.IsProofCookie(cookie)) &&
			challenge.CheckCookie(secret, rc.Host, cookie) {
			rc.Verified = true
			decision := inspectVerified(ctx, rc, ownRules, limiter, crsModule, aiModule)
			state.observability.record(rc, decision)
			return decision
		}
		decision := pipe.Inspect(ctx, rc)
		state.observability.record(rc, decision)
		return decision
	}

	proxyOpts := []proxy.Option{
		proxy.WithChallengeHandler(challenger.HandlerForPolicy(preset.difficulty, cfg.ChallengeBrowserSignals)),
		proxy.WithChallengeVerificationLimit(limiter.Inspect),
		proxy.WithMaxBodyInspectBytes(int64(cfg.BodyInspectLimitBytes())),
	}
	if ai != nil {
		// Post-response feedback: pentest chain scoring plus
		// status-aware endpoint learning (ObserveWithStatus).
		// Only wired when AI defense is on; when it is off there
		// is no tracker and the proxy leaves the ResponseWriter
		// unwrapped. PostResponse is nil-safe regardless.
		proxyOpts = append(proxyOpts, proxy.WithPostResponse(ai.PostResponse))
	}
	if cfg.TrustProxy {
		hops := cfg.TrustedProxyHops
		if hops <= 0 {
			hops = 1
		}
		proxyOpts = append(proxyOpts, proxy.WithTrustedProxyHops(hops))
		if prefixes, err := cfg.TrustedProxyPrefixes(); err == nil && len(prefixes) > 0 {
			proxyOpts = append(proxyOpts, proxy.WithTrustedProxyCIDRs(prefixes))
		} else if err != nil {
			return nil, nil, nil, err
		} else {
			slog.Warn("trust_proxy is on without trusted_proxy_cidrs: any peer that can reach the listen port can assert X-Forwarded-For; set trusted_proxy_cidrs to your proxy/CDN ranges")
		}
	}
	if cfg.StrictBodyInspection {
		proxyOpts = append(proxyOpts, proxy.WithStrictBodyInspection(true))
	}
	proxyOpts = append(proxyOpts, proxy.WithUpstreamDialGuard(ownListenerDialGuard(cfg)))
	generation.health = proxy.NewHandler(cfg.Zones, inspect, proxyOpts...)
	proxyHandler := cfg.TLS.Policy().Middleware(generation.health)
	for _, warning := range cfg.TLS.Warnings() {
		slog.Warn("tls policy weakened by configuration", "detail", warning)
	}

	// ACME certificate automation, when enabled: the manager's
	// HTTP-01 handler sits in front of the proxy pipeline (only a
	// live challenge token path is intercepted), its inventory
	// feeds the panel certificate module, and run() drives its
	// renewal loop. A construction failure (cache dir, EAB key)
	// fails startup closed rather than silently serving without
	// the certificates the operator configured.
	if cfg.ACME.Enabled {
		if certs == nil {
			certs, err = certmgr.New(cfg.ACME, protectedHosts(cfg))
			if err != nil {
				return nil, nil, nil, err
			}
			slog.Info("ACME enabled", "ca", cfg.ACME.CA, "challenge", cfg.ACME.Challenge,
				"hosts", certs.Hosts(), "cache_dir", cfg.ACME.CacheDir)
			if cfg.TLSListen == "" {
				slog.Warn("ACME issues certificates, but tls_listen is not configured")
			}
		}
		proxyHandler = certs.HTTPHandler(proxyHandler)
		certificates = certAdapter{manager: certs}
	}

	geoProvider, err := buildGeo(cfg, store)
	if err != nil {
		return nil, nil, nil, err
	}

	zone := ""
	if len(cfg.Zones) > 0 {
		zone = cfg.Zones[0].Zone
	}
	adapter := panelAdapter{store: store}
	ownCount, crsCount, crsVersion := ruleCounts(ownRules, crsModule)
	if signedBaseline != nil {
		crsCount, crsVersion = signedBaseline.RuleCount, signedBaseline.CRSVersion
	}
	ruleset := string(cfg.Ruleset)
	if ruleset == "" {
		ruleset = string(config.RulesetFiltered)
	}
	var reload func() (panel.ConfigApplyResult, error)
	if store, ok := configDeps.(*configStore); ok {
		reload = store.ReloadConfig
	}
	panelHandler := panel.New(panel.Deps{
		Stats: adapter, Events: adapter, Metrics: state.observability,
		// Always wired (module may be nil when AI is off) so the
		// panel shows off/running/degraded, never "not wired".
		AI:            aiStatusAdapter{cfg: cfg.AIDefense, module: ai},
		Endpoints:     endpointAdapter{registry: state.registry},
		ImportOpenAPI: state.registry.ImportOpenAPI,
		Models:        newPanelModels(cfg.AIDefense),
		System: systemAdapter{
			version:        version,
			startedAt:      state.startedAt,
			listen:         cfg.Listen,
			panelListen:    cfg.PanelListen,
			ruleset:        ruleset,
			preset:         preset,
			ownRules:       ownCount,
			crsRules:       crsCount,
			crsVersion:     crsVersion,
			store:          store,
			health:         generation.health.UpstreamHealth,
			browserSignals: cfg.ChallengeBrowserSignals,
			ruleUpdates:    ruleStatus,
		},
		Config:       configDeps,
		ReloadConfig: reload,
		MigrationPreview: func(path string) (any, error) {
			return nginxmig.ParseFileWithOptions(path, nginxmig.ParseOptions{ConfineToRoot: true, AllowSelfSigned: cfg.TLS.AllowSelfSigned})
		},
		Certificates: certificates,
		// Geo is offline by default (operator-supplied DB-IP
		// Lite CSV); nil when off or no database is configured,
		// and the panel says so. Online providers exist only as
		// explicit operator opt-ins (see geo_wiring.go).
		Geo: geoProvider,
		// Series stays nil on purpose: no persistent time-series
		// store is wired, so the panel derives labelled hourly
		// buckets from the recent-events sample.
		Zone:  zone,
		Level: cfg.Level, Version: version, AuthToken: state.panelToken,
	})
	return proxyHandler, panelHandler, certs, nil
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
//
// Order matches the unverified pipeline (see assembleModules): own
// rules, then the rate limiter, then CRS — a verified client over
// its limit is rejected before CRS spends CPU on it, exactly like
// an unverified one. Any of ownRules/crsModule may be nil
// (ruleset:"off").
func inspectVerified(ctx context.Context, rc *core.RequestContext, ownRules, limiter, crsModule, aiModule core.Module) core.Decision {
	if ownRules != nil {
		ruleDecision := ownRules.Inspect(ctx, rc)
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
	if crsModule != nil {
		crsDecision := crsModule.Inspect(ctx, rc)
		rc.Decisions = append(rc.Decisions, crsDecision)
		if crsDecision.Action == core.ActionBlock {
			return crsDecision
		}
	}
	// AI defense block verdicts also survive verification: a PoW
	// cookie satisfies the human challenge, it does not disable
	// unknown-API blocking or high-confidence AI blocks. Challenge
	// verdicts from AI are treated as satisfied (no re-challenge
	// loop), exactly like rule-level challenges.
	if aiModule != nil {
		aiDecision := aiModule.Inspect(ctx, rc)
		rc.Decisions = append(rc.Decisions, aiDecision)
		if aiDecision.Action == core.ActionBlock {
			return aiDecision
		}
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
	cfg, err := config.Load(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			slog.Warn("no config file, using defaults with no protected zone", "path", path)
			cfg = config.Defaults()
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
	if len(args) > 0 && (args[0] == "model" || args[0] == "openapi" || args[0] == "rules") {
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
		if fs.Arg(0) == "model" || fs.Arg(0) == "openapi" || fs.Arg(0) == "rules" {
			command := fs.Args()
			if fs.NArg() >= 2 && *configPath != defaultConfigPath {
				command = append([]string{fs.Arg(0), fs.Arg(1), "-config=" + *configPath}, command[2:]...)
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
	if dir != "" {
		lock, err := statefile.Lock(dir)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	secret, err := challengeSecret(cfg, dir)
	if err != nil {
		return err
	}
	if len(secret) > 0 && len(secret) < 32 {
		slog.Warn("challenge_secret is short; use at least 32 random characters — it signs verified cookies", "length", len(secret))
	}
	state := newRuntimeState(cfg, secret, dir)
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
	var fileCerts panel.CertificateProvider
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
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "yingshield:", err)
		os.Exit(1)
	}
}
