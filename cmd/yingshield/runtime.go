package main

// Runtime module: one owner for what a live generation is and for
// the rules that let a configuration change take effect without a
// restart. build(cfg) assembles a complete generation (proxy
// pipeline, panel handler with its adapters, health handle); reload
// validates the restart boundary, guards the signed rule stream, and
// returns the commit that swaps the new generation in atomically.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sync/atomic"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/certmgr"
	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/nginxmig"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/pipeline"
	"github.com/mc-yzy15/YingShield/internal/proxy"
)

// generation is one immutable assembly of the running proxy and
// panel handlers built from a config snapshot. Live reload builds a
// replacement generation and swaps it in atomically; in-flight
// requests keep using the generation they started with.
type generation struct {
	cfg         *config.Config
	proxy       http.Handler
	panel       http.Handler
	health      *proxy.Handler
	ruleUpdates panel.RuleUpdateStatus
	modules     modstate.Runtime
}

// runtime owns generation assembly and the live-change rules. The
// active generation is swapped atomically; panel adapters are built
// beside the panel Deps inside build.
type runtime struct {
	secret     []byte
	state      *runtimeState
	files      certificateSource
	panelStore panel.ConfigStore
	certs      *certmgr.Manager
	current    atomic.Pointer[generation]
	stopHealth context.CancelFunc
}

func newRuntime(secret []byte, state *runtimeState, files certificateSource, panelStore panel.ConfigStore) *runtime {
	return &runtime{secret: secret, state: state, files: files, panelStore: panelStore}
}

// start builds and activates the initial generation.
func (r *runtime) start(cfg *config.Config) error {
	gen, certs, err := r.build(cfg)
	if err != nil {
		return err
	}
	r.certs = certs
	r.activate(gen)
	return nil
}

// activate makes gen the current generation and restarts the
// generation's upstream health probes under the process lifecycle.
func (r *runtime) activate(gen *generation) {
	r.current.Store(gen)
	if r.stopHealth != nil {
		r.stopHealth()
	}
	if r.state.lifecycle != nil {
		var probeCtx context.Context
		probeCtx, r.stopHealth = context.WithCancel(r.state.lifecycle)
		go gen.health.RunHealthChecks(probeCtx)
	}
}

// reload validates a candidate config, builds its generation, guards
// the signed rule stream, and returns the commit that swaps it in.
// The active generation is untouched until the returned commit runs,
// so a failed write or validation never changes operative policy.
func (r *runtime) reload(next *config.Config) (func(), error) {
	previous := r.current.Load()
	if err := validateLiveChange(previous.cfg, next); err != nil {
		return nil, err
	}
	gen, _, err := r.build(next)
	if err != nil {
		return nil, err
	}
	active := previous.ruleUpdates
	if active.Sequence != 0 && next.Ruleset != config.RulesetOff && oldRuleStream(previous.cfg, next) &&
		(gen.ruleUpdates.Status == "degraded" || gen.ruleUpdates.Sequence != active.Sequence) {
		return nil, fmt.Errorf("signed rules state changed or failed verification; running rules retained")
	}
	return func() { r.activate(gen) }, nil
}

// ProxyHandler serves requests from the current generation.
func (r *runtime) ProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.current.Load().proxy.ServeHTTP(w, req)
	})
}

// PanelHandler serves panel requests from the current generation.
func (r *runtime) PanelHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.current.Load().panel.ServeHTTP(w, req)
	})
}

// CertificateManager returns the ACME manager created while building
// the generations, or nil when ACME is not configured.
func (r *runtime) CertificateManager() *certmgr.Manager { return r.certs }

// build assembles one generation from cfg without touching the
// active one. certificates is the file-certificate source passed to
// the panel; ACME replaces it with the manager adapter when enabled.
func (r *runtime) build(cfg *config.Config) (*generation, *certmgr.Manager, error) {
	state := r.state
	secret := r.secret
	certs := r.certs
	certificates := r.files
	preset := presetFor(cfg.Level)
	store, challenger := state.events, state.challenge
	receiver := cfg.DecoyReceiver()
	if state.canaries == nil && state.dir != "" {
		canaries, err := decoy.OpenCanaries(state.dir, receiver.Enabled)
		if !receiver.Enabled && canaries != nil {
			canaries, err = decoy.OpenCanaries(state.dir, true)
		}
		if receiver.Enabled && err != nil {
			return nil, nil, err
		}
		if err != nil {
			slog.Warn("Canary state unavailable", "error", err)
		}
		state.canaries = canaries
	}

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
		return nil, nil, err
	}
	crsModule, ruleStatus, signedBaseline := runtimeRules(cfg, state.dir, crsModule)
	moduleStore := signedModuleStore(cfg, state.dir)
	moduleRuntime, moduleErr := moduleStore.Load()
	if moduleErr != nil {
		slog.Warn("signed module runtime degraded", "error", moduleErr, "recovered_previous", moduleRuntime.Status.Recovered)
	}
	limiter := state.limiter(cfg.Level)
	ai, err := state.aiModule(cfg.AIDefense)
	if err != nil {
		return nil, nil, err
	}
	// The module is always wired: its deterministic classification
	// and endpoint-inventory policy run even when AI inspection is
	// off; only the model stage is conditional.
	var aiModule core.Module
	if ai != nil {
		aiModule = ai
		if cfg.AIDefense.Active() {
			slog.Info("AI defense enabled", "provider", ai.ProviderName(),
				"resources", cfg.AIDefense.ResourceSummary())
		}
	}
	modules := assembleModules(ownRules, state.detector, limiter, crsModule, aiModule)
	modules = append(modules, moduleRuntime.Modules...)
	pipe := pipeline.New(modules...).WithOptions(pipeline.WithScoreThreshold(preset.scoreThreshold))
	exceptions := ruleExceptionsByID(cfg.RuleExceptions)

	inspect := func(ctx context.Context, rc *core.RequestContext) core.Decision {
		applyRuleExceptions(rc, exceptions)
		policy := pipeline.PolicyStandard
		if cookie := cookieFromHeaders(rc.Headers); cookie != nil &&
			(!cfg.ChallengeBrowserSignals || !challenge.IsProofCookie(cookie)) &&
			challenge.CheckCookie(secret, rc.Host, cookie) {
			rc.Verified = true
			policy = pipeline.PolicyVerified
		}
		decision := pipe.InspectWithPolicy(ctx, rc, policy)
		state.observability.record(rc, decision)
		return decision
	}

	proxyOpts := []proxy.Option{
		proxy.WithChallengeHandler(challenger.HandlerForPolicy(preset.difficulty, cfg.ChallengeBrowserSignals)),
		proxy.WithChallengeVerificationLimit(limiter.Inspect),
		proxy.WithMaxBodyInspectBytes(int64(cfg.BodyInspectLimitBytes())),
	}
	if ai != nil {
		// Post-response feedback: pentest chain scoring (only while
		// AI inspection is active) plus status-aware endpoint
		// learning, which always runs on the wired module.
		// PostResponse is nil-safe regardless.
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
			return nil, nil, err
		} else {
			slog.Warn("trust_proxy is on without trusted_proxy_cidrs: any peer that can reach the listen port can assert X-Forwarded-For; set trusted_proxy_cidrs to your proxy/CDN ranges")
		}
	}
	if cfg.StrictBodyInspection {
		proxyOpts = append(proxyOpts, proxy.WithStrictBodyInspection(true))
	}
	proxyOpts = append(proxyOpts, proxy.WithUpstreamDialGuard(ownListenerDialGuard(cfg)))
	localModules := append([]core.Module{ownRules, crsModule}, moduleRuntime.Modules...)
	localPipe := pipeline.New(localModules...).WithOptions(pipeline.WithScoreThreshold(0))
	health, err := proxy.NewHandlerWithDecoys(cfg.Zones, inspect, proxy.DecoyOptions{
		Budget: state.decoyBudget, Occupied: state.registry.OccupiesPath, AddEvent: state.decoyEvents.Add,
		Canaries: state.canaries, Receiver: receiver, ReceiverBudget: state.receiverBudget,
		AlertCanary: state.observability.alertCanary,
		Inspect: func(ctx context.Context, rc *core.RequestContext) core.Decision {
			applyRuleExceptions(rc, exceptions)
			return localPipe.Inspect(ctx, rc)
		},
	}, proxyOpts...)
	if err != nil {
		return nil, nil, err
	}
	proxyHandler := cfg.TLS.Policy().Middleware(health)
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
				return nil, nil, err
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
		return nil, nil, err
	}

	zone := ""
	if len(cfg.Zones) > 0 {
		zone = cfg.Zones[0].Zone
	}
	adapter := panelAdapter{store: store, decoys: state.decoyEvents}
	ownCount, crsCount, crsVersion := ruleCounts(ownRules, crsModule)
	if signedBaseline != nil {
		crsCount, crsVersion = signedBaseline.RuleCount, signedBaseline.CRSVersion
	}
	ruleset := string(cfg.Ruleset)
	if ruleset == "" {
		ruleset = string(config.RulesetFiltered)
	}
	panelRuntime := runtimeAdapter{
		// Always wired so the panel shows off/running/degraded,
		// never "not wired".
		ai: aiStatusAdapter{cfg: cfg.AIDefense, module: ai},
		system: systemAdapter{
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
			health:         health.UpstreamHealth,
			browserSignals: cfg.ChallengeBrowserSignals,
			ruleUpdates:    ruleStatus,
		},
		// Geo is offline by default (operator-supplied DB-IP
		// Lite CSV); nil when off or no database is configured,
		// and the panel says so. Online providers exist only as
		// explicit operator opt-ins (see geo_wiring.go).
		geo: geoProvider,
	}
	inventory := inventoryAdapter{
		endpoints:    endpointAdapter{registry: state.registry},
		certificates: certificates,
	}
	var inventoryProvider panel.InventoryProvider = inventory
	if obtainer, ok := certificates.(panel.CertificateObtainer); ok {
		inventoryProvider = obtainableInventoryAdapter{inventoryAdapter: inventory, obtainer: obtainer}
	}
	featureStore, _ := r.panelStore.(*configStore)
	features := securityPanel{runtime: r, config: featureStore, cfg: cfg, health: health,
		canaries: state.canaries, modules: moduleStore, running: moduleRuntime}
	var decoyScript string
	if provider, ok := cfg.DecoyTuning().(decoyplugin.PanelScriptProvider); ok {
		decoyScript = provider.DecoyPanelScript()
	}
	panelHandler := panel.New(panel.Deps{
		Stats: adapter, Events: adapter, Metrics: state.observability,
		Runtime:       panelRuntime,
		Inventory:     inventoryProvider,
		ImportOpenAPI: state.registry.ImportOpenAPI,
		Models:        newPanelModels(cfg.AIDefense),
		SignedModules: features,
		Decoys:        features,
		DecoyScript:   decoyScript,
		Config:        r.panelStore,
		MigrationPreview: func(path string) (any, error) {
			return nginxmig.ParseFileWithOptions(path, nginxmig.ParseOptions{ConfineToRoot: true, AllowSelfSigned: cfg.TLS.AllowSelfSigned})
		},
		Zone:  zone,
		Level: cfg.Level, Version: version, AuthToken: state.panelToken,
	})
	return &generation{
		cfg:         cfg,
		proxy:       proxyHandler,
		panel:       panelHandler,
		health:      health,
		ruleUpdates: ruleStatus,
		modules:     moduleRuntime,
	}, certs, nil
}

func cookieFromHeaders(h http.Header) *http.Cookie {
	req := &http.Request{Header: h}
	cookie, err := req.Cookie(challenge.CookieName)
	if err != nil {
		return nil
	}
	return cookie
}

func oldRuleStream(previous, next *config.Config) bool {
	return previous.RuleUpdates.PublicKey == next.RuleUpdates.PublicKey && previous.RuleUpdates.Stream() == next.RuleUpdates.Stream()
}

// validateLiveChange is the restart boundary: fields that cannot be
// swapped under a running listener require a restart instead of
// silently doing nothing.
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
	case (old.TLSListen != "" || old.ACME.Enabled) && !sameBusinessSites(old.Zones, next.Zones):
		return fmt.Errorf("site changes with TLS or ACME enabled require a restart")
	case proxy.HTTPServerSettings(old.Zones) != proxy.HTTPServerSettings(next.Zones):
		return fmt.Errorf("site changes that affect listener timeouts or header limits require a restart")
	}
	return nil
}

func sameBusinessSites(old, next []core.ZoneConfig) bool {
	if len(old) != len(next) {
		return false
	}
	for index, zone := range old {
		other := next[index]
		if zone.Zone != other.Zone || len(zone.Sites) != len(other.Sites) {
			return false
		}
		for siteIndex, site := range zone.Sites {
			nextSite := other.Sites[siteIndex]
			site.Decoy, nextSite.Decoy = nil, nil
			if !reflect.DeepEqual(site, nextSite) {
				return false
			}
		}
	}
	return true
}
