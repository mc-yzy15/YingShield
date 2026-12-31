package main

// Panel provider wiring: adapts the running subsystems to the small
// interfaces internal/panel defines (see internal/panel/modules.go).
//
//   - systemAdapter: version, start time/uptime, listen addresses,
//     the coarse preset derived from the protection level, loaded
//     rule counts and event-store occupancy. It snapshots the
//     configuration that is actually running, so a panel-applied
//     change (persisted, restart required) does not make the system
//     page claim values that are not live yet.
//   - endpointAdapter: the aidefense endpoint registry (known
//     endpoints + shadow candidates). Wired only when the AI module
//     exists; with AI off the provider stays nil and the panel says
//     "not wired" instead of showing an empty-but-configured list.
//   - configStore: coarse configuration read/apply. A patch is
//     merged into the current config, the merged result must pass
//     config.Validate (Community Edition limits included), and only
//     then is it written back atomically. Nothing takes effect in
//     the running process: every successful apply reports
//     RestartRequired, because the pipeline, listeners and presets
//     are built once at startup.
//
// Series deliberately stays nil in buildHandlers: there is no
// persistent time-series store, so the panel derives labelled
// hourly buckets from the recent-events sample. Geo wiring lives
// in geo_wiring.go (offline DB-IP Lite by default; online
// providers only as explicit operator opt-ins).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/certmgr"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/proxy"
	"github.com/mc-yzy15/YingShield/internal/rules"
)

// ---- System status ----

type systemAdapter struct {
	version        string
	startedAt      time.Time
	listen         string
	panelListen    string
	ruleset        string
	preset         levelPreset
	ownRules       int
	crsRules       int
	crsVersion     string // empty when the CRS subset is not loaded
	store          *events.MemoryStore
	health         func() []proxy.UpstreamHealth
	browserSignals bool
	ruleUpdates    panel.RuleUpdateStatus
	now            func() time.Time // seam for tests; nil means time.Now
}

func (a systemAdapter) SystemStatus() panel.SystemStatus {
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	uptime := int64(now().Sub(a.startedAt) / time.Second)
	if uptime < 0 {
		uptime = 0
	}
	status := panel.SystemStatus{
		Configured:          true,
		Version:             a.version,
		StartedAt:           a.startedAt.UTC(),
		UptimeSeconds:       uptime,
		Listen:              a.listen,
		PanelListen:         a.panelListen,
		Ruleset:             a.ruleset,
		OwnRuleCount:        a.ownRules,
		CRSRuleCount:        a.crsRules,
		CRSVersion:          a.crsVersion,
		RateLimitPerWindow:  a.preset.rateLimit,
		RateWindowSeconds:   int(a.preset.rateWindow / time.Second),
		ChallengeDifficulty: a.preset.difficulty,
		BrowserSignals:      a.browserSignals,
		RuleUpdates:         a.ruleUpdates,
	}
	if status.RuleUpdates.ExpiresAt != nil {
		status.RuleUpdates.Expired = !now().Before(*status.RuleUpdates.ExpiresAt)
	}
	if a.health != nil {
		for _, upstream := range a.health() {
			status.Upstreams = append(status.Upstreams, panel.UpstreamStatus(upstream))
		}
	}
	if a.store != nil {
		stats := a.store.Stats()
		status.EventCapacity = a.store.Capacity()
		status.EventRetained = stats.Total
		status.EventDropped = stats.Dropped
	}
	return status
}

// ruleCounts derives the loaded rule counts from the modules that
// were actually built, so ruleset:"off" honestly reports zero and a
// filtered ruleset reports what loaded, not what was configured.
func ruleCounts(ownRules, crsModule core.Module) (own, crs int, crsVersion string) {
	if e, ok := ownRules.(*rules.Engine); ok && e != nil {
		own = len(e.Rules())
	}
	if e, ok := crsModule.(interface{ Rules() int }); ok {
		crs = e.Rules()
		if crs > 0 {
			crsVersion = crsdata.CRSVersion
		}
	}
	return own, crs, crsVersion
}

// ---- Endpoint inventory ----

type endpointAdapter struct {
	registry *endpoint.Registry
}

func (a endpointAdapter) EndpointSnapshot() panel.EndpointSnapshot {
	snap := panel.EndpointSnapshot{
		Configured: true,
		Endpoints:  []panel.EndpointView{},
		Candidates: []panel.CandidateView{},
	}
	if a.registry == nil {
		return snap
	}
	for _, ep := range a.registry.Endpoints() {
		snap.Endpoints = append(snap.Endpoints, panel.EndpointView{
			Method:       ep.Method,
			Path:         ep.Path,
			Source:       ep.Source.String(),
			Observations: ep.Observations,
			LastSeen:     ep.LastSeen.UTC(),
		})
	}
	for _, c := range a.registry.Candidates() {
		snap.Candidates = append(snap.Candidates, panel.CandidateView{
			Method:   c.Method,
			Path:     c.Path,
			Count:    c.Count,
			Sources:  c.Sources,
			LastSeen: c.LastSeen.UTC(),
		})
	}
	return snap
}

// ---- Certificate inventory / issuance ----

// certAdapter bridges certmgr.Manager to panel.CertificateManager:
// the stored-certificate inventory (public metadata only — private
// keys never leave the cache directory) plus per-host issuance
// state, and the panel's obtain trigger.
type certAdapter struct{ manager *certmgr.Manager }

func (a certAdapter) CertificateSnapshot() panel.CertificateSnapshot {
	snap := panel.CertificateSnapshot{
		Configured:   true,
		Certificates: []panel.CertificateView{},
	}
	for _, c := range a.manager.Inventory() {
		snap.Certificates = append(snap.Certificates, panel.CertificateView{
			Domains:   c.Domains,
			Issuer:    c.Issuer,
			NotBefore: c.NotBefore,
			NotAfter:  c.NotAfter,
			Source:    c.Source,
		})
	}
	status := a.manager.Status()
	acme := &panel.ACMEStatus{
		Enabled:   status.Enabled,
		CA:        status.CA,
		Challenge: status.Challenge,
		Hosts:     []panel.ACMEHostStatus{},
	}
	for _, h := range status.Hosts {
		acme.Hosts = append(acme.Hosts, panel.ACMEHostStatus{
			Host:        h.Host,
			State:       string(h.State),
			LastAttempt: h.LastAttempt,
			LastError:   h.LastError,
			NextRetry:   h.NextRetry,
		})
	}
	snap.ACME = acme
	return snap
}

func (a certAdapter) ObtainCertificate(host string) error {
	return a.manager.ObtainAsync(host)
}

// ---- Coarse configuration store ----

type configStore struct {
	mu      sync.Mutex
	path    string
	cfg     *config.Config
	prepare func(current, next *config.Config) (commit func(), err error)
}

func newConfigStore(path string, cfg *config.Config) *configStore {
	if cfg == nil {
		cfg = config.Defaults()
	}
	return &configStore{path: path, cfg: cfg}
}

func (s *configStore) Config() panel.ConfigSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return snapshotConfig(s.cfg)
}

// snapshotConfig renders the coarse, secret-free panel view of cfg,
// filling the same defaults config.normalize would, so an
// unvalidated zero field never displays as a plausible preset.
func snapshotConfig(cfg *config.Config) panel.ConfigSnapshot {
	snap := panel.ConfigSnapshot{
		Configured:           true,
		Level:                string(cfg.Level),
		Ruleset:              string(cfg.Ruleset),
		Sites:                []panel.SiteView{},
		MaxSites:             config.MaxSites,
		AIEnabled:            cfg.AIDefense.Enabled,
		AIMode:               string(cfg.AIDefense.Mode),
		AIModelTier:          string(cfg.AIDefense.ModelTier),
		EndpointDiscovery:    cfg.AIDefense.EndpointDiscovery,
		UnknownAPIPolicy:     string(cfg.AIDefense.UnknownAPIPolicy),
		BodyInspectLimitKB:   cfg.BodyInspectLimitBytes() / 1024,
		StrictBodyInspection: cfg.StrictBodyInspection,
		GeoProvider:          geoProviderName(cfg),
		TrustProxy:           cfg.TrustProxy,
		TrustedProxyHops:     cfg.TrustedProxyHops,
		Warnings:             append([]string(nil), cfg.Warnings...),
	}
	if snap.Level == "" {
		snap.Level = string(core.LevelMedium)
	}
	if snap.Ruleset == "" {
		snap.Ruleset = string(config.RulesetFiltered)
	}
	if snap.AIMode == "" {
		snap.AIMode = string(config.AIModeLocal)
	}
	if snap.AIModelTier == "" {
		snap.AIModelTier = string(config.AIModelClassifier)
	}
	if snap.UnknownAPIPolicy == "" {
		snap.UnknownAPIPolicy = string(config.UnknownAPIChallenge)
	}
	if snap.TrustProxy && snap.TrustedProxyHops == 0 {
		snap.TrustedProxyHops = config.DefaultTrustedProxyHops
	}
	if len(cfg.Zones) > 0 {
		snap.Zone = cfg.Zones[0].Zone
		for _, site := range cfg.Zones[0].Sites {
			snap.Sites = append(snap.Sites, panel.SiteView{Host: site.Host, Upstream: site.Upstream})
		}
	}
	return snap
}

func (s *configStore) ApplyConfig(patch panel.ConfigPatch) (panel.ConfigApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(s.path) == "" {
		return panel.ConfigApplyResult{}, fmt.Errorf("no config file path is configured; the panel is read-only")
	}
	merged := *s.cfg
	zones, err := json.Marshal(merged.Zones)
	if err != nil {
		return panel.ConfigApplyResult{}, fmt.Errorf("cannot copy configured zones")
	}
	merged.Zones = nil
	if err := json.Unmarshal(zones, &merged.Zones); err != nil {
		return panel.ConfigApplyResult{}, fmt.Errorf("cannot copy configured zones")
	}
	// Load-time warnings described entries dropped from the old
	// file; the written file contains only the merged config, so
	// they do not carry over.
	merged.Warnings = nil
	if err := mergePatch(&merged, patch); err != nil {
		return panel.ConfigApplyResult{}, err
	}
	if err := merged.Validate(); err != nil {
		return panel.ConfigApplyResult{}, err
	}
	commit, err := s.prepareConfig(&merged)
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	if err := writeConfigAtomic(s.path, &merged); err != nil {
		return panel.ConfigApplyResult{}, err
	}
	s.cfg = &merged
	if commit == nil {
		return panel.ConfigApplyResult{RestartRequired: true, Message: "configuration saved; restart YingShield", Config: snapshotConfig(s.cfg)}, nil
	}
	commit()
	return panel.ConfigApplyResult{Config: snapshotConfig(s.cfg)}, nil
}

func (s *configStore) prepareConfig(next *config.Config) (func(), error) {
	if s.prepare == nil {
		return nil, nil
	}
	return s.prepare(s.cfg, next)
}

func (s *configStore) ReloadConfig() (panel.ConfigApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prepare == nil {
		return panel.ConfigApplyResult{}, fmt.Errorf("live reload is not available")
	}
	next, err := config.Load(s.path)
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	if len(next.Warnings) != 0 {
		return panel.ConfigApplyResult{}, fmt.Errorf("config reload rejected: %s", next.Warnings[0])
	}
	commit, err := s.prepare(s.cfg, next)
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	s.cfg = next
	commit()
	return panel.ConfigApplyResult{Config: snapshotConfig(next)}, nil
}

// mergePatch applies the coarse panel patch to cfg in place. Only
// fields the patch carries change; everything else (listen
// addresses, secrets, panel token) is preserved untouched.
func mergePatch(cfg *config.Config, patch panel.ConfigPatch) error {
	if patch.Level != nil {
		cfg.Level = core.ProtectionLevel(*patch.Level)
	}
	if patch.Ruleset != nil {
		cfg.Ruleset = config.RulesetPreset(*patch.Ruleset)
	}
	if patch.Zone != nil || patch.Sites != nil {
		if err := mergeZoneSites(cfg, patch); err != nil {
			return err
		}
	}
	if patch.AIEnabled != nil {
		cfg.AIDefense.Enabled = *patch.AIEnabled
	}
	if patch.AIMode != nil {
		cfg.AIDefense.Mode = config.AIMode(*patch.AIMode)
	}
	if patch.AIModelTier != nil {
		cfg.AIDefense.ModelTier = config.AIModelTier(*patch.AIModelTier)
	}
	if patch.EndpointDiscovery != nil {
		cfg.AIDefense.EndpointDiscovery = *patch.EndpointDiscovery
	}
	if patch.UnknownAPIPolicy != nil {
		cfg.AIDefense.UnknownAPIPolicy = config.UnknownAPIPolicy(*patch.UnknownAPIPolicy)
	}
	if patch.BodyInspectLimitKB != nil {
		cfg.BodyInspectLimitKB = *patch.BodyInspectLimitKB
	}
	if patch.StrictBodyInspection != nil {
		cfg.StrictBodyInspection = *patch.StrictBodyInspection
	}
	if patch.TrustProxy != nil && !*patch.TrustProxy {
		// Turning trust off is the operator's explicit intent; a
		// hop count carried along by the form is stale, and
		// config.Validate would reject hops>0 with trust off as a
		// silently ignored setting. Zero it so the saved file says
		// exactly what will run. (A hops-only patch while trust is
		// already off still fails Validate, honestly.)
		cfg.TrustProxy = false
		cfg.TrustedProxyHops = 0
	} else {
		if patch.TrustProxy != nil {
			cfg.TrustProxy = *patch.TrustProxy
		}
		if patch.TrustedProxyHops != nil {
			cfg.TrustedProxyHops = *patch.TrustedProxyHops
		}
	}
	return nil
}

// mergeZoneSites handles the zone/hostname part of a patch.
// Community Edition has exactly one zone, so the patch addresses
// that zone: renaming it keeps its sites (Validate then rejects
// hosts that fall outside the new zone), a sites list replaces the
// zone's hostnames wholesale (the panel always sends the full
// list), and clearing the zone together with an empty sites list
// removes protection for the zone entirely.
func mergeZoneSites(cfg *config.Config, patch panel.ConfigPatch) error {
	zone := ""
	if len(cfg.Zones) > 0 {
		zone = cfg.Zones[0].Zone
	}
	if patch.Zone != nil {
		zone = strings.TrimSpace(*patch.Zone)
	}
	var sites []core.Site
	if patch.Sites != nil {
		existing := make(map[string]core.Site)
		if len(cfg.Zones) > 0 {
			for _, site := range cfg.Zones[0].Sites {
				existing[site.Host] = site
			}
		}
		sites = make([]core.Site, 0, len(*patch.Sites))
		for _, s := range *patch.Sites {
			site := existing[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Host)), ".")]
			site.Host, site.Upstream = s.Host, s.Upstream
			sites = append(sites, site)
		}
	} else if len(cfg.Zones) > 0 {
		sites = cfg.Zones[0].Sites
	}
	if zone == "" {
		if len(sites) > 0 {
			return fmt.Errorf("set a zone before adding sites: hostnames must belong to the protected zone")
		}
		cfg.Zones = nil
		return nil
	}
	cfg.Zones = []core.ZoneConfig{{Zone: zone, Sites: sites}}
	return nil
}

// writeConfigAtomic persists cfg as JSON to path atomically: write
// a temp file in the same directory, fsync it, rename over the
// target, then fsync the directory, so a crash mid-write can never
// leave a truncated config that refuses to start. The file is
// 0600 because it may carry challenge_secret / panel_token /
// cloud_api_key. A symlinked config path is resolved first, so the
// rename replaces the target's contents instead of replacing the
// symlink itself. Fields the operator originally omitted become
// explicit (the merged config is normalized by Validate); unknown
// fields cannot exist because config.Load rejects them.
func writeConfigAtomic(path string, cfg *config.Config) error {
	data, err := json.MarshalIndent(cfg.ForStorage(), "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')

	target := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		target = resolved
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".yingshield-config-*.tmp")
	if err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename lands
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("write config %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write config %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write config %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	// Persist the rename itself; without the directory fsync a
	// crash can resurrect the old config (or none).
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// geoProviderName renders the configured geo preset for the panel
// snapshot (never the API key).
func geoProviderName(cfg *config.Config) string {
	if cfg.Geo.Provider == "" {
		return string(config.GeoProviderOffline)
	}
	return string(cfg.Geo.Provider)
}
