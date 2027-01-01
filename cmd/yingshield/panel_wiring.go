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

// certificateSource supplies the certificate inventory to the
// panel's inventory adapter. cmd owns this seam: certAdapter adds
// the obtain trigger, fileCertificate only reports the loaded leaf.
type certificateSource interface {
	CertificateSnapshot() panel.CertificateSnapshot
}

// certAdapter bridges certmgr.Manager into the panel's inventory:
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

// ---- Cohesive panel runtime / inventory adapters ----

// runtimeAdapter assembles the panel's runtime snapshot from the
// already-built cmd adapters. geo may be nil when the attack map is
// off; the adapter then reports it unconfigured instead of inventing
// points. Trend buckets stay unwired on purpose: there is no
// persistent time-series store, so the panel derives labelled hourly
// buckets from the recent-events sample.
type runtimeAdapter struct {
	system systemAdapter
	ai     aiStatusAdapter
	geo    geoSource
}

func (a runtimeAdapter) Runtime() panel.RuntimeSnapshot {
	rt := panel.RuntimeSnapshot{
		System: a.system.SystemStatus(),
		AI:     a.ai.AIStatus(),
		Geo:    panel.GeoSnapshot{Configured: false, Origins: []panel.GeoOrigin{}, WindowHours: 24},
	}
	if a.geo != nil {
		geo := a.geo.GeoSnapshot()
		// The provider is wired: report it configured even if the
		// underlying aggregator snapshot left the flag at its zero
		// value.
		geo.Configured = true
		rt.Geo = geo
	}
	return rt
}

// inventoryAdapter assembles the panel's inventory snapshot from the
// endpoint registry and the optional certificate source.
type inventoryAdapter struct {
	endpoints    endpointAdapter
	certificates certificateSource
}

func (a inventoryAdapter) Inventory() panel.InventorySnapshot {
	snap := panel.InventorySnapshot{
		Endpoints: a.endpoints.EndpointSnapshot(),
	}
	if a.certificates != nil {
		snap.Certificates = a.certificates.CertificateSnapshot()
	} else {
		snap.Certificates = panel.CertificateSnapshot{
			Configured:   false,
			Certificates: []panel.CertificateView{},
		}
	}
	return snap
}

// obtainableInventoryAdapter adds the panel's certificate-obtain
// trigger when the wired certificate source supports issuance.
type obtainableInventoryAdapter struct {
	inventoryAdapter
	obtainer panel.CertificateObtainer
}

func (a obtainableInventoryAdapter) ObtainCertificate(host string) error {
	return a.obtainer.ObtainCertificate(host)
}

// ---- Coarse configuration store ----

type configStore struct {
	mu      sync.Mutex
	path    string
	cfg     *config.Config
	prepare func(next *config.Config) (commit func(), err error)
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
	return config.PanelView(s.cfg)
}

func (s *configStore) ApplyConfig(patch panel.ConfigPatch) (panel.ConfigApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(s.path) == "" {
		return panel.ConfigApplyResult{}, fmt.Errorf("no config file path is configured; the panel is read-only")
	}
	merged, err := config.ApplyPatch(s.cfg, patch)
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	commit, err := s.prepareConfig(merged)
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	if err := writeConfigAtomic(s.path, merged); err != nil {
		return panel.ConfigApplyResult{}, err
	}
	s.cfg = merged
	if commit == nil {
		return panel.ConfigApplyResult{RestartRequired: true, Message: "configuration saved; restart YingShield", Config: config.PanelView(s.cfg)}, nil
	}
	commit()
	return panel.ConfigApplyResult{Config: config.PanelView(s.cfg)}, nil
}

func (s *configStore) prepareConfig(next *config.Config) (func(), error) {
	if s.prepare == nil {
		return nil, nil
	}
	return s.prepare(next)
}

func (s *configStore) ReloadConfig() (panel.ConfigApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prepare == nil {
		return panel.ConfigApplyResult{}, fmt.Errorf("live reload is not available")
	}
	next, err := config.LoadWithDecoyTuning(s.path, s.cfg.DecoyTuning())
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	if len(next.Warnings) != 0 {
		return panel.ConfigApplyResult{}, fmt.Errorf("config reload rejected: %s", next.Warnings[0])
	}
	commit, err := s.prepare(next)
	if err != nil {
		return panel.ConfigApplyResult{}, err
	}
	s.cfg = next
	commit()
	return panel.ConfigApplyResult{Config: config.PanelView(next)}, nil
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
