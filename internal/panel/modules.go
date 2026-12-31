package panel

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
)

// This file defines the panel's optional module interfaces. The panel
// depends only on these small shapes; cmd/yingshield (or a commercial
// module) adapts the real subsystems into them. Every provider is
// optional: when one is not wired the panel says so explicitly instead
// of rendering healthy-looking zeros, and configuration forms are
// disabled rather than pretending a change took effect.

// ---- Time series (overview trend) ----

// SeriesBucket is one time bucket of request outcomes.
type SeriesBucket struct {
	Time        time.Time `json:"time"`
	Total       int64     `json:"total"`
	Allowed     int64     `json:"allowed"`
	Blocked     int64     `json:"blocked"`
	Challenged  int64     `json:"challenged"`
	RateLimited int64     `json:"rate_limited"`
}

// RuntimeSnapshot is the cohesive runtime view of the panel: the
// system/module status, the AI-defense stage, the 24h attack-map
// aggregation and the trend buckets. A single provider returns all of
// them so the panel has one render entry and one cleaning pass.
type RuntimeSnapshot struct {
	System SystemStatus
	AI     AIStatus
	Geo    GeoSnapshot
	// Series carries trend buckets (oldest first) when SeriesWired is
	// true; otherwise the panel derives hourly buckets from the
	// recent-events sample and labels them as such.
	Series      []SeriesBucket
	SeriesWired bool
}

// RuntimeProvider supplies the cohesive runtime snapshot.
// Implementations must be safe for concurrent use.
type RuntimeProvider interface {
	Runtime() RuntimeSnapshot
}

// ---- Geo / attack map ----

// GeoOrigin is one attack-source country aggregated over the last
// 24 hours. Lat/Lon is the country-level representative point from
// the operator's offline GeoIP database, never a precise location.
type GeoOrigin struct {
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code,omitempty"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Count       int64   `json:"count"` // attack events in the last 24h
}

// GeoSnapshot is the attack-map data: where this server is (its
// egress IP geolocation) and where the last 24h of attack events
// came from, aggregated by country.
//
// Privacy contract: implementations must resolve geography offline
// (a local GeoIP database) by default. Visitor IPs must not be sent
// to an online lookup service unless the operator explicitly enabled
// it, in which case OnlineLookup must be true so the panel can say
// so. Events whose geography is unknown are counted in
// UnknownCount, never placed on the map by guessing.
type GeoSnapshot struct {
	// Configured reports whether a geo source is wired at all.
	Configured bool `json:"configured"`
	// Source names the data source, e.g. "offline GeoIP database".
	Source string `json:"source,omitempty"`
	// Attribution is the credit the data license requires
	// (DB-IP CC BY, IPinfo CC BY-SA), rendered with its link on
	// the attack map.
	Attribution    string `json:"attribution,omitempty"`
	AttributionURL string `json:"attribution_url,omitempty"`
	// OnlineLookup must be true if any IP leaves this machine for
	// geolocation. Default deployments keep it false.
	OnlineLookup bool `json:"online_lookup"`
	// ServerKnown reports whether the server egress location is
	// known; the green server dot is drawn only then.
	ServerKnown bool    `json:"server_known"`
	ServerLabel string  `json:"server_label,omitempty"`
	ServerLat   float64 `json:"server_lat,omitempty"`
	ServerLon   float64 `json:"server_lon,omitempty"`
	// Origins are 24h attack counts by source country.
	Origins []GeoOrigin `json:"origins"`
	// UnknownCount is attack events in the window with no geography.
	UnknownCount int64 `json:"unknown_count"`
	// WindowHours is the aggregation window (24).
	WindowHours int `json:"window_hours"`
}

// ---- Endpoint inventory ----

// EndpointView is one known API endpoint (imported or learned).
type EndpointView struct {
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Source       string    `json:"source"` // openapi / learned / manual
	Observations int64     `json:"observations,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
}

// CandidateView is one shadow-API candidate not yet promoted.
type CandidateView struct {
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Count    int64     `json:"count"`
	Sources  int       `json:"sources,omitempty"`
	LastSeen time.Time `json:"last_seen,omitempty"`
}

// EndpointSnapshot is the endpoint inventory for display.
type EndpointSnapshot struct {
	Configured bool            `json:"configured"`
	Endpoints  []EndpointView  `json:"endpoints"`
	Candidates []CandidateView `json:"candidates"`
}

// ---- System status ----

// SystemStatus is the runtime/module status snapshot: versions,
// listen addresses, the coarse preset values derived from the
// protection level (rate limit, challenge difficulty), ruleset
// composition and event-store occupancy. Zero/empty fields render
// as "未接入" rather than as plausible values.
type SystemStatus struct {
	Configured          bool             `json:"configured"`
	Version             string           `json:"version,omitempty"`
	StartedAt           time.Time        `json:"started_at,omitempty"`
	UptimeSeconds       int64            `json:"uptime_seconds,omitempty"`
	Listen              string           `json:"listen,omitempty"`
	PanelListen         string           `json:"panel_listen,omitempty"`
	Ruleset             string           `json:"ruleset,omitempty"` // filtered / off
	OwnRuleCount        int              `json:"own_rule_count,omitempty"`
	CRSRuleCount        int              `json:"crs_rule_count,omitempty"`
	CRSVersion          string           `json:"crs_version,omitempty"`
	RateLimitPerWindow  int              `json:"rate_limit_per_window,omitempty"`
	RateWindowSeconds   int              `json:"rate_window_seconds,omitempty"`
	ChallengeDifficulty int              `json:"challenge_difficulty,omitempty"`
	BrowserSignals      bool             `json:"challenge_browser_signals"`
	Upstreams           []UpstreamStatus `json:"upstreams,omitempty"`
	RuleUpdates         RuleUpdateStatus `json:"rule_updates"`
	EventCapacity       int              `json:"event_capacity,omitempty"`
	EventRetained       int              `json:"event_retained,omitempty"`
	EventDropped        uint64           `json:"event_dropped,omitempty"`
}

type UpstreamStatus struct {
	Host         string `json:"host"`
	Location     string `json:"location,omitempty"`
	Origin       string `json:"origin"`
	Backup       bool   `json:"backup"`
	ActiveStatus string `json:"active_status"`
	PassiveDown  bool   `json:"passive_down"`
	Available    bool   `json:"available"`
}

type RuleUpdateStatus struct {
	Enabled       bool       `json:"enabled"`
	Channel       string     `json:"channel,omitempty"`
	Status        string     `json:"status"`
	Sequence      uint64     `json:"sequence,omitempty"`
	Version       string     `json:"version,omitempty"`
	RuleCount     int        `json:"rule_count,omitempty"`
	CanaryPercent int        `json:"canary_percent"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Expired       bool       `json:"expired"`
}

// ---- Certificates ----

// CertificateView is one TLS certificate known to the deployment,
// with the hostnames it covers. The panel never receives private
// keys; only public certificate metadata crosses this interface.
type CertificateView struct {
	// Domains are the covered hostnames (SANs); a wildcard entry
	// covers one label under it, as in TLS itself.
	Domains   []string  `json:"domains"`
	Issuer    string    `json:"issuer,omitempty"`
	NotBefore time.Time `json:"not_before,omitempty"`
	NotAfter  time.Time `json:"not_after,omitempty"`
	// Status is derived by the panel from NotAfter:
	// valid / expiring (<=30 days) / expired / unknown.
	Status string `json:"status"`
	// Source says where the certificate came from, e.g. "acme" or
	// "manual", when the provider knows.
	Source string `json:"source,omitempty"`
}

// CertificateSnapshot is the certificate inventory for display.
type CertificateSnapshot struct {
	// Configured reports whether a certificate source is wired.
	// When false the panel says so instead of inventing rows.
	Configured   bool              `json:"configured"`
	Certificates []CertificateView `json:"certificates"`
	// ACME describes the automatic-issuance wiring when the
	// provider is the ACME manager; nil for a plain inventory.
	ACME *ACMEStatus `json:"acme,omitempty"`
}

// ACMEStatus is the automatic-issuance status: which CA, which
// challenge, and each hostname's issuance state machine position.
// It carries no secrets (no EAB key, no account key, no private
// keys) — only operator-facing state and error wording.
type ACMEStatus struct {
	Enabled   bool   `json:"enabled"`
	CA        string `json:"ca"`
	Challenge string `json:"challenge"`
	// CanObtain reports whether the panel may trigger issuance
	// (manager wired). The obtain endpoint additionally requires
	// the hostname to be a configured protected site.
	CanObtain bool             `json:"can_obtain"`
	Hosts     []ACMEHostStatus `json:"hosts"`
}

// ACMEHostStatus is one hostname's issuance state:
// idle / obtaining / valid / error (retrying after backoff).
type ACMEHostStatus struct {
	Host        string    `json:"host"`
	State       string    `json:"state"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	NextRetry   time.Time `json:"next_retry,omitempty"`
}

// InventorySnapshot is the cohesive inventory view: the API endpoint
// inventory (imported/learned) and the TLS certificate inventory.
type InventorySnapshot struct {
	Endpoints    EndpointSnapshot
	Certificates CertificateSnapshot
}

// InventoryProvider supplies the cohesive inventory snapshot. A nil
// Certificates.Configured reports the certificate module as not wired
// instead of inventing rows.
type InventoryProvider interface {
	Inventory() InventorySnapshot
}

// CertificateObtainer triggers issuance for one hostname
// (asynchronously; progress shows in the snapshot). The panel only
// calls it when the wired InventoryProvider implements this, only for
// configured protected hostnames, behind CSRF + origin checks, and
// the manager re-checks its allowlist.
type CertificateObtainer interface {
	ObtainCertificate(host string) error
}

// certCoverageRow maps one protected hostname to the certificate
// covering it, so the panel can show domain -> subdomain ->
// certificate correspondence per hostname.
type certCoverageRow struct {
	Host    string
	Status  string // valid / expiring / expired / uncovered / unknown
	Issuer  string
	Expires time.Time
}

// certStatus derives display status from expiry. Zero expiry is
// unknown, never presented as valid.
func certStatus(notAfter, now time.Time) string {
	if notAfter.IsZero() {
		return "unknown"
	}
	if !notAfter.After(now) {
		return "expired"
	}
	if notAfter.Sub(now) <= 30*24*time.Hour {
		return "expiring"
	}
	return "valid"
}

// certCovers reports whether a certificate domain entry covers a
// hostname: exact match, or a single-label wildcard.
func certCovers(entry, host string) bool {
	entry = strings.ToLower(strings.TrimSpace(entry))
	host = strings.ToLower(strings.TrimSpace(host))
	if entry == host {
		return true
	}
	if strings.HasPrefix(entry, "*.") {
		suffix := entry[1:] // ".example.com"
		if strings.HasSuffix(host, suffix) {
			label := strings.TrimSuffix(host, suffix)
			return label != "" && !strings.Contains(label, ".")
		}
	}
	return false
}

// ---- Coarse configuration ----

// The coarse configuration surface (snapshot, patch, sites and the
// hostname cap) is owned by internal/config, where the same schema
// that validates the config file also drives PanelView, ValidatePatch
// and ApplyPatch. The panel only renders and forwards these shapes.
type SiteView = config.PanelSite
type ConfigSnapshot = config.PanelSnapshot
type ConfigPatch = config.PanelPatch

// ConfigApplyResult reports the outcome of an applied patch.
type ConfigApplyResult struct {
	// RestartRequired is true when the change was persisted but
	// only takes effect after a restart (the panel says so instead
	// of implying it is already live).
	RestartRequired bool `json:"restart_required"`
	// Message is an operator-facing summary.
	Message string `json:"message,omitempty"`
	// Config is the resulting snapshot after the change.
	Config ConfigSnapshot `json:"config"`
}

// ConfigStore is the panel's configuration backend.
//
// ApplyConfig contract: merge the patch into the live config, run
// the existing config validation (internal/config Validate, which
// enforces Community Edition limits) on the merged result, persist
// atomically, and only then report success. Over-limit creations
// (e.g. an 11th hostname) must be rejected individually with an
// error while existing entries keep working — never by dropping
// existing protection. Implementations must be safe for concurrent
// use and must not echo secrets in errors.
type ConfigStore interface {
	Config() ConfigSnapshot
	ApplyConfig(patch ConfigPatch) (ConfigApplyResult, error)
}

// ConfigReloader is optionally implemented by a ConfigStore that can
// reload the config file in place. When wired, the panel exposes
// POST /api/config/reload behind the same CSRF/origin checks.
type ConfigReloader interface {
	ReloadConfig() (ConfigApplyResult, error)
}

// MaxSites is the Community Edition hostname cap shown in the panel.
// It is the same constant internal/config enforces.
const MaxSites = config.MaxSites

// ---- sanitization of provider snapshots ----

func clampLatLon(lat, lon float64) (float64, float64, bool) {
	if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
		return 0, 0, false
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return 0, 0, false
	}
	return lat, lon, true
}

// runtimeStatus is the panel's one render entry for runtime data:
// it pulls the cohesive snapshot from the wired RuntimeProvider and
// cleans every part in one place. A nil provider reports every
// section explicitly as not wired instead of healthy-looking zeros.
func (h *handler) runtimeStatus() RuntimeSnapshot {
	if h.deps.Runtime == nil {
		return RuntimeSnapshot{
			AI:  AIStatus{Configured: false, State: "not_wired", Mode: "unknown"},
			Geo: GeoSnapshot{Configured: false, Origins: []GeoOrigin{}, WindowHours: 24},
		}
	}
	raw := h.deps.Runtime.Runtime()
	return RuntimeSnapshot{
		System:      sanitizeSystem(raw.System, h.deps.Version),
		AI:          sanitizeAI(raw.AI),
		Geo:         sanitizeGeo(raw.Geo),
		Series:      sanitizeSeries(raw.Series),
		SeriesWired: raw.SeriesWired,
	}
}

func (h *handler) geoSnapshot() GeoSnapshot           { return h.runtimeStatus().Geo }
func (h *handler) systemStatus() SystemStatus         { return h.runtimeStatus().System }
func (h *handler) aiStatus() AIStatus                 { return h.runtimeStatus().AI }
func (h *handler) endpointSnapshot() EndpointSnapshot { return h.inventorySnapshot().Endpoints }
func (h *handler) certificateSnapshot() CertificateSnapshot {
	return h.inventorySnapshot().Certificates
}

func sanitizeGeo(g GeoSnapshot) GeoSnapshot {
	if !g.Configured {
		return GeoSnapshot{Configured: false, Origins: []GeoOrigin{}, WindowHours: 24}
	}
	g.Configured = true
	g.Source = cleanField(g.Source, 128)
	g.Attribution = cleanField(g.Attribution, 128)
	if !strings.HasPrefix(g.AttributionURL, "https://") || len(g.AttributionURL) > 256 {
		g.AttributionURL = ""
	}
	g.ServerLabel = cleanField(g.ServerLabel, 128)
	if g.WindowHours <= 0 {
		g.WindowHours = 24
	}
	if lat, lon, ok := clampLatLon(g.ServerLat, g.ServerLon); ok {
		g.ServerLat, g.ServerLon = lat, lon
	} else {
		g.ServerKnown = false
	}
	g.UnknownCount = max(g.UnknownCount, 0)
	origins := make([]GeoOrigin, 0, len(g.Origins))
	for _, o := range g.Origins {
		lat, lon, ok := clampLatLon(o.Lat, o.Lon)
		if !ok || o.Count <= 0 {
			// Unplaceable or empty origins join the unknown count;
			// they are never drawn at a guessed position.
			if o.Count > 0 {
				g.UnknownCount += o.Count
			}
			continue
		}
		o.Lat, o.Lon = lat, lon
		o.Country = cleanField(o.Country, 64)
		o.CountryCode = cleanField(strings.ToUpper(o.CountryCode), 8)
		origins = append(origins, o)
	}
	sort.Slice(origins, func(i, j int) bool { return origins[i].Count > origins[j].Count })
	if len(origins) > 64 {
		for _, o := range origins[64:] {
			g.UnknownCount += o.Count
		}
		origins = origins[:64]
	}
	g.Origins = origins
	return g
}

func sanitizeSystem(s SystemStatus, fallbackVersion string) SystemStatus {
	s.Configured = true
	s.Version = cleanField(s.Version, 64)
	if s.Version == "" {
		s.Version = cleanField(fallbackVersion, 64)
	}
	s.Listen = cleanField(s.Listen, 128)
	s.PanelListen = cleanField(s.PanelListen, 128)
	s.Ruleset = cleanField(s.Ruleset, 32)
	s.CRSVersion = cleanField(s.CRSVersion, 32)
	s.UptimeSeconds = max(s.UptimeSeconds, 0)
	s.OwnRuleCount = max(s.OwnRuleCount, 0)
	s.CRSRuleCount = max(s.CRSRuleCount, 0)
	s.RateLimitPerWindow = max(s.RateLimitPerWindow, 0)
	s.RateWindowSeconds = max(s.RateWindowSeconds, 0)
	s.ChallengeDifficulty = max(s.ChallengeDifficulty, 0)
	s.EventCapacity = max(s.EventCapacity, 0)
	s.EventRetained = max(s.EventRetained, 0)
	return s
}

func sanitizeAI(s AIStatus) AIStatus {
	s.Configured = true
	s.Mode = strings.ToLower(cleanField(s.Mode, 16))
	if s.Mode == "" {
		s.Mode = "unknown"
	}
	s.Provider = cleanRedacted(s.Provider, 128)
	s.Model = cleanRedacted(s.Model, 128)
	s.DegradedReason = cleanRedacted(s.DegradedReason, 256)
	s.FailMode = cleanField(s.FailMode, 32)
	s.UnknownAPIPolicy = cleanField(s.UnknownAPIPolicy, 32)
	s.ResourceSummary = cleanRedacted(s.ResourceSummary, 512)
	s.EndpointCount = max(s.EndpointCount, 0)
	s.ShadowEndpointCount = max(s.ShadowEndpointCount, 0)
	s.CacheEntries = max(s.CacheEntries, 0)
	switch {
	case !s.Enabled || s.Mode == "off":
		s.State = "off"
	case s.Degraded:
		s.State = "degraded"
	default:
		s.State = "running"
	}
	return s
}

func sanitizeSeries(buckets []SeriesBucket) []SeriesBucket {
	if len(buckets) > 96 {
		buckets = buckets[len(buckets)-96:]
	}
	out := make([]SeriesBucket, len(buckets))
	for i, b := range buckets {
		b.Total = max(b.Total, 0)
		b.Allowed = max(b.Allowed, 0)
		b.Blocked = max(b.Blocked, 0)
		b.Challenged = max(b.Challenged, 0)
		b.RateLimited = max(b.RateLimited, 0)
		out[i] = b
	}
	return out
}

// inventorySnapshot is the panel's one render entry for inventory
// data (API endpoints + TLS certificates), cleaning both parts in one
// place.
func (h *handler) inventorySnapshot() InventorySnapshot {
	if h.deps.Inventory == nil {
		return InventorySnapshot{
			Endpoints:    EndpointSnapshot{Configured: false, Endpoints: []EndpointView{}, Candidates: []CandidateView{}},
			Certificates: CertificateSnapshot{Configured: false, Certificates: []CertificateView{}},
		}
	}
	raw := h.deps.Inventory.Inventory()
	_, canObtain := h.deps.Inventory.(CertificateObtainer)
	return InventorySnapshot{
		Endpoints:    sanitizeEndpoints(raw.Endpoints),
		Certificates: sanitizeCertificates(raw.Certificates, canObtain),
	}
}

func sanitizeEndpoints(s EndpointSnapshot) EndpointSnapshot {
	s.Configured = true
	eps := make([]EndpointView, 0, min(len(s.Endpoints), 200))
	for _, e := range s.Endpoints {
		if len(eps) >= 200 {
			break
		}
		e.Method = cleanField(e.Method, 16)
		e.Path = cleanRedacted(e.Path, 512)
		e.Source = cleanField(e.Source, 32)
		e.Observations = max(e.Observations, 0)
		eps = append(eps, e)
	}
	cands := make([]CandidateView, 0, min(len(s.Candidates), 100))
	for _, c := range s.Candidates {
		if len(cands) >= 100 {
			break
		}
		c.Method = cleanField(c.Method, 16)
		c.Path = cleanRedacted(c.Path, 512)
		c.Count = max(c.Count, 0)
		c.Sources = max(c.Sources, 0)
		cands = append(cands, c)
	}
	s.Endpoints, s.Candidates = eps, cands
	return s
}

func sanitizeCertificates(s CertificateSnapshot, canObtain bool) CertificateSnapshot {
	if !s.Configured {
		return CertificateSnapshot{Configured: false, Certificates: []CertificateView{}}
	}
	s.Configured = true
	now := time.Now().UTC()
	certs := make([]CertificateView, 0, min(len(s.Certificates), 64))
	for _, c := range s.Certificates {
		if len(certs) >= 64 {
			break
		}
		domains := make([]string, 0, min(len(c.Domains), 32))
		for _, d := range c.Domains {
			if len(domains) >= 32 {
				break
			}
			if d = cleanField(strings.ToLower(d), 255); d != "" {
				domains = append(domains, d)
			}
		}
		c.Domains = domains
		c.Issuer = cleanField(c.Issuer, 128)
		c.Source = cleanField(c.Source, 32)
		c.Status = certStatus(c.NotAfter, now)
		certs = append(certs, c)
	}
	sort.Slice(certs, func(i, j int) bool {
		return certs[i].NotAfter.Before(certs[j].NotAfter)
	})
	s.Certificates = certs
	if s.ACME != nil {
		acme := *s.ACME
		acme.CA = cleanField(acme.CA, 32)
		acme.Challenge = cleanField(acme.Challenge, 32)
		// CanObtain is derived from the wiring, not trusted from
		// the provider snapshot.
		acme.CanObtain = canObtain
		hosts := make([]ACMEHostStatus, 0, min(len(acme.Hosts), 64))
		for _, hs := range acme.Hosts {
			if len(hosts) >= 64 {
				break
			}
			hs.Host = cleanField(strings.ToLower(hs.Host), 255)
			hs.State = cleanField(hs.State, 32)
			hs.LastError = cleanRedacted(hs.LastError, 512)
			hosts = append(hosts, hs)
		}
		acme.Hosts = hosts
		s.ACME = &acme
	}
	return s
}

// certCoverage maps each protected hostname to its covering
// certificate (the latest-expiring one when several cover it).
// Without a wired provider every row is "unknown": the panel must
// not claim coverage it cannot see.
func certCoverage(sites []SiteView, snap CertificateSnapshot) []certCoverageRow {
	rows := make([]certCoverageRow, 0, len(sites))
	for _, site := range sites {
		row := certCoverageRow{Host: site.Host, Status: "unknown"}
		if snap.Configured {
			row.Status = "uncovered"
			for _, c := range snap.Certificates {
				for _, d := range c.Domains {
					if certCovers(d, site.Host) && c.NotAfter.After(row.Expires) {
						row.Status = c.Status
						row.Issuer = c.Issuer
						row.Expires = c.NotAfter
					}
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// configSnapshot returns the sanitized config snapshot. Without a
// store it synthesizes a read-only view from Deps (zone/level) and
// marks Configured=false so forms stay disabled.
func (h *handler) configSnapshot() ConfigSnapshot {
	if h.deps.Config == nil {
		return ConfigSnapshot{
			Configured: false,
			Level:      cleanField(string(h.deps.Level), 32),
			Zone:       cleanField(h.deps.Zone, 255),
			Sites:      []SiteView{},
			MaxSites:   MaxSites,
		}
	}
	return sanitizeConfig(h.deps.Config.Config())
}

func sanitizeConfig(c ConfigSnapshot) ConfigSnapshot {
	c.Configured = true
	c.Level = cleanField(c.Level, 32)
	c.Ruleset = cleanField(c.Ruleset, 32)
	c.Zone = cleanField(c.Zone, 255)
	c.AIMode = cleanField(c.AIMode, 32)
	c.AIModelTier = cleanField(c.AIModelTier, 32)
	c.UnknownAPIPolicy = cleanField(c.UnknownAPIPolicy, 32)
	c.GeoProvider = cleanField(c.GeoProvider, 32)
	if c.MaxSites <= 0 {
		c.MaxSites = MaxSites
	}
	sites := make([]SiteView, 0, min(len(c.Sites), 64))
	for _, s := range c.Sites {
		if len(sites) >= 64 {
			break
		}
		sites = append(sites, SiteView{
			Host:     cleanField(s.Host, 255),
			Upstream: cleanRedacted(s.Upstream, 512),
		})
	}
	c.Sites = sites
	warnings := make([]string, 0, min(len(c.Warnings), 20))
	for _, w := range c.Warnings {
		if len(warnings) >= 20 {
			break
		}
		warnings = append(warnings, cleanRedacted(w, 512))
	}
	c.Warnings = warnings
	return c
}
