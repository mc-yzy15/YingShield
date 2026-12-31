// Package config loads and validates YingShield Community Edition
// configuration. Community limits are enforced here: at most one zone,
// at most ten protected hostnames, and no wildcard hosts. Fine-grained
// settings are a commercial feature; Community exposes only coarse
// presets (protection level and ruleset).
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/mc-yzy15/YingShield/internal/core"
	zonepkg "github.com/mc-yzy15/YingShield/internal/zone"
)

// maxConfigBytes bounds the config file size; a CE config is a few
// hundred bytes, anything near this limit is a mistake or abuse.
const maxConfigBytes = 1 << 20

// Community Edition limits.
const (
	MaxZones = 1
	MaxSites = 10
)

// RulesetPreset is the coarse Community Edition ruleset choice. There
// is deliberately no fine-grained rule tuning in Community Edition:
// either the filtered default ruleset (high-confidence rules chosen so
// any website can be protected without breakage) or no ruleset.
// Full rulesets and per-rule tuning are commercial features.
type RulesetPreset string

const (
	// RulesetFiltered is the filtered default ruleset.
	RulesetFiltered RulesetPreset = "filtered"
	// RulesetOff disables the ruleset entirely.
	RulesetOff RulesetPreset = "off"
)

// Valid reports whether p is a known ruleset preset.
func (p RulesetPreset) Valid() bool {
	return p == RulesetFiltered || p == RulesetOff
}

func (p RulesetPreset) String() string { return string(p) }

// Body inspection limit bounds, in kibibytes. The cap matches the
// rules engine's maximum inspected body size (1 MiB); a larger
// configured limit would have no effect.
const (
	DefaultBodyInspectLimitKB = 64
	MaxBodyInspectLimitKB     = 1024
)

// Trusted-proxy hop bounds. Each hop trusts one more entry of
// X-Forwarded-For counted from the right; a value larger than the
// real proxy chain lets the client pick its own apparent IP from the
// attacker-controlled left end of the header, so the cap stays small
// and anything outside the range is a hard error rather than a
// silently corrected value.
const (
	DefaultTrustedProxyHops = 1
	MaxTrustedProxyHops     = 10
)

// Config is the Community Edition configuration file format (JSON).
type Config struct {
	StateDir       string          `json:"state_dir,omitempty"`
	RuleExceptions []RuleException `json:"rule_exceptions,omitempty"`
	// Listen is the proxy listen address, e.g. ":8080".
	Listen string `json:"listen"`
	// PanelListen is the management panel listen address. It defaults
	// to loopback only; exposing it is an explicit operator choice.
	PanelListen string `json:"panel_listen"`
	// Level is the coarse protection level.
	Level core.ProtectionLevel `json:"level"`
	// Ruleset is the coarse ruleset preset: "filtered" (default) or
	// "off". Empty means the default.
	Ruleset RulesetPreset `json:"ruleset"`
	// BodyInspectLimitKB bounds how much of a request body is
	// inspected, in kibibytes. Zero means the default (64); the
	// maximum is MaxBodyInspectLimitKB.
	BodyInspectLimitKB int `json:"body_inspect_limit_kb"`
	// Zones holds at most one zone in Community Edition.
	Zones []core.ZoneConfig `json:"zones"`
	// ChallengeSecret signs human-verification cookies. When empty the
	// caller is expected to generate an ephemeral one; when set it must
	// be at least 16 characters and must not be a known public
	// placeholder from the documentation/examples (Validate rejects
	// those: copying one verbatim would sign cookies with a key
	// anyone can read in the public repository).
	ChallengeSecret string `json:"challenge_secret"`
	// TrustProxy honours X-Forwarded-For for client IP. Enable only
	// when YingShield sits behind a trusted proxy/CDN that appends it.
	TrustProxy bool `json:"trust_proxy"`
	// TrustedProxyHops is how many trusted proxies append to
	// X-Forwarded-For. Zero means the default (1) when TrustProxy is
	// on; the range is 0-MaxTrustedProxyHops, and setting it while
	// TrustProxy is off is an error rather than a silently ignored
	// no-op, so an operator cannot believe client IPs are being
	// taken from X-Forwarded-For when they are not.
	TrustedProxyHops int `json:"trusted_proxy_hops"`
	// PanelToken authenticates the panel. When omitted, startup creates
	// a persistent token in state_dir.
	PanelToken string `json:"panel_token"`
	// AIDefense is the coarse AI-defense preset. Estimated local
	// classifier cost: ~181 MB download, ~320 MB memory, 1 CPU
	// core cap, tens of ms per triggered request (estimates, not
	// measurements). See AIDefenseConfig.ResourceSummary.
	AIDefense AIDefenseConfig `json:"ai_defense"`
	// TLSListen serves HTTPS with ACME or an operator-provided certificate.
	TLSListen string           `json:"tls_listen"`
	TLSFiles  CertificateFiles `json:"tls_files,omitempty"`
	PanelTLS  CertificateFiles `json:"panel_tls,omitempty"`
	Alerts    AlertConfig      `json:"alerts,omitempty"`
	// ACME is the certificate-automation preset (Let's Encrypt /
	// ZeroSSL). Off by default; see ACMEConfig.
	ACME ACMEConfig `json:"acme"`
	// Geo is the attack-map geolocation preset. Offline by
	// default (operator-supplied DB-IP Lite CSV); dkly is an
	// optional online channel requiring the operator's own key.
	// See GeoConfig.
	Geo GeoConfig `json:"geo"`
	// TLS is the site TLS policy: TLS 1.3 + post-quantum hybrid
	// key exchange and HSTS by default, self-signed certificates
	// refused. See TLSConfig.
	TLS TLSConfig `json:"tls,omitempty"`
	// TrustedProxyCIDRs, when set with trust_proxy, restricts
	// which direct peers may assert X-Forwarded-For: a peer
	// outside these CIDRs cannot forge client identity even if it
	// can reach the listen port directly.
	TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs,omitempty"`
	// StrictBodyInspection rejects (413/415) request bodies the
	// WAF cannot fully inspect (over the inspection limit or an
	// undecodable content-encoding) instead of scoring and
	// forwarding them. Default off so large legitimate uploads
	// keep working; opaque bodies still score enough to trigger
	// a human challenge.
	StrictBodyInspection    bool             `json:"strict_body_inspection,omitempty"`
	ChallengeBrowserSignals bool             `json:"challenge_browser_signals,omitempty"`
	PSLFile                 string           `json:"psl_file,omitempty"`
	RuleUpdates             RuleUpdateConfig `json:"rule_updates,omitempty"`
	// Warnings lists Community-limit rejections applied by Load:
	// over-limit creations are rejected individually, existing
	// entries keep working.
	Warnings         []string `json:"-"`
	secretReferences map[string]string
	psl              *zonepkg.PSL
	pslPath          string
}

// Defaults returns the default configuration: proxy on :8080, panel on
// loopback :8081, medium protection, filtered ruleset, 64 KiB body
// inspection limit, no zones yet.
func Defaults() *Config {
	return &Config{
		Listen:             ":8080",
		PanelListen:        "127.0.0.1:8081",
		Level:              core.LevelMedium,
		Ruleset:            RulesetFiltered,
		BodyInspectLimitKB: DefaultBodyInspectLimitKB,
		AIDefense:          DefaultAIDefense(),
	}
}

// BodyInspectLimitBytes returns the body inspection limit in bytes.
// A zero or negative configured value yields the default; values above
// the cap are clamped, so callers can use the result directly even on
// a Config that has not been validated.
func (c *Config) BodyInspectLimitBytes() int {
	kb := DefaultBodyInspectLimitKB
	if c != nil && c.BodyInspectLimitKB > 0 {
		kb = c.BodyInspectLimitKB
	}
	if kb > MaxBodyInspectLimitKB {
		kb = MaxBodyInspectLimitKB
	}
	return kb * 1024
}

// Load reads a JSON config file, applies defaults for omitted fields,
// normalizes hostnames to lowercase, and validates the result against
// Community Edition limits. Unknown fields are rejected so typos in
// setting names fail loudly instead of being silently ignored.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("config: path is empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("config: %s exceeds %d bytes", path, maxConfigBytes)
	}
	// Token-level strictness the standard decoder lacks: duplicate
	// keys (incl. case/escape variants), case-variant spellings of
	// known keys, explicit nulls and a non-object top level are all
	// rejected instead of silently absorbed (see strict_json.go).
	if err := scanStrictJSON(data); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	cfg := Defaults()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	// Reject trailing data after the first JSON value.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("config: parse %s: trailing data after JSON value", path)
		}
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	if err := cfg.resolveSecrets(); err != nil {
		return nil, err
	}
	cfg.normalize()
	if err := cfg.loadPSL(filepath.Dir(path)); err != nil {
		return nil, err
	}
	cfg.applyCommunityLimits()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyCommunityLimits enforces Community Edition limits by rejecting
// over-limit creations individually instead of refusing the whole
// config: the first zone and first MaxSites hostnames keep working,
// newer entries beyond the limit (and wildcard entries, a commercial
// feature) are dropped with a warning. Product rule: over-limit
// creation is rejected, existing protection never stops.
//
// Order matters: wildcard, empty, invalid and duplicate entries are
// filtered out (duplicate zones merged) BEFORE the zone/site quotas
// are applied, so a bad or repeated entry listed first cannot eat
// the single zone slot or a hostname slot and squeeze out a later
// legitimate entry, and the outcome does not depend on whether a
// bad entry happens to sit inside or beyond the quota. Invalid
// zone/site entries are rejected one by one with a warning; truly
// fatal errors (global settings, and the upstream format of a kept
// site) still fail the whole load via Validate.
func (c *Config) applyCommunityLimits() {
	// Phase 1: drop wildcard/empty/invalid zones and merge zones
	// that canonicalise to the same name (e.g. split by a config
	// generator, differing only in case or a trailing dot).
	zones := make([]core.ZoneConfig, 0, len(c.Zones))
	zoneIndex := make(map[string]int, len(c.Zones))
	for _, z := range c.Zones {
		if strings.Contains(z.Zone, "*") {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"rejected wildcard zone %q: wildcard hosts require a commercial edition", z.Zone))
			continue
		}
		if err := c.validateZoneName(z.Zone); err != nil {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"rejected zone %q: %s", z.Zone, strings.TrimPrefix(err.Error(), "config: ")))
			continue
		}
		if i, dup := zoneIndex[z.Zone]; dup {
			zones[i].Sites = append(zones[i].Sites, z.Sites...)
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"merged duplicate zone %q: its sites were combined into the first entry", z.Zone))
			continue
		}
		zoneIndex[z.Zone] = len(zones)
		zones = append(zones, z)
	}
	// Phase 2: only now apply the zone quota to what survived.
	if len(zones) > MaxZones {
		for _, z := range zones[MaxZones:] {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"rejected zone %q: community edition allows %d zone (multiple zones require a commercial edition)",
				z.Zone, MaxZones))
		}
		zones = zones[:MaxZones]
	}
	c.Zones = zones
	// Phase 3: per kept zone, drop wildcard/empty/invalid/outside
	// and duplicate sites before counting them against the
	// hostname quota; the first occurrence of a host is kept.
	total := 0
	seenHosts := make(map[string]bool)
	for i := range c.Zones {
		kept := make([]core.Site, 0, len(c.Zones[i].Sites))
		for _, s := range c.Zones[i].Sites {
			if strings.Contains(s.Host, "*") {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"rejected wildcard site %q: wildcard hosts require a commercial edition", s.Host))
				continue
			}
			if err := c.validateSiteHost(c.Zones[i].Zone, s.Host); err != nil {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"rejected site %q: %s", s.Host, strings.TrimPrefix(err.Error(), "config: ")))
				continue
			}
			if seenHosts[s.Host] {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"rejected duplicate site %q: host already configured, first entry kept", s.Host))
				continue
			}
			if total >= MaxSites {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"rejected site %q: community edition allows %d hostnames (more require a commercial edition)",
					s.Host, MaxSites))
				continue
			}
			seenHosts[s.Host] = true
			total++
			kept = append(kept, s)
		}
		c.Zones[i].Sites = kept
	}
}

// normalize trims whitespace and lowercases names that are
// case-insensitive, so validation and later lookups see one form.
func (c *Config) normalize() {
	c.Listen = strings.TrimSpace(c.Listen)
	c.PanelListen = strings.TrimSpace(c.PanelListen)
	c.Level = core.ProtectionLevel(strings.ToLower(strings.TrimSpace(string(c.Level))))
	c.Ruleset = RulesetPreset(strings.ToLower(strings.TrimSpace(string(c.Ruleset))))
	if c.Ruleset == "" {
		c.Ruleset = RulesetFiltered
	}
	if c.BodyInspectLimitKB == 0 {
		c.BodyInspectLimitKB = DefaultBodyInspectLimitKB
	}
	// The trusted-proxy default lives here, not in callers: with
	// trust_proxy on and no explicit hop count, exactly one proxy
	// (the one directly in front) is trusted.
	if c.TrustProxy && c.TrustedProxyHops == 0 {
		c.TrustedProxyHops = DefaultTrustedProxyHops
	}
	if c.Zones == nil {
		c.Zones = []core.ZoneConfig{}
	}
	for i := range c.Zones {
		c.Zones[i].Zone = canonicalName(c.Zones[i].Zone)
		if c.Zones[i].Sites == nil {
			c.Zones[i].Sites = []core.Site{}
		}
		for j := range c.Zones[i].Sites {
			c.Zones[i].Sites[j].Host = canonicalName(c.Zones[i].Sites[j].Host)
			c.Zones[i].Sites[j].Upstream = strings.TrimSpace(c.Zones[i].Sites[j].Upstream)
			normalizeSite(&c.Zones[i].Sites[j])
		}
	}
}

// canonicalName folds equivalent spellings of one host/zone to a
// single form (case, one trailing dot, bracketed or expanded IPv6,
// IPv4-mapped IPv6) so duplicates and limit checks cannot be dodged
// by respelling the same name.
func canonicalName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".")
	if strings.HasPrefix(n, "[") && strings.HasSuffix(n, "]") {
		if ip := net.ParseIP(n[1 : len(n)-1]); ip != nil {
			return ip.String()
		}
		return n
	}
	if ip := net.ParseIP(n); ip != nil {
		return ip.String()
	}
	return n
}

// Validate checks the configuration against Community Edition limits
// and basic sanity rules. It normalizes first, so direct callers get
// the same canonicalisation Load applies.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config: nil config")
	}
	c.normalize()
	if c.pslPath != c.PSLFile {
		if err := c.loadPSL("."); err != nil {
			return err
		}
	}
	if err := c.RuleUpdates.validate(c.StateDir); err != nil {
		return err
	}
	if err := validateRuleExceptions(c.RuleExceptions); err != nil {
		return err
	}
	if err := c.AIDefense.Validate(); err != nil {
		return err
	}
	if err := c.ACME.Validate(); err != nil {
		return err
	}
	if err := c.Geo.Validate(); err != nil {
		return err
	}
	if err := c.TLS.Validate(); err != nil {
		return err
	}
	if err := c.Alerts.validate(); err != nil {
		return err
	}
	if len(c.TrustedProxyCIDRs) > 0 && !c.TrustProxy {
		return fmt.Errorf("config: trusted_proxy_cidrs is set but trust_proxy is false, so it would be silently ignored (set trust_proxy to true, or remove trusted_proxy_cidrs)")
	}
	if _, err := c.TrustedProxyPrefixes(); err != nil {
		return err
	}
	c.TLSListen = strings.TrimSpace(c.TLSListen)
	if err := c.TLSFiles.validate("tls_files", c.TLSListen); err != nil {
		return err
	}
	if err := c.PanelTLS.validate("panel_tls", c.PanelListen); err != nil {
		return err
	}
	if c.TLSListen != "" && !c.ACME.Enabled && !c.TLSFiles.Enabled() {
		return fmt.Errorf("config: tls_listen requires acme.enabled or tls_files")
	}
	if c.TLSFiles.Enabled() && c.ACME.Enabled {
		return fmt.Errorf("config: tls_files and acme.enabled are mutually exclusive")
	}
	listenHost, listenPort, err := parseListen("listen", c.Listen)
	if err != nil {
		return err
	}
	// panel_listen is required: an empty address would make Go's
	// http.Server bind :80 on all interfaces and publish the panel.
	panelHost, panelPort, err := parseListen("panel_listen", c.PanelListen)
	if err != nil {
		return err
	}
	if listenPort == panelPort && listenHostsOverlap(listenHost, panelHost) {
		return fmt.Errorf("config: panel_listen %q overlaps listen %q", c.PanelListen, c.Listen)
	}
	if c.TLSListen != "" {
		tlsHost, tlsPort, err := parseListen("tls_listen", c.TLSListen)
		if err != nil {
			return err
		}
		if tlsPort == listenPort && listenHostsOverlap(tlsHost, listenHost) {
			return fmt.Errorf("config: tls_listen %q overlaps listen %q", c.TLSListen, c.Listen)
		}
		if tlsPort == panelPort && listenHostsOverlap(tlsHost, panelHost) {
			return fmt.Errorf("config: tls_listen %q overlaps panel_listen %q", c.TLSListen, c.PanelListen)
		}
	}
	if c.PanelToken != "" && (len(c.PanelToken) < 16 || !validBearer(c.PanelToken)) {
		return fmt.Errorf("config: panel_token must be at least 16 visible ASCII characters without spaces")
	}
	if c.PanelToken == "" && c.StateDir == "-" {
		return fmt.Errorf("config: panel_token is required when state_dir disables persistence")
	}
	switch c.Level {
	case core.LevelLow, core.LevelMedium, core.LevelHigh, core.LevelUnderAttack:
	default:
		return fmt.Errorf("config: invalid level %q (want low, medium, high or under_attack)", c.Level)
	}
	if !c.Ruleset.Valid() {
		return fmt.Errorf("config: invalid ruleset %q (want filtered or off; fine-grained rule tuning requires a commercial edition)", c.Ruleset)
	}
	if c.BodyInspectLimitKB < 0 || c.BodyInspectLimitKB > MaxBodyInspectLimitKB {
		return fmt.Errorf("config: body_inspect_limit_kb %d out of range (want 1-%d, or 0 for the %d KiB default)",
			c.BodyInspectLimitKB, MaxBodyInspectLimitKB, DefaultBodyInspectLimitKB)
	}
	if err := validateChallengeSecret(c.ChallengeSecret); err != nil {
		return err
	}
	if c.TrustedProxyHops < 0 || c.TrustedProxyHops > MaxTrustedProxyHops {
		return fmt.Errorf("config: trusted_proxy_hops %d out of range (want 0-%d; a hop count beyond the real proxy chain lets clients forge their apparent IP via X-Forwarded-For)",
			c.TrustedProxyHops, MaxTrustedProxyHops)
	}
	if c.TrustedProxyHops > 0 && !c.TrustProxy {
		return fmt.Errorf("config: trusted_proxy_hops is set (%d) but trust_proxy is false, so it would be silently ignored (set trust_proxy to true if YingShield sits behind %d trusted proxies, or remove trusted_proxy_hops)",
			c.TrustedProxyHops, c.TrustedProxyHops)
	}
	if len(c.Zones) > MaxZones {
		return fmt.Errorf("config: community edition allows at most %d zone, got %d (multiple zones require a commercial edition)", MaxZones, len(c.Zones))
	}
	totalSites := 0
	seenHosts := make(map[string]bool)
	for _, z := range c.Zones {
		if err := c.validateZoneName(z.Zone); err != nil {
			return err
		}
		for _, s := range z.Sites {
			totalSites++
			if totalSites > MaxSites {
				return fmt.Errorf("config: community edition allows at most %d sites/hostnames, got more (more hostnames require a commercial edition)", MaxSites)
			}
			if err := c.validateSite(z.Zone, s, listenHost, listenPort, panelHost, panelPort); err != nil {
				return err
			}
			host := s.Host // already canonicalised by normalize
			if seenHosts[host] {
				return fmt.Errorf("config: duplicate site host %q", s.Host)
			}
			seenHosts[host] = true
		}
	}
	return nil
}

// validateChallengeSecret checks a configured challenge_secret. The
// empty value is allowed (the caller generates an ephemeral secret);
// a set value must be long enough, free of surrounding whitespace and
// control characters, and must not be a known public placeholder or
// a near-constant string. Errors never echo the secret value.
func validateChallengeSecret(s string) error {
	if s == "" {
		return nil
	}
	if len(strings.TrimSpace(s)) < 16 || s != strings.TrimSpace(s) {
		return fmt.Errorf("config: challenge_secret must be at least 16 non-whitespace characters without leading/trailing whitespace")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("config: challenge_secret must not contain control characters")
		}
	}
	if isPlaceholderSecret(s) {
		return fmt.Errorf("config: challenge_secret is a known public placeholder from the documentation/examples; anyone could forge verified cookies with it (generate a random one instead, e.g. openssl rand -hex 32)")
	}
	// A repeated-character or two-symbol string passes a length
	// check while carrying almost no entropy.
	distinct := make(map[rune]bool)
	for _, r := range s {
		distinct[r] = true
	}
	if len(distinct) <= 2 {
		return fmt.Errorf("config: challenge_secret has almost no variety (repeated characters); generate a random one instead, e.g. openssl rand -hex 32")
	}
	return nil
}

// placeholderSecretMarkers are matched against the secret after
// lowercasing and stripping everything but [a-z0-9], so case,
// separator and punctuation variants of the placeholders published
// in this repository ("change-me-at-least-16-chars" in the READMEs,
// "replace-with-a-long-random-secret" in examples/,
// "replace-with-at-least-16-random-chars" in docs/DEPLOYMENT.md)
// and the usual generic stand-ins are all caught. The markers are
// long compounds a randomly generated secret will not contain.
var placeholderSecretMarkers = []string{
	"changeme",
	"pleasechange",
	"replacewith",
	"placeholder",
	"yoursecret",
	"examplesecret",
	"defaultsecret",
	"secrethere",
	"insertsecret",
	"notasecret",
	"fakesecret",
	"dummysecret",
	"testsecret",
}

func isPlaceholderSecret(s string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	normalized := b.String()
	for _, marker := range placeholderSecretMarkers {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

// parseListen validates a host:port listen address and returns its
// canonical host ("" or an IP literal means wildcard) and port.
func parseListen(field, addr string) (string, int, error) {
	if addr == "" {
		return "", 0, fmt.Errorf("config: %s is required", field)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("config: %s %q is not a valid host:port address: %w", field, addr, err)
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return "", 0, fmt.Errorf("config: %s %q has invalid port %q", field, addr, port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("config: %s %q has invalid port %q", field, addr, port)
	}
	host = canonicalName(host)
	if host != "" && net.ParseIP(host) == nil &&
		(!validHostname(host) || zonepkg.NormalizeHost(host) != host) {
		return "", 0, fmt.Errorf("config: %s %q has invalid host %q", field, addr, host)
	}
	return host, n, nil
}

// isLoopbackListenHost reports whether a canonical listen host (from
// parseListen) binds loopback only: a loopback IP literal or a
// localhost name. Wildcards ("", 0.0.0.0, ::), other IPs and other
// hostnames are not loopback — a hostname that merely resolves to
// loopback today is not trusted, since resolution can change.
func isLoopbackListenHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// listenHostsOverlap reports whether two listen hosts on the same
// port would collide: a wildcard overlaps everything, localhost
// overlaps both loopback families, equal hosts overlap.
func listenHostsOverlap(a, b string) bool {
	if a == b {
		return true
	}
	for _, h := range []string{a, b} {
		if h == "" {
			return true
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsUnspecified() {
			return true
		}
	}
	loopback := func(h string) bool {
		if h == "localhost" {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	return (a == "localhost" && loopback(b)) || (b == "localhost" && loopback(a))
}

func (c *Config) loadPSL(base string) error {
	var psl *zonepkg.PSL
	if c.PSLFile != "" {
		path := c.PSLFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		var err error
		psl, err = zonepkg.LoadPSL(path)
		if err != nil {
			return fmt.Errorf("config: psl_file: %w", err)
		}
	}
	c.psl, c.pslPath = psl, c.PSLFile
	return nil
}

func (c *Config) validateZoneName(zone string) error {
	if zone == "" {
		return fmt.Errorf("config: zone name is required")
	}
	if strings.Contains(zone, "*") {
		return fmt.Errorf("config: zone %q must not contain a wildcard", zone)
	}
	if net.ParseIP(zone) != nil {
		return nil // a bare IP occupies the single zone slot
	}
	if !validHostname(zone) || zonepkg.NormalizeHost(zone) != zone {
		return fmt.Errorf("config: invalid zone name %q", zone)
	}
	// The zone must be a registrable domain. Without this, zone
	// "com" (or "com.cn", "github.io") would smuggle up to ten
	// unrelated registrable domains into the single CE zone slot,
	// and a subdomain-as-zone would do the same in miniature.
	if c.psl.RegistrableDomain(zone) != zone {
		return fmt.Errorf("config: zone %q is not a registrable domain (community edition protects one registrable zone, e.g. example.com or example.com.cn)", zone)
	}
	return nil
}

func (c *Config) validateSite(zone string, s core.Site, listenHost string, listenPort int, panelHost string, panelPort int) error {
	if err := c.validateSiteHost(zone, s.Host); err != nil {
		return err
	}
	return validateSiteNginx(s, listenHost, listenPort, panelHost, panelPort)
}

// validateSiteHost checks only the site hostname (presence, wildcard,
// bare-hostname form, membership of the zone), not its upstream.
// applyCommunityLimits uses it to reject bad entries one by one
// before quota counting, while upstream errors of kept sites stay
// fatal in Validate.
func (c *Config) validateSiteHost(zone, host string) error {
	if host == "" {
		return fmt.Errorf("config: site host is required (zone %q)", zone)
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("config: site host %q is a wildcard; wildcard hosts require a commercial edition", host)
	}
	// A colon is only legitimate inside a bare IPv6 literal;
	// otherwise it means a port or scheme snuck in.
	if strings.Contains(host, "/") ||
		(strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		return fmt.Errorf("config: site host %q must be a bare hostname without scheme, port or path", host)
	}
	if net.ParseIP(host) == nil &&
		(!validHostname(host) || zonepkg.NormalizeHost(host) != host) {
		return fmt.Errorf("config: invalid site host %q", host)
	}
	// The site must belong to the zone and share its registrable
	// domain, so no spelling trick places a foreign domain inside.
	if (host != zone && !strings.HasSuffix(host, "."+zone)) || c.psl.RegistrableDomain(host) != zone {
		return fmt.Errorf("config: site host %q is not inside zone %q", host, zone)
	}
	return nil
}

// validateUpstreamURL checks one origin URL (site upstream, an
// upstreams[] entry, or a location's). Private and loopback
// upstreams are deliberately allowed: the operator configures the
// origin and it commonly sits on the same host or LAN, so blocking
// private addresses would break the product. What is rejected is
// ambiguity (inet_aton IP spellings, unicode IDN, empty host, bad
// port, credentials, query/fragment) and self-reference: an
// upstream pointing at YingShield's own proxy port loops forever,
// and one pointing at the panel port would publish the panel.
// field names the config field for error messages ("upstream",
// "upstreams[1].url", "locations[0].upstream", ...).
func validateUpstreamURL(siteHost, field, raw string, listenHost string, listenPort int, panelHost string, panelPort int) error {
	if strings.ContainsAny(raw, " \t\r\n\\?#") {
		return fmt.Errorf("config: site %q %s %q must not contain whitespace, backslashes, a query or a fragment", siteHost, field, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("config: site %q %s %q is not a valid URL: %w", siteHost, field, raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("config: site %q %s %q must use http or https", siteHost, field, raw)
	}
	if u.User != nil {
		return fmt.Errorf("config: site %q %s %q must not contain credentials", siteHost, field, raw)
	}
	host := canonicalName(u.Hostname())
	if host == "" {
		return fmt.Errorf("config: site %q %s %q must include a host", siteHost, field, raw)
	}
	if net.ParseIP(host) == nil && zonepkg.NormalizeHost(host) != host {
		return fmt.Errorf("config: site %q %s host %q is not a canonical hostname or IP (use punycode for IDN, dotted-quad for IPv4)", siteHost, field, u.Hostname())
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("config: site %q %s %q has invalid port %q", siteHost, field, raw, u.Port())
		}
		port = n
	}
	self := func(bindHost string, bindPort int) bool {
		if port != bindPort {
			return false
		}
		if host == "localhost" || host == bindHost {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
	}
	if self(listenHost, listenPort) {
		return fmt.Errorf("config: site %q %s %q points at YingShield's own listen port (proxy loop)", siteHost, field, raw)
	}
	if self(panelHost, panelPort) {
		return fmt.Errorf("config: site %q %s %q points at the panel port (would publish the panel)", siteHost, field, raw)
	}
	return nil
}

// validHostname reports whether s is a syntactically valid DNS hostname
// (single labels such as "localhost" are allowed).
func validHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}
