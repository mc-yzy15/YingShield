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
	"strconv"
	"strings"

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

// Config is the Community Edition configuration file format (JSON).
type Config struct {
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
	// be at least 16 characters.
	ChallengeSecret string `json:"challenge_secret"`
	// TrustProxy honours X-Forwarded-For for client IP. Enable only
	// when YingShield sits behind a trusted proxy/CDN that appends it.
	TrustProxy bool `json:"trust_proxy"`
	// TrustedProxyHops is how many trusted proxies append to
	// X-Forwarded-For (default 1 when TrustProxy is on).
	TrustedProxyHops int `json:"trusted_proxy_hops"`
	// PanelToken, when set, requires bearer-token auth on the panel.
	// Required in practice when panel_listen is not loopback.
	PanelToken string `json:"panel_token"`
	// Warnings lists Community-limit rejections applied by Load:
	// over-limit creations are rejected individually, existing
	// entries keep working.
	Warnings []string `json:"-"`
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
	cfg.normalize()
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
func (c *Config) applyCommunityLimits() {
	if len(c.Zones) > MaxZones {
		for _, z := range c.Zones[MaxZones:] {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"rejected zone %q: community edition allows %d zone (multiple zones require a commercial edition)",
				z.Zone, MaxZones))
		}
		c.Zones = c.Zones[:MaxZones]
	}
	total := 0
	zones := c.Zones[:0]
	for i := range c.Zones {
		if strings.Contains(c.Zones[i].Zone, "*") {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"rejected wildcard zone %q: wildcard hosts require a commercial edition", c.Zones[i].Zone))
			continue
		}
		zones = append(zones, c.Zones[i])
	}
	c.Zones = zones
	for i := range c.Zones {
		kept := c.Zones[i].Sites[:0]
		for _, s := range c.Zones[i].Sites {
			if strings.Contains(s.Host, "*") {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"rejected wildcard site %q: wildcard hosts require a commercial edition", s.Host))
				continue
			}
			total++
			if total > MaxSites {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"rejected site %q: community edition allows %d hostnames (more require a commercial edition)",
					s.Host, MaxSites))
				continue
			}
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
	for i := range c.Zones {
		c.Zones[i].Zone = canonicalName(c.Zones[i].Zone)
		for j := range c.Zones[i].Sites {
			c.Zones[i].Sites[j].Host = canonicalName(c.Zones[i].Sites[j].Host)
			c.Zones[i].Sites[j].Upstream = strings.TrimSpace(c.Zones[i].Sites[j].Upstream)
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
	if c.ChallengeSecret != "" &&
		(len(strings.TrimSpace(c.ChallengeSecret)) < 16 ||
			c.ChallengeSecret != strings.TrimSpace(c.ChallengeSecret)) {
		return fmt.Errorf("config: challenge_secret must be at least 16 non-whitespace characters without leading/trailing whitespace")
	}
	if len(c.Zones) > MaxZones {
		return fmt.Errorf("config: community edition allows at most %d zone, got %d (multiple zones require a commercial edition)", MaxZones, len(c.Zones))
	}
	totalSites := 0
	seenHosts := make(map[string]bool)
	for _, z := range c.Zones {
		if err := validateZoneName(z.Zone); err != nil {
			return err
		}
		for _, s := range z.Sites {
			totalSites++
			if totalSites > MaxSites {
				return fmt.Errorf("config: community edition allows at most %d sites/hostnames, got more (more hostnames require a commercial edition)", MaxSites)
			}
			if err := validateSite(z.Zone, s, listenHost, listenPort, panelHost, panelPort); err != nil {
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

func validateZoneName(zone string) error {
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
	if zonepkg.RegistrableDomain(zone) != zone {
		return fmt.Errorf("config: zone %q is not a registrable domain (community edition protects one registrable zone, e.g. example.com or example.com.cn)", zone)
	}
	return nil
}

func validateSite(zone string, s core.Site, listenHost string, listenPort int, panelHost string, panelPort int) error {
	if s.Host == "" {
		return fmt.Errorf("config: site host is required (zone %q)", zone)
	}
	if strings.Contains(s.Host, "*") {
		return fmt.Errorf("config: site host %q is a wildcard; wildcard hosts require a commercial edition", s.Host)
	}
	// A colon is only legitimate inside a bare IPv6 literal;
	// otherwise it means a port or scheme snuck in.
	if strings.Contains(s.Host, "/") ||
		(strings.Contains(s.Host, ":") && net.ParseIP(s.Host) == nil) {
		return fmt.Errorf("config: site host %q must be a bare hostname without scheme, port or path", s.Host)
	}
	if net.ParseIP(s.Host) == nil &&
		(!validHostname(s.Host) || zonepkg.NormalizeHost(s.Host) != s.Host) {
		return fmt.Errorf("config: invalid site host %q", s.Host)
	}
	// The site must belong to the zone and share its registrable
	// domain, so no spelling trick places a foreign domain inside.
	if !zonepkg.IsSubdomainOf(s.Host, zone) ||
		zonepkg.RegistrableDomain(s.Host) != zone {
		return fmt.Errorf("config: site host %q is not inside zone %q", s.Host, zone)
	}
	return validateUpstream(s, listenHost, listenPort, panelHost, panelPort)
}

// validateUpstream checks the origin URL. Private and loopback
// upstreams are deliberately allowed: the operator configures the
// origin and it commonly sits on the same host or LAN, so blocking
// private addresses would break the product. What is rejected is
// ambiguity (inet_aton IP spellings, unicode IDN, empty host, bad
// port, credentials, query/fragment) and self-reference: an
// upstream pointing at YingShield's own proxy port loops forever,
// and one pointing at the panel port would publish the panel.
func validateUpstream(s core.Site, listenHost string, listenPort int, panelHost string, panelPort int) error {
	if s.Upstream == "" {
		return fmt.Errorf("config: site %q upstream is required", s.Host)
	}
	if strings.ContainsAny(s.Upstream, " \t\r\n\\?#") {
		return fmt.Errorf("config: site %q upstream %q must not contain whitespace, backslashes, a query or a fragment", s.Host, s.Upstream)
	}
	u, err := url.Parse(s.Upstream)
	if err != nil {
		return fmt.Errorf("config: site %q upstream %q is not a valid URL: %w", s.Host, s.Upstream, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("config: site %q upstream %q must use http or https", s.Host, s.Upstream)
	}
	if u.User != nil {
		return fmt.Errorf("config: site %q upstream %q must not contain credentials", s.Host, s.Upstream)
	}
	host := canonicalName(u.Hostname())
	if host == "" {
		return fmt.Errorf("config: site %q upstream %q must include a host", s.Host, s.Upstream)
	}
	if net.ParseIP(host) == nil && zonepkg.NormalizeHost(host) != host {
		return fmt.Errorf("config: site %q upstream host %q is not a canonical hostname or IP (use punycode for IDN, dotted-quad for IPv4)", s.Host, u.Hostname())
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("config: site %q upstream %q has invalid port %q", s.Host, s.Upstream, u.Port())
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
		return fmt.Errorf("config: site %q upstream %q points at YingShield's own listen port (proxy loop)", s.Host, s.Upstream)
	}
	if self(panelHost, panelPort) {
		return fmt.Errorf("config: site %q upstream %q points at the panel port (would publish the panel)", s.Host, s.Upstream)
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
