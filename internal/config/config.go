// Package config loads and validates YingShield Community Edition
// configuration. Community limits are enforced here: at most one zone,
// at most ten protected hostnames, and no wildcard hosts. Fine-grained
// settings are a commercial feature; Community exposes only the coarse
// protection level.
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
)

// Community Edition limits.
const (
	MaxZones = 1
	MaxSites = 10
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
	// Zones holds at most one zone in Community Edition.
	Zones []core.ZoneConfig `json:"zones"`
	// ChallengeSecret signs human-verification cookies. When empty the
	// caller is expected to generate an ephemeral one; when set it must
	// be at least 16 characters.
	ChallengeSecret string `json:"challenge_secret"`
}

// Defaults returns the default configuration: proxy on :8080, panel on
// loopback :8081, medium protection, no zones yet.
func Defaults() *Config {
	return &Config{
		Listen:      ":8080",
		PanelListen: "127.0.0.1:8081",
		Level:       core.LevelMedium,
	}
}

// Load reads a JSON config file, applies defaults for omitted fields,
// normalizes hostnames to lowercase, and validates the result against
// Community Edition limits. Unknown fields are rejected so typos in
// setting names fail loudly instead of being silently ignored.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("config: path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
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
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// normalize trims whitespace and lowercases names that are
// case-insensitive, so validation and later lookups see one form.
func (c *Config) normalize() {
	c.Listen = strings.TrimSpace(c.Listen)
	c.PanelListen = strings.TrimSpace(c.PanelListen)
	c.Level = core.ProtectionLevel(strings.ToLower(strings.TrimSpace(string(c.Level))))
	for i := range c.Zones {
		c.Zones[i].Zone = strings.ToLower(strings.TrimSpace(c.Zones[i].Zone))
		for j := range c.Zones[i].Sites {
			c.Zones[i].Sites[j].Host = strings.ToLower(strings.TrimSpace(c.Zones[i].Sites[j].Host))
			c.Zones[i].Sites[j].Upstream = strings.TrimSpace(c.Zones[i].Sites[j].Upstream)
		}
	}
}

// Validate checks the configuration against Community Edition limits
// and basic sanity rules.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config: nil config")
	}
	if err := validateListen("listen", c.Listen); err != nil {
		return err
	}
	if c.PanelListen != "" {
		if err := validateListen("panel_listen", c.PanelListen); err != nil {
			return err
		}
		if c.PanelListen == c.Listen {
			return fmt.Errorf("config: panel_listen must differ from listen (%s)", c.Listen)
		}
	}
	switch c.Level {
	case core.LevelLow, core.LevelMedium, core.LevelHigh, core.LevelUnderAttack:
	default:
		return fmt.Errorf("config: invalid level %q (want low, medium, high or under_attack)", c.Level)
	}
	if c.ChallengeSecret != "" && len(c.ChallengeSecret) < 16 {
		return fmt.Errorf("config: challenge_secret must be at least 16 characters")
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
			if err := validateSite(z.Zone, s); err != nil {
				return err
			}
			host := strings.ToLower(s.Host)
			if seenHosts[host] {
				return fmt.Errorf("config: duplicate site host %q", s.Host)
			}
			seenHosts[host] = true
		}
	}
	return nil
}

func validateListen(field, addr string) error {
	if addr == "" {
		return fmt.Errorf("config: %s is required", field)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: %s %q is not a valid host:port address: %w", field, addr, err)
	}
	if host != "" && net.ParseIP(host) == nil && !validHostname(host) {
		return fmt.Errorf("config: %s %q has invalid host %q", field, addr, host)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("config: %s %q has invalid port %q", field, addr, port)
	}
	return nil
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
	if !validHostname(zone) {
		return fmt.Errorf("config: invalid zone name %q", zone)
	}
	return nil
}

func validateSite(zone string, s core.Site) error {
	if s.Host == "" {
		return fmt.Errorf("config: site host is required (zone %q)", zone)
	}
	if strings.Contains(s.Host, "*") {
		return fmt.Errorf("config: site host %q is a wildcard; wildcard hosts require a commercial edition", s.Host)
	}
	if strings.ContainsAny(s.Host, "/:") || strings.Contains(s.Host, "://") {
		return fmt.Errorf("config: site host %q must be a bare hostname without scheme, port or path", s.Host)
	}
	if net.ParseIP(s.Host) == nil && !validHostname(s.Host) {
		return fmt.Errorf("config: invalid site host %q", s.Host)
	}
	// The site must be the zone itself or a subdomain of it. A bare-IP
	// zone only matches that exact IP.
	host := strings.ToLower(s.Host)
	zoneLower := strings.ToLower(zone)
	if host != zoneLower && !strings.HasSuffix(host, "."+zoneLower) {
		return fmt.Errorf("config: site host %q is not inside zone %q", s.Host, zone)
	}
	if s.Upstream == "" {
		return fmt.Errorf("config: site %q upstream is required", s.Host)
	}
	u, err := url.Parse(s.Upstream)
	if err != nil {
		return fmt.Errorf("config: site %q upstream %q is not a valid URL: %w", s.Host, s.Upstream, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("config: site %q upstream %q must use http or https", s.Host, s.Upstream)
	}
	if u.Host == "" {
		return fmt.Errorf("config: site %q upstream %q must include a host", s.Host, s.Upstream)
	}
	if u.User != nil {
		return fmt.Errorf("config: site %q upstream %q must not contain credentials", s.Host, s.Upstream)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("config: site %q upstream %q must not contain a query or fragment", s.Host, s.Upstream)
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
