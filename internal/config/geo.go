package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Attack-map geolocation providers.
//
// The default is offline: the operator downloads a free DB-IP Lite
// country database (CC BY 4.0, attribution required — the panel
// renders the credit link) and points geo.database_path at the CSV
// (plain or .gz). No visitor or attacker IP ever leaves the machine
// in this mode, and no account or key is needed.
//
// dkly (ipinfo.dkly.net) is an optional online channel only: the
// operator explicitly selects it and supplies their own API key.
// Enabling it sends attack-source IPs (and, for the server dot, the
// server's own egress lookup) to that third-party service; the
// panel states this whenever online lookup is on. The key is a
// secret: it lives only in this config file (written 0600 by the
// panel store), never in the panel snapshot, API or logs, and is
// sent as a header, never in a URL.

// GeoProviderName identifies the geolocation data source.
type GeoProviderName string

const (
	// GeoProviderOffline resolves geography from a local DB-IP Lite
	// CSV database. This is the default.
	GeoProviderOffline GeoProviderName = "offline"
	// GeoProviderOff disables the attack map data entirely.
	GeoProviderOff GeoProviderName = "off"
	// GeoProviderIPinfo uses the IPinfo Lite API (online, optional;
	// country-level, unlimited requests, CC BY-SA 4.0 attribution,
	// operator's own free token required).
	GeoProviderIPinfo GeoProviderName = "ipinfo"
	// GeoProviderFreeIPAPI uses freeipapi.com (online, optional;
	// city-level, no account, 60 requests/minute, commercial use
	// allowed on the free plan).
	GeoProviderFreeIPAPI GeoProviderName = "freeipapi"
	// GeoProviderDKLY uses the dkly IPinfo API (online, optional;
	// operator's own key required).
	GeoProviderDKLY GeoProviderName = "dkly"
)

// GeoConfig is the coarse attack-map geolocation preset.
type GeoConfig struct {
	// Provider is offline (default), off, ipinfo, freeipapi or dkly.
	Provider GeoProviderName `json:"provider"`
	// DatabasePath is the local DB-IP Lite country CSV (optionally
	// gzipped) used by the offline provider. Empty means no
	// database is loaded yet: the panel honestly reports the map
	// as not wired instead of guessing locations.
	DatabasePath string `json:"database_path"`
	// APIKey is the operator's own API key/token. Required for
	// the ipinfo and dkly providers, rejected for the others so a
	// key sitting in
	// the file can never silently start sending IPs online.
	APIKey string `json:"api_key"`
	// ServerIP optionally pins the server egress IP whose location
	// is the green map dot. Offline mode cannot discover the
	// public egress address by itself (a NATed interface address
	// would geolocate wrong), so without this the green dot is
	// honestly absent. In dkly mode, when empty, the egress
	// location is resolved through the provider's origin lookup.
	ServerIP string `json:"server_ip"`
}

// normalize fills the provider default. It never switches the
// provider to an online one.
func (g *GeoConfig) normalize() {
	g.Provider = GeoProviderName(strings.ToLower(strings.TrimSpace(string(g.Provider))))
	if g.Provider == "" {
		g.Provider = GeoProviderOffline
	}
	g.DatabasePath = strings.TrimSpace(g.DatabasePath)
	g.ServerIP = strings.TrimSpace(g.ServerIP)
	// APIKey is deliberately not trimmed: surrounding whitespace
	// would make the header value unpresentable, and Validate
	// rejects it instead of silently fixing a secret.
}

// Validate checks the geo preset. It normalizes first, so direct
// callers get the same canonicalisation Load applies.
func (g *GeoConfig) Validate() error {
	if g == nil {
		return fmt.Errorf("config: geo is nil")
	}
	g.normalize()
	switch g.Provider {
	case GeoProviderOffline, GeoProviderOff, GeoProviderIPinfo, GeoProviderFreeIPAPI, GeoProviderDKLY:
	default:
		return fmt.Errorf("config: geo.provider %q is invalid (want offline, off, ipinfo, freeipapi or dkly)", g.Provider)
	}
	if g.Provider == GeoProviderIPinfo || g.Provider == GeoProviderDKLY {
		if g.APIKey == "" {
			return fmt.Errorf("config: geo.api_key is required when geo.provider is %s (use your own API key/token; enabling an online provider sends attack-source IPs to that service)", g.Provider)
		}
		if g.APIKey != strings.TrimSpace(g.APIKey) || strings.ContainsAny(g.APIKey, " \t\r\n") {
			return fmt.Errorf("config: geo.api_key must not contain whitespace")
		}
		if g.DatabasePath != "" {
			return fmt.Errorf("config: geo.database_path is only used by the offline provider; remove it or set geo.provider to offline")
		}
	} else if g.Provider == GeoProviderFreeIPAPI {
		if g.APIKey != "" {
			return fmt.Errorf("config: geo.api_key is set but freeipapi needs no key; remove it")
		}
		if g.DatabasePath != "" {
			return fmt.Errorf("config: geo.database_path is only used by the offline provider; remove it or set geo.provider to offline")
		}
	} else {
		if g.APIKey != "" {
			return fmt.Errorf("config: geo.api_key is set but geo.provider is %q; the key would be unused — set geo.provider to dkly to enable online lookup, or remove the key", g.Provider)
		}
		if g.Provider == GeoProviderOff && g.DatabasePath != "" {
			return fmt.Errorf("config: geo.database_path is set but geo.provider is off; remove it or set geo.provider to offline")
		}
	}
	if g.ServerIP != "" {
		addr, err := netip.ParseAddr(g.ServerIP)
		if err != nil {
			return fmt.Errorf("config: geo.server_ip %q is not an IP address", g.ServerIP)
		}
		if !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return fmt.Errorf("config: geo.server_ip %q is not a public unicast address; a private or reserved address has no geolocation", g.ServerIP)
		}
		g.ServerIP = addr.String()
	}
	return nil
}
