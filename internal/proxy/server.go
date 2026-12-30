package proxy

// Listener-level nginx directives: ssl_protocols, ssl_ciphers,
// http2, client_header_timeout, client_header_buffer_size /
// large_client_header_buffers, keepalive_timeout/requests. These
// are properties of the HTTP server, not of one request, so the
// proxy package exposes them as builders the main package wires
// into its listeners; per-site TLS policy is selected by SNI.

import (
	"crypto/tls"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// ServerSettings aggregates the listener-level settings across
// sites. Header timeouts/buffers take the most permissive site
// value (the listener must accept every site's clients); keepalive
// takes the longest timeout. Zero means "keep the server default".
type ServerSettings struct {
	ReadHeaderTimeout time.Duration
	MaxHeaderBytes    int
	IdleTimeout       time.Duration
	// KeepaliveRequests is informational: Go's http.Server has no
	// per-connection request cap, so this is reported for the
	// support matrix rather than enforced.
	KeepaliveRequests int
}

// HTTPServerSettings derives listener settings from site config.
func HTTPServerSettings(zones []core.ZoneConfig) ServerSettings {
	var out ServerSettings
	for _, z := range zones {
		for _, site := range z.Sites {
			applyServerSettings(&out, &site.SiteOptions)
			for i := range site.Locations {
				applyServerSettings(&out, &site.Locations[i].SiteOptions)
			}
		}
	}
	return out
}

func applyServerSettings(out *ServerSettings, o *core.SiteOptions) {
	if o.ClientHeaderTimeoutSeconds > 0 {
		d := time.Duration(o.ClientHeaderTimeoutSeconds) * time.Second
		if d > out.ReadHeaderTimeout {
			out.ReadHeaderTimeout = d
		}
	}
	if o.ClientHeaderBufferBytes > 0 && int(o.ClientHeaderBufferBytes) > out.MaxHeaderBytes {
		out.MaxHeaderBytes = int(o.ClientHeaderBufferBytes)
	}
	if o.KeepaliveTimeoutSeconds > 0 {
		d := time.Duration(o.KeepaliveTimeoutSeconds) * time.Second
		if d > out.IdleTimeout {
			out.IdleTimeout = d
		}
	}
	if o.KeepaliveRequests > out.KeepaliveRequests {
		out.KeepaliveRequests = o.KeepaliveRequests
	}
}

// TLSConfigForZones wraps base with per-SNI site TLS policy:
// ssl_protocols bounds the TLS versions, ssl_ciphers restricts
// TLS 1.2 suites (TLS 1.3 suites are not configurable in Go), and
// http2 off removes h2 from ALPN for that hostname. Sites without
// TLS policy get base unchanged. The returned config is safe to
// hand to http.Server.TLSConfig / tls.NewListener.
func TLSConfigForZones(zones []core.ZoneConfig, base *tls.Config) *tls.Config {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	policies := make(map[string]*tls.Config)
	for _, z := range zones {
		for _, site := range z.Sites {
			o := &site.SiteOptions
			if len(o.SSLProtocols) == 0 && len(o.SSLCiphers) == 0 && o.HTTP2 == nil {
				continue
			}
			cfg := base.Clone()
			applySSLProtocols(cfg, o.SSLProtocols)
			// YingShield floor: a migrated ssl_protocols line can
			// never lower a site below the base policy (TLS 1.3 +
			// PQ hybrid by default).
			if cfg.MinVersion < base.MinVersion {
				cfg.MinVersion = base.MinVersion
			}
			if len(cfg.CurvePreferences) == 0 {
				cfg.CurvePreferences = base.CurvePreferences
			}
			if len(o.SSLCiphers) > 0 {
				if ids, ok := cipherSuiteIDs(o.SSLCiphers); ok {
					cfg.CipherSuites = ids
					// CipherSuites only takes effect when the
					// server prefers its own order.
					cfg.PreferServerCipherSuites = true
				}
			}
			if o.HTTP2 != nil {
				if *o.HTTP2 {
					cfg.NextProtos = ensureProto(cfg.NextProtos, "h2")
					cfg.NextProtos = ensureProto(cfg.NextProtos, "http/1.1")
				} else {
					cfg.NextProtos = removeProto(cfg.NextProtos, "h2")
					cfg.NextProtos = ensureProto(cfg.NextProtos, "http/1.1")
				}
			}
			// GetConfigForClient configs must not themselves
			// carry the callback.
			cfg.GetConfigForClient = nil
			policies[strings.ToLower(site.Host)] = cfg
		}
	}
	if len(policies) == 0 {
		return base
	}
	out := base.Clone()
	previous := base.GetConfigForClient
	out.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if cfg, ok := policies[strings.ToLower(hello.ServerName)]; ok {
			// Certificates come from the base config's callback
			// (ACME SNI selection) when the site config has none.
			if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil {
				clone := cfg.Clone()
				clone.GetCertificate = base.GetCertificate
				clone.Certificates = base.Certificates
				return clone, nil
			}
			return cfg, nil
		}
		if previous != nil {
			return previous(hello)
		}
		return nil, nil
	}
	return out
}

func ensureProto(protos []string, want string) []string {
	for _, p := range protos {
		if p == want {
			return protos
		}
	}
	return append(append([]string(nil), protos...), want)
}

func removeProto(protos []string, drop string) []string {
	out := protos[:0:0]
	for _, p := range protos {
		if p != drop {
			out = append(out, p)
		}
	}
	return out
}
