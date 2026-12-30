package config

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/tlspolicy"
)

// TLSConfig is the site TLS policy preset. Secure defaults are not
// optional extras: every HTTPS site is served with TLS 1.3 and the
// X25519MLKEM768 post-quantum hybrid key exchange, HSTS is injected
// by default, and self-signed / expired / hostname-mismatched
// certificates are refused. The two escape hatches below exist for
// the rare deployment that truly needs them; both default off, both
// produce a loud startup warning, and allow_self_signed additionally
// requires the explicit acknowledgement string so it cannot be
// flipped by a copied snippet without reading what it does.
type TLSConfig struct {
	// DisableHSTS turns off Strict-Transport-Security injection.
	// Default false (HSTS on, max-age one year, includeSubDomains).
	DisableHSTS bool `json:"disable_hsts,omitempty"`
	// HSTSMaxAgeSeconds overrides the HSTS max-age. Zero means the
	// default (31536000).
	HSTSMaxAgeSeconds int `json:"hsts_max_age_seconds,omitempty"`
	// HSTSIncludeSubDomains is tri-state: nil means the default
	// (on). Set false only when some subdomain is not HTTPS-ready.
	HSTSIncludeSubDomains *bool `json:"hsts_include_subdomains,omitempty"`
	// AllowSelfSigned permits self-signed site certificates.
	// Default false: real, publicly trusted certificates are
	// required (ACME issuance is built in). Expiry and hostname
	// checks still apply when this is on.
	AllowSelfSigned bool `json:"allow_self_signed,omitempty"`
	// AllowSelfSignedAck must equal SelfSignedAckPhrase when
	// AllowSelfSigned is true — the second confirmation.
	AllowSelfSignedAck string `json:"allow_self_signed_ack,omitempty"`
}

// SelfSignedAckPhrase is the exact acknowledgement required to
// enable allow_self_signed.
const SelfSignedAckPhrase = "I understand self-signed certificates are insecure"

// Policy converts the preset to a tlspolicy.Policy.
func (t TLSConfig) Policy() tlspolicy.Policy {
	p := tlspolicy.DefaultPolicy()
	p.HSTS = !t.DisableHSTS
	if t.HSTSMaxAgeSeconds > 0 {
		p.HSTSMaxAgeSeconds = t.HSTSMaxAgeSeconds
	}
	if t.HSTSIncludeSubDomains != nil {
		p.HSTSIncludeSubDomains = *t.HSTSIncludeSubDomains
	}
	p.AllowSelfSigned = t.AllowSelfSigned
	return p
}

// Warnings returns the loud warnings for weakened settings.
func (t TLSConfig) Warnings() []string {
	return t.Policy().Validate()
}

// Validate checks the preset.
func (t *TLSConfig) Validate() error {
	if t.HSTSMaxAgeSeconds < 0 {
		return fmt.Errorf("config: tls.hsts_max_age_seconds must not be negative")
	}
	if t.AllowSelfSigned && t.AllowSelfSignedAck != SelfSignedAckPhrase {
		return fmt.Errorf("config: tls.allow_self_signed requires tls.allow_self_signed_ack to be exactly %q (self-signed certificates are refused by default; use ACME for a real certificate)", SelfSignedAckPhrase)
	}
	if !t.AllowSelfSigned && t.AllowSelfSignedAck != "" {
		return fmt.Errorf("config: tls.allow_self_signed_ack is set but tls.allow_self_signed is false; remove the acknowledgement or enable it deliberately")
	}
	return nil
}

// parseTrustedProxyCIDRs validates trusted_proxy_cidrs entries.
func parseTrustedProxyCIDRs(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, fmt.Errorf("config: trusted_proxy_cidrs contains an empty entry")
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		return nil, fmt.Errorf("config: trusted_proxy_cidrs entry %q is not a CIDR or IP address", s)
	}
	return out, nil
}

// TrustedProxyPrefixes returns the parsed trusted-proxy CIDRs.
func (c *Config) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	return parseTrustedProxyCIDRs(c.TrustedProxyCIDRs)
}
