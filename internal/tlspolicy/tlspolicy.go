// Package tlspolicy is YingShield's single source of truth for
// transport-security policy: TLS 1.3 with post-quantum hybrid key
// exchange, HSTS, and strict server-certificate validation.
//
// Secure defaults, fail closed:
//
//   - TLS 1.3 only. TLS 1.2 and below are not offered, so there is
//     no downgrade path to weaker key exchange or cipher suites.
//   - Key exchange prefers the X25519MLKEM768 hybrid (classical
//     X25519 + ML-KEM-768), so recorded traffic stays confidential
//     against a future quantum adversary ("harvest now, decrypt
//     later") while remaining at least as strong as X25519 today.
//     Classical groups follow for clients without PQ support.
//   - HSTS is on by default (one year, includeSubDomains) and is
//     only ever sent over TLS, per RFC 6797.
//   - Certificates are validated strictly: self-signed, expired /
//     not-yet-valid, hostname-mismatched and untrusted-chain
//     certificates are all rejected with classifiable errors.
//     AllowSelfSigned is an explicit, warned-about opt-in for
//     private deployments; it waives only the chain-of-trust
//     check, never expiry or hostname matching.
//
// The zero Policy is NOT the default policy (HSTS off, because a
// bool cannot distinguish "unset" from "explicitly off"). Always
// start from DefaultPolicy and override fields per site.
package tlspolicy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// DefaultHSTSMaxAgeSeconds is one year, the value browsers'
// HSTS preload lists require as a minimum.
const DefaultHSTSMaxAgeSeconds = 31536000

// Policy is the per-site transport-security policy. Start from
// DefaultPolicy; the zero value disables HSTS.
type Policy struct {
	// HSTS enables the Strict-Transport-Security response header.
	// DefaultPolicy sets it true; turning it off is surfaced by
	// Validate as a warning because it re-opens protocol-downgrade
	// and cookie-hijacking attacks on first/plain-HTTP visits.
	HSTS bool

	// HSTSMaxAgeSeconds is the HSTS max-age. Values <= 0 fall
	// back to DefaultHSTSMaxAgeSeconds when HSTS is enabled.
	HSTSMaxAgeSeconds int

	// HSTSIncludeSubDomains adds includeSubDomains. DefaultPolicy
	// sets it true. It is a per-site decision: only keep it on
	// when every subdomain of the site is HTTPS-ready, otherwise
	// browsers will refuse plain HTTP to those subdomains for the
	// whole max-age. Sites that cannot promise that must set it
	// false explicitly.
	HSTSIncludeSubDomains bool

	// AllowSelfSigned waives the chain-of-trust check for a
	// self-signed leaf certificate. Default false. Expiry and
	// hostname matching are still enforced, and a non-self-signed
	// certificate chaining to an untrusted root is still
	// rejected. Validate warns whenever this is on.
	AllowSelfSigned bool

	// Roots is the trust-anchor pool for chain verification.
	// Nil means the system roots. Inject a pool in tests or for
	// a private CA; a private CA root belongs here rather than
	// reaching for AllowSelfSigned.
	Roots *x509.CertPool
}

// DefaultPolicy returns the secure-by-default policy: HSTS on
// (one year, includeSubDomains), self-signed certificates
// rejected, system trust roots.
func DefaultPolicy() Policy {
	return Policy{
		HSTS:                  true,
		HSTSMaxAgeSeconds:     DefaultHSTSMaxAgeSeconds,
		HSTSIncludeSubDomains: true,
		AllowSelfSigned:       false,
	}
}

// Validate returns human-readable warnings for policy choices
// that weaken transport security. An empty result means the
// policy matches the secure defaults. Warnings are for surfacing
// to the operator (panel/logs); they never silently change the
// policy.
func (p Policy) Validate() []string {
	var warnings []string
	if !p.HSTS {
		warnings = append(warnings,
			"HSTS is disabled: browsers may be downgraded to plain HTTP; enable HSTS unless this site cannot serve HTTPS reliably")
	} else if p.HSTSMaxAgeSeconds > 0 && p.HSTSMaxAgeSeconds < DefaultHSTSMaxAgeSeconds {
		warnings = append(warnings, fmt.Sprintf(
			"HSTS max-age %ds is below the recommended %ds (one year); downgrade protection lapses sooner",
			p.HSTSMaxAgeSeconds, DefaultHSTSMaxAgeSeconds))
	}
	if p.HSTS && p.HSTSMaxAgeSeconds < 0 {
		warnings = append(warnings, fmt.Sprintf(
			"HSTS max-age %ds is negative and will be treated as the default %ds",
			p.HSTSMaxAgeSeconds, DefaultHSTSMaxAgeSeconds))
	}
	if p.AllowSelfSigned {
		warnings = append(warnings,
			"self-signed certificates are allowed: chain-of-trust verification is waived for self-signed leaves (expiry and hostname are still checked); prefer pinning a private CA via Roots")
	}
	return warnings
}

// effectiveMaxAge resolves the HSTS max-age, applying the default
// for unset/non-positive values.
func (p Policy) effectiveMaxAge() int {
	if p.HSTSMaxAgeSeconds <= 0 {
		return DefaultHSTSMaxAgeSeconds
	}
	return p.HSTSMaxAgeSeconds
}

// HSTSValue returns the Strict-Transport-Security header value
// for this policy, or "" when HSTS is disabled.
func (p Policy) HSTSValue() string {
	if !p.HSTS {
		return ""
	}
	v := fmt.Sprintf("max-age=%d", p.effectiveMaxAge())
	if p.HSTSIncludeSubDomains {
		v += "; includeSubDomains"
	}
	return v
}

// Middleware injects Strict-Transport-Security into responses to
// TLS requests. Plain-HTTP requests never receive the header
// (RFC 6797: browsers must ignore it there, and sending it would
// only train operators to expect protection that does not exist).
// The policy value always replaces any header already present
// when the middleware runs; a downstream handler that sets its
// own value afterwards still wins, so mount this outermost.
func (p Policy) Middleware(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	value := p.HSTSValue()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value != "" && r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", value)
		}
		next.ServeHTTP(w, r)
	})
}

// PreferredCurvePreferences is the key-exchange preference order
// for every YingShield TLS listener: PQ hybrid first, then the
// classical groups modern clients support, in compatibility
// order. A fresh slice is returned on each call.
func PreferredCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,    // PQ hybrid: X25519 + ML-KEM-768
		tls.X25519,            // classical, universally supported
		tls.SecP256r1MLKEM768, // PQ hybrid for P-256-only clients
		tls.CurveP256,
		tls.CurveP384,
	}
}

// ServerTLSConfig applies this policy's transport floor to a
// server TLS configuration: TLS 1.3 minimum (and maximum raised
// to at least TLS 1.3 so a stale base cannot make the listener
// unusable) and the PQ-first curve preferences. The base config
// is cloned, never mutated; nil base yields a fresh config.
// ALPN defaults to h2/http1.1 only when the base does not set
// NextProtos — callers that need extra protocols (e.g. ACME
// tls-alpn-01) set them on the base and they are preserved.
func (p Policy) ServerTLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base == nil {
		cfg = &tls.Config{}
	} else {
		cfg = base.Clone()
	}
	cfg.MinVersion = tls.VersionTLS13
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		cfg.MaxVersion = tls.VersionTLS13
	}
	cfg.CurvePreferences = PreferredCurvePreferences()
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	return cfg
}

// Certificate validation error classes. Every failure from
// ValidateCertificate / ValidatePEMChain wraps exactly one of
// these (plus, where useful, the underlying x509 error), so
// callers classify with errors.Is instead of matching strings.
var (
	// ErrSelfSigned: the leaf is self-signed and the policy does
	// not allow self-signed certificates.
	ErrSelfSigned = errors.New("tlspolicy: self-signed certificate rejected")
	// ErrExpired: the leaf is outside its validity window
	// (expired, or not yet valid — see ErrNotYetValid).
	ErrExpired = errors.New("tlspolicy: certificate outside its validity window")
	// ErrNotYetValid refines ErrExpired for a leaf whose
	// NotBefore is still in the future. errors.Is matches both.
	ErrNotYetValid = errors.New("tlspolicy: certificate not yet valid")
	// ErrHostnameMismatch: the leaf is not valid for the host.
	ErrHostnameMismatch = errors.New("tlspolicy: certificate hostname mismatch")
	// ErrUntrustedChain: the chain does not verify to a trusted
	// root (unknown authority, broken/incomplete chain, bad
	// signature, unacceptable usage, …).
	ErrUntrustedChain = errors.New("tlspolicy: certificate chain is not trusted")
	// ErrInvalidCertificate: the input itself is unusable (nil
	// certificate, empty host, unparseable PEM, no certificate
	// block).
	ErrInvalidCertificate = errors.New("tlspolicy: invalid certificate input")
)

// IsSelfSigned reports whether cert is self-signed: issuer equals
// subject and the signature verifies under the certificate's own
// public key. CheckSignature (not CheckSignatureFrom) is used so
// a self-signed leaf that is not marked as a CA is still
// recognised as self-signed.
func IsSelfSigned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm,
		cert.RawTBSCertificate, cert.Signature) == nil
}

// ValidateCertificate strictly validates a leaf certificate (with
// its intermediates) for host under policy at time now (zero now
// means the current time):
//
//   - validity window: expired / not-yet-valid → ErrExpired
//   - hostname (SAN/CN via VerifyHostname) → ErrHostnameMismatch
//   - self-signed leaf → ErrSelfSigned, unless
//     policy.AllowSelfSigned, in which case the two checks above
//     are still enforced and only the chain check is waived
//   - otherwise the chain must verify to policy.Roots (system
//     roots when nil) for server authentication →
//     ErrUntrustedChain on any failure
//
// host may carry a port ("example.com:443"); it is stripped.
func ValidateCertificate(cert *x509.Certificate, intermediates []*x509.Certificate, host string, policy Policy, now time.Time) error {
	if cert == nil {
		return fmt.Errorf("%w: nil leaf certificate", ErrInvalidCertificate)
	}
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return fmt.Errorf("%w: empty host", ErrInvalidCertificate)
	}
	if now.IsZero() {
		now = time.Now()
	}

	// Validity window first: enforced even for allowed
	// self-signed certificates, and classified precisely instead
	// of surfacing as a generic chain failure.
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("%w: %w: %q is not valid before %s (now %s)",
			ErrExpired, ErrNotYetValid, host,
			cert.NotBefore.UTC().Format(time.RFC3339),
			now.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("%w: %q expired at %s (now %s)",
			ErrExpired, host,
			cert.NotAfter.UTC().Format(time.RFC3339),
			now.UTC().Format(time.RFC3339))
	}

	// Hostname next, likewise never waived.
	if err := cert.VerifyHostname(host); err != nil {
		return fmt.Errorf("%w: %w", ErrHostnameMismatch, err)
	}

	if IsSelfSigned(cert) {
		if policy.AllowSelfSigned {
			return nil
		}
		return fmt.Errorf("%w: %q (subject %q); set AllowSelfSigned only for a private deployment, or pin a private CA via Roots",
			ErrSelfSigned, host, cert.Subject.String())
	}

	pool := x509.NewCertPool()
	for _, inter := range intermediates {
		if inter == nil {
			return fmt.Errorf("%w: nil intermediate certificate", ErrInvalidCertificate)
		}
		pool.AddCert(inter)
	}
	_, err := cert.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         policy.Roots, // nil = system roots
		Intermediates: pool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return classifyVerifyError(err)
	}
	return nil
}

// classifyVerifyError maps an x509 chain-verification failure to
// a policy error class, preserving the underlying error for
// errors.Is/As.
func classifyVerifyError(err error) error {
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return fmt.Errorf("%w: %w", ErrHostnameMismatch, err)
	}
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) && invalidErr.Reason == x509.Expired {
		return fmt.Errorf("%w: %w", ErrExpired, err)
	}
	// UnknownAuthorityError and everything else (broken chain,
	// bad signature, unacceptable usage, constraint violations):
	// the chain is simply not trusted.
	return fmt.Errorf("%w: %w", ErrUntrustedChain, err)
}

// ValidatePEMChain validates a PEM bundle for host under policy.
// The first CERTIFICATE block is the leaf, any further
// CERTIFICATE blocks are intermediates. Non-certificate blocks
// (including PRIVATE KEY blocks, as in autocert's cache layout)
// are ignored and their contents are never echoed in errors or
// return values. A bundle with no parseable certificate is
// ErrInvalidCertificate.
func ValidatePEMChain(pemBytes []byte, host string, policy Policy) error {
	return validatePEMChainAt(pemBytes, host, policy, time.Now())
}

func validatePEMChainAt(pemBytes []byte, host string, policy Policy, now time.Time) error {
	var certs []*x509.Certificate
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			// Private keys and anything else: skipped unread
			// into any output.
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%w: unparseable CERTIFICATE block: %w",
				ErrInvalidCertificate, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return fmt.Errorf("%w: no CERTIFICATE block found", ErrInvalidCertificate)
	}
	return ValidateCertificate(certs[0], certs[1:], host, policy, now)
}
