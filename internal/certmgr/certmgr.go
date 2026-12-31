// Package certmgr wires ACME certificate issuance and renewal
// (Let's Encrypt / ZeroSSL) into YingShield, on top of
// golang.org/x/crypto/acme/autocert (BSD-3-Clause; see
// THIRD_PARTY_NOTICES.md).
//
// Trust boundaries and invariants:
//
//   - Issuance is allowlisted to the configured protected
//     hostnames only (autocert HostPolicy). A request arriving with
//     an arbitrary SNI or Host can never make YingShield ask a CA
//     for a certificate for someone else's domain, which would burn
//     CA rate limits and could get the account banned.
//   - The operator's agreement to the CA terms is explicit config
//     (acme.accept_terms); the autocert Prompt returns exactly that
//     recorded decision, never a hardcoded yes.
//   - Certificates, private keys and the ACME account key live in
//     the cache directory (0700, files 0600 via autocert.DirCache).
//     Private keys never cross into the panel, API or logs: the
//     inventory parses only CERTIFICATE PEM blocks and returns
//     public metadata (domains, issuer, validity).
//   - HTTP-01 challenges are answered by autocert's HTTPHandler in
//     front of the proxy pipeline: only a live challenge token
//     path is intercepted, everything else falls through to the
//     WAF. The CA must be able to reach the proxy listen address
//     on port 80.
//   - Renewal is driven by a background loop that asks autocert
//     for each hostname's certificate; autocert renews when inside
//     the RenewBefore window and serves the cached certificate
//     otherwise. Failures are recorded per host with exponential
//     backoff and surfaced honestly in the panel — a failing
//     renewal never silently drops the existing certificate.
package certmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/tlspolicy"
)

// ErrHostNotAllowed reports an obtain/renew request for a hostname
// that is not a configured protected site.
var ErrHostNotAllowed = errors.New("certmgr: hostname is not a configured protected site")

// ErrDNS01NotWired reports use of the reserved DNS-01 path before a
// DNS provider is integrated.
var ErrDNS01NotWired = errors.New("certmgr: dns-01 challenge is not wired yet (no DNS provider integration)")

// DNS01Provider is the reserved interface for DNS-01 validation: a
// future provider integration presents the TXT record
// _acme-challenge.<domain> with the given value and removes it
// afterwards. No provider is wired in Community Edition yet;
// config validation rejects challenge: dns-01 until one is, rather
// than silently falling back to HTTP-01.
type DNS01Provider interface {
	Present(ctx context.Context, domain, txtValue string) error
	CleanUp(ctx context.Context, domain, txtValue string) error
}

// CertInfo is the public metadata of one stored certificate. It
// deliberately has no field that could carry key material.
type CertInfo struct {
	Domains   []string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	// Source is "acme:<ca>", e.g. "acme:letsencrypt".
	Source string
}

// HostState is the per-hostname issuance state machine:
// idle -> obtaining -> valid | error (with backoff) -> obtaining…
// A host with a stored certificate inside the renewal window goes
// through obtaining again (renewal) while the old certificate
// keeps serving.
type HostState string

const (
	StateIdle      HostState = "idle"      // no certificate yet, not attempted
	StateObtaining HostState = "obtaining" // issuance/renewal in flight
	StateValid     HostState = "valid"     // certificate stored and outside renewal window
	StateError     HostState = "error"     // last attempt failed; retry after backoff
)

// HostStatus is one hostname's issuance status for the panel. It
// carries no secrets; LastError is the CA/transport error wording.
type HostStatus struct {
	Host        string
	State       HostState
	LastAttempt time.Time
	LastError   string
	NextRetry   time.Time // zero when no retry is scheduled
	Failures    int       // consecutive failures (drives backoff)
}

// Status is the manager-wide snapshot for the panel.
type Status struct {
	Enabled   bool
	CA        string
	Challenge string
	Hosts     []HostStatus
}

// backoff bounds for failed issuance/renewal attempts. CA rate
// limits (Let's Encrypt: 5 failed validations per account/hostname
// per hour) make aggressive retries actively harmful, so the floor
// is minutes, not seconds.
const (
	backoffBase = 5 * time.Minute
	backoffMax  = 6 * time.Hour
)

// backoffFor returns the retry delay after n consecutive failures
// (n >= 1): 5m, 10m, 20m, … capped at 6h.
func backoffFor(failures int) time.Duration {
	d := backoffBase
	for i := 1; i < failures; i++ {
		d *= 2
		if d >= backoffMax {
			return backoffMax
		}
	}
	return d
}

// Manager owns ACME issuance for the configured hostnames. Safe for
// concurrent use.
type Manager struct {
	cfg   config.ACMEConfig
	hosts []string // allowlisted protected hostnames, sorted
	inner *autocert.Manager
	dns   *dnsIssuer

	// obtainFn is the issuance seam: production asks autocert for
	// the host's certificate (issuing or renewing as needed);
	// tests substitute a fake CA outcome.
	obtainFn func(ctx context.Context, host string) error
	now      func() time.Time

	mu     sync.Mutex
	states map[string]*HostStatus
}

// New builds a Manager from a validated ACME config and the
// protected hostnames. It creates the cache directory (0700) so a
// permissions problem fails at startup, not at first issuance.
func New(cfg config.ACMEConfig, hosts []string) (*Manager, error) {
	return NewWithDNSProvider(cfg, hosts, nil)
}

func NewWithDNSProvider(cfg config.ACMEConfig, hosts []string, provider DNSProvider) (*Manager, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("certmgr: acme is not enabled")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	allowed := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] || net.ParseIP(h) != nil {
			// ACME DV certificates are for DNS names; a bare-IP
			// site cannot be issued one by Let's Encrypt/ZeroSSL
			// through this path and is excluded from the allowlist
			// (the panel shows it uncovered, honestly).
			continue
		}
		seen[h] = true
		allowed = append(allowed, h)
	}
	sort.Strings(allowed)

	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("certmgr: create cache dir %s: %w", cfg.CacheDir, err)
	}
	// MkdirAll does not tighten an existing directory; the cache
	// holds private keys, so enforce 0700 either way.
	if err := os.Chmod(cfg.CacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("certmgr: chmod cache dir %s: %w", cfg.CacheDir, err)
	}

	m := &Manager{
		cfg:    cfg,
		hosts:  allowed,
		now:    time.Now,
		states: make(map[string]*HostStatus, len(allowed)),
	}
	for _, h := range allowed {
		m.states[h] = &HostStatus{Host: h, State: StateIdle}
	}
	if cfg.Challenge == config.ACMEChallengeDNS01 {
		if cfg.CA == config.ACMEZeroSSL {
			if _, err := decodeEABKey(cfg.EABHMACKey); err != nil {
				return nil, err
			}
		}
		m.dns = newDNSIssuer(cfg, provider)
		for _, host := range allowed {
			data, err := m.dns.cache.Get(context.Background(), m.dns.certName(host))
			if err != nil {
				continue
			}
			pair, err := dnsKeyPair(data, data)
			if err == nil && validateDNSLeaf(pair, host) == nil {
				m.dns.certs.Store(host, pair)
			}
		}
		m.obtainFn = m.dns.obtain
		m.refreshStatesFromCache()
		return m, nil
	}
	if provider != nil {
		return nil, fmt.Errorf("certmgr: DNS provider requires dns-01")
	}

	inner := &autocert.Manager{
		// Prompt returns the operator's recorded decision from
		// config (Validate already required accept_terms: true);
		// it is not a hardcoded agreement.
		Prompt: func(tosURL string) bool { return cfg.AcceptTerms },
		Cache:  autocert.DirCache(cfg.CacheDir),
		// HostPolicy is the issuance allowlist: only configured
		// protected hostnames may ever be issued certificates.
		HostPolicy:  autocert.HostWhitelist(allowed...),
		Email:       cfg.Email,
		RenewBefore: time.Duration(cfg.RenewBeforeDays) * 24 * time.Hour,
		Client: &acme.Client{
			DirectoryURL: cfg.CA.DirectoryURL(),
			UserAgent:    "YingShield",
		},
	}
	if cfg.CA == config.ACMEZeroSSL {
		hmacKey, err := decodeEABKey(cfg.EABHMACKey)
		if err != nil {
			return nil, err
		}
		inner.ExternalAccountBinding = &acme.ExternalAccountBinding{
			KID: cfg.EABKeyID,
			Key: hmacKey,
		}
	}
	m.inner = inner
	m.obtainFn = m.obtainViaAutocert
	// Reflect certificates already on disk so a restart does not
	// report idle for hosts that are covered.
	m.refreshStatesFromCache()
	return m, nil
}

// decodeEABKey decodes the ZeroSSL EAB HMAC key, which ZeroSSL
// presents base64url-encoded. The error never echoes the key.
func decodeEABKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("certmgr: acme.eab_hmac_key is not valid base64 (copy it exactly from your ZeroSSL account)")
}

// Hosts returns the allowlisted hostnames.
func (m *Manager) Hosts() []string {
	return append([]string(nil), m.hosts...)
}

// HTTPHandler wraps the proxy handler with HTTP-01 challenge
// answering: the /.well-known/acme-challenge/ prefix is answered
// by autocert (a live token gets its key authorization, anything
// else a plain 404, never proxied), everything else falls through
// to next (the WAF pipeline).
func (m *Manager) HTTPHandler(next http.Handler) http.Handler {
	if m.dns != nil {
		return next
	}
	return m.inner.HTTPHandler(next)
}

// TLSConfig is the HTTPS listener configuration: SNI-selected
// ACME certificates (issuing on first use for allowlisted hosts),
// TLS 1.3 only with post-quantum hybrid key exchange preferred
// (X25519MLKEM768 first, classical groups as compatibility
// fallback — see internal/tlspolicy), ALPN for HTTP/2 and the
// tls-alpn-01 challenge.
//
// tls-alpn-01 note: the challenge is negotiated purely via the
// "acme-tls/1" ALPN protocol and the challenge certificate
// autocert returns from GetCertificate; it is not tied to a TLS
// version, so the TLS 1.3 floor does not remove the challenge —
// the CA validator simply negotiates acme-tls/1 over TLS 1.3
// (Let's Encrypt's validator speaks TLS 1.3). If a future CA
// validator could not do TLS 1.3, HTTP-01 (HTTPHandler) remains
// available and unaffected; do not lower MinVersion to
// accommodate a validator.
func (m *Manager) TLSConfig() *tls.Config {
	if m.dns != nil {
		return tlspolicy.DefaultPolicy().ServerTLSConfig(&tls.Config{GetCertificate: m.dnsCertificate})
	}
	return tlspolicy.DefaultPolicy().ServerTLSConfig(&tls.Config{
		GetCertificate: m.inner.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", "acme-tls/1"},
	})
}

// Obtain issues or renews the certificate for host synchronously.
// The host must be allowlisted. State transitions and backoff are
// recorded either way; the error is returned, never swallowed.
func (m *Manager) Obtain(ctx context.Context, host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	m.mu.Lock()
	st, ok := m.states[host]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrHostNotAllowed, host)
	}
	if st.State == StateObtaining {
		m.mu.Unlock()
		return fmt.Errorf("certmgr: issuance for %s already in progress", host)
	}
	st.State = StateObtaining
	st.LastAttempt = m.now().UTC()
	m.mu.Unlock()

	err := m.obtainFn(ctx, host)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		st.Failures++
		st.State = StateError
		st.LastError = err.Error()
		st.NextRetry = m.now().UTC().Add(backoffFor(st.Failures))
		return fmt.Errorf("certmgr: obtain certificate for %s: %w", host, err)
	}
	st.Failures = 0
	st.LastError = ""
	st.NextRetry = time.Time{}
	st.State = StateValid
	return nil
}

// ObtainAsync starts issuance in the background (panel button) and
// returns immediately; progress is visible via Status. A second
// request while one is in flight is rejected, not queued.
func (m *Manager) ObtainAsync(host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	m.mu.Lock()
	st, ok := m.states[host]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrHostNotAllowed, host)
	}
	if st.State == StateObtaining {
		m.mu.Unlock()
		return fmt.Errorf("certmgr: issuance for %s already in progress", host)
	}
	m.mu.Unlock()
	go func() {
		timeout := 5 * time.Minute
		if m.dns != nil {
			timeout = time.Duration(m.cfg.DNS.TimeoutSeconds) * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := m.Obtain(ctx, host); err != nil {
			slog.Warn("acme issuance failed", "host", host, "err", err)
			return
		}
		slog.Info("acme certificate ready", "host", host, "ca", m.cfg.CA)
	}()
	return nil
}

// obtainViaAutocert asks autocert for the host's certificate,
// which issues a new one, renews inside the RenewBefore window, or
// returns the cached one. A synthetic ClientHelloInfo carries the
// SNI name; the pipe connection only satisfies autocert's
// remote-address logging path and carries no traffic.
func (m *Manager) obtainViaAutocert(ctx context.Context, host string) error {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	hello := &tls.ClientHelloInfo{
		Conn:       server,
		ServerName: host,
	}
	// autocert bounds issuance with its own 5-minute context;
	// honour caller cancellation by racing it.
	done := make(chan error, 1)
	go func() {
		_, err := m.inner.GetCertificate(hello)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// needsObtain reports whether host has no stored certificate or is
// inside the renewal window, based on the cache inventory.
func (m *Manager) needsObtain(host string, now time.Time) bool {
	if m.dns != nil {
		if cached, ok := m.dns.certs.Load(host); ok {
			return !now.Before(cached.(*tls.Certificate).Leaf.NotAfter.Add(-time.Duration(m.cfg.RenewBeforeDays) * 24 * time.Hour))
		}
		return true
	}
	cert := m.cachedCert(host)
	if cert == nil {
		return true
	}
	renewAt := cert.NotAfter.Add(-time.Duration(m.cfg.RenewBeforeDays) * 24 * time.Hour)
	return !now.Before(renewAt)
}

// CheckOnce runs one renewal pass: every host missing a certificate
// or inside the renewal window is obtained, unless it is in
// backoff after a failure. It returns the number of attempts made.
// Run drives it on a ticker; tests call it directly.
func (m *Manager) CheckOnce(ctx context.Context) int {
	now := m.now().UTC()
	attempts := 0
	for _, host := range m.hosts {
		m.mu.Lock()
		st := m.states[host]
		inBackoff := st.State == StateError && now.Before(st.NextRetry)
		obtaining := st.State == StateObtaining
		m.mu.Unlock()
		if inBackoff || obtaining {
			continue
		}
		if !m.needsObtain(host, now) {
			m.mu.Lock()
			if st.State != StateObtaining {
				st.State = StateValid
			}
			m.mu.Unlock()
			continue
		}
		attempts++
		if err := m.Obtain(ctx, host); err != nil {
			slog.Warn("acme renewal attempt failed; will retry after backoff",
				"host", host, "err", err)
		} else {
			slog.Info("acme certificate ready", "host", host, "ca", m.cfg.CA)
		}
	}
	return attempts
}

// Run is the renewal loop: an immediate pass at startup (so a
// fresh deployment issues without waiting for first traffic), then
// periodic passes until ctx is cancelled. The interval is short
// relative to the renewal window; passes with nothing due are
// cheap cache reads, and failures are gated by per-host backoff,
// so this cannot hammer the CA.
func (m *Manager) Run(ctx context.Context) {
	m.CheckOnce(ctx)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.CheckOnce(ctx)
		}
	}
}

// Status snapshots the manager state for the panel.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	hosts := make([]HostStatus, 0, len(m.hosts))
	for _, h := range m.hosts {
		hosts = append(hosts, *m.states[h])
	}
	return Status{
		Enabled:   true,
		CA:        string(m.cfg.CA),
		Challenge: string(m.cfg.Challenge),
		Hosts:     hosts,
	}
}

// Inventory lists the certificates actually stored in the cache,
// parsed from CERTIFICATE PEM blocks only. Private-key blocks in
// the same files are skipped unread into any return value.
func (m *Manager) Inventory() []CertInfo {
	out := make([]CertInfo, 0, len(m.hosts))
	for _, host := range m.hosts {
		if info := m.cachedCert(host); info != nil {
			out = append(out, *info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotAfter.Before(out[j].NotAfter) })
	return out
}

// cachedCert reads and parses the stored certificate for host, or
// nil when none is stored or it does not parse. autocert names
// cache entries by domain (ECDSA) or domain+"+rsa".
func (m *Manager) cachedCert(host string) *CertInfo {
	names := []string{host, host + "+rsa"}
	if m.dns != nil {
		names = []string{m.dns.certName(host)}
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(m.cfg.CacheDir, name))
		if err != nil {
			continue
		}
		if info := parseCertPEM(data, "acme:"+string(m.cfg.CA)); info != nil {
			return info
		}
	}
	return nil
}

// parseCertPEM extracts public metadata from the leaf CERTIFICATE
// block in data. Other block types (private keys) are ignored.
func parseCertPEM(data []byte, source string) *CertInfo {
	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		domains := append([]string(nil), cert.DNSNames...)
		if len(domains) == 0 && cert.Subject.CommonName != "" {
			domains = []string{cert.Subject.CommonName}
		}
		sort.Strings(domains)
		return &CertInfo{
			Domains:   domains,
			Issuer:    cert.Issuer.CommonName,
			NotBefore: cert.NotBefore.UTC(),
			NotAfter:  cert.NotAfter.UTC(),
			Source:    source,
		}
	}
	return nil
}

// refreshStatesFromCache marks hosts with a stored certificate
// outside the renewal window as valid at startup.
func (m *Manager) refreshStatesFromCache() {
	now := m.now().UTC()
	for _, host := range m.hosts {
		if cert := m.cachedCert(host); cert != nil && !m.needsObtain(host, now) {
			m.states[host].State = StateValid
		}
	}
}
