package certmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
)

func testConfig(dir string) config.ACMEConfig {
	return config.ACMEConfig{
		Enabled: true, CA: config.ACMELetsEncrypt,
		Email: "ops@example.com", AcceptTerms: true,
		CacheDir: dir, Challenge: config.ACMEChallengeHTTP01,
		RenewBeforeDays: 30,
	}
}

func newTestManager(t *testing.T, hosts ...string) *Manager {
	t.Helper()
	m, err := New(testConfig(t.TempDir()), hosts)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// writeCachedCert stores a self-signed certificate (plus its
// private key, in autocert's cache layout) for host, expiring at
// notAfter.
func writeCachedCert(t *testing.T, m *Manager, host string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host, Organization: []string{"Test CA"}},
		Issuer:       pkix.Name{CommonName: "Test Issuer"},
		DNSNames:     []string{host},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var buf []byte
	buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(filepath.Join(m.cfg.CacheDir, host), buf, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNewAllowlistAndCachePerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	m, err := New(testConfig(dir), []string{"WWW.Example.com", "www.example.com", "203.0.113.7", ""})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Hosts(); len(got) != 1 || got[0] != "www.example.com" {
		t.Fatalf("Hosts = %v, want [www.example.com] (deduped, IP excluded)", got)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("cache dir perm = %o, want 700", perm)
	}
	if _, err := New(config.ACMEConfig{}, nil); err == nil {
		t.Fatal("New with acme disabled should fail")
	}
}

func TestZeroSSLEABKeyDecoding(t *testing.T) {
	cfg := testConfig(t.TempDir())
	cfg.CA = config.ACMEZeroSSL
	cfg.EABKeyID = "kid"
	cfg.EABHMACKey = "!!!not-base64!!!"
	if _, err := New(cfg, []string{"www.example.com"}); err == nil ||
		strings.Contains(err.Error(), "not-base64") {
		t.Fatalf("New = %v, want base64 error without echoing the key", err)
	}
	cfg.EABHMACKey = "c2VjcmV0LWtleQ" // base64url "secret-key"
	m, err := New(cfg, []string{"www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if m.inner.ExternalAccountBinding == nil || m.inner.ExternalAccountBinding.KID != "kid" {
		t.Fatal("EAB not wired into autocert manager")
	}
}

func TestObtainStateMachineAndBackoff(t *testing.T) {
	m := newTestManager(t, "www.example.com")
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	if err := m.Obtain(context.Background(), "evil.example.net"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("Obtain(foreign) = %v, want ErrHostNotAllowed", err)
	}

	var calls atomic.Int64
	m.obtainFn = func(ctx context.Context, host string) error {
		calls.Add(1)
		return fmt.Errorf("ca unreachable")
	}
	if err := m.Obtain(context.Background(), "www.example.com"); err == nil {
		t.Fatal("Obtain should surface the CA error")
	}
	st := m.Status().Hosts[0]
	if st.State != StateError || st.Failures != 1 || !strings.Contains(st.LastError, "ca unreachable") {
		t.Fatalf("state after failure = %+v", st)
	}
	if want := now.Add(backoffBase); !st.NextRetry.Equal(want) {
		t.Fatalf("NextRetry = %v, want %v", st.NextRetry, want)
	}

	// CheckOnce inside backoff must not retry (CA rate limits).
	if attempts := m.CheckOnce(context.Background()); attempts != 0 || calls.Load() != 1 {
		t.Fatalf("CheckOnce in backoff: attempts=%d calls=%d, want 0/1", attempts, calls.Load())
	}
	// After backoff it retries; second failure doubles the delay.
	now = now.Add(backoffBase + time.Second)
	if attempts := m.CheckOnce(context.Background()); attempts != 1 {
		t.Fatalf("CheckOnce after backoff: attempts=%d, want 1", attempts)
	}
	st = m.Status().Hosts[0]
	if st.Failures != 2 || !st.NextRetry.Equal(now.Add(2*backoffBase)) {
		t.Fatalf("second failure state = %+v", st)
	}

	// Success resets the machine.
	m.obtainFn = func(ctx context.Context, host string) error { return nil }
	now = now.Add(2*backoffBase + time.Second)
	if attempts := m.CheckOnce(context.Background()); attempts != 1 {
		t.Fatalf("CheckOnce recovery: attempts=%d, want 1", attempts)
	}
	st = m.Status().Hosts[0]
	if st.State != StateValid || st.Failures != 0 || st.LastError != "" || !st.NextRetry.IsZero() {
		t.Fatalf("state after success = %+v", st)
	}
}

func TestBackoffSchedule(t *testing.T) {
	cases := map[int]time.Duration{
		1: 5 * time.Minute, 2: 10 * time.Minute, 3: 20 * time.Minute,
		10: backoffMax, 100: backoffMax,
	}
	for failures, want := range cases {
		if got := backoffFor(failures); got != want {
			t.Errorf("backoffFor(%d) = %v, want %v", failures, got, want)
		}
	}
}

func TestRenewalWindow(t *testing.T) {
	m := newTestManager(t, "www.example.com", "api.example.com")
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	// www: expires in 60 days (outside 30-day window) -> no attempt.
	writeCachedCert(t, m, "www.example.com", now.Add(60*24*time.Hour))
	// api: expires in 10 days (inside window) -> renewal attempt.
	writeCachedCert(t, m, "api.example.com", now.Add(10*24*time.Hour))

	var obtained []string
	m.obtainFn = func(ctx context.Context, host string) error {
		obtained = append(obtained, host)
		return nil
	}
	if attempts := m.CheckOnce(context.Background()); attempts != 1 ||
		len(obtained) != 1 || obtained[0] != "api.example.com" {
		t.Fatalf("attempts=%d obtained=%v, want only api.example.com", attempts, obtained)
	}
	for _, h := range m.Status().Hosts {
		if h.State != StateValid {
			t.Errorf("host %s state = %s, want valid", h.Host, h.State)
		}
	}
}

func TestInventoryNeverLeaksPrivateKey(t *testing.T) {
	m := newTestManager(t, "www.example.com")
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	writeCachedCert(t, m, "www.example.com", now.Add(60*24*time.Hour))

	inv := m.Inventory()
	if len(inv) != 1 {
		t.Fatalf("Inventory = %v, want 1 cert", inv)
	}
	c := inv[0]
	if len(c.Domains) != 1 || c.Domains[0] != "www.example.com" || c.Source != "acme:letsencrypt" {
		t.Fatalf("inventory entry = %+v", c)
	}
	blob := fmt.Sprintf("%+v %+v", inv, m.Status())
	for _, marker := range []string{"PRIVATE KEY", "BEGIN"} {
		if strings.Contains(blob, marker) {
			t.Fatalf("inventory/status leaks %q: %s", marker, blob)
		}
	}
}

func TestHTTPHandlerFallsThroughToProxy(t *testing.T) {
	m := newTestManager(t, "www.example.com")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	h := m.HTTPHandler(next)
	// Ordinary traffic falls through to the proxy pipeline.
	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot {
		t.Errorf("ordinary path: code=%d, want fallthrough to proxy (418)", rec.Code)
	}
	// The challenge prefix is autocert's: an unknown token is a
	// plain 404 there, never proxied upstream.
	req = httptest.NewRequest(http.MethodGet, "http://www.example.com/.well-known/acme-challenge/unknown-token", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown challenge token: code=%d, want 404", rec.Code)
	}
}

func TestObtainAsyncRejectsForeignAndDuplicate(t *testing.T) {
	m := newTestManager(t, "www.example.com")
	if err := m.ObtainAsync("evil.example.net"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("ObtainAsync(foreign) = %v, want ErrHostNotAllowed", err)
	}
	release := make(chan struct{})
	m.obtainFn = func(ctx context.Context, host string) error {
		<-release
		return nil
	}
	if err := m.ObtainAsync("www.example.com"); err != nil {
		t.Fatal(err)
	}
	// Wait until the goroutine flips state to obtaining.
	deadline := time.Now().Add(2 * time.Second)
	for m.Status().Hosts[0].State != StateObtaining {
		if time.Now().After(deadline) {
			t.Fatal("state never became obtaining")
		}
		time.Sleep(time.Millisecond)
	}
	if err := m.ObtainAsync("www.example.com"); err == nil {
		t.Fatal("duplicate ObtainAsync should be rejected")
	}
	close(release)
	deadline = time.Now().Add(2 * time.Second)
	for m.Status().Hosts[0].State != StateValid {
		if time.Now().After(deadline) {
			t.Fatal("state never became valid")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestTLSConfigPQAndTLS13 pins the listener transport floor:
// TLS 1.3 only (previously TLS 1.2 — raised deliberately, there
// is no downgrade path), X25519MLKEM768 post-quantum hybrid
// preferred with the classical compatibility order behind it,
// and ALPN keeping h2/http1.1 plus acme-tls/1 for tls-alpn-01.
func TestTLSConfigPQAndTLS13(t *testing.T) {
	m := newTestManager(t, "www.example.com")
	cfg := m.TLSConfig()
	if cfg.GetCertificate == nil {
		t.Fatal("GetCertificate is nil, want autocert SNI issuance")
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x, want TLS 1.3 (%x)", cfg.MinVersion, tls.VersionTLS13)
	}
	wantCurves := []tls.CurveID{
		tls.X25519MLKEM768, tls.X25519, tls.SecP256r1MLKEM768,
		tls.CurveP256, tls.CurveP384,
	}
	if len(cfg.CurvePreferences) != len(wantCurves) {
		t.Fatalf("CurvePreferences = %v, want %v", cfg.CurvePreferences, wantCurves)
	}
	for i, want := range wantCurves {
		if cfg.CurvePreferences[i] != want {
			t.Fatalf("CurvePreferences[%d] = %v, want %v (full: %v)",
				i, cfg.CurvePreferences[i], want, cfg.CurvePreferences)
		}
	}
	wantProtos := []string{"h2", "http/1.1", "acme-tls/1"}
	if len(cfg.NextProtos) != len(wantProtos) {
		t.Fatalf("NextProtos = %v, want %v", cfg.NextProtos, wantProtos)
	}
	for i, want := range wantProtos {
		if cfg.NextProtos[i] != want {
			t.Fatalf("NextProtos[%d] = %q, want %q", i, cfg.NextProtos[i], want)
		}
	}
}
