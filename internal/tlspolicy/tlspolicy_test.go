package tlspolicy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// makeCA creates a CA certificate; parent==nil makes it a root.
func makeCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	signer, signerKey := parent, parentKey
	if signer == nil {
		signer, signerKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// makeLeaf issues a server leaf for dnsNames from issuer.
func makeLeaf(t *testing.T, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, dnsNames []string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// makeSelfSigned creates a self-signed leaf (not a CA) for host.
func makeSelfSigned(t *testing.T, host string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func validWindow() (time.Time, time.Time) {
	return testNow.Add(-time.Hour), testNow.Add(90 * 24 * time.Hour)
}

func TestDefaultPolicyAndValidateWarnings(t *testing.T) {
	p := DefaultPolicy()
	if !p.HSTS || p.HSTSMaxAgeSeconds != 31536000 || !p.HSTSIncludeSubDomains || p.AllowSelfSigned {
		t.Fatalf("DefaultPolicy = %+v, want HSTS on, 31536000, includeSubDomains, no self-signed", p)
	}
	if w := p.Validate(); len(w) != 0 {
		t.Fatalf("default policy warnings = %v, want none", w)
	}

	off := p
	off.HSTS = false
	if w := off.Validate(); len(w) != 1 || !strings.Contains(w[0], "HSTS is disabled") {
		t.Fatalf("HSTS-off warnings = %v", w)
	}
	selfSigned := p
	selfSigned.AllowSelfSigned = true
	if w := selfSigned.Validate(); len(w) != 1 || !strings.Contains(w[0], "self-signed") {
		t.Fatalf("AllowSelfSigned warnings = %v", w)
	}
	short := p
	short.HSTSMaxAgeSeconds = 3600
	if w := short.Validate(); len(w) != 1 || !strings.Contains(w[0], "below the recommended") {
		t.Fatalf("short max-age warnings = %v", w)
	}
	// Zero value is not the default: HSTS off, and Validate says so.
	if w := (Policy{}).Validate(); len(w) == 0 {
		t.Fatal("zero Policy should warn that HSTS is disabled")
	}
}

func TestHSTSValue(t *testing.T) {
	if got := DefaultPolicy().HSTSValue(); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("default HSTSValue = %q", got)
	}
	noSub := DefaultPolicy()
	noSub.HSTSIncludeSubDomains = false
	if got := noSub.HSTSValue(); got != "max-age=31536000" {
		t.Fatalf("no-subdomains HSTSValue = %q", got)
	}
	unset := Policy{HSTS: true} // max-age unset -> default
	if got := unset.HSTSValue(); got != "max-age=31536000" {
		t.Fatalf("unset max-age HSTSValue = %q, want default applied", got)
	}
	if got := (Policy{}).HSTSValue(); got != "" {
		t.Fatalf("disabled HSTSValue = %q, want empty", got)
	}
}

func TestMiddlewareInjectsHSTSOnlyOverTLS(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := DefaultPolicy().Middleware(next)

	// TLS request: header injected, replacing any preset value.
	req := httptest.NewRequest(http.MethodGet, "https://www.example.com/", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	rec.Header().Set("Strict-Transport-Security", "max-age=1")
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("TLS HSTS = %q, want policy value overwriting preset", got)
	}

	// Plain HTTP: never sent.
	req = httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain-HTTP HSTS = %q, want absent", got)
	}

	// HSTS disabled: not sent even over TLS.
	off := DefaultPolicy()
	off.HSTS = false
	req = httptest.NewRequest(http.MethodGet, "https://www.example.com/", nil)
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	off.Middleware(next).ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("disabled-policy HSTS = %q, want absent", got)
	}
}

func TestServerTLSConfigPQAndTLS13(t *testing.T) {
	wantCurves := []tls.CurveID{
		tls.X25519MLKEM768, tls.X25519, tls.SecP256r1MLKEM768,
		tls.CurveP256, tls.CurveP384,
	}
	cfg := DefaultPolicy().ServerTLSConfig(nil)
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x, want TLS 1.3 (%x)", cfg.MinVersion, tls.VersionTLS13)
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
	if len(cfg.NextProtos) != 2 || cfg.NextProtos[0] != "h2" || cfg.NextProtos[1] != "http/1.1" {
		t.Fatalf("default NextProtos = %v, want [h2 http/1.1]", cfg.NextProtos)
	}

	// Base is cloned, not mutated; its ALPN (incl. acme-tls/1) is
	// preserved and a stale TLS 1.2 ceiling is raised.
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1", "acme-tls/1"},
	}
	cfg = DefaultPolicy().ServerTLSConfig(base)
	if base.MinVersion != tls.VersionTLS12 || base.MaxVersion != tls.VersionTLS12 ||
		len(base.CurvePreferences) != 0 {
		t.Fatalf("base config was mutated: %+v", base)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("Min/Max = %x/%x, want TLS 1.3/TLS 1.3", cfg.MinVersion, cfg.MaxVersion)
	}
	if len(cfg.NextProtos) != 3 || cfg.NextProtos[2] != "acme-tls/1" {
		t.Fatalf("NextProtos = %v, want base ALPN preserved", cfg.NextProtos)
	}
}

func TestValidateCertificateSelfSigned(t *testing.T) {
	nb, na := validWindow()
	cert, _ := makeSelfSigned(t, "www.example.com", nb, na)
	if !IsSelfSigned(cert) {
		t.Fatal("IsSelfSigned = false for a self-signed leaf")
	}

	err := ValidateCertificate(cert, nil, "www.example.com", DefaultPolicy(), testNow)
	if !errors.Is(err, ErrSelfSigned) {
		t.Fatalf("self-signed under default policy = %v, want ErrSelfSigned", err)
	}

	allow := DefaultPolicy()
	allow.AllowSelfSigned = true
	if err := ValidateCertificate(cert, nil, "www.example.com:443", allow, testNow); err != nil {
		t.Fatalf("self-signed with AllowSelfSigned = %v, want nil", err)
	}
	// Hostname is still enforced when self-signed is allowed.
	err = ValidateCertificate(cert, nil, "other.example.com", allow, testNow)
	if !errors.Is(err, ErrHostnameMismatch) {
		t.Fatalf("self-signed wrong host with AllowSelfSigned = %v, want ErrHostnameMismatch", err)
	}
}

func TestValidateCertificateAllowSelfSignedStillRejectsExpired(t *testing.T) {
	cert, _ := makeSelfSigned(t, "www.example.com",
		testNow.Add(-48*time.Hour), testNow.Add(-time.Hour))
	allow := DefaultPolicy()
	allow.AllowSelfSigned = true
	err := ValidateCertificate(cert, nil, "www.example.com", allow, testNow)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expired self-signed with AllowSelfSigned = %v, want ErrExpired", err)
	}
}

func TestValidateCertificateHostnameAndExpiry(t *testing.T) {
	root, rootKey := makeCA(t, "Test Root", nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	policy := DefaultPolicy()
	policy.Roots = roots
	nb, na := validWindow()

	leaf := makeLeaf(t, root, rootKey, []string{"www.example.com"}, nb, na)
	err := ValidateCertificate(leaf, nil, "api.example.com", policy, testNow)
	if !errors.Is(err, ErrHostnameMismatch) {
		t.Fatalf("wrong host = %v, want ErrHostnameMismatch", err)
	}

	expired := makeLeaf(t, root, rootKey, []string{"www.example.com"},
		testNow.Add(-48*time.Hour), testNow.Add(-time.Hour))
	err = ValidateCertificate(expired, nil, "www.example.com", policy, testNow)
	if !errors.Is(err, ErrExpired) || errors.Is(err, ErrNotYetValid) {
		t.Fatalf("expired = %v, want ErrExpired only", err)
	}

	future := makeLeaf(t, root, rootKey, []string{"www.example.com"},
		testNow.Add(time.Hour), testNow.Add(90*24*time.Hour))
	err = ValidateCertificate(future, nil, "www.example.com", policy, testNow)
	if !errors.Is(err, ErrExpired) || !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("not-yet-valid = %v, want ErrExpired+ErrNotYetValid", err)
	}
}

func TestValidateCertificateNormalChain(t *testing.T) {
	root, rootKey := makeCA(t, "Test Root", nil, nil)
	inter, interKey := makeCA(t, "Test Intermediate", root, rootKey)
	nb, na := validWindow()
	leaf := makeLeaf(t, inter, interKey, []string{"www.example.com"}, nb, na)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	policy := DefaultPolicy()
	policy.Roots = roots

	if err := ValidateCertificate(leaf, []*x509.Certificate{inter},
		"www.example.com", policy, testNow); err != nil {
		t.Fatalf("valid chain root->intermediate->leaf = %v, want nil", err)
	}
	// Missing intermediate: chain cannot be built.
	err := ValidateCertificate(leaf, nil, "www.example.com", policy, testNow)
	if !errors.Is(err, ErrUntrustedChain) {
		t.Fatalf("missing intermediate = %v, want ErrUntrustedChain", err)
	}
	// Wrong root: untrusted, and AllowSelfSigned does not waive
	// a non-self-signed untrusted chain.
	otherRoot, _ := makeCA(t, "Other Root", nil, nil)
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(otherRoot)
	policy.Roots = otherRoots
	policy.AllowSelfSigned = true
	err = ValidateCertificate(leaf, []*x509.Certificate{inter},
		"www.example.com", policy, testNow)
	if !errors.Is(err, ErrUntrustedChain) {
		t.Fatalf("untrusted chain with AllowSelfSigned = %v, want ErrUntrustedChain", err)
	}
}

func TestValidateCertificateInvalidInput(t *testing.T) {
	if err := ValidateCertificate(nil, nil, "www.example.com", DefaultPolicy(), testNow); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("nil cert = %v, want ErrInvalidCertificate", err)
	}
	nb, na := validWindow()
	cert, _ := makeSelfSigned(t, "www.example.com", nb, na)
	if err := ValidateCertificate(cert, nil, "  ", DefaultPolicy(), testNow); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("empty host = %v, want ErrInvalidCertificate", err)
	}
}

func TestValidatePEMChain(t *testing.T) {
	root, rootKey := makeCA(t, "Test Root", nil, nil)
	inter, interKey := makeCA(t, "Test Intermediate", root, rootKey)
	nb, na := validWindow()
	leaf := makeLeaf(t, inter, interKey, []string{"www.example.com"}, nb, na)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	policy := DefaultPolicy()
	policy.Roots = roots

	// Bundle in autocert cache layout: private key block mixed in
	// is ignored, never echoed.
	keyDER, err := x509.MarshalECPrivateKey(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	var bundle []byte
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw})...)
	if err := validatePEMChainAt(bundle, "www.example.com", policy, testNow); err != nil {
		t.Fatalf("PEM chain with key block = %v, want nil", err)
	}
	if err := validatePEMChainAt(bundle, "api.example.com", policy, testNow); !errors.Is(err, ErrHostnameMismatch) {
		t.Fatalf("PEM chain wrong host = %v, want ErrHostnameMismatch", err)
	}

	// Private-key-only and garbage inputs are invalid, and the
	// error never contains key material.
	keyOnly := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	err = ValidatePEMChain(keyOnly, "www.example.com", policy)
	if !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("key-only PEM = %v, want ErrInvalidCertificate", err)
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Fatalf("error echoes private key block: %v", err)
	}
	if err := ValidatePEMChain([]byte("not pem at all"), "www.example.com", policy); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("garbage PEM = %v, want ErrInvalidCertificate", err)
	}
	// Self-signed PEM under the default policy.
	selfSigned, _ := makeSelfSigned(t, "www.example.com", nb, na)
	ssPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned.Raw})
	if err := validatePEMChainAt(ssPEM, "www.example.com", DefaultPolicy(), testNow); !errors.Is(err, ErrSelfSigned) {
		t.Fatalf("self-signed PEM = %v, want ErrSelfSigned", err)
	}
}
