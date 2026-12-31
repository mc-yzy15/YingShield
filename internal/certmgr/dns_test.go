package certmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"golang.org/x/crypto/acme"
)

type testDNSProvider struct {
	calls *[]string
	err   error
}

func (provider testDNSProvider) Present(_ context.Context, name, value string) error {
	*provider.calls = append(*provider.calls, "present "+name+" "+value)
	return provider.err
}

func (provider testDNSProvider) Cleanup(ctx context.Context, name, value string) error {
	*provider.calls = append(*provider.calls, "cleanup "+name+" "+value)
	return ctx.Err()
}

type testDNSCA struct {
	calls   *[]string
	offered []string
}

func (ca testDNSCA) AuthorizeOrder(_ context.Context, ids []acme.AuthzID, _ ...acme.OrderOption) (*acme.Order, error) {
	*ca.calls = append(*ca.calls, "order "+ids[0].Value)
	return &acme.Order{URI: "order", AuthzURLs: []string{"auth"}}, nil
}

func (ca testDNSCA) GetAuthorization(context.Context, string) (*acme.Authorization, error) {
	auth := &acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: "example.com"}, Status: acme.StatusPending}
	for _, kind := range ca.offered {
		auth.Challenges = append(auth.Challenges, &acme.Challenge{Type: kind, Token: "token"})
	}
	return auth, nil
}

func (ca testDNSCA) DNS01ChallengeRecord(token string) (string, error) { return token + "-txt", nil }

func (ca testDNSCA) Accept(_ context.Context, challenge *acme.Challenge) (*acme.Challenge, error) {
	*ca.calls = append(*ca.calls, "accept "+challenge.Type)
	return challenge, nil
}

func (ca testDNSCA) WaitAuthorization(context.Context, string) (*acme.Authorization, error) {
	*ca.calls = append(*ca.calls, "wait authorization")
	return nil, nil
}

func (ca testDNSCA) WaitOrder(context.Context, string) (*acme.Order, error) {
	return &acme.Order{Status: acme.StatusReady}, nil
}

func (ca testDNSCA) CreateCertFromOrder(_ context.Context, _ *acme.Order, raw []byte, _ bool) ([][]byte, string, error) {
	*ca.calls = append(*ca.calls, "finalize")
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil {
		return nil, "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Test ACME CA"}}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: csr.DNSNames, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, csr.PublicKey, key)
	return [][]byte{der}, "cert", err
}

func TestDNS01DoesNotFallBack(t *testing.T) {
	cfg := config.ACMEConfig{Enabled: true, Challenge: config.ACMEChallengeDNS01, DNS: config.ACMEDNSConfig{Provider: "manual"},
		CacheDir: t.TempDir(), AcceptTerms: true, Email: "ops@example.com"}
	var calls []string
	failure := errors.New("DNS provider failed")
	manager, err := NewWithDNSProvider(cfg, []string{"example.com"}, testDNSProvider{calls: &calls})
	if err != nil {
		t.Fatal(err)
	}
	manager.dns.client = testDNSCA{calls: &calls, offered: []string{"http-01", "dns-01"}}
	if err := manager.Obtain(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	expected := []string{"order example.com", "present _acme-challenge.example.com. token-txt", "accept dns-01",
		"wait authorization", "cleanup _acme-challenge.example.com. token-txt", "finalize"}
	if !slices.Equal(calls, expected) || len(manager.Inventory()) != 1 {
		t.Fatalf("bad DNS-01 issuance: %v, inventory=%v", calls, manager.Inventory())
	}
	restarted, err := New(cfg, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com"}); err != nil {
		t.Fatalf("restart did not load the issued certificate: %v", err)
	}
	if _, err := restarted.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com"}); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("unconfigured SNI was not rejected: %v", err)
	}
	if slices.Contains(manager.TLSConfig().NextProtos, "acme-tls/1") {
		t.Fatal("DNS-01 must not enable ALPN validation")
	}
	response := httptest.NewRecorder()
	manager.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/token", nil))
	if response.Code != http.StatusNoContent {
		t.Fatal("DNS-01 must not install an HTTP-01 responder")
	}
	calls = nil
	manager.dns.client = testDNSCA{calls: &calls, offered: []string{"http-01"}}
	if err := manager.Obtain(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "no fallback") || len(calls) != 1 {
		t.Fatalf("missing DNS challenge should not fall back: %v, %v", err, calls)
	}
	calls = nil
	manager.dns.client = testDNSCA{calls: &calls, offered: []string{"dns-01", "http-01"}}
	manager.dns.provider = testDNSProvider{calls: &calls, err: failure}
	if err := manager.Obtain(context.Background(), "example.com"); !errors.Is(err, failure) ||
		!slices.Equal(calls, []string{expected[0], expected[1], expected[4]}) || len(manager.Inventory()) != 1 {
		t.Fatalf("DNS provider failure should retain old certificate and clean up without fallback: %v, %v", err, calls)
	}
}
