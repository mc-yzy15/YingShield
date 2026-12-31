package certmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/tlspolicy"
	"github.com/mc-yzy15/YingShield/internal/webhook"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

type DNSProvider interface {
	Present(ctx context.Context, name, value string) error
	Cleanup(ctx context.Context, name, value string) error
}

type manualDNS struct{}

func (manualDNS) Present(ctx context.Context, name, value string) error {
	slog.Warn("publish ACME DNS TXT record", "name", name, "value", value)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		values, err := net.DefaultResolver.LookupTXT(lookup, name)
		cancel()
		if err == nil && slices.Contains(values, value) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for manual DNS TXT record: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (manualDNS) Cleanup(_ context.Context, name, value string) error {
	slog.Info("remove ACME DNS TXT record", "name", name, "value", value)
	return nil
}

type webhookDNS struct{ cfg config.ACMEDNSConfig }

func (provider webhookDNS) send(ctx context.Context, action, name, value string) error {
	return webhook.Post(ctx, provider.cfg.WebhookURL, provider.cfg.WebhookToken, map[string]string{
		"action": action, "name": name, "value": value, "type": "TXT",
	})
}

func (provider webhookDNS) Present(ctx context.Context, name, value string) error {
	return provider.send(ctx, "present", name, value)
}

func (provider webhookDNS) Cleanup(ctx context.Context, name, value string) error {
	return provider.send(ctx, "cleanup", name, value)
}

type dnsACME interface {
	AuthorizeOrder(context.Context, []acme.AuthzID, ...acme.OrderOption) (*acme.Order, error)
	GetAuthorization(context.Context, string) (*acme.Authorization, error)
	DNS01ChallengeRecord(string) (string, error)
	Accept(context.Context, *acme.Challenge) (*acme.Challenge, error)
	WaitAuthorization(context.Context, string) (*acme.Authorization, error)
	WaitOrder(context.Context, string) (*acme.Order, error)
	CreateCertFromOrder(context.Context, *acme.Order, []byte, bool) ([][]byte, string, error)
}

type dnsIssuer struct {
	cfg      config.ACMEConfig
	provider DNSProvider
	cache    autocert.Cache
	mu       sync.Mutex
	client   dnsACME
	certs    sync.Map
}

func newDNSIssuer(cfg config.ACMEConfig, provider DNSProvider) *dnsIssuer {
	if provider == nil {
		if cfg.DNS.Provider == "manual" {
			provider = manualDNS{}
		} else {
			provider = webhookDNS{cfg.DNS}
		}
	}
	return &dnsIssuer{cfg: cfg, provider: provider, cache: autocert.DirCache(cfg.CacheDir)}
}

func (issuer *dnsIssuer) certName(host string) string {
	return fmt.Sprintf("dns01-%s-cert-%x", issuer.cfg.CA, sha256.Sum256([]byte(host)))
}

func (issuer *dnsIssuer) account(ctx context.Context) (dnsACME, error) {
	issuer.mu.Lock()
	defer issuer.mu.Unlock()
	if issuer.client != nil {
		return issuer.client, nil
	}
	name := "dns01-" + string(issuer.cfg.CA) + "-account-key"
	var key *ecdsa.PrivateKey
	data, err := issuer.cache.Get(ctx, name)
	switch {
	case errors.Is(err, autocert.ErrCacheMiss):
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		encoded, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := issuer.cache.Put(ctx, name, encoded); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		key, err = x509.ParseECPrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("invalid cached DNS-01 account key")
		}
	}
	client := &acme.Client{Key: key, DirectoryURL: issuer.cfg.CA.DirectoryURL(), UserAgent: "YingShield",
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	account := &acme.Account{Contact: []string{"mailto:" + issuer.cfg.Email}}
	if issuer.cfg.CA == config.ACMEZeroSSL {
		key, err := decodeEABKey(issuer.cfg.EABHMACKey)
		if err != nil {
			return nil, err
		}
		account.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: issuer.cfg.EABKeyID, Key: key}
	}
	if _, err := client.Register(ctx, account, func(string) bool { return issuer.cfg.AcceptTerms }); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("register DNS-01 ACME account: %w", err)
	}
	issuer.client = client
	return client, nil
}

func (issuer *dnsIssuer) obtain(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(issuer.cfg.DNS.TimeoutSeconds)*time.Second)
	defer cancel()
	client, err := issuer.account(ctx)
	if err != nil {
		return err
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return err
	}
	for _, authURL := range order.AuthzURLs {
		if err := issuer.authorize(ctx, client, authURL, host); err != nil {
			return err
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host}}, key)
	if err != nil {
		return err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return err
	}
	encodedKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encodedKey})
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	pair, err := dnsKeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if err := validateDNSLeaf(pair, host); err != nil {
		return err
	}
	if err := issuer.cache.Put(ctx, issuer.certName(host), append(certPEM, keyPEM...)); err != nil {
		return err
	}
	issuer.certs.Store(host, pair)
	return nil
}

func (issuer *dnsIssuer) authorize(ctx context.Context, client dnsACME, authURL, host string) error {
	auth, err := client.GetAuthorization(ctx, authURL)
	if err != nil {
		return err
	}
	if auth.Identifier.Type != "dns" || auth.Identifier.Value != host || auth.Wildcard {
		return fmt.Errorf("unexpected DNS-01 authorization identifier")
	}
	if auth.Status == acme.StatusValid {
		return nil
	}
	for _, challenge := range auth.Challenges {
		if challenge.Type != "dns-01" {
			continue
		}
		value, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return err
		}
		name := "_acme-challenge." + host + "."
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			if err := issuer.provider.Cleanup(cleanupCtx, name, value); err != nil {
				slog.Warn("ACME DNS TXT cleanup failed", "name", name, "error", err)
			}
		}()
		if err := issuer.provider.Present(ctx, name, value); err != nil {
			return fmt.Errorf("present DNS-01 TXT record: %w", err)
		}
		if _, err := client.Accept(ctx, challenge); err != nil {
			return err
		}
		_, err = client.WaitAuthorization(ctx, authURL)
		return err
	}
	return fmt.Errorf("ACME authorization offers no dns-01 challenge; no fallback")
}

func validateDNSLeaf(pair *tls.Certificate, host string) error {
	now := time.Now()
	if pair.Leaf == nil || now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return fmt.Errorf("DNS-01 certificate is not currently valid")
	}
	if tlspolicy.IsSelfSigned(pair.Leaf) {
		return tlspolicy.ErrSelfSigned
	}
	return pair.Leaf.VerifyHostname(host)
}

func dnsKeyPair(cert, key []byte) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	return &pair, nil
}

func (m *Manager) dnsCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	if !slices.Contains(m.hosts, host) {
		return nil, ErrHostNotAllowed
	}
	cached, ready := m.dns.certs.Load(host)
	if !ready {
		return nil, fmt.Errorf("DNS-01 certificate not ready for %q", host)
	}
	pair := cached.(*tls.Certificate)
	now := time.Now()
	if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return nil, tlspolicy.ErrExpired
	}
	return pair, nil
}
