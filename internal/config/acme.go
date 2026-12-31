package config

import (
	"fmt"
	"net/mail"
	"strings"
)

// ACME certificate automation (Let's Encrypt / ZeroSSL).
//
// Certificates are opt-in and explicit: nothing here defaults to
// agreeing to a CA's terms on the operator's behalf. Enabling ACME
// requires an email, accept_terms: true (the operator's own
// agreement to the chosen CA's subscriber agreement), and — for
// ZeroSSL, whose ACME endpoint requires External Account Binding —
// the EAB credentials from the ZeroSSL account. The EAB HMAC key is
// a secret: it lives only in this config file (written 0600 by the
// panel store), never in the panel snapshot, API or logs.

// ACMECA identifies the certificate authority directory.
type ACMECA string

const (
	// ACMELetsEncrypt is the Let's Encrypt production directory.
	ACMELetsEncrypt ACMECA = "letsencrypt"
	// ACMELetsEncryptStaging is the Let's Encrypt staging directory
	// (untrusted certificates, generous rate limits) for testing
	// the issuance path before pointing production DNS at it.
	ACMELetsEncryptStaging ACMECA = "letsencrypt-staging"
	// ACMEZeroSSL is the ZeroSSL ACME directory. It requires
	// External Account Binding credentials.
	ACMEZeroSSL ACMECA = "zerossl"
)

// DirectoryURL returns the ACME directory URL for the CA, or ""
// for an unknown value.
func (ca ACMECA) DirectoryURL() string {
	switch ca {
	case ACMELetsEncrypt:
		return "https://acme-v02.api.letsencrypt.org/directory"
	case ACMELetsEncryptStaging:
		return "https://acme-staging-v02.api.letsencrypt.org/directory"
	case ACMEZeroSSL:
		return "https://acme.zerossl.com/v2/DV90"
	default:
		return ""
	}
}

// ACMEChallenge identifies the domain-validation challenge type.
type ACMEChallenge string

const (
	// ACMEChallengeHTTP01 validates over HTTP on the proxy listen
	// port: the CA fetches
	// http://<host>/.well-known/acme-challenge/<token>, which the
	// proxy answers before the WAF pipeline. The proxy listen
	// address must therefore be reachable from the internet on
	// port 80 (directly or via port forwarding).
	ACMEChallengeHTTP01 ACMEChallenge = "http-01"
	ACMEChallengeDNS01  ACMEChallenge = "dns-01"
)

// Renewal window bounds, in days before expiry.
const (
	DefaultACMERenewBeforeDays = 30
	MinACMERenewBeforeDays     = 1
	MaxACMERenewBeforeDays     = 60
)

// DefaultACMECacheDir is where certificates, private keys and the
// ACME account key are stored when acme.cache_dir is omitted. The
// directory is created 0700 and files 0600.
const DefaultACMECacheDir = "yingshield-certs"

// ACMEConfig is the coarse ACME preset. Fine-grained certificate
// policy (per-host CAs, custom key types, OCSP stapling tuning) is
// not a Community Edition knob.
type ACMEConfig struct {
	// Enabled turns on ACME issuance/renewal and the panel
	// certificate inventory. Default off: YingShield serves plain
	// HTTP and the panel honestly reports certificates as not
	// wired.
	Enabled bool `json:"enabled"`
	// CA is letsencrypt (default), letsencrypt-staging or zerossl.
	CA ACMECA `json:"ca"`
	// Email is the ACME account contact (expiry notices from the
	// CA). Required when enabled.
	Email string `json:"email"`
	// AcceptTerms records the operator's explicit agreement to the
	// CA's terms of service / subscriber agreement. Required true
	// when enabled; YingShield never agrees on the operator's
	// behalf.
	AcceptTerms bool `json:"accept_terms"`
	// CacheDir stores certificates, private keys and the account
	// key (0700 dir, 0600 files). Empty means DefaultACMECacheDir.
	CacheDir string `json:"cache_dir"`
	// Challenge is http-01 (default) or dns-01.
	Challenge ACMEChallenge `json:"challenge"`
	DNS       ACMEDNSConfig `json:"dns,omitempty"`
	// EABKeyID / EABHMACKey are the External Account Binding
	// credentials ZeroSSL requires. The HMAC key is a secret and
	// is never rendered in the panel or logs. Setting them for a
	// CA that does not use EAB is an error, not a silent no-op.
	EABKeyID   string `json:"eab_key_id"`
	EABHMACKey string `json:"eab_hmac_key"`
	// RenewBeforeDays starts renewal this many days before expiry.
	// Zero means the default (30); range 1-60.
	RenewBeforeDays int `json:"renew_before_days"`
}

type ACMEDNSConfig struct {
	Provider       string `json:"provider,omitempty"`
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookToken   string `json:"webhook_token,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// normalize fills defaults for omitted fields. It never flips
// Enabled or AcceptTerms on.
func (a *ACMEConfig) normalize() {
	a.CA = ACMECA(strings.ToLower(strings.TrimSpace(string(a.CA))))
	if a.CA == "" {
		a.CA = ACMELetsEncrypt
	}
	a.Email = strings.TrimSpace(a.Email)
	a.CacheDir = strings.TrimSpace(a.CacheDir)
	if a.CacheDir == "" {
		a.CacheDir = DefaultACMECacheDir
	}
	a.Challenge = ACMEChallenge(strings.ToLower(strings.TrimSpace(string(a.Challenge))))
	if a.Challenge == "" {
		a.Challenge = ACMEChallengeHTTP01
	}
	a.EABKeyID = strings.TrimSpace(a.EABKeyID)
	a.EABHMACKey = strings.TrimSpace(a.EABHMACKey)
	if a.RenewBeforeDays == 0 {
		a.RenewBeforeDays = DefaultACMERenewBeforeDays
	}
}

// Validate checks the ACME preset. A disabled preset still has its
// enum fields checked when set, so a typo fails at load instead of
// at the moment the operator flips enabled on. Errors never echo
// the EAB HMAC key.
func (a *ACMEConfig) Validate() error {
	a.normalize()
	if a.CA.DirectoryURL() == "" {
		return fmt.Errorf("config: invalid acme.ca %q (want letsencrypt, letsencrypt-staging or zerossl)", a.CA)
	}
	switch a.Challenge {
	case ACMEChallengeHTTP01:
		if a.DNS != (ACMEDNSConfig{}) {
			return fmt.Errorf("config: acme.dns requires acme.challenge dns-01")
		}
	case ACMEChallengeDNS01:
		switch a.DNS.Provider {
		case "manual":
			if a.DNS.WebhookURL != "" || a.DNS.WebhookToken != "" {
				return fmt.Errorf("config: acme.dns manual provider does not use a webhook")
			}
		case "webhook":
			if a.DNS.WebhookURL == "" {
				return fmt.Errorf("config: acme.dns webhook provider requires webhook_url")
			}
			if err := validateWebhook("acme.dns", a.DNS.WebhookURL, a.DNS.WebhookToken); err != nil {
				return err
			}
		default:
			return fmt.Errorf("config: acme.challenge dns-01 requires acme.dns.provider manual or webhook; no fallback")
		}
		if a.DNS.TimeoutSeconds == 0 {
			a.DNS.TimeoutSeconds = 600
		}
		if a.DNS.TimeoutSeconds < 1 || a.DNS.TimeoutSeconds > 3600 {
			return fmt.Errorf("config: acme.dns.timeout_seconds must be between 1 and 3600")
		}
	default:
		return fmt.Errorf("config: invalid acme.challenge %q (want http-01 or dns-01)", a.Challenge)
	}
	if a.RenewBeforeDays < MinACMERenewBeforeDays || a.RenewBeforeDays > MaxACMERenewBeforeDays {
		return fmt.Errorf("config: acme.renew_before_days %d out of range (want %d-%d)",
			a.RenewBeforeDays, MinACMERenewBeforeDays, MaxACMERenewBeforeDays)
	}
	if (a.EABKeyID == "") != (a.EABHMACKey == "") {
		return fmt.Errorf("config: acme.eab_key_id and acme.eab_hmac_key must be set together")
	}
	if !a.Enabled {
		return nil
	}
	if a.Email == "" {
		return fmt.Errorf("config: acme.email is required when acme.enabled is true (the CA sends expiry notices there)")
	}
	if addr, err := mail.ParseAddress(a.Email); err != nil || addr.Address != a.Email {
		return fmt.Errorf("config: acme.email %q is not a valid email address", a.Email)
	}
	if !a.AcceptTerms {
		return fmt.Errorf("config: acme.accept_terms must be true when acme.enabled is true: enabling ACME means you agree to the %s terms of service; YingShield does not agree on your behalf", a.CA)
	}
	if a.CA == ACMEZeroSSL && a.EABKeyID == "" {
		return fmt.Errorf("config: acme.ca zerossl requires acme.eab_key_id and acme.eab_hmac_key (External Account Binding credentials from your ZeroSSL account)")
	}
	if a.CA != ACMEZeroSSL && a.EABKeyID != "" {
		return fmt.Errorf("config: acme.eab_key_id/eab_hmac_key are set but acme.ca %q does not use External Account Binding; remove them or switch ca to zerossl", a.CA)
	}
	return nil
}
