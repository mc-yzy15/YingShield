package config

import (
	"strings"
	"testing"
)

func TestACMEValidate(t *testing.T) {
	valid := ACMEConfig{Enabled: true, CA: ACMELetsEncrypt, Email: "ops@example.com", AcceptTerms: true}
	cases := []struct {
		name    string
		mutate  func(*ACMEConfig)
		wantErr string // substring; empty means valid
	}{
		{"disabled zero value", func(a *ACMEConfig) { *a = ACMEConfig{} }, ""},
		{"letsencrypt valid", func(a *ACMEConfig) {}, ""},
		{"staging valid", func(a *ACMEConfig) { a.CA = ACMELetsEncryptStaging }, ""},
		{"zerossl with eab valid", func(a *ACMEConfig) {
			a.CA = ACMEZeroSSL
			a.EABKeyID = "kid"
			a.EABHMACKey = "a2V5"
		}, ""},
		{"unknown ca", func(a *ACMEConfig) { a.CA = "buypass" }, "invalid acme.ca"},
		{"missing email", func(a *ACMEConfig) { a.Email = "" }, "acme.email is required"},
		{"bad email", func(a *ACMEConfig) { a.Email = "not-an-email" }, "not a valid email"},
		{"terms not accepted", func(a *ACMEConfig) { a.AcceptTerms = false }, "accept_terms must be true"},
		{"zerossl without eab", func(a *ACMEConfig) { a.CA = ACMEZeroSSL }, "requires acme.eab_key_id"},
		{"eab half set", func(a *ACMEConfig) { a.EABKeyID = "kid" }, "must be set together"},
		{"eab on letsencrypt", func(a *ACMEConfig) {
			a.EABKeyID = "kid"
			a.EABHMACKey = "a2V5"
		}, "does not use External Account Binding"},
		{"dns-01 without provider", func(a *ACMEConfig) { a.Challenge = ACMEChallengeDNS01 }, "requires acme.dns.provider"},
		{"unknown challenge", func(a *ACMEConfig) { a.Challenge = "tls-alpn-01" }, "invalid acme.challenge"},
		{"renew too small", func(a *ACMEConfig) { a.RenewBeforeDays = -1 }, "out of range"},
		{"renew too large", func(a *ACMEConfig) { a.RenewBeforeDays = 61 }, "out of range"},
		{"disabled typo still caught", func(a *ACMEConfig) {
			*a = ACMEConfig{CA: "letsencrpyt"}
		}, "invalid acme.ca"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "a2V5") {
				t.Fatalf("error echoes the EAB HMAC key: %v", err)
			}
		})
	}
}

func TestACMEDefaultsAndDirectoryURLs(t *testing.T) {
	cfg := ACMEConfig{Enabled: true, Email: "ops@example.com", AcceptTerms: true}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.CA != ACMELetsEncrypt || cfg.Challenge != ACMEChallengeHTTP01 ||
		cfg.CacheDir != DefaultACMECacheDir || cfg.RenewBeforeDays != DefaultACMERenewBeforeDays {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	for ca, want := range map[ACMECA]string{
		ACMELetsEncrypt:        "https://acme-v02.api.letsencrypt.org/directory",
		ACMELetsEncryptStaging: "https://acme-staging-v02.api.letsencrypt.org/directory",
		ACMEZeroSSL:            "https://acme.zerossl.com/v2/DV90",
	} {
		if got := ca.DirectoryURL(); got != want {
			t.Errorf("%s DirectoryURL = %q, want %q", ca, got, want)
		}
	}
}

func TestTLSListenRequiresACME(t *testing.T) {
	cfg := Defaults()
	cfg.TLSListen = ":443"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "requires acme.enabled") {
		t.Fatalf("Validate() = %v, want tls_listen requires acme", err)
	}
	cfg.ACME = ACMEConfig{Enabled: true, Email: "ops@example.com", AcceptTerms: true}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with acme = %v, want nil", err)
	}
	cfg.TLSListen = cfg.Listen
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "overlaps listen") {
		t.Fatalf("Validate() = %v, want overlap error", err)
	}
}
