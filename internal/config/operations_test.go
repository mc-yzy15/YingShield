package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperationalSecretReferences(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	path := filepath.Join(dir, "yingshield.json")
	if err := os.WriteFile(secret, []byte("test-challenge-secret-at-least-32-chars\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_DNS_WEBHOOK_TOKEN", "dns-credential")
	raw, err := json.Marshal(map[string]any{
		"challenge_secret": "file:" + secret,
		"acme": map[string]any{"challenge": "dns-01", "dns": map[string]any{
			"provider": "webhook", "webhook_url": "https://dns.example.com/records", "webhook_token": "env:TEST_DNS_WEBHOOK_TOKEN",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ChallengeSecret != "test-challenge-secret-at-least-32-chars" || cfg.ACME.DNS.WebhookToken != "dns-credential" {
		t.Fatal("secret references were not resolved")
	}
	saved, err := json.Marshal(cfg.ForStorage())
	if err != nil || strings.Contains(string(saved), "dns-credential") || !strings.Contains(string(saved), "env:TEST_DNS_WEBHOOK_TOKEN") ||
		strings.Contains(string(saved), cfg.ChallengeSecret) || !strings.Contains(string(saved), "file:"+secret) {
		t.Fatal("serialization exposed resolved secrets or lost references")
	}
	t.Setenv("TEST_DNS_WEBHOOK_TOKEN", "")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "acme.dns.webhook_token") {
		t.Fatalf("missing reference was not rejected by field name: %v", err)
	}
}
