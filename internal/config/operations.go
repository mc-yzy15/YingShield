package config

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type CertificateFiles struct {
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

func (c CertificateFiles) Enabled() bool { return c.CertFile != "" }

func (c CertificateFiles) validate(name, listen string) error {
	if c == (CertificateFiles{}) {
		return nil
	}
	if c.CertFile == "" || c.KeyFile == "" || listen == "" {
		return fmt.Errorf("config: %s requires cert_file, key_file and a listener", name)
	}
	if name == "panel_tls" && strings.TrimSpace(c.Hostname) == "" {
		return fmt.Errorf("config: panel_tls.hostname is required")
	}
	if name == "tls_files" && c.Hostname != "" {
		return fmt.Errorf("config: tls_files uses the configured site hostnames, not a hostname override")
	}
	return nil
}

type AlertConfig struct {
	Threshold     int    `json:"threshold,omitempty"`
	WindowSeconds int    `json:"window_seconds,omitempty"`
	WebhookURL    string `json:"webhook_url,omitempty"`
	WebhookToken  string `json:"webhook_token,omitempty"`
}

func (a *AlertConfig) validate() error {
	if a.Threshold < 0 || a.WindowSeconds < 0 || a.WindowSeconds > 86400 {
		return fmt.Errorf("config: alerts threshold must be non-negative and window_seconds must be 0–86400")
	}
	if a.Threshold == 0 && (a.WebhookURL != "" || a.WebhookToken != "") {
		return fmt.Errorf("config: alerts webhook requires a positive threshold")
	}
	if a.Threshold > 0 && a.WindowSeconds == 0 {
		a.WindowSeconds = 60
	}
	return validateWebhook("alerts", a.WebhookURL, a.WebhookToken)
}

func validateWebhook(field, rawURL, token string) error {
	if rawURL == "" {
		if token != "" {
			return fmt.Errorf("config: %s.webhook_token requires webhook_url", field)
		}
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("config: %s.webhook_url must be an absolute HTTPS URL without userinfo or fragment", field)
	}
	if token != "" && !validBearer(token) {
		return fmt.Errorf("config: %s.webhook_token must contain only visible ASCII without spaces", field)
	}
	return nil
}

func validBearer(token string) bool {
	return !strings.ContainsFunc(token, func(char rune) bool { return char <= ' ' || char >= '\x7f' })
}

func (c *Config) secretFields() map[string]*string {
	return map[string]*string{
		"challenge_secret":         &c.ChallengeSecret,
		"panel_token":              &c.PanelToken,
		"ai_defense.cloud_api_key": &c.AIDefense.CloudAPIKey,
		"geo.api_key":              &c.Geo.APIKey,
		"acme.eab_key_id":          &c.ACME.EABKeyID,
		"acme.eab_hmac_key":        &c.ACME.EABHMACKey,
		"acme.dns.webhook_token":   &c.ACME.DNS.WebhookToken,
		"acme.dns.webhook_url":     &c.ACME.DNS.WebhookURL,
		"alerts.webhook_token":     &c.Alerts.WebhookToken,
		"alerts.webhook_url":       &c.Alerts.WebhookURL,
	}
}

func (c *Config) resolveSecrets() error {
	for field, target := range c.secretFields() {
		ref := *target
		kind, name, found := strings.Cut(ref, ":")
		if !found || (kind != "env" && kind != "file") {
			continue
		}
		const maxSecret = 64 << 10
		var value string
		if kind == "env" {
			value = os.Getenv(name)
		} else {
			if !filepath.IsAbs(name) {
				return fmt.Errorf("config: %s file reference requires an absolute path", field)
			}
			file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				return fmt.Errorf("config: %s cannot open secret file", field)
			}
			info, err := file.Stat()
			if err != nil || !info.Mode().IsRegular() {
				file.Close()
				return fmt.Errorf("config: %s secret file must be a regular file", field)
			}
			data, err := io.ReadAll(io.LimitReader(file, maxSecret+1))
			file.Close()
			if err != nil || len(data) > maxSecret {
				return fmt.Errorf("config: %s cannot read secret file or it exceeds 64 KiB", field)
			}
			value = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		}
		if strings.TrimSpace(value) == "" || len(value) > maxSecret {
			return fmt.Errorf("config: %s %s reference is empty or exceeds 64 KiB", field, kind)
		}
		if c.secretReferences == nil {
			c.secretReferences = make(map[string]string)
		}
		c.secretReferences[field] = ref
		*target = value
	}
	return nil
}

func (c Config) ForStorage() Config {
	for field, target := range c.secretFields() {
		if ref, ok := c.secretReferences[field]; ok {
			*target = ref
		}
	}
	return c
}
