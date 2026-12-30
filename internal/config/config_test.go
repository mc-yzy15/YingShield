package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefaults(t *testing.T) {
	cfg := Defaults()
	if cfg.Listen != ":8080" || cfg.PanelListen != "127.0.0.1:8081" || cfg.Level != core.LevelMedium {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

func TestLoadValid(t *testing.T) {
	path := writeConfig(t, `{
		"listen": ":8443",
		"level": "HIGH",
		"challenge_secret": "0123456789abcdef",
		"zones": [{
			"zone": "Example.COM.cn",
			"sites": [
				{"host": "example.com.cn", "upstream": "http://127.0.0.1:8080"},
				{"host": "API.example.com.cn", "upstream": "https://10.0.0.2:9443/app"}
			]
		}]
	}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PanelListen != "127.0.0.1:8081" {
		t.Errorf("omitted panel_listen should keep default, got %q", cfg.PanelListen)
	}
	if cfg.Level != core.LevelHigh {
		t.Errorf("level not normalized: %q", cfg.Level)
	}
	if cfg.Zones[0].Zone != "example.com.cn" || cfg.Zones[0].Sites[1].Host != "api.example.com.cn" {
		t.Errorf("hostnames not normalized: %+v", cfg.Zones[0])
	}
}

func TestLoadEmptyObjectUsesDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8080" || len(cfg.Zones) != 0 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadErrors(t *testing.T) {
	for name, content := range map[string]string{
		"not json":       `{`,
		"unknown field":  `{"bogus": 1}`,
		"trailing data":  `{} {}`,
		"invalid level":  `{"level": "extreme"}`,
		"short secret":   `{"challenge_secret": "short"}`,
		"bad listen":     `{"listen": "8080"}`,
		"bad port":       `{"listen": ":99999"}`,
		"same panel":     `{"listen": ":8080", "panel_listen": ":8080"}`,
		"empty listen":   `{"listen": ""}`,
		"host outside":   `{"zones": [{"zone": "a.com", "sites": [{"host": "b.com", "upstream": "http://127.0.0.1:80"}]}]}`,
		"host with port": `{"zones": [{"zone": "a.com", "sites": [{"host": "a.com:8080", "upstream": "http://127.0.0.1:80"}]}]}`,
		"bad upstream":   `{"zones": [{"zone": "a.com", "sites": [{"host": "a.com", "upstream": "ftp://127.0.0.1"}]}]}`,
		"upstream creds": `{"zones": [{"zone": "a.com", "sites": [{"host": "a.com", "upstream": "http://user:pass@127.0.0.1"}]}]}`,
		"no upstream":    `{"zones": [{"zone": "a.com", "sites": [{"host": "a.com"}]}]}`,
		"duplicate host": `{"zones": [{"zone": "a.com", "sites": [
			{"host": "a.com", "upstream": "http://127.0.0.1:80"},
			{"host": "A.COM", "upstream": "http://127.0.0.1:81"}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, content)); err == nil {
				t.Fatalf("expected error for %s", content)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestSiteLimit(t *testing.T) {
	makeSites := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"zones": [{"zone": "a.com", "sites": [`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"host": "s%d.a.com", "upstream": "http://127.0.0.1:80"}`, i)
		}
		b.WriteString(`]}]}`)
		return b.String()
	}
	if _, err := Load(writeConfig(t, makeSites(MaxSites))); err != nil {
		t.Fatalf("%d sites must be allowed: %v", MaxSites, err)
	}
	// Over-limit creations are rejected individually; existing
	// sites keep working and the config still loads.
	cfg, err := Load(writeConfig(t, makeSites(MaxSites+1)))
	if err != nil {
		t.Fatalf("over-limit config must load: %v", err)
	}
	if len(cfg.Zones[0].Sites) != MaxSites || len(cfg.Warnings) != 1 {
		t.Fatalf("kept %d sites, warnings %v; want %d sites, 1 rejection",
			len(cfg.Zones[0].Sites), cfg.Warnings, MaxSites)
	}
}

func TestValidateDirectly(t *testing.T) {
	cfg := Defaults()
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "203.0.113.10",
		Sites: []core.Site{{Host: "203.0.113.10", Upstream: "http://127.0.0.1:18080"}},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("bare-IP zone should validate: %v", err)
	}
	cfg.Zones[0].Sites[0].Host = "203.0.113.11"
	if err := cfg.Validate(); err == nil {
		t.Fatal("site outside bare-IP zone must be rejected")
	}
	var nilCfg *Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("nil config must be rejected")
	}
}

func TestAllLevels(t *testing.T) {
	for _, level := range []core.ProtectionLevel{
		core.LevelLow, core.LevelMedium, core.LevelHigh, core.LevelUnderAttack,
	} {
		cfg := Defaults()
		cfg.Level = level
		if err := cfg.Validate(); err != nil {
			t.Errorf("level %q should validate: %v", level, err)
		}
	}
}
