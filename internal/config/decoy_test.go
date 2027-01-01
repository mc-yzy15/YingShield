package config_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/plugin"
)

type decoyLicense bool

func (license decoyLicense) Valid() bool     { return bool(license) }
func (decoyLicense) Edition() plugin.Edition { return plugin.EditionCommercial }
func (decoyLicense) Zones() int              { return 1 }

func TestDecoyConfigValidation(t *testing.T) {
	const valid = `{"mode":"active","confirmed":true,"entries":[{"path":"/api/ai-tools","template_id":"ai-tools-v1"}]}`
	const realLocation = `"locations":[{"path":"/real","modifier":"=","return":{"code":200}}]`
	cases := []struct {
		name     string
		settings string
		routes   string
		valid    bool
		conflict bool
	}{
		{name: "active", settings: valid, valid: true},
		{name: "default off", settings: `{}`, valid: true},
		{name: "unconfirmed", settings: `{"mode":"active","entries":[{"path":"/api/ai-tools","template_id":"ai-tools-v1"}]}`},
		{name: "wrong mode", settings: `{"mode":"running"}`},
		{name: "unsupported option", settings: `{"remote_template_url":"http://example.net"}`},
		{name: "unknown template", settings: `{"mode":"observe","entries":[{"path":"/api/ai-tools","template_id":"unknown"}]}`},
		{name: "noncanonical path", settings: `{"mode":"observe","entries":[{"path":"/api/%61i-tools","template_id":"ai-tools-v1"}]}`},
		{name: "duplicate path", settings: `{"mode":"observe","entries":[{"path":"/tools","template_id":"ai-tools-v1"},{"path":"/tools","template_id":"ai-tools-v1"}]}`},
		{name: "exact conflict", settings: valid, routes: `"locations":[{"path":"/api/ai-tools","modifier":"=","return":{"code":200}}]`, conflict: true},
		{name: "prefix conflict", settings: valid, routes: `"locations":[{"path":"/api/","return":{"code":200}}]`, conflict: true},
		{name: "regex conflict", settings: valid, routes: `"locations":[{"path":"^/API/","modifier":"~*","return":{"code":200}}]`, conflict: true},
		{name: "wildcard upstream", settings: valid, routes: `"upstream":"http://192.0.2.9:8080"`, conflict: true},
		{name: "observe wildcard", settings: `{"mode":"observe","entries":[{"path":"/api/ai-tools","template_id":"ai-tools-v1"}]}`, routes: `"upstream":"http://192.0.2.9:8080"`, valid: true},
		{name: "root conflict", settings: valid, routes: `"root":"/srv/demo"`, conflict: true},
		{name: "server rewrite", settings: valid, routes: realLocation + `,"rewrites":[{"pattern":"^/api/ai-tools$","replacement":"/real","flag":"last"}]`, conflict: true},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			routes := item.routes
			if routes == "" {
				routes = realLocation
			}
			file := filepath.Join(t.TempDir(), "config.json")
			contents := `{"zones":[{"zone":"example.com","sites":[{"host":"example.com",` + routes + `,"decoy":` + item.settings + `}]}]}`
			if err := os.WriteFile(file, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := config.LoadWithLicense(file, decoyLicense(true))
			if (err == nil) != item.valid || errors.Is(err, decoy.ErrConflict) != item.conflict {
				t.Fatalf("load error = %v, want valid=%t conflict=%t", err, item.valid, item.conflict)
			}
		})
	}
}

func TestDecoyPresetConfig(t *testing.T) {
	const settings = `{
		"tls_listen":"127.0.0.1:8443","tls_files":{"cert_file":"cert.pem","key_file":"key.pem"},
		"decoy":{"schema_version":1,"receiver":{"enabled":true,"confirmed":true,"host":"example.com",
			"path":"not-a-path","port":-22,"exposure":null,"tls_terminated":{"invalid":true}}},
		"zones":[{"zone":"example.com","sites":[{"host":"example.com","locations":[{"path":"/health","modifier":"=","return":{"code":200}}],
			"decoy":{"mode":"active","preset":"canary","confirmed":true,"entries":{"bad":null},"Entries":false}}]}]}`
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, license := range []plugin.License{nil, plugin.CommunityLicense{}, decoyLicense(false)} {
		cfg, err := config.LoadWithLicense(file, license)
		if err != nil {
			t.Fatal(err)
		}
		receiver := cfg.DecoyReceiver()
		entries := cfg.Zones[0].Sites[0].Decoy.Entries
		if cfg.DecoyOverrides() || len(cfg.Warnings) != 0 || len(entries) != 1 || entries[0].Kind != decoy.CanaryKind ||
			!receiver.Enabled || receiver.Path != "" || receiver.Port != 0 || receiver.Exposure != "" || receiver.TLSTerminated {
			t.Fatalf("unexpected preset settings: %+v, %+v, %v", receiver, entries, cfg.Warnings)
		}
		stored, err := json.Marshal(cfg.ForStorage())
		if err != nil || strings.Contains(string(stored), `"entries"`) || !strings.Contains(string(stored), `"preset":"canary"`) || len(cfg.Zones[0].Sites[0].Decoy.Entries) != 1 {
			t.Fatalf("unexpected saved configuration: %s (%v)", stored, err)
		}
	}
	if _, err := config.LoadWithLicense(file, decoyLicense(true)); err == nil {
		t.Fatal("expected invalid settings to fail validation")
	}
	const custom = `{"decoy":{"schema_version":1,"receiver":{"path":"/receiver","port":8443,"exposure":"public"}},
		"zones":[{"zone":"example.com","sites":[{"host":"example.com","upstream":"http://192.0.2.9:8080","decoy":{"mode":"observe",
		"entries":[{"path":"/custom","template_id":"ai-tools-v1","kind":"endpoint"}]}}]}]}`
	if err := os.WriteFile(file, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadWithLicense(file, decoyLicense(true))
	if err != nil {
		t.Fatal(err)
	}
	receiver := cfg.DecoyReceiver()
	if !cfg.DecoyOverrides() || cfg.Zones[0].Sites[0].Decoy.Entries[0].Path != "/custom" ||
		receiver.Path != "/receiver" || receiver.Port != 8443 || receiver.Exposure != "public" {
		t.Fatalf("unexpected custom settings: %+v, %+v", cfg.Zones[0].Sites[0].Decoy, receiver)
	}
}
