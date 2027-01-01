package config_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

func TestDecoyConfigValidation(t *testing.T) {
	const valid = `{"mode":"active","preset":"standard","confirmed":true}`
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
		{name: "unconfirmed", settings: `{"mode":"active"}`},
		{name: "wrong mode", settings: `{"mode":"running"}`},
		{name: "unsupported option", settings: `{"remote_template_url":"http://example.net"}`},
		{name: "unknown preset", settings: `{"mode":"observe","preset":"unknown"}`},
		{name: "exact conflict", settings: valid, routes: `"locations":[{"path":"/api/ai-tools","modifier":"=","return":{"code":200}}]`, conflict: true},
		{name: "prefix conflict", settings: valid, routes: `"locations":[{"path":"/api/","return":{"code":200}}]`, conflict: true},
		{name: "regex conflict", settings: valid, routes: `"locations":[{"path":"^/API/","modifier":"~*","return":{"code":200}}]`, conflict: true},
		{name: "wildcard upstream", settings: valid, routes: `"upstream":"http://192.0.2.9:8080"`, conflict: true},
		{name: "observe wildcard", settings: `{"mode":"observe"}`, routes: `"upstream":"http://192.0.2.9:8080"`, valid: true},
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
			_, err := config.Load(file)
			if (err == nil) != item.valid || errors.Is(err, decoy.ErrConflict) != item.conflict {
				t.Fatalf("load error = %v, want valid=%t conflict=%t", err, item.valid, item.conflict)
			}
		})
	}
}

func TestDecoyPresetConfig(t *testing.T) {
	const settings = `{
		"tls_listen":"127.0.0.1:8443","tls_files":{"cert_file":"cert.pem","key_file":"key.pem"},
		"decoy":{"schema_version":1,"receiver":{"enabled":true,"confirmed":true,"host":"example.com"}},
		"zones":[{"zone":"example.com","sites":[{"host":"example.com","locations":[{"path":"/health","modifier":"=","return":{"code":200}}],
			"decoy":{"mode":"active","preset":"canary","confirmed":true}}]}]}`
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	receiver := cfg.DecoyReceiver()
	entries := cfg.Zones[0].Sites[0].Decoy.Entries
	if len(cfg.Warnings) != 0 || len(entries) != 1 || entries[0].Kind != decoy.CanaryKind ||
		!receiver.Enabled || receiver.Plan.Path != "" || receiver.ReceiverFields.Present() {
		t.Fatalf("unexpected preset settings: %+v, %+v, %v", receiver, entries, cfg.Warnings)
	}
	stored, err := json.Marshal(cfg.ForStorage())
	if err != nil || strings.Contains(string(stored), `"entries"`) || !strings.Contains(string(stored), `"preset":"canary"`) || len(cfg.Zones[0].Sites[0].Decoy.Entries) != 1 {
		t.Fatalf("unexpected saved configuration: %s (%v)", stored, err)
	}
}

func TestDecoyTuningFieldsRequireCommercialPlugin(t *testing.T) {
	const site = `{"zones":[{"zone":"example.com","sites":[{"host":"example.com","decoy":{%s}}]}]}`
	const receiver = `{"decoy":{"schema_version":1,"receiver":{%s}}}`
	for _, field := range []struct{ key, format, value string }{
		{"entries", site, `[]`}, {"Entries", site, `null`},
		{"path", receiver, `""`}, {"port", receiver, `0`}, {"exposure", receiver, `""`}, {"tls_terminated", receiver, `false`},
	} {
		t.Run(field.key, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.json")
			contents := strings.Replace(field.format, "%s", `"`+field.key+`":`+field.value, 1)
			if err := os.WriteFile(file, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := config.Load(file)
			if !errors.Is(err, decoyplugin.ErrCommercialRequired) || !strings.Contains(err.Error(), "."+field.key) || !strings.Contains(err.Error(), "Smith 定版") {
				t.Fatalf("expected explicit field/edition error, got %v", err)
			}
		})
	}
	cfg := config.Defaults()
	cfg.Decoy = &decoy.InstanceConfig{SchemaVersion: 1, Receiver: decoy.ReceiverConfig{
		ReceiverFields: decoyplugin.ReceiverFields{Path: json.RawMessage(`"/receiver"`)},
	}}
	if err := cfg.Validate(); !errors.Is(err, decoyplugin.ErrCommercialRequired) {
		t.Fatalf("direct validation did not enforce the boundary: %v", err)
	}
}
