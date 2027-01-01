package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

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
			_, err := config.Load(file)
			if (err == nil) != item.valid || errors.Is(err, decoy.ErrConflict) != item.conflict {
				t.Fatalf("load error = %v, want valid=%t conflict=%t", err, item.valid, item.conflict)
			}
		})
	}
}
