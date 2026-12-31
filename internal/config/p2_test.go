package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfiguredPSLAndHealthCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{"psl_file":"suffixes.dat","challenge_browser_signals":true,"zones":[{"zone":"www.ck","sites":[{"host":"api.www.ck","upstream":"http://127.0.0.1:8089","health_check":{"path":"/ready","interval_seconds":1}}]}]}`
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, data)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "psl_file") {
		t.Fatalf("explicitly configured missing PSL: %v", err)
	}
	write(filepath.Join(dir, "suffixes.dat"), "ck\n*.ck\n!www.ck\n")
	cfg, err := Load(path)
	if err != nil || len(cfg.Zones) != 1 || len(cfg.Zones[0].Sites) != 1 || !cfg.ChallengeBrowserSignals {
		t.Fatalf("failed to load configured PSL and challenge settings: %+v, %v", cfg, err)
	}
	write(path, strings.Replace(data, `"/ready"`, `"//other.example/ready"`, 1))
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "health_check") {
		t.Fatalf("invalid probe URL: %v", err)
	}
}
