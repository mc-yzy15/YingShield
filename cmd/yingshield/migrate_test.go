package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
)

const migrateFixture = `
http {
  upstream backend { server 127.0.0.1:9000 weight=2; server 127.0.0.1:9001 backup; }
  server {
    listen 443 ssl;
    server_name www.example.com example.com;
    ssl_certificate /etc/ssl/example.pem;
    location / { proxy_pass http://backend; proxy_set_header Host $host; }
    location /api/ { proxy_pass http://127.0.0.1:9002; client_max_body_size 10m; }
  }
  server { listen 80; server_name other.org; location / { return 301 https://other.org$request_uri; } }
}
`

func TestMigrateNginxPreviewAndWrite(t *testing.T) {
	dir := t.TempDir()
	nginxPath := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(nginxPath, []byte(migrateFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := runMigrate([]string{"nginx", "-from", nginxPath}, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "Preview only") || !strings.Contains(out, "www.example.com") {
		t.Fatalf("preview missing content:\n%s", out)
	}
	// other.org is a second zone: rejected individually, reported.
	if !strings.Contains(out, "REJECTED other.org") {
		t.Fatalf("quota rejection not reported:\n%s", out)
	}
	target := filepath.Join(dir, "yingshield.json")
	buf.Reset()
	if err := runMigrate([]string{"nginx", "-from", nginxPath, "-out", target}, &buf); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Zones) != 1 || len(cfg.Zones[0].Sites) != 2 {
		t.Fatalf("migrated zones = %+v", cfg.Zones)
	}
	// Original nginx config untouched.
	data, _ := os.ReadFile(nginxPath)
	if string(data) != migrateFixture {
		t.Fatal("nginx.conf was modified")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config perm = %v, want 0600", info.Mode().Perm())
	}
}
