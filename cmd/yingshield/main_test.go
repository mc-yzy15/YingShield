package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/challenge"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestRunVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-version"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "yingshield") {
		t.Fatalf("unexpected version output: %q", out.String())
	}
}

func TestRunRejectsArgs(t *testing.T) {
	if err := run([]string{"extra"}, io.Discard); err == nil {
		t.Fatal("expected error for positional argument")
	}
}

func TestBuildHandlersEndToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream ok"))
	}))
	defer upstream.Close()

	cfg := config.Defaults()
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: upstream.URL}},
	}}
	proxyHandler, panelHandler, _, err := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"), "")
	if err != nil {
		t.Fatal(err)
	}

	// Normal request passes through to upstream.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "zh-CN")
	rec := httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream ok") {
		t.Fatalf("normal request: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Sensitive file probe is blocked before reaching upstream.
	req = httptest.NewRequest(http.MethodGet, "http://example.com/.env", nil)
	req.Host = "example.com"
	rec = httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf(".env probe: code=%d, want 403", rec.Code)
	}

	// Unknown host 404s.
	req = httptest.NewRequest(http.MethodGet, "http://other.example.net/", nil)
	req.Host = "other.example.net"
	rec = httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host: code=%d, want 404", rec.Code)
	}

	// Panel credits page lists ALTCHA and the sponsor footer.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1/credits", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec = httptest.NewRecorder()
	panelHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "ALTCHA") ||
		!strings.Contains(rec.Body.String(), "瀛光 AI") {
		t.Fatalf("credits page: code=%d", rec.Code)
	}
}

func TestRunHelpIsNotAnError(t *testing.T) {
	if err := run([]string{"-h"}, io.Discard); err != nil {
		t.Fatalf("-h should exit cleanly, got %v", err)
	}
}

// A verified cookie narrows the bypass; it must not waive hard rule
// blocks or rate limits.
func TestVerifiedCookieStillSubjectToRulesAndRateLimit(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	secret := []byte("test-secret-at-least-16-chars")
	cfg := config.Defaults()
	cfg.Level = core.LevelUnderAttack // 60 req/min preset: reachable in a test
	cfg.Zones = []core.ZoneConfig{{
		Zone:  "example.com",
		Sites: []core.Site{{Host: "example.com", Upstream: upstream.URL}},
	}}
	proxyHandler, _, _, err := buildHandlers(cfg, secret, "")
	if err != nil {
		t.Fatal(err)
	}
	cookie := challenge.MakeCookie(secret, "example.com", time.Hour)

	do := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil)
		req.Host = "example.com"
		req.RemoteAddr = "203.0.113.7:1234"
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		proxyHandler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do("/"); code != http.StatusOK {
		t.Fatalf("verified normal request: code=%d, want 200", code)
	}
	if code := do("/.env"); code != http.StatusForbidden {
		t.Fatalf("verified .env probe: code=%d, want 403 (rules must still apply)", code)
	}
	// Exhaust the shared rate-limit bucket with verified requests.
	limited := false
	for i := 0; i < 200; i++ {
		if do("/") == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("verified requests were never rate limited")
	}
	if hits.Load() == 0 {
		t.Fatal("upstream never reached")
	}
}

func TestNewServersTimeoutsAndPanelDisable(t *testing.T) {
	cfg := config.Defaults()
	proxySrv, _, panelSrv := newServers(cfg, http.NotFoundHandler(), http.NotFoundHandler(), nil, nil)
	if proxySrv.ReadHeaderTimeout == 0 || proxySrv.IdleTimeout == 0 || proxySrv.MaxHeaderBytes == 0 {
		t.Fatalf("proxy slowloris defences missing: %+v", proxySrv)
	}
	if panelSrv == nil || panelSrv.ReadTimeout == 0 || panelSrv.WriteTimeout == 0 || panelSrv.IdleTimeout == 0 {
		t.Fatalf("panel timeouts missing: %+v", panelSrv)
	}
	cfg.PanelListen = ""
	if _, _, panelSrv := newServers(cfg, http.NotFoundHandler(), http.NotFoundHandler(), nil, nil); panelSrv != nil {
		t.Fatal("empty panel_listen must disable the panel, not bind :http")
	}
}

func TestIsLoopbackListen(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8081": true,
		"[::1]:8081":     true,
		"127.0.0.2:8081": true,
		":8081":          false,
		"0.0.0.0:8081":   false,
		"[::]:8081":      false,
		"192.168.1.5:80": false,
		"localhost:8081": false, // hostname: not provably loopback
		"garbage":        false,
	}
	for addr, want := range cases {
		if got := isLoopbackListen(addr); got != want {
			t.Errorf("isLoopbackListen(%q)=%v, want %v", addr, got, want)
		}
	}
}

func TestServeServersBindConflictFailsCleanly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// First server binds a free port, second collides with ln: the
	// first listener must be closed again, not left serving.
	srv1 := &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler()}
	srv2 := &http.Server{Addr: addr, Handler: http.NotFoundHandler()}
	if err := serveServers(ctx, cancel, srv1, srv2); err == nil {
		t.Fatal("expected bind error")
	}
}

func TestServeServersGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler()}
	done := make(chan error, 1)
	go func() { done <- serveServers(ctx, cancel, srv) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveServers did not return after cancel")
	}
}
