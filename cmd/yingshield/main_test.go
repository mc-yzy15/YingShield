package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	proxyHandler, panelHandler := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"))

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
	rec = httptest.NewRecorder()
	panelHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "ALTCHA") ||
		!strings.Contains(rec.Body.String(), "瀛光 AI") {
		t.Fatalf("credits page: code=%d", rec.Code)
	}
}
