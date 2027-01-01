package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/tlspolicy"
)

func TestLiveConfigurationAndObservability(t *testing.T) {
	const token = "test-panel-token-from-environment"
	t.Setenv("TEST_PANEL_TOKEN", token)
	path := filepath.Join(t.TempDir(), "yingshield.json")
	initial := `{"panel_token":"env:TEST_PANEL_TOKEN","ai_defense":{"mode":"off"},"zones":[{"zone":"example.com","sites":[{"host":"example.com","return":{"code":200,"text":"origin"}}]}]}`
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(initial)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("test-challenge-secret-at-least-32-chars")
	state := newRuntimeState(cfg, secret, "")
	proxyHandler, panelHandler, _, store, err := newLiveHandlers(cfg, secret, path, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := func(handler http.Handler, method, url, body, auth, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, url, strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if csrf != "" {
			req.Header.Set("X-YingShield-CSRF", csrf)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	panelGET := func(route, auth string) *httptest.ResponseRecorder {
		return request(panelHandler, http.MethodGet, "http://localhost"+route, "", auth, "")
	}
	csrf := func() string {
		t.Helper()
		dashboard := panelGET("/", token)
		match := regexp.MustCompile(`name="yingshield-csrf" content="([^"]+)"`).FindStringSubmatch(dashboard.Body.String())
		if len(match) != 2 {
			t.Fatalf("no CSRF token: HTTP %d", dashboard.Code)
		}
		return match[1]
	}
	post := func(route, body string) *httptest.ResponseRecorder {
		return request(panelHandler, http.MethodPost, "http://localhost"+route, body, token, csrf())
	}
	probe := func() *httptest.ResponseRecorder {
		return request(proxyHandler, http.MethodGet, "http://example.com/page.css?q=%3Cscript", "", "", "")
	}
	if response := probe(); response.Code != http.StatusForbidden {
		t.Fatalf("initial rules did not block: HTTP %d", response.Code)
	}
	for _, route := range []string{"/metrics", "/api/events.jsonl"} {
		if response := panelGET(route, ""); response.Code != http.StatusUnauthorized {
			t.Fatalf("%s without authentication: HTTP %d", route, response.Code)
		}
	}
	if response := panelGET("/metrics", token); !strings.Contains(response.Body.String(), `yingshield_decisions_total{action="block"} 1`) {
		t.Fatalf("missing block counter: %s", response.Body)
	}
	if response := panelGET("/api/events.jsonl?limit=1", token); response.Code != http.StatusOK || strings.Count(response.Body.String(), "\n") != 1 ||
		!strings.Contains(response.Body.String(), `"action":"block"`) || !strings.Contains(response.Body.String(), `"rule_id":"YS-R-022"`) {
		t.Fatalf("bad export: HTTP %d, %s", response.Code, response.Body)
	}
	if response := panelGET("/.well-known/security.txt", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "security/advisories/new") {
		t.Fatalf("bad security.txt: HTTP %d, %s", response.Code, response.Body)
	}
	response := post("/api/config", `{"level":"high","ruleset":"off"}`)
	var result panel.ConfigApplyResult
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.RestartRequired || result.Config.Level != "high" || result.Config.Ruleset != "off" {
		t.Fatalf("live update did not succeed: HTTP %d, %s", response.Code, response.Body)
	}
	if response := probe(); response.Code != http.StatusOK || response.Body.String() != "origin" {
		t.Fatalf("proxy did not switch immediately: HTTP %d, %s", response.Code, response.Body)
	}
	saved, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(saved), "env:TEST_PANEL_TOKEN") || strings.Contains(string(saved), token) {
		t.Fatalf("panel save did not preserve the secret reference: %v", err)
	}
	write(`{"level":"low","listen":":9000"}`)
	if response := post("/api/config/reload", `{}`); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "require a restart") {
		t.Fatalf("unsafe reload: HTTP %d, %s", response.Code, response.Body)
	}
	if response := probe(); response.Code != http.StatusOK {
		t.Fatalf("failed reload changed the operative policy: HTTP %d", response.Code)
	}
	write(initial)
	if response := post("/api/config/reload", `{}`); response.Code != http.StatusOK {
		t.Fatalf("disk reload failed: HTTP %d, %s", response.Code, response.Body)
	}
	if response := probe(); response.Code != http.StatusForbidden {
		t.Fatalf("reload did not restore protection: HTTP %d", response.Code)
	}
	if response := panelGET("/metrics", token); !strings.Contains(response.Body.String(), `yingshield_decisions_total{action="block"} 2`) {
		t.Fatalf("reload reset the block counter: %s", response.Body)
	}
	stop := watchConfigReload(context.Background(), store)
	t.Cleanup(stop)
	write(`{"level":"under_attack",` + initial[1:])
	process, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for store.Config().Level != "under_attack" {
		if time.Now().After(deadline) {
			t.Fatal("SIGHUP did not reload the config file")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if response := post("/api/config", `{"ruleset":"off"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("failed persistence did not report an error: HTTP %d", response.Code)
	}
	if response := probe(); response.Code != http.StatusForbidden {
		t.Fatalf("failed persistence changed the live policy: HTTP %d", response.Code)
	}
}

func TestGeneratedPanelTokenPersists(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	first, err := panelToken(cfg, dir)
	if err != nil || len(first) != 64 {
		t.Fatalf("could not generate panel token: %v", err)
	}
	path := filepath.Join(dir, "panel-token")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("insecure panel token file: %v, %v", info, err)
	}
	if next, err := panelToken(cfg, dir); err != nil || next != first {
		t.Fatalf("token was not reused: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := panelToken(cfg, dir); err == nil {
		t.Fatal("accepted a group/world-readable token")
	}
}

func TestDecisionAlertThreshold(t *testing.T) {
	state := newRuntimeState(config.Defaults(), nil, "")
	obs := state.observability
	cfg := config.AlertConfig{Threshold: 2, WindowSeconds: 30}
	obs.checkAlert(context.Background(), cfg, time.Now(), 1)
	obs.checkAlert(context.Background(), config.AlertConfig{}, time.Now(), 10)
	obs.checkAlert(context.Background(), cfg, time.Now(), 2)
	response := httptest.NewRecorder()
	obs.ServeHTTP(response, nil)
	if !strings.Contains(response.Body.String(), "\nyingshield_alerts_total 1\n") {
		t.Fatalf("expected one alert: %s", response.Body)
	}
}

func TestFileTLSValidatesAndKeepsPolicy(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com", "panel.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"cert.pem": {Type: "CERTIFICATE", Bytes: der}, "key.pem": {Type: "EC PRIVATE KEY", Bytes: encoded},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := config.CertificateFiles{CertFile: "cert.pem", KeyFile: "key.pem"}
	policy := tlspolicy.DefaultPolicy()
	if _, _, err := loadFileTLS(files, []string{"example.com"}, policy, dir); !errors.Is(err, tlspolicy.ErrSelfSigned) {
		t.Fatalf("self-signed certificate should be refused: %v", err)
	}
	policy.AllowSelfSigned = true
	if _, _, err := loadFileTLS(files, []string{"other.example.com"}, policy, dir); !errors.Is(err, tlspolicy.ErrHostnameMismatch) {
		t.Fatalf("wrong hostname should be refused: %v", err)
	}
	proxyTLS, parsed, err := loadFileTLS(files, []string{"example.com"}, policy, dir)
	if err != nil || parsed == nil || proxyTLS.MinVersion != tls.VersionTLS13 || proxyTLS.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("file certificate lost TLS policy: %v", err)
	}
	panelTLS, _, err := loadFileTLS(files, []string{"panel.example.com"}, policy, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.TLSListen = ":8443"
	cfg.Zones = []core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{{Host: "example.com"}}}}
	_, tlsServer, panelServer := newServers(cfg, policy.Middleware(http.NotFoundHandler()), panel.New(panel.Deps{}), proxyTLS, panelTLS)
	if tlsServer.TLSConfig.GetCertificate == nil || panelServer.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("missing file cert or panel TLS policy")
	}
	response := httptest.NewRecorder()
	tlsServer.Handler.ServeHTTP(response, httptest.NewRequest("GET", "https://example.com/", nil))
	if response.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("file certificate listener did not preserve HSTS")
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	serverErr := make(chan error, 1)
	go func() { serverErr <- tls.Server(serverConn, panelServer.TLSConfig).HandshakeContext(ctx) }()
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	client := tls.Client(clientConn, &tls.Config{ServerName: "panel.example.com", RootCAs: roots,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if state := client.ConnectionState(); state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("unexpected TLS handshake: version=%#x group=%v", state.Version, state.CurveID)
	}
}
