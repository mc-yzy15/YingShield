package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

func TestDecoyPanelLiveConfigurationAndCanaryLifecycle(t *testing.T) {
	t.Run("preset", func(t *testing.T) { testDecoyPanelLifecycle(t, false) })
	t.Run("custom", func(t *testing.T) { testDecoyPanelLifecycle(t, true) })
}

func testDecoyPanelLifecycle(t *testing.T, overrides bool) {
	t.Helper()
	transport := `"tls_listen":"127.0.0.1:8443","tls_files":{"cert_file":"cert.pem","key_file":"key.pem"},`
	if overrides {
		useTestDecoyLicense(t)
		transport = ""
	}
	path := writeCanaryConfig(t, `{
	  "listen":"127.0.0.1:8080", `+transport+` "ruleset":"off", "panel_token":"`+decoyTestToken+`",
	  "ai_defense":{"mode":"off","endpoint_discovery":true,"unknown_api_policy":"score"},
	  "zones":[{"zone":"example.com","sites":[
	    {"host":"example.com","locations":[{"path":"/business","modifier":"=","return":{"code":200,"text":"origin"}}]},
	    {"host":"receiver.example.com","locations":[{"path":"/health","modifier":"=","return":{"code":200}}]}
	  ]}]
	}`)
	cfg, err := config.LoadWithLicense(path, runtimeLicense)
	if err != nil {
		t.Fatal(err)
	}
	dir := resolveStateDir(cfg, path)
	lease, err := statefile.Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	})
	secret := []byte("test-challenge-secret-at-least-32-chars")
	state := newRuntimeState(cfg, secret, dir)
	state.lease = lease
	proxyHandler, panelHandler, _, store, err := newLiveHandlers(cfg, secret, path, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, payload, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Authorization", "Bearer "+decoyTestToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-YingShield-CSRF", csrf)
		response := httptest.NewRecorder()
		panelHandler.ServeHTTP(response, req)
		return response
	}
	dashboard := func() string {
		t.Helper()
		response := request("GET", "/", "", "")
		if response.Code != http.StatusOK {
			t.Fatalf("dashboard: %d %s", response.Code, response.Body)
		}
		return response.Body.String()
	}
	post := func(payload string, status int, code string) {
		t.Helper()
		_, rest, found := strings.Cut(dashboard(), `name="yingshield-csrf" content="`)
		if !found {
			t.Fatal("dashboard missing csrf token")
		}
		csrf, _, _ := strings.Cut(rest, `"`)
		response := request("POST", "/api/decoys/change", payload, csrf)
		if response.Code != status || !strings.Contains(response.Body.String(), code) {
			t.Fatalf("%s: %d %s", payload, response.Code, response.Body)
		}
	}
	const base = `{"zone":"example.com","host":"example.com",`
	page := dashboard()
	for _, field := range []string{`name="path"`, `name="template_id"`, `name="kind"`, `name="tls_terminated"`} {
		if strings.Contains(page, field) != overrides {
			t.Errorf("unexpected control visibility for %s", field)
		}
	}
	if strings.Contains(page, `name="preset"`) == overrides {
		t.Fatal("unexpected preset selector visibility")
	}
	if !overrides {
		post(base+`"action":"configure","mode":"active","confirmed":true}`, 200, `"OK"`)
		if response := decoyRequest(proxyHandler, "GET", "/api/ai-tools", "192.0.2.4"); response.Code != http.StatusOK ||
			!strings.Contains(response.Body.String(), `"assistant-tool-registry"`) || strings.Contains(response.Body.String(), decoy.CanaryPrefix) {
			t.Fatalf("standard preset did not serve a static response: %d %q", response.Code, response.Body)
		}
	}
	template := `,"preset":"canary","entries":{"ignored":null}}`
	if overrides {
		template = `,"entries":[{"path":"/catalog","template_id":"ai-tools-v1","kind":"canary"}]}`
	}
	post(base+`"action":"configure","mode":"observe"`+template, 200, `"OK"`)
	if observed := decoyRequest(proxyHandler, "GET", "/catalog", "192.0.2.5"); observed.Code != http.StatusNotFound {
		t.Fatalf("observe took over a route: %d %q", observed.Code, observed.Body)
	}
	if !strings.Contains(dashboard(), "would_match") {
		t.Fatal("host event missing from the dashboard")
	}
	post(`{"zone":"example.com","host":"receiver.example.com","action":"receiver","enabled":true,"path":"/my-receiver","tls_terminated":true,"confirmed":true}`, 200, `"OK"`)
	post(base+`"action":"configure","mode":"active","confirmed":true`+template, 200, `"OK"`)
	active := decoyRequest(proxyHandler, "GET", "/catalog", "192.0.2.6")
	if active.Code != http.StatusOK || !strings.Contains(active.Body.String(), decoy.CanaryPrefix) {
		t.Fatalf("active route did not serve a canary template: %d", active.Code)
	}
	if strings.Contains(active.Body.String(), "/my-receiver") != overrides {
		t.Fatal("unexpected receiver path in issued Canary URL")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if overrides {
		post(base+`"action":"configure","mode":"active","confirmed":true,"entries":[{"path":"/business","template_id":"ai-tools-v1"}]}`, 409, "ROUTE_CONFLICT")
	} else {
		post(base+`"action":"configure","mode":"active","confirmed":true,"preset":"canary","entries":[{"path":"/business","template_id":"unrecognized"}]}`, 200, `"OK"`)
		if bytes.Contains(before, []byte(`"entries"`)) || bytes.Contains(before, []byte("/my-receiver")) {
			t.Fatal("unexpected persisted override")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("unexpected change on disk: %v", err)
	}
	if _, err := store.ReloadConfig(); err != nil {
		t.Fatal(err)
	}
	if response := decoyRequest(proxyHandler, "GET", "/business", "192.0.2.7"); response.Body.String() != "origin" {
		t.Fatal("decoy changed real route")
	}
	post(base+`"action":"rotate","template":"ai-tools-v1","confirmed":true}`, 200, `"OK"`)
	var current, grace string
	for _, batch := range state.canaries.Status(time.Now()) {
		switch batch.State {
		case "active":
			current = batch.Batch
		case "grace":
			grace = batch.Batch
		}
	}
	if current == "" || grace == "" || strings.Contains(dashboard(), decoy.CanaryPrefix) || !strings.Contains(dashboard(), current) {
		t.Fatal("expected sanitized current and grace batch status")
	}
	post(`{"zone":"example.com","host":"receiver.example.com","action":"revoke","batch":"`+current+`","confirmed":true}`, 404, "HOST_OR_BATCH_NOT_FOUND")
	post(base+`"action":"revoke","batch":"`+current+`","confirmed":true}`, 200, `"OK"`)
	if !strings.Contains(dashboard(), "revoked") {
		t.Fatal("revoked state not displayed")
	}
	post(base+`"action":"configure","mode":"off"`+template, 200, `"OK"`)
	post(`{"zone":"example.com","host":"receiver.example.com","action":"receiver","enabled":false}`, 200, `"OK"`)
	if response := decoyRequest(proxyHandler, "GET", "/catalog", "192.0.2.8"); response.Code != http.StatusNotFound {
		t.Fatal("off did not stop decoy handling")
	}
}
