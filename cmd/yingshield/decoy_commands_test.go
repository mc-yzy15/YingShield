package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const canaryConfig = `{
  "listen": "127.0.0.1:8080", "ruleset": "off",
  "decoy": {"schema_version": 1, "receiver": {
    "enabled": true, "confirmed": true, "host": "receiver.example.com", "tls_terminated": true
  }},
  "zones": [{"zone": "example.com", "sites": [
    {"host": "receiver.example.com", "locations": [{"path": "/health", "modifier": "=", "return": {"code": 200}}]},
    {"host": "preview.example.com", "locations": [{"path": "/health", "modifier": "=", "return": {"code": 200}}],
      "decoy": {"mode": "active", "confirmed": true,
      "entries": [{"path": "/catalog", "template_id": "ai-tools-v1", "kind": "canary"}]
    }}
  ]}]
}`

func writeCanaryConfig(test *testing.T, content string) string {
	test.Helper()
	path := filepath.Join(test.TempDir(), "yingshield.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		test.Fatal(err)
	}
	return path
}

func TestDecoyCLIStateAndWriterLock(test *testing.T) {
	useTestDecoyLicense(test)
	var output bytes.Buffer
	off := writeCanaryConfig(test, `{}`)
	if err := run([]string{"decoy", "receiver", "status", "-config", off}, &output); err != nil ||
		!strings.Contains(output.String(), `"enabled":false`) {
		test.Fatalf("receiver not disabled by default: %q (%v)", output.String(), err)
	}
	path := writeCanaryConfig(test, canaryConfig)
	dir := filepath.Join(filepath.Dir(path), "yingshield-state")
	output.Reset()
	if err := run([]string{"-config", path, "decoy", "receiver", "status"}, &output); err != nil ||
		!strings.Contains(output.String(), `"enabled":true`) || !strings.Contains(output.String(), `"initialized":false`) {
		test.Fatalf("uninitialized receiver state: %q (%v)", output.String(), err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		test.Fatalf("read-only status created a state directory: %v", err)
	}
	rotate := []string{"decoy", "canary", "rotate", "-config", path, "-host", "preview.example.com", "-template", "ai-tools-v1"}
	lock, err := statefile.Lock(dir)
	if err != nil {
		test.Fatal(err)
	}
	if err := run(rotate, &output); err == nil || !strings.Contains(err.Error(), "stop YingShield") {
		lock.Close()
		test.Fatal("rotation did not honor the running instance lock")
	}
	if err := lock.Close(); err != nil {
		test.Fatal(err)
	}
	output.Reset()
	if err := run(rotate, &output); err != nil {
		test.Fatal(err)
	}
	var batch decoy.BatchStatus
	if err := json.Unmarshal(output.Bytes(), &batch); err != nil || batch.Batch == "" || batch.State != "active" {
		test.Fatalf("unexpected rotation status: %s", output.String())
	}
	output.Reset()
	if err := run([]string{"decoy", "canary", "revoke", "-config", path, "-batch", batch.Batch}, &output); err != nil {
		test.Fatal(err)
	}
	output.Reset()
	if err := run([]string{"decoy", "canary", "status", "-config", path}, &output); err != nil ||
		!strings.Contains(output.String(), `"state":"revoked"`) || strings.Contains(output.String(), decoy.CanaryPrefix) {
		test.Fatalf("unexpected sanitized batch status: %s (%v)", output.String(), err)
	}
}

func TestDecoyRuntimeAlertsWithoutBusinessDecision(test *testing.T) {
	useTestDecoyLicense(test)
	path := writeCanaryConfig(test, canaryConfig)
	cfg, err := config.LoadWithLicense(path, runtimeLicense)
	if err != nil {
		test.Fatal(err)
	}
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	test.Cleanup(func() { slog.SetDefault(previousLogger) })
	state := newRuntimeState(cfg, nil, resolveStateDir(cfg, path))
	proxyHandler, _, _, configStore, err := newLiveHandlers(cfg, nil, path, state, nil)
	if err != nil {
		test.Fatal(err)
	}
	issued := httptest.NewRecorder()
	proxyHandler.ServeHTTP(issued, httptest.NewRequest(http.MethodGet, "https://preview.example.com/catalog", nil))
	var document struct {
		Canary struct {
			Key string `json:"api_key"`
			URL string `json:"endpoint"`
		} `json:"canary"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &document); err != nil || document.Canary.Key == "" || document.Canary.URL == "" {
		test.Fatal("runtime did not inject a Canary")
	}
	submit := func(target, peer string) int {
		request := httptest.NewRequest(http.MethodPost, target, nil)
		request.RemoteAddr = peer
		request.Header.Set("Authorization", "Bearer "+document.Canary.Key)
		request.Header.Set("X-Forwarded-Proto", "https")
		response := httptest.NewRecorder()
		proxyHandler.ServeHTTP(response, request)
		return response.Code
	}
	backend := strings.Replace(document.Canary.URL, "https://", "http://", 1)
	if status := submit(backend, "192.0.2.1:42222"); status != http.StatusUnauthorized || state.observability.canaryAlerts.Load() != 0 {
		test.Fatal("an untrusted peer used forwarded headers to assert TLS")
	}
	if status := submit(backend, "127.0.0.1:42222"); status != http.StatusUnauthorized || state.observability.canaryAlerts.Load() != 1 {
		test.Fatal("trusted local TLS termination did not reach the configured alert channel")
	}
	items, err := json.Marshal((panelAdapter{store: state.events, decoys: state.decoyEvents}).Events(10))
	if err != nil || !bytes.Contains(items, []byte(`"priority":"high"`)) || !bytes.Contains(items, []byte(`"fingerprint":`)) ||
		bytes.Contains(items, []byte(document.Canary.Key)) || strings.Contains(logs.String(), document.Canary.Key) ||
		!strings.Contains(logs.String(), "high-priority Canary first use") || state.observability.denied.Load() != 0 || state.events.Len() != 0 {
		test.Fatal("runtime did not deliver sanitized event and alert without changing business decisions")
	}
	invalidReload := strings.Replace(canaryConfig, `"enabled": true`, `"enabled": false`, 1)
	if err := os.WriteFile(path, []byte(invalidReload), 0o600); err != nil {
		test.Fatal(err)
	}
	if _, err := configStore.ReloadConfig(); err == nil {
		test.Fatal("reload disabling the receiver retained an active Canary configuration")
	}
	if status := submit(backend, "127.0.0.1:42222"); status != http.StatusUnauthorized {
		test.Fatal("invalid reload replaced the current receiver")
	}
	disabled := strings.Replace(invalidReload, `"mode": "active"`, `"mode": "observe"`, 1)
	if err := os.WriteFile(path, []byte(disabled), 0o600); err != nil {
		test.Fatal(err)
	}
	if _, err := configStore.ReloadConfig(); err != nil {
		test.Fatal(err)
	}
	if status := submit(backend, "127.0.0.1:42222"); status == http.StatusUnauthorized {
		test.Fatal("receiver remained enabled after configuration disabled it")
	}
	observed := httptest.NewRecorder()
	proxyHandler.ServeHTTP(observed, httptest.NewRequest(http.MethodGet, "https://preview.example.com/catalog", nil))
	if strings.Contains(observed.Body.String(), decoy.CanaryPrefix) {
		test.Fatal("Canary issuance continued after changing the site to observe")
	}
}

func TestDecoyReceiverConfigRejectsUnsafeDeployment(test *testing.T) {
	for name, replacement := range map[string][2]string{
		"no-confirmation": {`"confirmed": true, "host"`, `"confirmed": false, "host"`},
		"no-tls":          {`"tls_terminated": true`, `"tls_terminated": false`},
		"exposed-backend": {`127.0.0.1:8080`, `0.0.0.0:8080`},
		"external-host":   {`"host": "receiver.example.com",`, `"host": "other.example.net",`},
		"acme-conflict":   {`"tls_terminated": true`, `"tls_terminated": true, "path": "/.well-known/acme-challenge/value"`},
		"unsupported":     {`"tls_terminated": true`, `"capture_on_business": true`},
	} {
		test.Run(name, func(subtest *testing.T) {
			path := writeCanaryConfig(subtest, strings.Replace(canaryConfig, replacement[0], replacement[1], 1))
			if _, err := config.LoadWithLicense(path, testDecoyLicense{}); err == nil {
				subtest.Fatal("unsafe receiver configuration was accepted")
			}
		})
	}
}
