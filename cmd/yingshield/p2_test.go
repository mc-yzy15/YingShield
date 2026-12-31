package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestP2DashboardAndUnknownSubdomain(t *testing.T) {
	cfg := config.Defaults()
	cfg.Ruleset = config.RulesetOff
	cfg.PanelToken = "test-panel-token-123456"
	cfg.ChallengeBrowserSignals = true
	cfg.Zones = []core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{{Host: "example.com", Upstream: "http://origin.example.net",
		HealthCheck: &core.UpstreamHealthCheck{Path: "/ready"},
	}}}}
	data, dashboard, _, err := buildHandlers(cfg, []byte("verification-secret-for-task-d"), "")
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	data.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://unlisted.example.com/", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unlisted subdomain returned %d", response.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.PanelToken)
	response = httptest.NewRecorder()
	dashboard.ServeHTTP(response, request)
	for _, text := range []string{"浏览器环境信号", "离线签名规则", "未列出的 Host", "http://origin.example.net", "pending"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), text) {
			t.Errorf("dashboard status %d, missing %q", response.Code, text)
		}
	}
}

func TestP2RulesCLIRequiresKey(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"rules", "verify", "-config", ""}, &output); err == nil {
		t.Fatal("explicitly empty CLI configuration was accepted")
	}
	if err := runRulesCommand(config.Defaults(), "config.json", "verify", []string{"candidate.yspack", "candidate.sig"}, &output); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("rule update without public key: %v", err)
	}
}
