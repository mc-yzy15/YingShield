package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
	"github.com/mc-yzy15/YingShield/internal/panel"
)

const decoyTestPath = "/api/assistant/tools"
const decoyTestToken = "decoy-panel-test-token-1234567890"

type testDecoyTuning struct{}

func (testDecoyTuning) ResolveSite(input decoyplugin.SiteInput) ([]decoyplugin.Route, error) {
	var fields []struct {
		Path string `json:"path"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(input.EntryList, &fields); err != nil {
		return nil, err
	}
	var routes []decoyplugin.Route
	for _, field := range fields {
		route := decoyplugin.Route{Path: field.Path, TemplateID: "ai-tools-v1", Kind: field.Kind}
		if field.Kind == decoyplugin.CanaryKind {
			route.TemplateID = "test-canary"
			route.TemplateBody = `{"fixture":"plugin-template"}`
		}
		routes = append(routes, route)
	}
	return routes, nil
}

func (testDecoyTuning) ResolveReceiver(input decoyplugin.ReceiverInput) (decoyplugin.ReceiverPlan, error) {
	if string(input.Path) != `"/my-receiver"` || string(input.Port) != `8443` {
		return decoyplugin.ReceiverPlan{}, errors.New("unexpected receiver test data")
	}
	return decoyplugin.ReceiverPlan{
		Path: "/my-receiver",
		Endpoint: func(path string) string {
			return "https://" + input.Host + ":8443" + path
		},
		AcceptTransport: func(transport decoyplugin.ReceiverTransport) bool {
			return transport.TLS && transport.PeerIP == "192.0.2.44"
		},
	}, nil
}

func (testDecoyTuning) DecoyControls(decoyplugin.PanelInput) decoyplugin.PanelControls {
	return decoyplugin.PanelControls{
		Site:     template.HTML(`<textarea name="entries" data-extension-json aria-label="Fixture site editor"></textarea>`),
		Receiver: template.HTML(`<input name="path" data-extension-json aria-label="Fixture receiver editor">`),
	}
}

func (testDecoyTuning) DecoyPanelScript() string { return `"fixture-extension";` }

func startDecoyRuntime(t *testing.T, mode decoy.Mode) (http.Handler, http.Handler, *runtimeState, func(decoy.Mode, string) error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "yingshield.json")
	write := func(mode decoy.Mode, entryPath string) {
		t.Helper()
		contents := `{"panel_token":"` + decoyTestToken + `","ruleset":"off","ai_defense":{"mode":"off","endpoint_discovery":true,"unknown_api_policy":"score"},` +
			`"zones":[{"zone":"example.com","sites":[{"host":"example.com","locations":[{"path":"/api/business",` +
			`"return":{"code":200,"text":"origin"}}],"decoy":{"mode":"` + string(mode) + `","confirmed":` +
			strconv.FormatBool(mode == decoy.Active) + `,"entries":[{"path":"` + entryPath + `","template_id":"ai-tools-v1"}]}}]}]}`
		if err := os.WriteFile(file, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(mode, decoyTestPath)
	cfg, err := config.LoadWithDecoyTuning(file, testDecoyTuning{})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("test-challenge-secret-at-least-32-chars")
	state := newRuntimeState(cfg, secret, "")
	proxyHandler, panelHandler, _, store, err := newLiveHandlers(cfg, secret, file, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	return proxyHandler, panelHandler, state, func(mode decoy.Mode, entryPath string) error {
		write(mode, entryPath)
		_, err := store.ReloadConfig()
		return err
	}
}

func decoyRequest(handler http.Handler, method, path, source string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://EXAMPLE.COM"+path, nil)
	request.RemoteAddr = source + ":12345"
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer PRIVATE-HEADER")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestDecoyRuntimeObservationActivationAndEvents(t *testing.T) {
	proxyHandler, panelHandler, state, reload := startDecoyRuntime(t, decoy.Observe)
	const source = "192.0.2.10"
	observed := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath+"?secret=PRIVATE-QUERY", source)
	if observed.Code != http.StatusNotFound || strings.Contains(observed.Body.String(), "assistant-tool-registry") {
		t.Fatalf("observation changed the ordinary response: %d %q", observed.Code, observed.Body)
	}
	if err := reload(decoy.Active, decoyTestPath); err != nil {
		t.Fatal(err)
	}
	beforeBusiness, beforeInventory := state.events.Stats().Recorded, state.registry.Stats()
	first := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath, source)
	second := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath+"?secret=PRIVATE-QUERY", "192.0.2.11")
	if first.Code != http.StatusOK || second.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) ||
		!strings.Contains(first.Body.String(), `"assistant-tool-registry"`) || first.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected static responses: %d %q, %d %q", first.Code, first.Body, second.Code, second.Body)
	}
	head := decoyRequest(proxyHandler, http.MethodHead, decoyTestPath, source)
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") != first.Header().Get("Content-Length") {
		t.Fatalf("HEAD contract violated: %d, %q, %v", head.Code, head.Body, head.Header())
	}
	if after := state.registry.Stats(); after != beforeInventory || state.registry.Match("GET", decoyTestPath) != nil {
		t.Fatalf("decoy was learned: before=%+v after=%+v", beforeInventory, after)
	}
	if after := state.events.Stats().Recorded; after != beforeBusiness {
		t.Fatalf("decoy affected business event counters: %d -> %d", beforeBusiness, after)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/events.jsonl?limit=10", nil)
	request.Header.Set("Authorization", "Bearer "+decoyTestToken)
	export := httptest.NewRecorder()
	panelHandler.ServeHTTP(export, request)
	if export.Code != http.StatusOK {
		t.Fatalf("event export: %d %q", export.Code, export.Body)
	}
	if strings.Contains(export.Body.String(), "PRIVATE-") {
		t.Fatalf("event export carried unbounded request data: %s", export.Body)
	}
	decoder := json.NewDecoder(export.Body)
	var matches []panel.Event
	for decoder.More() {
		var event panel.Event
		if err := decoder.Decode(&event); err != nil {
			t.Fatal(err)
		}
		if event.Module == "decoy" {
			matches = append(matches, event)
		}
	}
	if len(matches) != 4 || matches[0].RuleID != "would_match" || matches[1].RuleID != "presented" {
		t.Fatalf("unexpected event sequence: %+v", matches)
	}
	for _, event := range matches {
		if event.Time.IsZero() || event.RequestID == "" || event.Zone != "example.com" || event.Host != "example.com" ||
			event.Path != decoyTestPath || event.Template != "ai-tools-v1" || len(event.Source) != 16 || event.ClientIP != "" ||
			event.Action != "log" || event.Score != 0 || (event.Method == "GET" && event.ShadowScore != 1) ||
			(event.Method == "HEAD" && event.ShadowScore != 0) || strings.Contains(event.Reason, "PRIVATE-") {
			t.Fatalf("unexpected decoy event: %+v", event)
		}
	}
	if err := reload(decoy.Active, "/api/business"); !errors.Is(err, decoy.ErrConflict) {
		t.Fatalf("real route overlap did not reject reload: %v", err)
	}
	if response := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath, source); response.Code != http.StatusOK {
		t.Fatalf("rejected reload changed active snapshot: %d", response.Code)
	}
	if response := decoyRequest(proxyHandler, http.MethodGet, "/api/business", source); response.Code != http.StatusOK || response.Body.String() != "origin" {
		t.Fatalf("real location did not win: %d %q", response.Code, response.Body)
	}
	if len(state.registry.Candidates()) <= beforeInventory.Candidates {
		t.Fatal("real business request should still reach the endpoint-learning interface")
	}
	if err := reload(decoy.Off, decoyTestPath); err != nil {
		t.Fatal(err)
	}
	if response := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath, source); response.Code != http.StatusNotFound {
		t.Fatalf("off did not immediately retire the response: %d", response.Code)
	}
}

func TestDecoyRuntimeRateLimitDoesNotAffectBusiness(t *testing.T) {
	proxyHandler, _, _, _ := startDecoyRuntime(t, decoy.Active)
	const source = "192.0.2.10"
	limited := false
	for range 22 {
		response := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath, source)
		if response.Code == http.StatusTooManyRequests {
			limited = response.Body.Len() == 0 && response.Header().Get("Retry-After") != ""
			break
		}
		if response.Code != http.StatusOK {
			t.Fatalf("unexpected status before quota: %d", response.Code)
		}
	}
	if !limited {
		t.Fatal("expected bounded decoy-only rate limit response")
	}
	if response := decoyRequest(proxyHandler, http.MethodGet, "/api/business", source); response.Code != http.StatusOK {
		t.Fatalf("source quota affected normal traffic behind the same NAT: %d", response.Code)
	}
}

func TestDecoyRuntimeLiveEndpointInventoryWins(t *testing.T) {
	proxyHandler, _, state, reload := startDecoyRuntime(t, decoy.Active)
	if err := state.registry.Add(endpoint.Endpoint{Method: "POST", Path: "/api/{name}/tools", Source: endpoint.SourceManual}); err != nil {
		t.Fatal(err)
	}
	const source = "192.0.2.10"
	if response := decoyRequest(proxyHandler, http.MethodGet, decoyTestPath, source); response.Code != http.StatusNotFound {
		t.Fatalf("inventory path did not beat active decoy: %d %q", response.Code, response.Body)
	}
	if err := reload(decoy.Active, decoyTestPath); !errors.Is(err, decoy.ErrConflict) {
		t.Fatalf("activation did not reject inventory conflict: %v", err)
	}
	events := state.decoyEvents.Query(0)
	if len(events) != 1 || events[0].Event.Rule != "route_conflict" || events[0].ShadowScore != 0 {
		t.Fatalf("inventory conflict not reported: %+v", events)
	}
}
