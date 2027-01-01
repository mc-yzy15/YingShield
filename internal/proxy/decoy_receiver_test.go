package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/proxy"
)

const canaryTemplateURL = "https://preview.example.com/catalog"

func canaryZones(mode decoy.Mode) []core.ZoneConfig {
	health := []core.Location{{Path: "/health", Modifier: "=", SiteOptions: core.SiteOptions{
		Return: &core.ReturnRule{Code: 200},
	}}}
	return []core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{
		{Host: "preview.example.com", Locations: health, Decoy: &decoy.Config{
			Mode: mode, Confirmed: true,
			Entries: []decoy.Entry{{Path: "/catalog", TemplateID: "ai-tools-v1", Kind: decoy.CanaryKind}},
		}},
		{Host: "receiver.example.com", Locations: health},
	}}}
}

func TestCanaryReceiverFlowAndUniformResponse(test *testing.T) {
	canaries, err := decoy.OpenCanaries(test.TempDir(), true)
	if err != nil {
		test.Fatal(err)
	}
	clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	records := &events.DecoyStore{}
	alerts := []events.DecoyEvent{}
	occupied := ""
	ordinaryCalls := 0
	ordinary := func(context.Context, *core.RequestContext) core.Decision {
		ordinaryCalls++
		return core.Decision{Action: core.ActionAllow}
	}
	options := proxy.DecoyOptions{
		Budget: decoy.NewBudget(), Occupied: func(path string) bool { return path == occupied }, AddEvent: records.Add,
		Canaries: canaries, Receiver: decoy.ReceiverConfig{Enabled: true, Confirmed: true, Host: "receiver.example.com"},
		ReceiverBudget: decoy.NewBudget(), AlertCanary: func(event events.DecoyEvent) { alerts = append(alerts, event) },
		Now: func() time.Time { return clock },
	}
	handler, err := proxy.NewHandlerWithDecoys(canaryZones(decoy.Active), ordinary, options)
	if err != nil {
		test.Fatal(err)
	}
	head := canaryRequest(handler, httptest.NewRequest(http.MethodHead, canaryTemplateURL, nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || len(canaries.Status(clock)) != 0 {
		test.Fatal("HEAD must not issue a credential or return a body")
	}
	get := canaryRequest(handler, httptest.NewRequest(http.MethodGet, canaryTemplateURL, nil))
	var document struct {
		Service string `json:"service"`
		Canary  struct {
			Key string `json:"api_key"`
			URL string `json:"endpoint"`
		} `json:"canary"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &document); err != nil {
		test.Fatal("invalid injected JSON")
	}
	key, endpoint := document.Canary.Key, document.Canary.URL
	wantURL := "https://receiver.example.com" + canaries.ReceiverPath()
	if get.Code != http.StatusOK || get.Body.Len() > decoy.MaxResponseBytes || document.Service != "assistant-tool-registry" ||
		!strings.HasPrefix(key, decoy.CanaryPrefix) || endpoint != wantURL || get.Header().Get("Cache-Control") != "no-store" {
		test.Fatal("canary template must preserve the static catalog and advertise only the configured receiver")
	}
	rotated, err := canaries.Rotate(decoy.Scope{Zone: "example.com", Host: "preview.example.com", Template: "ai-tools-v1"}, clock.Add(time.Minute))
	if err != nil {
		test.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	activeKey, err := canaries.Issue(rotated.Scope, clock)
	if err != nil {
		test.Fatal(err)
	}
	baseline := submitCanary(handler, endpoint, "")
	forged := activeKey[:len(activeKey)-1] + "A"
	if forged == activeKey {
		forged = activeKey[:len(activeKey)-1] + "B"
	}
	fake := submitCanary(handler, endpoint, forged)
	oversize := submitCanary(handler, endpoint, strings.Repeat("X", decoy.MaxCanaryBytes+1))
	preflightRequest := httptest.NewRequest(http.MethodGet, endpoint, nil)
	preflightRequest.Header.Set("Authorization", "Bearer "+activeKey)
	preflight := canaryRequest(handler, preflightRequest)
	duplicate := httptest.NewRequest(http.MethodPost, endpoint, nil)
	duplicate.Header.Add("Authorization", "Bearer "+activeKey)
	duplicate.Header.Add("Authorization", "Bearer "+activeKey)
	ambiguous := canaryRequest(handler, duplicate)
	payload := httptest.NewRequest(http.MethodPost, endpoint, nil)
	payload.Body = unreadableCanaryBody{}
	payload.ContentLength = 1 << 20
	payload.Header.Set("Authorization", "Bearer "+activeKey)
	if got := canaryRequest(handler, payload); got.Code != baseline.Code || got.Body.Len() != 0 {
		test.Fatal("receiver must not read or process a request body")
	}
	if len(alerts) != 0 || len(records.Query(0)) != 2 {
		test.Fatal("invalid submissions and preflight must not produce Canary evidence")
	}
	grace := submitCanary(handler, endpoint, key)
	valid := submitCanary(handler, endpoint, activeKey)
	replay := submitCanary(handler, endpoint, activeKey)
	if _, err := canaries.Revoke(rotated.Batch, clock); err != nil {
		test.Fatal(err)
	}
	revoked := submitCanary(handler, endpoint, activeKey)
	clock = clock.Add(decoy.CanaryGrace)
	expired := submitCanary(handler, endpoint, key)
	for _, result := range []*httptest.ResponseRecorder{fake, oversize, preflight, ambiguous, grace, valid, replay, revoked, expired} {
		if result.Code != http.StatusUnauthorized || result.Body.Len() != 0 || !reflect.DeepEqual(result.Header(), baseline.Header()) {
			test.Fatal("receiver response disclosed a submission outcome")
		}
	}
	if len(alerts) != 1 || ordinaryCalls != 0 {
		test.Fatalf("got %d alerts and %d business inspection calls", len(alerts), ordinaryCalls)
	}
	alert := alerts[0]
	if alert.Priority != "high" || alert.Event.Rule != "canary_first_use" || alert.Batch != rotated.Batch ||
		alert.Event.Zone != "example.com" || alert.Event.Host != "preview.example.com" || alert.Fingerprint == "" ||
		alert.Event.IP != "" || alert.Source != "" || alert.Event.Action != core.ActionLog {
		test.Fatalf("incorrect alert attribution: %+v", alert)
	}
	serialized, err := json.Marshal(records.Query(0))
	if err != nil || strings.Contains(string(serialized), decoy.CanaryPrefix) ||
		strings.Count(string(serialized), "canary_first_use") != 1 || strings.Count(string(serialized), "canary_grace_seen") != 1 {
		test.Fatal("evidence must be redacted and distinguish first use and grace")
	}
	occupied = canaries.ReceiverPath()
	stopped := canaryRequest(handler, httptest.NewRequest(http.MethodGet, canaryTemplateURL, nil))
	if stopped.Code != http.StatusOK || strings.Contains(stopped.Body.String(), `"canary"`) {
		test.Fatal("receiver conflict did not stop issuance while retaining the static template")
	}
	if got := submitCanary(handler, endpoint, key); got.Code != baseline.Code || ordinaryCalls != 0 {
		test.Fatal("a conflicted receiver fell through to business routing")
	}
}

type unreadableCanaryBody struct{}

func (unreadableCanaryBody) Read([]byte) (int, error) {
	panic("receiver attempted to read a request body")
}
func (unreadableCanaryBody) Close() error { return nil }

func canaryRequest(handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func submitCanary(handler http.Handler, endpoint, credential string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, endpoint, nil)
	if credential != "" {
		request.Header.Set("Authorization", "Bearer "+credential)
	}
	return canaryRequest(handler, request)
}

func TestCanaryReceiverBudgetAndObserve(test *testing.T) {
	canaries, err := decoy.OpenCanaries(test.TempDir(), true)
	if err != nil {
		test.Fatal(err)
	}
	alerts := 0
	clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	options := proxy.DecoyOptions{
		Budget: decoy.NewBudget(), Occupied: func(string) bool { return false }, AddEvent: func(events.DecoyEvent) {},
		Canaries: canaries, Receiver: decoy.ReceiverConfig{Enabled: true, Confirmed: true, Host: "receiver.example.com", Plan: decoyplugin.ReceiverPlan{Path: "/receive"}},
		ReceiverBudget: decoy.NewBudget(), AlertCanary: func(events.DecoyEvent) { alerts++ }, Now: func() time.Time { return clock },
	}
	observe, err := proxy.NewHandlerWithDecoys(canaryZones(decoy.Observe), nil, options)
	if err != nil {
		test.Fatal(err)
	}
	response := canaryRequest(observe, httptest.NewRequest(http.MethodGet, canaryTemplateURL, nil))
	if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), decoy.CanaryPrefix) || len(canaries.Status(clock)) != 0 {
		test.Fatal("observe mode changed the business response or issued a credential")
	}
	key, err := canaries.Issue(decoy.Scope{Zone: "example.com", Host: "preview.example.com", Template: "ai-tools-v1"}, clock)
	if err != nil {
		test.Fatal(err)
	}
	const endpoint = "https://receiver.example.com/receive"
	if got := submitCanary(observe, endpoint, key); got.Code != http.StatusUnauthorized || alerts != 0 {
		test.Fatal("undeployed batch triggered an alert in observation mode")
	}
	active, err := proxy.NewHandlerWithDecoys(canaryZones(decoy.Active), nil, options)
	if err != nil {
		test.Fatal(err)
	}
	if got := submitCanary(active, "http://receiver.example.com/receive", key); got.Code != http.StatusUnauthorized || alerts != 0 {
		test.Fatal("plaintext submission must not verify")
	}
	for range 8 {
		if got := submitCanary(active, endpoint, "invalid"); got.Code != http.StatusUnauthorized {
			test.Fatal("receiver budget unexpectedly exhausted")
		}
	}
	valid, invalid := submitCanary(active, endpoint, key), submitCanary(active, endpoint, "invalid")
	if valid.Code != http.StatusTooManyRequests || invalid.Code != valid.Code || !reflect.DeepEqual(valid.Header(), invalid.Header()) || alerts != 0 {
		test.Fatal("receiver quota depends on credential validity or does not protect verification")
	}
	clock = clock.Add(time.Minute)
	if got := submitCanary(active, endpoint, key); got.Code != http.StatusUnauthorized || alerts != 1 {
		test.Fatal("receiver did not resume checking independent of the expired budget window")
	}
}
