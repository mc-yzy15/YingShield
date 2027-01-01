package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/proxy"
)

func TestDecoyPreservesLocalRulesAndDoesNotBroadenMatching(t *testing.T) {
	const path = "/api/assistant/tools"
	localEvents := &events.DecoyStore{}
	realCalls := 0
	pass := func(context.Context, *core.RequestContext) core.Decision {
		realCalls++
		return core.Decision{Action: core.ActionAllow, Module: "business"}
	}
	block := func(context.Context, *core.RequestContext) core.Decision {
		return core.Decision{Action: core.ActionBlock, Module: "existing_rule"}
	}
	site := core.Site{
		Host: "preview.example.com",
		Locations: []core.Location{{Path: "/health", Modifier: "=", SiteOptions: core.SiteOptions{
			Return: &core.ReturnRule{Code: 200, Text: "business health"},
		}}},
		Decoy: &decoy.Config{Mode: decoy.Active, Confirmed: true, Entries: []decoy.Entry{{Path: path, TemplateID: "ai-tools-v1"}}},
	}
	other := core.Site{Host: "app.example.com", SiteOptions: core.SiteOptions{Return: &core.ReturnRule{Code: 200, Text: "business"}}}
	handler, err := proxy.NewHandlerWithDecoys([]core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{site, other}}}, pass,
		proxy.DecoyOptions{Budget: decoy.NewBudget(), Occupied: func(string) bool { return false }, AddEvent: localEvents.Add, Inspect: block})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		method string
		target string
		body   string
		status int
	}{
		{http.MethodGet, "http://preview.example.com" + path, "", http.StatusForbidden},
		{http.MethodPost, "http://preview.example.com" + path, "ignored", http.StatusMethodNotAllowed},
		{http.MethodGet, "http://preview.example.com" + path, "not inspected", http.StatusBadRequest},
		{http.MethodGet, "http://preview.example.com/api/%61ssistant/tools", "", http.StatusNotFound},
		{http.MethodGet, "http://preview.example.com/api//assistant/tools", "", http.StatusNotFound},
		{http.MethodGet, "http://app.example.com" + path, "", http.StatusOK},
	}
	for _, test := range tests {
		response := httptest.NewRecorder()
		var body io.Reader
		if test.body != "" {
			body = strings.NewReader(test.body)
		}
		handler.ServeHTTP(response, httptest.NewRequest(test.method, test.target, body))
		if response.Code != test.status || strings.Contains(response.Body.String(), "assistant-tool-registry") {
			t.Errorf("%s %s: got %d %q, want %d without decoy body", test.method, test.target, response.Code, response.Body, test.status)
		}
	}
	if realCalls != 3 {
		t.Fatalf("normal WAF saw %d requests, want the two ambiguous paths and the other host", realCalls)
	}
	records := localEvents.Query(0)
	if len(records) != 3 || records[0].Event.Rule != "not_presented" || records[0].ShadowScore != 0 {
		t.Fatalf("expected bounded unsuccessful match records: %+v", records)
	}
}
