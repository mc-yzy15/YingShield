package aidefense

import (
	"context"
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
)

func rc(method, path, ua string) *core.RequestContext {
	h := http.Header{}
	h.Set("User-Agent", ua)
	return &core.RequestContext{Method: method, Path: path, Host: "example.com", Headers: h}
}

func TestModule(t *testing.T) {
	m := New(config.DefaultAIDefense())
	if m == nil {
		t.Fatal("default config should enable module")
	}
	if d := m.Inspect(context.Background(), rc("GET", "/style.css", "curl/8")); d.Action != core.ActionAllow {
		t.Errorf("static: %v", d)
	}
	if d := m.Inspect(context.Background(), rc("GET", "/.env", "curl/8")); d.Action != core.ActionBlock {
		t.Errorf(".env: %v", d)
	}
	if d := m.Inspect(context.Background(), rc("GET", "/api/admin/users", "curl/8")); d.Action != core.ActionChallenge {
		t.Errorf("unknown api: %v", d)
	}
	off := config.DefaultAIDefense()
	off.Enabled = false
	if New(off) != nil {
		t.Error("disabled should return nil")
	}
}
