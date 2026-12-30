package aidefense

import (
	"context"
	"net/http"
	"strings"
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

// pinNoLocalModel points the local-model paths at files that do
// not exist, so local mode deterministically degrades to the
// labelled heuristic regardless of what is installed on the
// machine running the test.
func pinNoLocalModel(t *testing.T) {
	t.Helper()
	t.Setenv(envLocalModelPath, "/nonexistent/yingshield-test/model.onnx")
	t.Setenv(envLocalVocabPath, "/nonexistent/yingshield-test/vocab.txt")
}

// Cloud mode with a valid key constructs the cloud provider
// (model name supplied): ProviderName and aicheck stats both say
// cloud, nothing degraded.
func TestCloudModeServesCloud(t *testing.T) {
	pinNoLocalModel(t)
	cfg := config.DefaultAIDefense()
	cfg.Mode = config.AIModeCloud
	cfg.CloudAPIKey = "test-key"
	m := New(cfg)
	if m == nil {
		t.Fatal("cloud module is nil")
	}
	if m.ProviderName() != "cloud (Yingguang-provided)" {
		t.Errorf("ProviderName = %q, want cloud", m.ProviderName())
	}
	if got := m.AIStats().Provider; got != "cloud-yingguang" {
		t.Errorf("stats provider = %q, want cloud-yingguang", got)
	}
}

// Cloud mode whose provider cannot be constructed (invalid key)
// must report degraded everywhere, never claim cloud while the
// local heuristic serves.
func TestCloudModeInvalidKeyDegraded(t *testing.T) {
	pinNoLocalModel(t)
	cfg := config.DefaultAIDefense()
	cfg.Mode = config.AIModeCloud
	cfg.CloudAPIKey = "bad key with spaces"
	m := New(cfg)
	if m == nil {
		t.Fatal("cloud module is nil")
	}
	for _, name := range []string{m.ProviderName(), m.AIStats().Provider} {
		if !strings.Contains(name, "degraded") || !strings.Contains(name, "heuristic") {
			t.Errorf("provider name %q must say degraded + heuristic", name)
		}
		if strings.HasPrefix(name, "cloud") {
			t.Errorf("provider name %q claims cloud while degraded", name)
		}
	}
}

// Local mode goes through NewOrHeuristic: with no model present
// the serving provider is the labelled heuristic degradation,
// named as such in ProviderName and stats.
func TestLocalModeHeuristicLabelled(t *testing.T) {
	pinNoLocalModel(t)
	m := New(config.DefaultAIDefense())
	if m == nil {
		t.Fatal("local module is nil")
	}
	for _, name := range []string{m.ProviderName(), m.AIStats().Provider} {
		if !strings.Contains(name, "heuristic") || !strings.Contains(name, "degraded") {
			t.Errorf("provider name %q must label heuristic degradation", name)
		}
	}
}
