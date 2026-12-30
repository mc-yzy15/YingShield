package aidefense

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
)

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

func rcIP(ip, path string) *core.RequestContext {
	h := http.Header{"Accept-Language": []string{"zh-CN,zh;q=0.9"}}
	h.Set("User-Agent", browserUA)
	return &core.RequestContext{
		Method: "GET", Path: path, Host: "example.com",
		ClientIP: ip, UserAgent: browserUA, Headers: h,
	}
}

// probeChain reports a 404 enumeration walk through PostResponse,
// exactly as the proxy hook will.
func probeChain(m *Module, ip string) {
	for i := 0; i < 12; i++ {
		m.PostResponse(rcIP(ip, fmt.Sprintf("/api/v1/probe-%d", i)), 404, 123)
	}
}

// The chain a client built in earlier responses raises the score
// of its next, otherwise-benign request — and only that client's.
func TestPostResponseChainFeedsInspect(t *testing.T) {
	m := New(config.DefaultAIDefense())
	ip := "203.0.113.80"
	probeChain(m, ip)

	if got := m.PentestScore(ip); got <= 0 {
		t.Fatalf("PentestScore=%d after probe chain, want >0", got)
	}
	d := m.Inspect(context.Background(), rcIP(ip, "/index.html"))
	if d.Action != core.ActionLog || d.Score <= 0 {
		t.Fatalf("benign request after chain: action=%v score=%d reason=%q",
			d.Action, d.Score, d.Reason)
	}
	if !strings.Contains(d.Reason, "pentest-chain") {
		t.Fatalf("decision reason lacks chain evidence: %q", d.Reason)
	}
	// A different client is unaffected.
	d = m.Inspect(context.Background(), rcIP("203.0.113.81", "/index.html"))
	if d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("clean client: action=%v score=%d reason=%q", d.Action, d.Score, d.Reason)
	}
}

// The standing score decays away when the chain stops: after
// several half-lives the client is clean again.
func TestPostResponseScoreDecays(t *testing.T) {
	m := New(config.DefaultAIDefense())
	now := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return now }
	ip := "203.0.113.82"
	probeChain(m, ip)
	if m.PentestScore(ip) <= 0 {
		t.Fatal("no chain score to decay")
	}
	now = now.Add(12 * time.Minute) // six half-lives
	if got := m.PentestScore(ip); got != 0 {
		t.Fatalf("PentestScore=%d after decay, want 0", got)
	}
	if d := m.Inspect(context.Background(), rcIP(ip, "/index.html")); d.Action != core.ActionAllow {
		t.Fatalf("decayed client: action=%v score=%d", d.Action, d.Score)
	}
}

// Off-inventory scoring needs an inventory: with none, guessed
// API routes earn only enumeration evidence; once a real endpoint
// is known, the same walk also earns unknown-API evidence and
// scores strictly more.
func TestPostResponseEndpointKnowledge(t *testing.T) {
	noInventory := New(config.DefaultAIDefense())
	probeChain(noInventory, "203.0.113.83")

	withInventory := New(config.DefaultAIDefense())
	if err := withInventory.Registry().Add(endpoint.Endpoint{
		Method: "GET", Path: "/api/items", Source: endpoint.SourceManual,
	}); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}
	probeChain(withInventory, "203.0.113.83")

	a, b := noInventory.PentestScore("203.0.113.83"), withInventory.PentestScore("203.0.113.83")
	if a <= 0 || b <= a {
		t.Fatalf("no-inventory=%d with-inventory=%d, want 0 < no < with", a, b)
	}
}

// Nil module / nil rc / unparseable IP are no-ops, so main can
// wire the hook unconditionally.
func TestPostResponseNilSafe(t *testing.T) {
	var nilModule *Module
	nilModule.PostResponse(rcIP("203.0.113.84", "/api/x"), 404, 10)
	if nilModule.PentestScore("203.0.113.84") != 0 {
		t.Fatal("nil module scored")
	}
	m := New(config.DefaultAIDefense())
	m.PostResponse(nil, 404, 10)
	m.PostResponse(rcIP("not-an-ip", "/api/v1/probe"), 404, 10)
	if got := m.PentestScore("not-an-ip"); got != 0 {
		t.Fatalf("unparseable IP scored %d", got)
	}
}

// PostResponse and Inspect run concurrently on the data plane.
func TestPostResponseConcurrent(t *testing.T) {
	m := New(config.DefaultAIDefense())
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ip := fmt.Sprintf("203.0.113.%d", 90+g%3)
			for i := 0; i < 50; i++ {
				m.PostResponse(rcIP(ip, fmt.Sprintf("/api/v1/probe-%d", i%20)), 404, 123)
				_ = m.Inspect(context.Background(), rcIP(ip, "/index.html"))
				_ = m.PentestScore(ip)
			}
		}(g)
	}
	wg.Wait()
}

// Endpoint learning is status-aware and lives in PostResponse:
// Inspect alone learns nothing, a 404 probe teaches nothing, and
// a successful API response becomes a shadow candidate.
func TestPostResponseLearningStatusAware(t *testing.T) {
	m := New(config.DefaultAIDefense())
	rc := rcIP("203.0.113.85", "/api/v1/widgets")
	_ = m.Inspect(context.Background(), rc)
	if got := m.Registry().Stats(); got.Candidates != 0 || got.Endpoints != 0 {
		t.Fatalf("Inspect learned status-blind: %+v", got)
	}
	m.PostResponse(rcIP("203.0.113.85", "/api/v1/widgets"), 404, 123)
	m.PostResponse(rcIP("203.0.113.86", "/api/v1/widgets"), 403, 123)
	if got := m.Registry().Stats(); got.Candidates != 0 || got.Endpoints != 0 {
		t.Fatalf("404/403 probes were learned: %+v", got)
	}
	m.PostResponse(rcIP("203.0.113.85", "/api/v1/widgets"), 200, 1234)
	if got := m.Registry().Stats(); got.Candidates != 1 {
		t.Fatalf("200 API response not learned as candidate: %+v", got)
	}

	// EndpointDiscovery off: PostResponse must not learn either.
	cfg := config.DefaultAIDefense()
	cfg.EndpointDiscovery = false
	off := New(cfg)
	off.PostResponse(rcIP("203.0.113.87", "/api/v1/widgets"), 200, 1234)
	if got := off.Registry().Stats(); got.Candidates != 0 || got.Endpoints != 0 {
		t.Fatalf("discovery off but learned: %+v", got)
	}
}
