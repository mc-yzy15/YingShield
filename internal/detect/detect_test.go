package detect

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestModule(clock *fakeClock) *Module {
	return NewWithConfig(Config{Now: clock.Now})
}

func req(ip, path, ua string, headers http.Header) *core.RequestContext {
	if headers == nil {
		headers = http.Header{}
	}
	return &core.RequestContext{
		ClientIP:  ip,
		Method:    http.MethodGet,
		Path:      path,
		UserAgent: ua,
		Headers:   headers,
	}
}

func browserReq(ip, path string) *core.RequestContext {
	h := http.Header{"Accept-Language": []string{"zh-CN,zh;q=0.9"}}
	return req(ip, path, browserUA, h)
}

func inspect(t *testing.T, m *Module, rc *core.RequestContext) core.Decision {
	t.Helper()
	d := m.Inspect(context.Background(), rc)
	if d.Action != core.ActionAllow {
		t.Fatalf("detect must never block directly, got action %v (score %d, reason %q)",
			d.Action, d.Score, d.Reason)
	}
	if d.Module != "detect" {
		t.Fatalf("Module = %q, want detect", d.Module)
	}
	return d
}

func TestNormalBrowsingScoresZero(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	for _, p := range []string{"/", "/about", "/products", "/static/app.css", "/static/logo.png"} {
		clock.Advance(time.Second)
		d := inspect(t, m, browserReq("203.0.113.1", p))
		if d.Score != 0 {
			t.Fatalf("path %s: score = %d, want 0 (reason %q)", p, d.Score, d.Reason)
		}
	}
}

func TestScannerUserAgent(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	d := inspect(t, m, req("203.0.113.2", "/", "Mozilla/5.0 (compatible; Nmap Scripting Engine)", nil))
	if d.Score < 40 || !strings.Contains(d.Reason, "scanner User-Agent") {
		t.Fatalf("score=%d reason=%q, want scanner UA signal >=40", d.Score, d.Reason)
	}
}

func TestEmptyAndAutomationUserAgent(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	if d := inspect(t, m, req("203.0.113.3", "/", "", nil)); d.Score != 15 {
		t.Fatalf("empty UA score=%d, want 15", d.Score)
	}
	if d := inspect(t, m, req("203.0.113.4", "/", "curl/8.5.0", nil)); d.Score != 10 {
		t.Fatalf("curl UA score=%d, want 10", d.Score)
	}
}

func TestMissingAcceptLanguageOnlyForBrowsers(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	d := inspect(t, m, req("203.0.113.5", "/", browserUA, nil))
	if d.Score != 10 || !strings.Contains(d.Reason, "Accept-Language") {
		t.Fatalf("browser without AL: score=%d reason=%q, want 10", d.Score, d.Reason)
	}
	// API clients legitimately omit Accept-Language: no extra score
	// beyond the automation-UA signal.
	d = inspect(t, m, req("203.0.113.6", "/api/items", "okhttp/4.12.0", nil))
	if strings.Contains(d.Reason, "Accept-Language") {
		t.Fatalf("api client should not get AL signal: %q", d.Reason)
	}
}

func TestSensitivePathEnumeration(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	paths := []string{"/.env", "/.git/config", "/wp-admin/", "/phpmyadmin/", "/backup.sql"}
	var last core.Decision
	for _, p := range paths {
		clock.Advance(200 * time.Millisecond)
		last = inspect(t, m, browserReq("203.0.113.7", p))
	}
	if last.Score < 30 || !strings.Contains(last.Reason, "distinct sensitive paths") {
		t.Fatalf("score=%d reason=%q, want sensitive enumeration >=30", last.Score, last.Reason)
	}
}

func TestSingleSensitivePath(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	d := inspect(t, m, browserReq("203.0.113.8", "/.env"))
	if d.Score != 10 {
		t.Fatalf("single sensitive path score=%d reason=%q, want 10", d.Score, d.Reason)
	}
}

func TestSequentialProbeChain(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	// admin -> api -> auth -> secret: an agent mapping the surface.
	paths := []string{"/admin", "/api/users", "/login", "/.env", "/api/admin/config"}
	var last core.Decision
	for _, p := range paths {
		clock.Advance(300 * time.Millisecond)
		last = inspect(t, m, browserReq("203.0.113.9", p))
	}
	if !strings.Contains(last.Reason, "sequential probing") {
		t.Fatalf("reason=%q, want probe-sequence signal", last.Reason)
	}
	if last.Score < 25 {
		t.Fatalf("score=%d, want >=25", last.Score)
	}
}

func TestPathEnumeration(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	var last core.Decision
	for i := 0; i < 25; i++ {
		clock.Advance(100 * time.Millisecond)
		last = inspect(t, m, browserReq("203.0.113.10", fmt.Sprintf("/probe-%d", i)))
	}
	if !strings.Contains(last.Reason, "distinct paths") || last.Score < 20 {
		t.Fatalf("score=%d reason=%q, want path enumeration >=20", last.Score, last.Reason)
	}
}

func TestStaticAssetsDoNotCountAsEnumeration(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	var last core.Decision
	for i := 0; i < 40; i++ {
		clock.Advance(50 * time.Millisecond)
		last = inspect(t, m, browserReq("203.0.113.11", fmt.Sprintf("/assets/file-%d.js", i)))
	}
	if last.Score != 0 {
		t.Fatalf("static assets score=%d reason=%q, want 0", last.Score, last.Reason)
	}
}

func TestVelocity(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	var last core.Decision
	for i := 0; i < 65; i++ {
		clock.Advance(100 * time.Millisecond) // 65 requests in 6.5s
		last = inspect(t, m, browserReq("203.0.113.12", "/search"))
	}
	if !strings.Contains(last.Reason, "velocity") || last.Score < 30 {
		t.Fatalf("score=%d reason=%q, want velocity >=30", last.Score, last.Reason)
	}
}

func TestWindowExpiry(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	for _, p := range []string{"/.env", "/.git/config", "/wp-admin/", "/phpmyadmin/", "/backup.sql"} {
		inspect(t, m, browserReq("203.0.113.13", p))
	}
	clock.Advance(3 * time.Minute) // beyond the 2m window
	d := inspect(t, m, browserReq("203.0.113.13", "/"))
	// Short-window signals expire, but slow-probing memory
	// (LongWindow) intentionally still remembers the 5 probes.
	if !strings.Contains(d.Reason, "slow-probed") {
		t.Fatalf("after window expiry score=%d reason=%q, want slow-probe memory", d.Score, d.Reason)
	}
	clock.Advance(2 * time.Hour) // beyond LongWindow too
	d = inspect(t, m, browserReq("203.0.113.13", "/"))
	if d.Score != 0 {
		t.Fatalf("after long window expiry score=%d reason=%q, want 0", d.Score, d.Reason)
	}
}

func TestScoreCappedAt100(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	paths := []string{"/.env", "/.git/config", "/wp-admin/", "/phpmyadmin/",
		"/backup.sql", "/admin", "/actuator/env", "/.aws/credentials", "/login", "/api/users"}
	var last core.Decision
	for i := 0; i < 130; i++ {
		clock.Advance(50 * time.Millisecond)
		last = inspect(t, m, req("203.0.113.14", paths[i%len(paths)], "sqlmap/1.8", nil))
	}
	if last.Score != 100 {
		t.Fatalf("score=%d, want capped 100 (reason %q)", last.Score, last.Reason)
	}
}

func TestBoundedState(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := NewWithConfig(Config{Now: clock.Now, MaxIPs: 3, MaxEventsPerIP: 5})
	for i := 0; i < 10; i++ {
		clock.Advance(time.Second)
		inspect(t, m, browserReq(fmt.Sprintf("203.0.113.%d", i), "/"))
	}
	m.mu.Lock()
	n := len(m.ips)
	m.mu.Unlock()
	if n > 3 {
		t.Fatalf("tracked IPs=%d, want <=3", n)
	}
	for i := 0; i < 50; i++ {
		inspect(t, m, browserReq("203.0.113.99", fmt.Sprintf("/p%d", i)))
	}
	m.mu.Lock()
	events := len(m.ips["203.0.113.99"].events)
	m.mu.Unlock()
	if events > 5 {
		t.Fatalf("events per IP=%d, want <=5", events)
	}
}

func TestEmptyIPStatelessOnly(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	d := inspect(t, m, browserReq("", "/.env"))
	if d.Score != 10 {
		t.Fatalf("empty IP sensitive score=%d, want 10", d.Score)
	}
	m.mu.Lock()
	n := len(m.ips)
	m.mu.Unlock()
	if n != 0 {
		t.Fatalf("empty IP must not be tracked, tracked=%d", n)
	}
}

func TestConcurrentUse(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				inspect(t, m, browserReq(fmt.Sprintf("203.0.113.%d", g%3),
					fmt.Sprintf("/path-%d", i%20)))
			}
		}(g)
	}
	wg.Wait()
}

func TestNilRequestContext(t *testing.T) {
	m := New()
	d := m.Inspect(context.Background(), nil)
	if d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("nil rc: %+v, want allow/0", d)
	}
}
