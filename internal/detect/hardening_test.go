package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Appending a static extension must not hide a sensitive probe.
func TestStaticExtensionBypass(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	var lastScore int
	for _, p := range []string{"/.env.css", "/.git/config.js", "/wp-admin/x.png", "/phpmyadmin/y.svg", "/backup.sql.css"} {
		lastScore = inspect(t, m, browserReq("203.0.113.50", p)).Score
	}
	if lastScore < 30 {
		t.Fatalf("static-suffix probes score=%d, want sensitive enumeration >=30", lastScore)
	}
	// Genuine static assets still score zero.
	d := inspect(t, m, browserReq("203.0.113.51", "/assets/app.css"))
	if d.Score != 0 {
		t.Fatalf("real static asset score=%d reason=%q, want 0", d.Score, d.Reason)
	}
}

func TestEncodedAndParamEvasion(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	for _, p := range []string{"/%252eenv", "/.env;x", "/foo/../.env", `\.env`} {
		d := inspect(t, m, browserReq("203.0.113.52", p))
		if d.Score == 0 {
			t.Fatalf("evasion path %q scored 0", p)
		}
	}
}

// Probes spaced beyond the 2m window must still accumulate.
func TestSlowProbing(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	paths := []string{"/.env", "/.git/config", "/wp-admin/", "/phpmyadmin/", "/backup.sql", "/admin", "/actuator/env", "/.aws/credentials"}
	var dScore int
	var reason string
	for _, p := range paths {
		d := inspect(t, m, browserReq("203.0.113.53", p))
		dScore, reason = d.Score, d.Reason
		clock.Advance(3 * time.Minute) // each probe outside prior window
	}
	if !strings.Contains(reason, "slow-probed") || dScore < 35 {
		t.Fatalf("slow probing score=%d reason=%q, want slow-probed >=35", dScore, reason)
	}
}

// Many distinct UAs behind one IP (NAT) discount velocity; a single
// UA at the same velocity does not get the discount.
func TestSharedIPDiscount(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	var natScore, soloScore int
	for i := 0; i < 65; i++ {
		clock.Advance(100 * time.Millisecond)
		ua := fmt.Sprintf("Mozilla/5.0 (Device %d) Chrome/131.0", i%16)
		h := map[string][]string{"Accept-Language": {"zh-CN"}}
		natScore = inspect(t, m, req("203.0.113.54", "/search", ua, h)).Score
		soloScore = inspect(t, m, browserReq("203.0.113.55", "/search")).Score
	}
	if soloScore < 30 {
		t.Fatalf("solo velocity score=%d, want >=30", soloScore)
	}
	if natScore >= soloScore {
		t.Fatalf("NAT score=%d not discounted vs solo %d", natScore, soloScore)
	}
}

// Garbage ClientIP must not create tracked state (key churn).
func TestInvalidIPNotTracked(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	for i := 0; i < 100; i++ {
		inspect(t, m, browserReq(fmt.Sprintf("garbage-%d-%s", i, strings.Repeat("x", 500)), "/"))
	}
	if len(m.ips) != 0 {
		t.Fatalf("tracked %d invalid IPs, want 0", len(m.ips))
	}
	// Sensitive probe from invalid IP still scores statelessly.
	if d := inspect(t, m, browserReq("not-an-ip", "/.env")); d.Score == 0 {
		t.Fatal("sensitive probe from invalid IP scored 0")
	}
}

// Clock stepping backwards must not break scoring or panic.
func TestClockBackwards(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := newTestModule(clock)
	inspect(t, m, browserReq("203.0.113.56", "/.env"))
	clock.Advance(-time.Hour)
	d := inspect(t, m, browserReq("203.0.113.56", "/.git/config"))
	if d.Score == 0 {
		t.Fatal("score 0 after clock step backwards")
	}
}

// IP churn stays bounded and eviction works at capacity.
func TestIPChurnBounded(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m := NewWithConfig(Config{Now: clock.Now, MaxIPs: 100, MaxEventsPerIP: 4})
	for i := 0; i < 5000; i++ {
		clock.Advance(time.Millisecond)
		inspect(t, m, browserReq(fmt.Sprintf("198.51.%d.%d", i/256, i%256), "/"))
	}
	if len(m.ips) > 100 {
		t.Fatalf("tracked %d IPs, want <=100", len(m.ips))
	}
}

func TestConfigHardCaps(t *testing.T) {
	m := NewWithConfig(Config{MaxIPs: 10_000_000, MaxEventsPerIP: 1_000_000})
	if m.cfg.MaxIPs > 100000 || m.cfg.MaxEventsPerIP > 1024 {
		t.Fatalf("caps not applied: %+v", m.cfg)
	}
}
