package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func cfgWith(zone string, sites ...core.Site) *Config {
	cfg := Defaults()
	cfg.Zones = []core.ZoneConfig{{Zone: zone, Sites: sites}}
	return cfg
}

func site(host, upstream string) core.Site { return core.Site{Host: host, Upstream: upstream} }

// A public suffix or subdomain as "zone" must not smuggle multiple
// registrable domains into the single Community zone slot.
func TestZoneMustBeRegistrable(t *testing.T) {
	for _, zone := range []string{"com", "com.cn", "co.uk", "github.io", "blogspot.com", "api.example.com", "cn"} {
		cfg := cfgWith(zone, site("www."+zone, "http://127.0.0.1:18080"))
		if err := cfg.Validate(); err == nil {
			t.Errorf("zone %q must be rejected", zone)
		}
	}
	for _, zone := range []string{"example.com", "example.com.cn", "user.github.io", "localhost", "nas", "203.0.113.10", "::1"} {
		host := zone
		if zone == "localhost" {
			host = "api.localhost"
		}
		cfg := cfgWith(zone, site(host, "http://127.0.0.1:18080"))
		if err := cfg.Validate(); err != nil {
			t.Errorf("zone %q should validate: %v", zone, err)
		}
	}
}

// Equivalent spellings of one host are one site, not two.
func TestCanonicalDuplicates(t *testing.T) {
	cfg := cfgWith("Example.COM.",
		site("API.example.com.", "http://127.0.0.1:18080"),
		site("api.example.com", "http://127.0.0.1:18081"))
	if err := cfg.Validate(); err == nil {
		t.Fatal("trailing-dot duplicate host must be rejected")
	}
	cfg = cfgWith("[0:0:0:0:0:0:0:1]", site("::1", "http://127.0.0.1:18080"))
	if err := cfg.Validate(); err != nil {
		t.Fatalf("bracketed IPv6 zone should canonicalise: %v", err)
	}
	if cfg.Zones[0].Zone != "::1" {
		t.Fatalf("zone not canonicalised: %q", cfg.Zones[0].Zone)
	}
}

// inet_aton IP spellings are not hostnames.
func TestNumericIPFormsRejected(t *testing.T) {
	for _, bad := range []string{"127.1", "0177.0.0.1", "0x7f000001", "2130706433", "127.000.0.1", "example.123"} {
		if err := cfgWith(bad, site(bad, "http://127.0.0.1:18080")).Validate(); err == nil {
			t.Errorf("zone/host %q must be rejected", bad)
		}
		if err := cfgWith("example.com", site("example.com", "http://"+bad+":18080")).Validate(); err == nil {
			t.Errorf("upstream host %q must be rejected", bad)
		}
	}
}

func TestPanelListenRequiredAndOverlap(t *testing.T) {
	cfg := Defaults()
	cfg.PanelListen = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty panel_listen must be rejected (would bind :80 on all interfaces)")
	}
	for _, pair := range [][2]string{
		{":8080", "0.0.0.0:8080"},
		{":8080", "[::]:8080"},
		{"127.0.0.1:8080", "localhost:8080"},
		{"localhost:8080", "[::1]:8080"},
	} {
		cfg = Defaults()
		cfg.Listen, cfg.PanelListen = pair[0], pair[1]
		if err := cfg.Validate(); err == nil {
			t.Errorf("listen %q panel %q overlap must be rejected", pair[0], pair[1])
		}
	}
	cfg = Defaults()
	cfg.Listen, cfg.PanelListen = "127.0.0.1:8080", "[::1]:8080"
	if err := cfg.Validate(); err != nil {
		t.Errorf("distinct loopback families same port should validate: %v", err)
	}
}

// A non-loopback panel without a token must refuse to start: the
// panel discloses client IPs, probed paths and block reasons, and a
// forged "Host: localhost" header is not access control. Loopback
// panels may run tokenless; a token that is set must be >= 16 chars.
func TestPanelTokenRequiredOffLoopback(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:8081", "127.0.0.2:8081", "[::1]:8081", "localhost:8081", "panel.localhost:8081"} {
		cfg := Defaults()
		cfg.PanelListen = listen
		if err := cfg.Validate(); err != nil {
			t.Errorf("loopback panel %q without token should validate: %v", listen, err)
		}
	}
	for _, listen := range []string{"0.0.0.0:8081", "[::]:8081", ":8081", "192.168.1.10:8081", "203.0.113.10:8081", "panel.internal:8081"} {
		cfg := Defaults()
		cfg.PanelListen = listen
		err := cfg.Validate()
		if err == nil {
			t.Errorf("non-loopback panel %q without token must be rejected", listen)
		} else if !strings.Contains(err.Error(), "panel_token") {
			t.Errorf("non-loopback panel %q error should name panel_token: %v", listen, err)
		}
		cfg.PanelToken = "0123456789abcdef" // exactly 16
		if err := cfg.Validate(); err != nil {
			t.Errorf("non-loopback panel %q with 16-char token should validate: %v", listen, err)
		}
	}
	// Short or whitespace-padded tokens are rejected wherever the
	// panel listens; a single space must not count as "set".
	for _, token := range []string{"x", "0123456789abcde", " ", "                ", " 0123456789abcdef ", "0123456789abcdef\n"} {
		for _, listen := range []string{"127.0.0.1:8081", "0.0.0.0:8081"} {
			cfg := Defaults()
			cfg.PanelListen = listen
			cfg.PanelToken = token
			if err := cfg.Validate(); err == nil {
				t.Errorf("panel %q token %q must be rejected", listen, token)
			}
		}
	}
}

func TestUpstreamValidation(t *testing.T) {
	bad := []string{
		"http://:18080",                 // empty host
		"http://127.0.0.1:99999",        // port out of range
		"http://127.0.0.1:0",            // port zero
		"http://münchen.de:18080",       // unicode IDN, want punycode
		"http://127.0.0.1:18080/?",      // empty query
		"http://127.0.0.1:18080/#",      // empty fragment
		"http://127.0.0.1:8080",         // own listen port: proxy loop
		"http://localhost:8081",         // panel port: would publish panel
		"http://[::1]:8081",             // panel via IPv6 loopback
		"http://0.0.0.0:8080",           // unspecified self
		"http://user@127.0.0.1:18080",   // credentials
		"http://127.0.0.1:18080\\@evil", // backslash confusion
	}
	for _, up := range bad {
		if err := cfgWith("example.com", site("example.com", up)).Validate(); err == nil {
			t.Errorf("upstream %q must be rejected", up)
		}
	}
	good := []string{
		"http://127.0.0.1:18080",       // private origin is the normal case
		"http://10.0.0.2:9443/app",     // LAN origin with path
		"http://origin_host:18080",     // internal underscore hostname
		"https://xn--mnchen-3ya.de",    // punycode IDN
		"http://[::1]:18080",           // IPv6 loopback origin, other port
		"https://example.com.",         // trailing-dot FQDN
		"http://169.254.169.254:18080", // operator-chosen; not blocked
	}
	for _, up := range good {
		if err := cfgWith("example.com", site("example.com", up)).Validate(); err != nil {
			t.Errorf("upstream %q should validate: %v", up, err)
		}
	}
}

func TestSecretWhitespace(t *testing.T) {
	cfg := Defaults()
	cfg.ChallengeSecret = strings.Repeat(" ", 20)
	if err := cfg.Validate(); err == nil {
		t.Fatal("whitespace-only secret must be rejected")
	}
	cfg.ChallengeSecret = " 0123456789abcdef "
	if err := cfg.Validate(); err == nil {
		t.Fatal("secret with surrounding whitespace must be rejected")
	}
}

func TestLoadOversize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", maxConfigBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("oversize config must be rejected")
	}
}

func TestLoadRejectsOverLimitCreationsOnly(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/yingshield.json"
	sites := ""
	for i := 0; i < 12; i++ {
		if i > 0 {
			sites += ","
		}
		sites += `{"host":"h` + string(rune('a'+i)) + `.example.com","upstream":"http://127.0.0.1:3000"}`
	}
	body := `{"zones":[{"zone":"example.com","sites":[` + sites + `]},{"zone":"other.com","sites":[{"host":"other.com","upstream":"http://127.0.0.1:3000"}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("over-limit config must load with rejections, got %v", err)
	}
	if len(cfg.Zones) != 1 || len(cfg.Zones[0].Sites) != MaxSites {
		t.Fatalf("kept zones=%d sites=%d, want 1/%d", len(cfg.Zones), len(cfg.Zones[0].Sites), MaxSites)
	}
	if len(cfg.Warnings) != 3 { // 2 extra sites + 1 extra zone
		t.Fatalf("warnings=%v, want 3 rejections", cfg.Warnings)
	}
}
