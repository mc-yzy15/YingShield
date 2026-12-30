package config

import (
	"fmt"
	"strings"
	"testing"
)

// Regression tests for ZL-02 / C-02 / C-03: wildcard, empty, invalid
// and duplicate entries must be filtered (duplicate zones merged)
// before the 1-zone / 10-hostname quotas are applied, and invalid
// entries are rejected one by one with a warning instead of failing
// the whole config. A kept site's upstream format stays fatal.

func loadOK(t *testing.T, content string) *Config {
	t.Helper()
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("config must load with per-entry rejections, got %v\n%s", err, content)
	}
	return cfg
}

func warningsContain(t *testing.T, cfg *Config, subs ...string) {
	t.Helper()
	joined := strings.Join(cfg.Warnings, "\n")
	for _, sub := range subs {
		if !strings.Contains(joined, sub) {
			t.Errorf("warnings %q do not contain %q", cfg.Warnings, sub)
		}
	}
}

func keptHosts(cfg *Config) []string {
	var hosts []string
	for _, z := range cfg.Zones {
		for _, s := range z.Sites {
			hosts = append(hosts, s.Host)
		}
	}
	return hosts
}

// A wildcard zone listed first must not eat the single zone slot.
func TestWildcardZoneFirstDoesNotSqueezeOutLegalZone(t *testing.T) {
	cfg := loadOK(t, `{"zones":[
		{"zone":"*.example.com","sites":[{"host":"www.example.com","upstream":"http://127.0.0.1:18080"}]},
		{"zone":"other.com","sites":[{"host":"other.com","upstream":"http://127.0.0.1:18080"}]}
	]}`)
	if len(cfg.Zones) != 1 || cfg.Zones[0].Zone != "other.com" {
		t.Fatalf("kept zones=%+v, want only other.com", cfg.Zones)
	}
	if got := keptHosts(cfg); len(got) != 1 || got[0] != "other.com" {
		t.Fatalf("kept hosts=%v, want [other.com]", got)
	}
	if len(cfg.Warnings) != 1 {
		t.Fatalf("warnings=%v, want 1 wildcard rejection", cfg.Warnings)
	}
	warningsContain(t, cfg, "wildcard zone")
}

// Empty and invalid zones listed first are rejected individually;
// the later legal zone keeps working instead of the load failing.
func TestEmptyAndInvalidZoneFirstDoNotFailLoad(t *testing.T) {
	for name, badZone := range map[string]string{
		"empty":          ``,
		"public suffix":  `com`,
		"subdomain zone": `api.example.com`,
		"invalid name":   `exa mple.com`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := loadOK(t, fmt.Sprintf(`{"zones":[
				{"zone":%q,"sites":[{"host":"www.example.com","upstream":"http://127.0.0.1:18080"}]},
				{"zone":"other.com","sites":[{"host":"other.com","upstream":"http://127.0.0.1:18080"}]}
			]}`, badZone))
			if len(cfg.Zones) != 1 || cfg.Zones[0].Zone != "other.com" || len(cfg.Zones[0].Sites) != 1 {
				t.Fatalf("kept zones=%+v, want other.com with its site", cfg.Zones)
			}
			if len(cfg.Warnings) != 1 {
				t.Fatalf("warnings=%v, want 1 rejection", cfg.Warnings)
			}
			warningsContain(t, cfg, "rejected zone")
		})
	}
	// Only a bad zone: loads with zero zones and a warning.
	cfg := loadOK(t, `{"zones":[{"zone":"","sites":[]}]}`)
	if len(cfg.Zones) != 0 || len(cfg.Warnings) != 1 {
		t.Fatalf("zones=%+v warnings=%v, want 0 zones, 1 warning", cfg.Zones, cfg.Warnings)
	}
}

// The same zone split across entries (case / trailing-dot variants)
// is merged, so its sites are not lost to the zone quota.
func TestDuplicateZonesMerged(t *testing.T) {
	cfg := loadOK(t, `{"zones":[
		{"zone":"example.com","sites":[]},
		{"zone":"EXAMPLE.com.","sites":[{"host":"www.example.com","upstream":"http://127.0.0.1:18080"}]}
	]}`)
	if len(cfg.Zones) != 1 || len(cfg.Zones[0].Sites) != 1 || cfg.Zones[0].Sites[0].Host != "www.example.com" {
		t.Fatalf("kept zones=%+v, want example.com with www site merged in", cfg.Zones)
	}
	warningsContain(t, cfg, "merged duplicate zone")

	// A duplicate of the kept zone merges even when another zone in
	// between is rejected as over-limit.
	cfg = loadOK(t, `{"zones":[
		{"zone":"example.com","sites":[{"host":"a.example.com","upstream":"http://127.0.0.1:18080"}]},
		{"zone":"other.com","sites":[{"host":"other.com","upstream":"http://127.0.0.1:18080"}]},
		{"zone":"Example.COM","sites":[{"host":"b.example.com","upstream":"http://127.0.0.1:18080"}]}
	]}`)
	if len(cfg.Zones) != 1 || cfg.Zones[0].Zone != "example.com" {
		t.Fatalf("kept zones=%+v, want only example.com", cfg.Zones)
	}
	if got := keptHosts(cfg); len(got) != 2 || got[0] != "a.example.com" || got[1] != "b.example.com" {
		t.Fatalf("kept hosts=%v, want [a.example.com b.example.com]", got)
	}
	if len(cfg.Warnings) != 2 {
		t.Fatalf("warnings=%v, want merge + over-limit zone", cfg.Warnings)
	}
}

func siteJSON(host string) string {
	return fmt.Sprintf(`{"host":%q,"upstream":"http://127.0.0.1:18080"}`, host)
}

func zoneJSON(sites ...string) string {
	return `{"zones":[{"zone":"example.com","sites":[` + strings.Join(sites, ",") + `]}]}`
}

func uniqueSites(n int) []string {
	sites := make([]string, n)
	for i := range sites {
		sites[i] = siteJSON(fmt.Sprintf("s%d.example.com", i))
	}
	return sites
}

// A duplicate site entry must not consume a hostname slot or fail
// the load, wherever it sits in the list.
func TestDuplicateSiteDoesNotEatQuotaOrFailLoad(t *testing.T) {
	dup := siteJSON("S0.example.com.") // same host as s0, respelled
	for name, sites := range map[string][]string{
		"duplicate second": append([]string{siteJSON("s0.example.com"), dup}, uniqueSites(MaxSites)[1:]...),
		"duplicate last":   append(uniqueSites(MaxSites), dup),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := loadOK(t, zoneJSON(sites...))
			if got := keptHosts(cfg); len(got) != MaxSites {
				t.Fatalf("kept hosts=%v, want all %d unique sites", got, MaxSites)
			}
			if len(cfg.Warnings) != 1 {
				t.Fatalf("warnings=%v, want 1 duplicate rejection", cfg.Warnings)
			}
			warningsContain(t, cfg, "duplicate site")
		})
	}
	// 10 unique + 1 duplicate + 1 more unique: the duplicate is
	// rejected as a duplicate, the 11th unique as over-limit, and
	// the config still loads (C-03).
	sites := append(uniqueSites(MaxSites), dup, siteJSON("extra.example.com"))
	cfg := loadOK(t, zoneJSON(sites...))
	if got := keptHosts(cfg); len(got) != MaxSites {
		t.Fatalf("kept hosts=%v, want %d", got, MaxSites)
	}
	if len(cfg.Warnings) != 2 {
		t.Fatalf("warnings=%v, want duplicate + over-limit", cfg.Warnings)
	}
	warningsContain(t, cfg, "duplicate site", "extra.example.com")
}

// Invalid sites inside the quota are rejected one by one; valid
// sites after them still fill the quota. Same content with the bad
// entries beyond the quota keeps the same sites.
func TestInvalidSitesRejectedIndividually(t *testing.T) {
	bad := []string{
		siteJSON("b.other.com"),      // outside the zone
		siteJSON("example.com:8080"), // port in host
		siteJSON(""),                 // empty host
		siteJSON("*.example.com"),    // wildcard
		siteJSON("bad_host!.example.com"),
	}
	front := append(append([]string{}, bad...), uniqueSites(MaxSites)...)
	back := append(uniqueSites(MaxSites), bad...)
	var want []string
	for name, sites := range map[string][]string{"bad first": front, "bad last": back} {
		t.Run(name, func(t *testing.T) {
			cfg := loadOK(t, zoneJSON(sites...))
			got := keptHosts(cfg)
			if len(got) != MaxSites {
				t.Fatalf("kept hosts=%v, want %d valid sites", got, MaxSites)
			}
			if want == nil {
				want = got
			} else if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("kept hosts depend on bad-entry position: %v vs %v", got, want)
			}
			if len(cfg.Warnings) != len(bad) {
				t.Fatalf("warnings=%v, want %d rejections", cfg.Warnings, len(bad))
			}
		})
	}
	// Only a bad site: zone survives with no sites, load succeeds.
	cfg := loadOK(t, zoneJSON(siteJSON("b.other.com")))
	if len(cfg.Zones) != 1 || len(cfg.Zones[0].Sites) != 0 || len(cfg.Warnings) != 1 {
		t.Fatalf("zones=%+v warnings=%v, want empty zone + 1 warning", cfg.Zones, cfg.Warnings)
	}
}

// Upstream format errors of kept sites remain fatal, but a bad
// upstream on an entry already rejected (duplicate / over-limit /
// wildcard) does not take the whole config down.
func TestUpstreamErrorsStayFatalForKeptSitesOnly(t *testing.T) {
	if _, err := Load(writeConfig(t, zoneJSON(
		siteJSON("a.example.com"),
		`{"host":"b.example.com","upstream":"ftp://127.0.0.1"}`,
	))); err == nil {
		t.Fatal("bad upstream on a kept site must fail the load")
	}
	cfg := loadOK(t, zoneJSON(
		siteJSON("a.example.com"),
		`{"host":"A.example.com","upstream":"ftp://127.0.0.1"}`, // duplicate: rejected first
		`{"host":"*.example.com","upstream":"ftp://127.0.0.1"}`, // wildcard: rejected first
	))
	if got := keptHosts(cfg); len(got) != 1 || got[0] != "a.example.com" {
		t.Fatalf("kept hosts=%v, want [a.example.com]", got)
	}
	if len(cfg.Warnings) != 2 {
		t.Fatalf("warnings=%v, want duplicate + wildcard", cfg.Warnings)
	}
}
