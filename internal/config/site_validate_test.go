package config

// Validation matrix for the nginx-semantics site extension, plus a
// full JSON load exercising the new fields end to end.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func validateSiteConfig(site core.Site) error {
	cfg := Defaults()
	cfg.Zones = []core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{site}}}
	return cfg.Validate()
}

func TestSiteNginxValidationMatrix(t *testing.T) {
	base := func() core.Site {
		return core.Site{Host: "example.com", Upstream: "http://127.0.0.1:18080"}
	}
	valid := map[string]func(*core.Site){
		"plain upstream": func(s *core.Site) {},
		"upstreams weighted backup": func(s *core.Site) {
			s.Upstream = ""
			s.Upstreams = []core.UpstreamServer{
				{URL: "http://127.0.0.1:18080", Weight: 3},
				{URL: "http://127.0.0.1:18081", Backup: true, MaxFails: 3, FailTimeoutSeconds: 30},
			}
		},
		"root only": func(s *core.Site) {
			s.Upstream = ""
			s.Root = "/var/www/html"
		},
		"return only": func(s *core.Site) {
			s.Upstream = ""
			s.Return = &core.ReturnRule{Code: 301, URL: "https://example.com$request_uri"}
		},
		"locations only": func(s *core.Site) {
			s.Upstream = ""
			s.Locations = []core.Location{{Path: "/api/", Upstream: "http://127.0.0.1:19090"}}
		},
		"full location": func(s *core.Site) {
			s.Locations = []core.Location{{
				Path: `^/api/.*\.json$`, Modifier: "~",
				SiteOptions: core.SiteOptions{
					AddHeaders:         []core.HeaderKV{{Name: "X-A", Value: "$host $http_x_in"}},
					ProxySetHeaders:    []core.HeaderKV{{Name: "X-Real-IP", Value: "$remote_addr"}},
					ClientMaxBodyBytes: 1 << 20,
					Rewrites:           []core.RewriteRule{{Pattern: "^/api/(.*)$", Replacement: "/v2/$1", Flag: "break"}},
				},
			}}
		},
		"gzip expires auth limits": func(s *core.Site) {
			s.Gzip = &core.GzipOptions{Enabled: true, Types: []string{"text/html", "application/json"}, MinLength: 1024, CompLevel: 6}
			s.Expires = "modified 30d"
			s.AuthBasic = &core.AuthBasicOptions{Realm: "R", HtpasswdFile: "/etc/yingshield/.htpasswd"}
			s.LimitReq = &core.LimitReqOptions{Zone: "one", RatePerSecond: 10, Burst: 20, NoDelay: true}
			s.LimitConn = &core.LimitConnOptions{Zone: "conn", Max: 10}
			s.AccessRules = []core.AccessRule{{Action: "allow", CIDR: "10.0.0.0/8"}, {Action: "deny", CIDR: "all"}}
			s.ErrorPages = []core.ErrorPage{{Codes: []int{404}, URI: "/404.html"}}
			s.Proxy = &core.ProxyOptions{
				NextUpstream: []string{"error", "timeout", "http_502"},
				HTTPVersion:  "1.1",
			}
			s.ProxyTimeouts = core.ProxyTimeouts{ConnectSeconds: 5, ReadSeconds: 60, SendSeconds: 60}
		},
		"try_files with root": func(s *core.Site) {
			s.Root = "/var/www"
			s.TryFiles = []string{"$uri", "$uri/", "/index.html"}
		},
		"real ip": func(s *core.Site) {
			s.RealIPHeader = "X-Forwarded-For"
			s.SetRealIPFrom = []string{"10.0.0.0/8"}
		},
	}
	for name, mutate := range valid {
		site := base()
		mutate(&site)
		if err := validateSiteConfig(site); err != nil {
			t.Errorf("valid %q rejected: %v", name, err)
		}
	}

	invalid := map[string]struct {
		mutate func(*core.Site)
		want   string
	}{
		"no action": {
			func(s *core.Site) { s.Upstream = "" },
			"no action",
		},
		"weight too big": {
			func(s *core.Site) {
				s.Upstreams = []core.UpstreamServer{{URL: "http://127.0.0.1:18081", Weight: 101}}
			},
			"weight",
		},
		"upstream loop in pool": {
			func(s *core.Site) {
				s.Upstreams = []core.UpstreamServer{{URL: "http://127.0.0.1:8080"}}
			},
			"proxy loop",
		},
		"bad modifier": {
			func(s *core.Site) {
				s.Locations = []core.Location{{Path: "/x/", Modifier: "!="}}
			},
			"modifier",
		},
		"prefix without slash": {
			func(s *core.Site) {
				s.Locations = []core.Location{{Path: "api/"}}
			},
			"must start with /",
		},
		"bad regex location": {
			func(s *core.Site) {
				s.Locations = []core.Location{{Path: "^/([", Modifier: "~"}}
			},
			"not a valid regex",
		},
		"duplicate location": {
			func(s *core.Site) {
				s.Locations = []core.Location{{Path: "/api/"}, {Path: "/api/"}}
			},
			"duplicate location",
		},
		"relative root": {
			func(s *core.Site) { s.Root = "var/www" },
			"absolute path",
		},
		"try_files named location": {
			func(s *core.Site) {
				s.Root = "/var/www"
				s.TryFiles = []string{"$uri", "@fallback"}
			},
			"named locations",
		},
		"try_files without root": {
			func(s *core.Site) { s.TryFiles = []string{"$uri", "=404"} },
			"requires a root",
		},
		"unknown variable": {
			func(s *core.Site) {
				s.AddHeaders = []core.HeaderKV{{Name: "X-A", Value: "$nonsense"}}
			},
			"unknown variable",
		},
		"capture in header": {
			func(s *core.Site) {
				s.AddHeaders = []core.HeaderKV{{Name: "X-A", Value: "$1"}}
			},
			"capture",
		},
		"hop by hop header": {
			func(s *core.Site) {
				s.ProxySetHeaders = []core.HeaderKV{{Name: "Content-Length", Value: "5"}}
			},
			"hop-by-hop",
		},
		"bad header name": {
			func(s *core.Site) {
				s.AddHeaders = []core.HeaderKV{{Name: "Bad Name", Value: "x"}}
			},
			"not a valid HTTP header name",
		},
		"header CRLF": {
			func(s *core.Site) {
				s.AddHeaders = []core.HeaderKV{{Name: "X-A", Value: "a\r\nInjected: 1"}}
			},
			"control characters",
		},
		"return url with 200": {
			func(s *core.Site) {
				s.Return = &core.ReturnRule{Code: 200, URL: "/there"}
			},
			"3xx",
		},
		"rewrite bad flag": {
			func(s *core.Site) {
				s.Rewrites = []core.RewriteRule{{Pattern: "^/a$", Replacement: "/b", Flag: "sideways"}}
			},
			"flag",
		},
		"rewrite capture out of range": {
			func(s *core.Site) {
				s.Rewrites = []core.RewriteRule{{Pattern: "^/a/(.*)$", Replacement: "/b/$2"}}
			},
			"capture $2",
		},
		"body limit negative": {
			func(s *core.Site) { s.ClientMaxBodyBytes = -1 },
			"client_max_body_bytes",
		},
		"timeout too big": {
			func(s *core.Site) { s.ProxyTimeouts.ReadSeconds = 999999 },
			"read_seconds",
		},
		"bad expires": {
			func(s *core.Site) { s.Expires = "next week" },
			"expires",
		},
		"bad access cidr": {
			func(s *core.Site) {
				s.AccessRules = []core.AccessRule{{Action: "deny", CIDR: "999.0.0.0/8"}}
			},
			"cidr",
		},
		"auth without users": {
			func(s *core.Site) {
				s.AuthBasic = &core.AuthBasicOptions{Realm: "R"}
			},
			"htpasswd_file",
		},
		"auth plaintext password": {
			func(s *core.Site) {
				s.AuthBasic = &core.AuthBasicOptions{Realm: "R", Users: []core.BasicUser{
					{Username: "a", PasswordHash: "plaintext"},
				}}
			},
			"unsupported password hash",
		},
		"error page named location": {
			func(s *core.Site) {
				s.ErrorPages = []core.ErrorPage{{Codes: []int{404}, URI: "@fallback"}}
			},
			"named locations",
		},
		"limit req bad rate": {
			func(s *core.Site) {
				s.LimitReq = &core.LimitReqOptions{RatePerSecond: 0}
			},
			"rate_per_second",
		},
		"real ip without trusted": {
			func(s *core.Site) { s.RealIPHeader = "X-Forwarded-For" },
			"set_real_ip_from is empty",
		},
		"ssl protocol too old": {
			func(s *core.Site) { s.SSLProtocols = []string{"TLSv1.1"} },
			"refused",
		},
		"bad cipher": {
			func(s *core.Site) { s.SSLCiphers = []string{"HIGH:!aNULL"} },
			"not a Go TLS cipher suite",
		},
		"next upstream bad value": {
			func(s *core.Site) {
				s.Proxy = &core.ProxyOptions{NextUpstream: []string{"whenever"}}
			},
			"next_upstream",
		},
		"gzip bad level": {
			func(s *core.Site) {
				s.Gzip = &core.GzipOptions{Enabled: true, CompLevel: 42}
			},
			"comp_level",
		},
		"conflicting limit zone": {
			func(s *core.Site) {
				s.LimitReq = &core.LimitReqOptions{Zone: "one", RatePerSecond: 10}
				s.Locations = []core.Location{{Path: "/x/", SiteOptions: core.SiteOptions{
					LimitReq: &core.LimitReqOptions{Zone: "one", RatePerSecond: 5},
				}}}
			},
			"conflicting",
		},
	}
	for name, tc := range invalid {
		site := base()
		tc.mutate(&site)
		err := validateSiteConfig(site)
		if err == nil {
			t.Errorf("invalid %q accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("invalid %q error %q does not mention %q", name, err, tc.want)
		}
	}
}

func TestLoadNginxSiteJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{
		"listen": ":18080",
		"panel_listen": "127.0.0.1:18081",
		"zones": [{
			"zone": "example.com",
			"sites": [{
				"host": "example.com",
				"upstreams": [
					{"url": "http://127.0.0.1:19001", "weight": 3},
					{"url": "http://127.0.0.1:19002", "backup": true}
				],
				"root": "/var/www/html",
				"client_max_body_bytes": 1048576,
				"add_headers": [{"name": "X-Frame-Options", "value": "DENY"}],
				"proxy_timeouts": {"connect_seconds": 5, "read_seconds": 60},
				"gzip": {"enabled": true, "types": ["text/html"], "min_length": 1024},
				"locations": [
					{"path": "/api/", "upstream": "http://127.0.0.1:19003",
					 "proxy_set_headers": [{"name": "X-Real-IP", "value": "$remote_addr"}],
					 "proxy": {"cache": true, "cache_valid_seconds": 60}},
					{"path": "/", "try_files": ["$uri", "$uri/", "/index.html"]}
				]
			}]
		}]
	}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	site := cfg.Zones[0].Sites[0]
	if len(site.Upstreams) != 2 || site.Upstreams[0].Weight != 3 || !site.Upstreams[1].Backup {
		t.Errorf("upstreams parsed wrong: %+v", site.Upstreams)
	}
	if len(site.Locations) != 2 || site.Locations[0].Proxy == nil ||
		site.Locations[0].Proxy.Cache == nil || !*site.Locations[0].Proxy.Cache {
		t.Errorf("locations parsed wrong: %+v", site.Locations)
	}
	// Case-variant key must be rejected by the strict scanner.
	bad := strings.Replace(data, `"client_max_body_bytes"`, `"Client_Max_Body_Bytes"`, 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("case-variant key accepted")
	}
}
