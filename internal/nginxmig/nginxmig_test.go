package nginxmig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustParse(t *testing.T, conf string) *Report {
	t.Helper()
	rep, err := Parse([]byte(conf), t.TempDir())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return rep
}

func findSite(t *testing.T, rep *Report, host string) SiteDetail {
	t.Helper()
	for _, s := range rep.Sites {
		if s.Host == host {
			return s
		}
	}
	t.Fatalf("site %q not found in %+v", host, rep.Sites)
	return SiteDetail{}
}

func hasNote(notes []DirectiveNote, directive string) bool {
	for _, n := range notes {
		if n.Directive == directive {
			return true
		}
	}
	return false
}

func warningsContain(rep *Report, substr string) bool {
	for _, w := range rep.Warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

// A BaoTa-panel-style configuration: http defaults, gzip, a PHP site
// with fastcgi, static-file location with expires, logs.
func TestBaoTaStyleConfig(t *testing.T) {
	rep := mustParse(t, `
user www www;
worker_processes auto;
error_log /www/wwwlogs/nginx_error.log crit;
pid /www/server/nginx/logs/nginx.pid;
events { worker_connections 51200; use epoll; multi_accept on; }
http {
    include mime.types;
    default_type application/octet-stream;
    server_names_hash_bucket_size 512;
    client_header_buffer_size 32k;
    large_client_header_buffers 4 32k;
    client_max_body_size 50m;
    sendfile on;
    tcp_nopush on;
    keepalive_timeout 60;
    gzip on;
    gzip_min_length 1k;
    gzip_buffers 4 16k;
    gzip_http_version 1.1;
    gzip_comp_level 2;
    gzip_types text/plain application/javascript application/x-javascript text/css application/xml text/javascript application/x-httpd-php image/jpeg image/gif image/png;
    gzip_vary on;
    gzip_proxied expired no-cache no-store private auth;
    gzip_disable "MSIE [1-6]\.";
    server_tokens off;
    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn_zone $server_name zone=perserver:10m;
    server {
        listen 80;
        listen 443 ssl http2;
        server_name example.com www.example.com;
        index index.php index.html index.htm default.php;
        root /www/wwwroot/example;
        ssl_certificate /www/server/panel/vhost/cert/example/fullchain.pem;
        ssl_certificate_key /www/server/panel/vhost/cert/example/privkey.pem;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_ciphers EECDH+CHACHA20:EECDH+AES128:RSA+AES128:!aNULL:!MD5:!DSS;
        ssl_prefer_server_ciphers on;
        ssl_session_cache shared:SSL:10m;
        ssl_session_timeout 10m;
        add_header Strict-Transport-Security "max-age=31536000";
        error_page 404 /404.html;
        location / {
            try_files $uri $uri/ /index.php?$query_string;
        }
        location ~ [^/]\.php(/|$) {
            fastcgi_pass unix:/tmp/php-cgi-74.sock;
            fastcgi_index index.php;
            include fastcgi.conf;
        }
        location ~ .*\.(gif|jpg|jpeg|png|bmp|swf)$ {
            expires 30d;
            access_log off;
        }
        location ~ .*\.(js|css)?$ {
            expires 12h;
            access_log off;
        }
        access_log /www/wwwlogs/example.log;
        error_log /www/wwwlogs/example.error.log;
    }
}
`)
	if len(rep.Zones) != 1 || rep.Zones[0].Zone != "example.com" {
		t.Fatalf("zones = %+v", rep.Zones)
	}
	if len(rep.Zones[0].Sites) != 2 {
		t.Fatalf("sites = %d, want 2", len(rep.Zones[0].Sites))
	}
	site := findSite(t, rep, "www.example.com")
	if !site.SSL || len(site.Listens) != 2 || site.Listens[1].Port != 443 || !site.Listens[1].HTTP2 {
		t.Errorf("listen/ssl = %+v ssl=%v", site.Listens, site.SSL)
	}
	if site.CertFile != "/www/server/panel/vhost/cert/example/fullchain.pem" ||
		site.KeyFile != "/www/server/panel/vhost/cert/example/privkey.pem" {
		t.Errorf("cert paths = %q %q", site.CertFile, site.KeyFile)
	}
	opts := site.Site.SiteOptions
	if opts.Root != "/www/wwwroot/example" || opts.ClientMaxBodyBytes != 50<<20 {
		t.Errorf("root/body = %q %d", opts.Root, opts.ClientMaxBodyBytes)
	}
	if opts.Gzip == nil || !opts.Gzip.Enabled || opts.Gzip.CompLevel != 2 || len(opts.Gzip.Types) != 10 {
		t.Errorf("gzip = %+v", opts.Gzip)
	}
	if len(opts.AddHeaders) != 1 || opts.AddHeaders[0].Name != "Strict-Transport-Security" {
		t.Errorf("add_headers = %+v", opts.AddHeaders)
	}
	if len(opts.ErrorPages) != 1 || opts.ErrorPages[0].URI != "/404.html" {
		t.Errorf("error_pages = %+v", opts.ErrorPages)
	}
	if site.AccessLog != "/www/wwwlogs/example.log" {
		t.Errorf("access_log = %q", site.AccessLog)
	}
	// Weak TLS flagged, fastcgi reported with a warning, mime.types
	// include missing is a warning not a failure.
	if !warningsContain(rep, "TLSv1.1") {
		t.Errorf("warnings missing weak TLS: %v", rep.Warnings)
	}
	if !hasNote(rep.Unsupported, "fastcgi_pass") || !warningsContain(rep, "fastcgi_pass") {
		t.Errorf("fastcgi_pass not reported: unsupported=%v warnings=%v", rep.Unsupported, rep.Warnings)
	}
	if !warningsContain(rep, "mime.types") {
		t.Errorf("missing include not warned: %v", rep.Warnings)
	}
	// Locations: /, php regex, two static regexes.
	if len(site.Site.Locations) != 4 {
		t.Fatalf("locations = %+v", site.Site.Locations)
	}
	var staticLoc = site.Site.Locations[2]
	if staticLoc.Expires != "30d" || staticLoc.AccessLog != "off" {
		t.Errorf("static location = %+v", staticLoc)
	}
}

func TestIncludeGlobRelativeAndCycle(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("nginx.conf", `
http {
    include conf.d/*.conf;
    include extra.conf;
    include missing-*.conf;
}
`)
	mustWrite("conf.d/a.conf", `server { listen 80; server_name a.example.com; location / { proxy_pass http://127.0.0.1:9001; } }`)
	mustWrite("conf.d/b.conf", `server { listen 80; server_name b.example.com; location / { proxy_pass http://127.0.0.1:9002; } }`)
	// extra.conf includes itself: cycle must be detected, not hang.
	mustWrite("extra.conf", "include extra.conf;\nserver { listen 80; server_name c.example.com; return 200 \"ok\"; }\n")

	rep, err := ParseFile(filepath.Join(dir, "nginx.conf"))
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if len(rep.SourceFiles) != 4 {
		t.Errorf("source files = %v", rep.SourceFiles)
	}
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if s := findSite(t, rep, host); s.Rejected {
			t.Errorf("%s rejected: %s", host, s.RejectReason)
		}
	}
	if !warningsContain(rep, "cycle") {
		t.Errorf("cycle not warned: %v", rep.Warnings)
	}
	// Glob with no match is fine, exactly like nginx.
	if warningsContain(rep, "missing-") {
		t.Errorf("empty glob warned: %v", rep.Warnings)
	}
}

func TestUpstreamLoadBalancing(t *testing.T) {
	rep := mustParse(t, `
http {
    upstream backend {
        least_conn;
        server 127.0.0.1:8080 weight=3 max_fails=2 fail_timeout=30s;
        server 127.0.0.1:8081 weight=1 slow_start=10s max_conns=100;
        server 10.0.0.9:8080 backup;
        server 10.0.0.10:8080 down;
        keepalive 32;
    }
    server {
        listen 80;
        server_name app.example.com;
        location / {
            proxy_pass http://backend;
            proxy_connect_timeout 5s;
            proxy_read_timeout 1m30s;
            proxy_send_timeout 500ms;
        }
    }
}`)
	site := findSite(t, rep, "app.example.com")
	loc := site.Site.Locations[0]
	if len(loc.Upstreams) != 3 {
		t.Fatalf("upstreams = %+v", loc.Upstreams)
	}
	if loc.Upstreams[0].URL != "http://127.0.0.1:8080" || loc.Upstreams[0].Weight != 3 ||
		loc.Upstreams[0].MaxFails != 2 || loc.Upstreams[0].FailTimeoutSeconds != 30 {
		t.Errorf("server0 = %+v", loc.Upstreams[0])
	}
	if !loc.Upstreams[2].Backup {
		t.Errorf("backup not set: %+v", loc.Upstreams[2])
	}
	if loc.Upstream != "http://127.0.0.1:8080" {
		t.Errorf("primary upstream = %q", loc.Upstream)
	}
	if loc.UpstreamLB != "least_conn" {
		t.Errorf("lb = %q", loc.UpstreamLB)
	}
	if loc.Proxy == nil || loc.Proxy.Keepalive != 32 {
		t.Errorf("keepalive = %+v", loc.Proxy)
	}
	to := loc.ProxyTimeouts
	if to.ConnectSeconds != 5 || to.ReadSeconds != 90 || to.SendSeconds != 1 {
		t.Errorf("timeouts = %+v", to)
	}
	if !warningsContain(rep, "down") {
		t.Errorf("down server not warned: %v", rep.Warnings)
	}
}

func TestLocationsNestedNamedInternal(t *testing.T) {
	rep := mustParse(t, `
http {
  server {
    listen 80 default_server;
    server_name example.com;
    root /srv/www;
    location = /exact { return 200 "exact"; }
    location ^~ /static/ { expires 7d; }
    location /api/ {
        proxy_pass http://127.0.0.1:9000;
        location /api/v2/ { proxy_pass http://127.0.0.1:9001; }
    }
    location @fallback { proxy_pass http://127.0.0.1:9002; }
    location /private/ { internal; root /srv/private; }
  }
}`)
	site := findSite(t, rep, "example.com")
	if !site.DefaultServer {
		t.Errorf("default_server not recorded")
	}
	paths := map[string]string{}
	for _, loc := range site.Site.Locations {
		paths[loc.Path] = loc.Modifier
	}
	want := map[string]string{"/exact": "=", "/static/": "^~", "/api/": "", "/api/v2/": ""}
	if len(paths) != len(want) {
		t.Fatalf("locations = %v, want %v", paths, want)
	}
	for path, mod := range want {
		if paths[path] != mod {
			t.Errorf("location %s modifier %q, want %q", path, paths[path], mod)
		}
	}
	if !warningsContain(rep, "named location") || !warningsContain(rep, "internal") ||
		!warningsContain(rep, "nested location") {
		t.Errorf("warnings = %v", rep.Warnings)
	}
}

func TestReturnRewriteAndWebSocket(t *testing.T) {
	rep := mustParse(t, `
http {
  server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate /etc/ssl/fullchain.pem;
    ssl_certificate_key /etc/ssl/privkey.pem;
    location /old { return 301 https://example.com/new$request_uri; }
    location /text { return 200 "hello; {world} # not a comment"; }
    location /r {
        rewrite ^/r/(.*)$ /new/$1 permanent;
        rewrite ^/a{2,3}$ /b last;
    }
    location /ws {
        proxy_pass http://127.0.0.1:9000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
  }
  server {
    listen 80;
    server_name www.example.com;
    return 301 https://$host$request_uri;
  }
}`)
	site := findSite(t, rep, "example.com")
	if !site.WebSocket {
		t.Errorf("websocket not detected")
	}
	byPath := map[string]int{}
	for i, loc := range site.Site.Locations {
		byPath[loc.Path] = i
	}
	old := site.Site.Locations[byPath["/old"]]
	if old.Return == nil || old.Return.Code != 301 || old.Return.URL != "https://example.com/new$request_uri" {
		t.Errorf("return redirect = %+v", old.Return)
	}
	text := site.Site.Locations[byPath["/text"]]
	if text.Return == nil || text.Return.Text != "hello; {world} # not a comment" {
		t.Errorf("return text = %+v", text.Return)
	}
	r := site.Site.Locations[byPath["/r"]]
	if len(r.Rewrites) != 2 || r.Rewrites[0].Flag != "permanent" || r.Rewrites[1].Pattern != `^/a{2,3}$` {
		t.Errorf("rewrites = %+v", r.Rewrites)
	}
	www := findSite(t, rep, "www.example.com")
	if www.Site.Return == nil || www.Site.Return.Code != 301 {
		t.Errorf("server return = %+v", www.Site.Return)
	}
}

func TestUnknownAndUnsupportedDirectives(t *testing.T) {
	rep := mustParse(t, `
http {
  server {
    listen 80;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:9000;
        content_by_lua_block { ngx.say("hi") }
        frobnicate_widgets on;
        if ($request_method = POST) { return 405; }
    }
  }
}
stream {
  server { listen 12345; proxy_pass backend; }
}`)
	for _, d := range []string{"content_by_lua_block", "frobnicate_widgets", "if", "stream"} {
		if !hasNote(rep.Unsupported, d) {
			t.Errorf("%s not in unsupported: %+v", d, rep.Unsupported)
		}
	}
	// The return inside if is listed, not silently mapped.
	foundIfReturn := false
	for _, n := range rep.Unsupported {
		if n.Directive == "return" && strings.Contains(n.Context, "if") {
			foundIfReturn = true
		}
	}
	if !foundIfReturn {
		t.Errorf("return inside if not listed as unsupported")
	}
	// Matrix covers the whole catalog plus the unknown directive.
	if len(rep.Matrix) < 600 {
		t.Errorf("matrix rows = %d, want the full catalog", len(rep.Matrix))
	}
	var frobnicate, proxyPass *DirectiveSupport
	for i := range rep.Matrix {
		switch rep.Matrix[i].Directive {
		case "frobnicate_widgets":
			frobnicate = &rep.Matrix[i]
		case "proxy_pass":
			proxyPass = &rep.Matrix[i]
		}
	}
	if frobnicate == nil || frobnicate.Class != ClassUnsupported || frobnicate.Occurrences != 1 {
		t.Errorf("matrix frobnicate = %+v", frobnicate)
	}
	if proxyPass == nil || proxyPass.Class != ClassMapped || proxyPass.Occurrences < 1 {
		t.Errorf("matrix proxy_pass = %+v", proxyPass)
	}
}

func TestQuotaRejections(t *testing.T) {
	var hosts strings.Builder
	for i := 0; i < 12; i++ {
		hosts.WriteString("server { listen 80; server_name h" + string(rune('a'+i)) + ".example.com; return 200 \"ok\"; }\n")
	}
	rep := mustParse(t, "http {\n"+
		"server { listen 80; server_name *.example.com; return 200 \"wild\"; }\n"+
		hosts.String()+
		"server { listen 80; server_name other.org; return 200 \"ok\"; }\n"+
		"server { listen 80; server_name 192.0.2.10; return 200 \"ip\"; }\n"+
		"server { listen 8080 default_server; return 444; }\n"+
		"server { listen 80; server_name ha.example.com; return 200 \"dup\"; }\n"+
		"server { listen 80; server_name .example.net; return 200 \"dot\"; }\n"+
		"}")
	if len(rep.Zones) != 1 || rep.Zones[0].Zone != "example.com" || len(rep.Zones[0].Sites) != 10 {
		t.Fatalf("zones = %+v", rep.Zones)
	}
	reasons := map[string]string{}
	for _, s := range rep.Sites {
		if s.Rejected {
			reasons[s.Host] = s.RejectReason
		}
	}
	checks := map[string]string{
		"*.example.com":  "wildcard",
		"hk.example.com": "at most 10",
		"hl.example.com": "at most 10",
		"other.org":      "1 zone",
		"192.0.2.10":     "1 zone",
		"":               "no server_name",
		"example.net":    "1 zone", // bare half of .example.net
		"*.example.net":  "wildcard",
	}
	for host, substr := range checks {
		if !strings.Contains(reasons[host], substr) {
			t.Errorf("host %q reject reason %q, want containing %q", host, reasons[host], substr)
		}
	}
	// Duplicate ha.example.com: first accepted, second rejected.
	dups := 0
	for _, s := range rep.Sites {
		if s.Host == "ha.example.com" && s.Rejected && strings.Contains(s.RejectReason, "duplicate") {
			dups++
		}
	}
	if dups != 1 {
		t.Errorf("duplicate rejections = %d", dups)
	}
	if !warningsContain(rep, "no server_name") {
		t.Errorf("default server warning missing: %v", rep.Warnings)
	}
}

func TestProxyPassForms(t *testing.T) {
	rep := mustParse(t, `
http {
  resolver 8.8.8.8;
  server {
    listen 80;
    server_name example.com;
    location /var { proxy_pass http://$backend$request_uri; }
    location /unix { proxy_pass unix:/run/app.sock; }
    location /missing { proxy_pass http://no_such_upstream; }
    location /direct { proxy_pass https://api.internal.example.com:8443/base/; }
  }
}`)
	for _, substr := range []string{"variable proxy_pass", "unix-socket", "undefined upstream", "URI part"} {
		if !warningsContain(rep, substr) {
			t.Errorf("warning %q missing: %v", substr, rep.Warnings)
		}
	}
	site := findSite(t, rep, "example.com")
	for _, loc := range site.Site.Locations {
		if loc.Path == "/direct" && loc.Upstream != "https://api.internal.example.com:8443/base/" {
			t.Errorf("direct upstream = %q", loc.Upstream)
		}
	}
}

func TestInheritanceAndAccessControl(t *testing.T) {
	rep := mustParse(t, `
http {
    add_header X-Frame-Options DENY;
    proxy_set_header X-From-Http yes;
    limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
    log_format main '$remote_addr - $request $status';
    server {
        listen 80;
        server_name example.com;
        add_header X-Content-Type-Options nosniff;
        auth_basic "Restricted";
        auth_basic_user_file /etc/nginx/.htpasswd;
        allow 192.168.0.0/16;
        deny all;
        satisfy any;
        set_real_ip_from 10.0.0.0/8;
        real_ip_header X-Forwarded-For;
        real_ip_recursive on;
        access_log /var/log/nginx/access.log main buffer=32k;
        location /api/ {
            limit_req zone=api burst=20 nodelay;
            limit_conn perip 5;
            proxy_pass http://127.0.0.1:9000;
            proxy_redirect http://127.0.0.1:9000/ /;
            proxy_cookie_path /app /;
            proxy_hide_header X-Powered-By;
            proxy_cache mycache;
            proxy_cache_valid 200 10m;
        }
    }
    limit_conn_zone $binary_remote_addr zone=perip:10m;
}`)
	site := findSite(t, rep, "example.com")
	opts := site.Site.SiteOptions
	// add_header: server list replaces http list entirely.
	if len(opts.AddHeaders) != 1 || opts.AddHeaders[0].Name != "X-Content-Type-Options" {
		t.Errorf("add_headers inheritance = %+v", opts.AddHeaders)
	}
	// proxy_set_header: inherited because server defines none.
	if len(opts.ProxySetHeaders) != 1 || opts.ProxySetHeaders[0].Name != "X-From-Http" {
		t.Errorf("proxy_set_headers inheritance = %+v", opts.ProxySetHeaders)
	}
	if opts.AuthBasic == nil || opts.AuthBasic.Realm != "Restricted" ||
		opts.AuthBasic.HtpasswdFile != "/etc/nginx/.htpasswd" {
		t.Errorf("auth_basic = %+v", opts.AuthBasic)
	}
	if len(opts.AccessRules) != 2 || opts.AccessRules[1].Action != "deny" || opts.Satisfy != "any" {
		t.Errorf("access rules = %+v satisfy=%q", opts.AccessRules, opts.Satisfy)
	}
	if opts.RealIPHeader != "X-Forwarded-For" || opts.RealIPRecursive == nil || !*opts.RealIPRecursive || len(opts.SetRealIPFrom) != 1 {
		t.Errorf("realip = %+v", opts)
	}
	if opts.LogFormat != "$remote_addr - $request $status" {
		t.Errorf("log format = %q", opts.LogFormat)
	}
	loc := site.Site.Locations[0]
	if loc.LimitReq == nil || loc.LimitReq.RatePerSecond != 10 || loc.LimitReq.Burst != 20 || !loc.LimitReq.NoDelay {
		t.Errorf("limit_req = %+v", loc.LimitReq)
	}
	if loc.LimitConn == nil || loc.LimitConn.Max != 5 || loc.LimitConn.Key != "$binary_remote_addr" {
		t.Errorf("limit_conn = %+v", loc.LimitConn)
	}
	if loc.Proxy == nil || loc.Proxy.Cache == nil || !*loc.Proxy.Cache || loc.Proxy.CacheValidSeconds != 600 ||
		len(loc.Proxy.Redirects) != 1 || len(loc.Proxy.CookiePath) != 1 ||
		len(loc.Proxy.HideHeaders) != 1 {
		t.Errorf("proxy options = %+v", loc.Proxy)
	}
}

func TestLexerQuotesVariablesComments(t *testing.T) {
	rep := mustParse(t, "# leading comment\n"+
		"http { # inline comment\n"+
		"  server {\n"+
		"    listen 80; # trailing\n"+
		"    server_name example.com;\n"+
		"    add_header X-Test 'single; {quoted} # value';\n"+
		"    add_header X-Var \"${host}-${server_port}\";\n"+
		"    add_header X-Unknown $not_a_real_variable;\n"+
		"    location ~ ^/items/[0-9]{1,6}$ { return 200 \"item\"; }\n"+
		"  }\n"+
		"}\n")
	site := findSite(t, rep, "example.com")
	headers := map[string]string{}
	for _, h := range site.Site.AddHeaders {
		headers[h.Name] = h.Value
	}
	if headers["X-Test"] != "single; {quoted} # value" {
		t.Errorf("quoted header = %q", headers["X-Test"])
	}
	if headers["X-Var"] != "${host}-${server_port}" {
		t.Errorf("variable header = %q", headers["X-Var"])
	}
	if !warningsContain(rep, "$not_a_real_variable") {
		t.Errorf("unknown variable not warned: %v", rep.Warnings)
	}
	if len(site.Site.Locations) != 1 || site.Site.Locations[0].Path != `^/items/[0-9]{1,6}$` {
		t.Errorf("regex location = %+v", site.Site.Locations)
	}
}

func TestParseErrorsAndLimits(t *testing.T) {
	cases := map[string]string{
		"unterminated quote": `http { server { add_header X "oops; } }`,
		"missing brace":      `http { server { listen 80; }`,
		"missing semicolon":  `http { server { listen 80 } }`,
		"stray brace":        `http { } }`,
		"huge token":         "http { server { add_header X " + strings.Repeat("a", maxTokenBytes+1) + "; } }",
	}
	for name, conf := range cases {
		if _, err := Parse([]byte(conf), t.TempDir()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := ParseFile(filepath.Join(t.TempDir(), "nope.conf")); err == nil {
		t.Errorf("missing entry file: expected error")
	}
}

func TestSizeAndTimeParsing(t *testing.T) {
	sizes := map[string]int64{"512": 512, "32k": 32 << 10, "50M": 50 << 20, "2g": 2 << 30, "0": 0}
	for in, want := range sizes {
		got, err := parseSize(in)
		if err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	times := map[string]int{"60": 60, "30s": 30, "5m": 300, "1h": 3600, "1m30s": 90, "500ms": 1, "7d": 604800}
	for in, want := range times {
		got, err := parseNginxTime(in)
		if err != nil || got != want {
			t.Errorf("parseNginxTime(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := parseSize("-1m"); err == nil {
		t.Errorf("negative size accepted")
	}
	if _, err := parseNginxTime("soon"); err == nil {
		t.Errorf("invalid time accepted")
	}
}

// Every catalog entry must have a class and a note; the matrix is
// the contract operators read.
func TestCatalogCompleteness(t *testing.T) {
	if len(catalog) < 600 {
		t.Fatalf("catalog has %d directives, want 600+", len(catalog))
	}
	for name, e := range catalog {
		if e.module == "" || e.note == "" {
			t.Errorf("catalog %q incomplete: %+v", name, e)
		}
		switch e.class {
		case ClassMapped, ClassEquivalent, ClassWorkaround, ClassUnsupported:
		default:
			t.Errorf("catalog %q bad class %q", name, e.class)
		}
	}
	// Spot-check the families Smith named.
	for _, name := range []string{
		"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass",
		"gzip", "limit_req", "limit_conn", "auth_basic", "real_ip_header",
		"ssl_certificate", "http2", "rewrite", "try_files", "access_log",
		"add_header", "proxy_set_header", "content_by_lua_block", "stream",
		"perl", "js_content", "load_module",
	} {
		if _, ok := catalog[name]; !ok {
			t.Errorf("catalog missing %q", name)
		}
	}
}
