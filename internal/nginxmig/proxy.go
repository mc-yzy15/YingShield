package nginxmig

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// applyProxyPass maps one proxy_pass directive: a direct URL, a
// reference to an upstream group, or a variable/unix form that
// cannot be auto-migrated (reported, never silently dropped).
func (e *env) applyProxyPass(t *target, s stmt, ctx string) {
	p := e.p
	if t.upstream == nil {
		p.note(s, ctx, ClassWorkaround, "proxy_pass is not valid at this level; set it on a server or location")
		return
	}
	if len(s.args) != 1 {
		p.note(s, ctx, ClassUnsupported, "proxy_pass with other than one argument")
		return
	}
	arg := s.args[0]
	if strings.Contains(arg, "$") {
		p.note(s, ctx, ClassWorkaround,
			"variable proxy_pass "+arg+" needs runtime DNS resolution and is not auto-migrated; replace it with a fixed upstream")
		p.warnf("%s:%d: variable proxy_pass %q not migrated", s.file, s.line, arg)
		return
	}
	if strings.HasPrefix(arg, "unix:") {
		p.note(s, ctx, ClassWorkaround,
			"unix-socket proxy_pass "+arg+" is not migrated; expose the application on a TCP port")
		p.warnf("%s:%d: unix-socket proxy_pass %q not migrated", s.file, s.line, arg)
		return
	}
	u, err := url.Parse(arg)
	if err != nil || u.Host == "" {
		p.note(s, ctx, ClassWorkaround, "cannot parse proxy_pass "+arg)
		p.warnf("%s:%d: cannot parse proxy_pass %q", s.file, s.line, arg)
		return
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		p.note(s, ctx, ClassWorkaround, "proxy_pass scheme "+u.Scheme+" is not an HTTP upstream")
		p.warnf("%s:%d: proxy_pass %q uses non-HTTP scheme %q", s.file, s.line, arg, u.Scheme)
		return
	}
	uriNote := ""
	if u.Path != "" && u.Path != "/" {
		uriNote = "; URI part " + u.Path + " rewrites the request path — verify YingShield path handling matches"
		p.warnf("%s:%d: proxy_pass %q has a URI part; path rewriting semantics need verification", s.file, s.line, arg)
	}

	// Reference to an upstream group? The authority is the group
	// name, optionally with a port in malformed configs.
	if def, ok := e.upstreams[u.Host]; ok {
		servers := make([]core.UpstreamServer, 0, len(def.servers))
		for _, srv := range def.servers {
			srv.URL = u.Scheme + "://" + srv.URL
			servers = append(servers, srv)
		}
		*t.upstreams = servers
		*t.upstream = firstUpstreamURL(servers)
		if def.lb != "" {
			t.opts.UpstreamLB = def.lb
			t.opts.UpstreamHashKey = def.hashKey
		}
		if def.keepalive > 0 || def.keepaliveTimeout > 0 {
			px := t.proxy()
			px.Keepalive = def.keepalive
			px.KeepaliveTimeoutSecs = def.keepaliveTimeout
		}
		p.note(s, ctx, ClassMapped,
			fmt.Sprintf("proxy_pass to upstream group %q (%d servers)%s", u.Host, len(servers), uriNote))
		return
	}

	if isDirectAuthority(u.Host) {
		*t.upstream = arg
		*t.upstreams = nil
		p.note(s, ctx, ClassMapped, "proxy_pass "+arg+uriNote)
		return
	}

	// A bare name that is neither a defined upstream group nor a
	// plausible host: almost certainly a missing upstream block.
	*t.upstream = arg
	p.note(s, ctx, ClassWorkaround,
		"proxy_pass references upstream "+u.Host+", which no upstream block defines; kept verbatim for manual fixing")
	p.warnf("%s:%d: proxy_pass references undefined upstream %q", s.file, s.line, u.Host)
}

func firstUpstreamURL(servers []core.UpstreamServer) string {
	for _, s := range servers {
		if !s.Backup {
			return s.URL
		}
	}
	if len(servers) > 0 {
		return servers[0].URL
	}
	return ""
}

// isDirectAuthority reports whether a proxy_pass authority looks like
// a real host (IP, localhost, dotted name, or host:port) rather than
// an upstream group name.
func isDirectAuthority(host string) bool {
	h := host
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		h = hostOnly
		return true // explicit port: a real endpoint
	}
	h = strings.Trim(h, "[]")
	if net.ParseIP(h) != nil {
		return true
	}
	return h == "localhost" || strings.Contains(h, ".")
}

// applyProxyOption handles the proxy_* option family that maps onto
// core.ProxyOptions. It reports whether the directive was handled.
func (e *env) applyProxyOption(t *target, s stmt, ctx string) bool {
	p := e.p
	args := s.args
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	mapped := func(note string) bool {
		p.note(s, ctx, ClassMapped, note)
		return true
	}
	onOff := func(set func(bool)) bool {
		if v, ok := parseOnOff(arg(0)); ok {
			set(v)
			return mapped(s.name + " " + arg(0))
		}
		p.note(s, ctx, ClassWorkaround, s.name+" expects on/off")
		return true
	}

	switch s.name {
	case "proxy_buffering":
		return onOff(func(v bool) { t.proxy().Buffering = boolPtr(v) })
	case "proxy_request_buffering":
		return onOff(func(v bool) { t.proxy().RequestBuffering = boolPtr(v) })
	case "proxy_buffer_size":
		if size, err := parseSize(arg(0)); err == nil {
			t.proxy().BufferBytes = size
		}
		return mapped("proxy buffer size " + arg(0))
	case "proxy_buffers":
		// number size: total buffer memory is the product.
		if len(args) == 2 {
			if n, err := strconv.Atoi(args[0]); err == nil {
				if size, err := parseSize(args[1]); err == nil {
					t.proxy().BufferBytes = int64(n) * size
				}
			}
		}
		p.note(s, ctx, ClassEquivalent, "proxy_buffers "+strings.Join(args, " ")+" folded into total buffer bytes")
		return true
	case "proxy_busy_buffers_size":
		if size, err := parseSize(arg(0)); err == nil {
			t.proxy().BusyBuffersBytes = size
		}
		return mapped("proxy busy buffers size " + arg(0))
	case "proxy_cache":
		if arg(0) == "off" {
			t.proxy().Cache = boolPtr(false)
			return mapped("proxy cache off")
		}
		t.proxy().Cache = boolPtr(true)
		return mapped("proxy cache zone " + arg(0) + " (entries held in memory)")
	case "proxy_cache_path":
		px := t.proxy()
		px.CachePath = arg(0)
		var params []string
		for _, a := range args[1:] {
			params = append(params, a)
		}
		note := "proxy cache path " + arg(0) + " recorded; cache entries live in memory"
		if len(params) > 0 {
			note += "; parameters not represented: " + strings.Join(params, ", ")
		}
		return mapped(note)
	case "proxy_cache_key":
		t.proxy().CacheKey = strings.Join(args, " ")
		return mapped("proxy cache key " + t.proxy().CacheKey)
	case "proxy_cache_valid":
		// [codes...] time
		if len(args) >= 1 {
			if secs, err := parseNginxTime(args[len(args)-1]); err == nil {
				t.proxy().CacheValidSeconds = secs
			}
		}
		note := "proxy cache valid " + strings.Join(args, " ")
		if len(args) > 1 {
			note += " (per-status-code validity not represented)"
		}
		return mapped(note)
	case "proxy_cache_min_uses":
		t.proxy().CacheMinUses, _ = strconv.Atoi(arg(0))
		return mapped("proxy cache min uses " + arg(0))
	case "proxy_cache_revalidate":
		return onOff(func(v bool) { t.proxy().CacheRevalidate = boolPtr(v) })
	case "proxy_cache_background_update":
		return onOff(func(v bool) { t.proxy().CacheBackgroundUpdate = boolPtr(v) })
	case "proxy_cache_convert_head":
		return onOff(func(v bool) { t.proxy().CacheConvertHead = boolPtr(v) })
	case "proxy_cache_lock":
		return onOff(func(v bool) { t.proxy().CacheLock = boolPtr(v) })
	case "proxy_cache_use_stale":
		t.proxy().CacheUseStale = append([]string(nil), args...)
		return mapped("proxy cache use stale " + strings.Join(args, " "))
	case "proxy_cache_bypass":
		t.resetOnce("proxy_cache_bypass", func() { t.proxy().CacheBypass = nil })
		t.proxy().CacheBypass = append(t.proxy().CacheBypass, args...)
		return mapped("proxy cache bypass " + strings.Join(args, " "))
	case "proxy_no_cache":
		t.resetOnce("proxy_no_cache", func() { t.proxy().CacheNoCache = nil })
		t.proxy().CacheNoCache = append(t.proxy().CacheNoCache, args...)
		return mapped("proxy no cache " + strings.Join(args, " "))
	case "proxy_cache_purge":
		t.proxy().CachePurgeMethod = arg(0)
		return mapped("proxy cache purge method " + arg(0))
	case "proxy_hide_header":
		t.resetOnce("proxy_hide_header", func() { t.proxy().HideHeaders = nil })
		t.proxy().HideHeaders = append(t.proxy().HideHeaders, args...)
		return mapped("hide upstream headers " + strings.Join(args, " "))
	case "proxy_pass_header":
		t.resetOnce("proxy_pass_header", func() { t.proxy().PassHeaders = nil })
		t.proxy().PassHeaders = append(t.proxy().PassHeaders, args...)
		return mapped("pass upstream headers " + strings.Join(args, " "))
	case "proxy_ignore_headers":
		t.resetOnce("proxy_ignore_headers", func() { t.proxy().IgnoreHeaders = nil })
		t.proxy().IgnoreHeaders = append(t.proxy().IgnoreHeaders, args...)
		return mapped("ignore upstream headers " + strings.Join(args, " "))
	case "proxy_intercept_errors":
		return onOff(func(v bool) { t.proxy().InterceptErrors = boolPtr(v) })
	case "proxy_redirect":
		t.resetOnce("proxy_redirect", func() { t.proxy().Redirects = nil })
		if arg(0) == "off" {
			t.proxy().Redirects = append(t.proxy().Redirects, core.ProxyRedirect{From: "off"})
			return mapped("proxy redirect rewriting off")
		}
		if len(args) >= 2 {
			t.proxy().Redirects = append(t.proxy().Redirects,
				core.ProxyRedirect{From: args[0], To: strings.Join(args[1:], " ")})
		}
		return mapped("proxy redirect " + strings.Join(args, " "))
	case "proxy_cookie_path", "proxy_cookie_domain":
		if len(args) >= 2 {
			rw := core.CookieRewrite{From: args[0], To: strings.Join(args[1:], " ")}
			if s.name == "proxy_cookie_path" {
				t.resetOnce("proxy_cookie_path", func() { t.proxy().CookiePath = nil })
				t.proxy().CookiePath = append(t.proxy().CookiePath, rw)
			} else {
				t.resetOnce("proxy_cookie_domain", func() { t.proxy().CookieDomain = nil })
				t.proxy().CookieDomain = append(t.proxy().CookieDomain, rw)
			}
		}
		return mapped(s.name + " " + strings.Join(args, " "))
	case "proxy_cookie_flags":
		if len(args) >= 2 {
			t.resetOnce("proxy_cookie_flags", func() { t.proxy().CookieFlags = nil })
			t.proxy().CookieFlags = append(t.proxy().CookieFlags,
				core.CookieFlagRewrite{Name: args[0], Flags: strings.Join(args[1:], " ")})
		}
		return mapped("proxy cookie flags " + strings.Join(args, " "))
	case "proxy_set_body":
		v := strings.Join(args, " ")
		t.proxy().SetBody = &v
		return mapped("proxy set body")
	case "proxy_method":
		t.proxy().Method = arg(0)
		return mapped("proxy method " + arg(0))
	case "proxy_pass_request_headers":
		return onOff(func(v bool) { t.proxy().PassRequestHeaders = boolPtr(v) })
	case "proxy_pass_request_body":
		return onOff(func(v bool) { t.proxy().PassRequestBody = boolPtr(v) })
	case "proxy_bind":
		t.proxy().Bind = arg(0)
		note := "proxy bind " + arg(0)
		if len(args) > 1 {
			note += " (parameters " + strings.Join(args[1:], " ") + " not represented)"
		}
		return mapped(note)
	case "proxy_ignore_client_abort":
		return onOff(func(v bool) { t.proxy().IgnoreClientAbort = boolPtr(v) })
	case "proxy_next_upstream":
		t.proxy().NextUpstream = append([]string(nil), args...)
		return mapped("proxy next upstream on " + strings.Join(args, " "))
	case "proxy_next_upstream_tries":
		t.proxy().NextUpstreamTries, _ = strconv.Atoi(arg(0))
		return mapped("proxy next upstream tries " + arg(0))
	case "proxy_next_upstream_timeout":
		if secs, err := parseNginxTime(arg(0)); err == nil {
			t.proxy().NextUpstreamTimeout = secs
		}
		return mapped("proxy next upstream timeout " + arg(0))
	case "proxy_socket_keepalive":
		return onOff(func(v bool) { t.proxy().SocketKeepalive = boolPtr(v) })
	case "proxy_ssl_verify":
		note := ""
		if v, ok := parseOnOff(arg(0)); ok {
			t.proxy().SSLVerify = boolPtr(v)
			if !v {
				note = "upstream certificate verification disabled in nginx; YingShield verifies by default — this mapping preserves the nginx behaviour, review it"
				p.warnf("%s:%d: proxy_ssl_verify off; upstream certificates will not be verified", s.file, s.line)
			}
		}
		if note != "" {
			return mapped(note)
		}
		return mapped("proxy ssl verify " + arg(0))
	case "proxy_ssl_trusted_certificate":
		t.proxy().SSLTrustedCertificate = arg(0)
		return mapped("proxy ssl trusted certificate " + arg(0))
	case "proxy_ssl_name":
		t.proxy().SSLName = arg(0)
		return mapped("proxy ssl name " + arg(0))
	case "proxy_ssl_server_name":
		return onOff(func(v bool) { t.proxy().SSLServerName = boolPtr(v) })
	case "proxy_ssl_protocols":
		t.proxy().SSLProtocols = append([]string(nil), args...)
		return mapped("proxy ssl protocols " + strings.Join(args, " "))
	case "proxy_ssl_ciphers":
		t.proxy().SSLCiphers = strings.Split(strings.Join(args, ":"), ":")
		return mapped("proxy ssl cipher list recorded")
	case "proxy_ssl_session_reuse":
		return onOff(func(v bool) { t.proxy().SSLSessionReuse = boolPtr(v) })
	}
	return false
}
