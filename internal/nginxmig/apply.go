package nginxmig

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// target is where one layer's directives land: the options being
// built plus the side channels (upstream, certificate paths,
// websocket/internal flags) that live outside SiteOptions. Nil
// pointers mean "not valid at this layer" (e.g. proxy_pass in http,
// ssl_certificate in a location).
type target struct {
	opts      *core.SiteOptions
	upstream  *string
	upstreams *[]core.UpstreamServer
	cert      *string
	key       *string
	legacySSL *bool
	websocket *bool
	internal  *bool
	env       *env
	// seen tracks list directives already applied at this layer:
	// nginx inheritance for add_header/proxy_set_header/access rules
	// and friends is all-or-nothing, so the first occurrence at a
	// layer replaces the inherited list instead of appending to it.
	seen map[string]bool
}

func (t *target) resetOnce(key string, reset func()) {
	if !t.seen[key] {
		t.seen[key] = true
		reset()
	}
}

func (t *target) proxy() *core.ProxyOptions {
	if t.opts.Proxy == nil {
		t.opts.Proxy = &core.ProxyOptions{}
	}
	return t.opts.Proxy
}

func (t *target) gzip() *core.GzipOptions {
	if t.opts.Gzip == nil {
		t.opts.Gzip = &core.GzipOptions{}
	}
	return t.opts.Gzip
}

// summarizeBlocks are definition blocks whose children are data, not
// directives; the block note carries the entry count instead of
// noting every row.
var summarizeBlocks = map[string]bool{
	"map": true, "geo": true, "split_clients": true,
	"charset_map": true, "keyval_zone": true,
}

// applyDirective maps one directive at one layer and records exactly
// one note for it (plus notes for children of unhandled blocks).
func (e *env) applyDirective(t *target, s stmt, ctx string) {
	p := e.p
	o := t.opts
	args := s.args
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	mapped := func(note string) { p.note(s, ctx, ClassMapped, note) }
	workaround := func(note string) { p.note(s, ctx, ClassWorkaround, note) }
	varNote := func(values ...string) string {
		var unknown []string
		for _, v := range values {
			unknown = append(unknown, unknownVariables(v)...)
		}
		if len(unknown) == 0 {
			return ""
		}
		p.warnf("%s:%d: %s uses variables YingShield does not expand: %s", s.file, s.line, s.name, strings.Join(unknown, ", "))
		return "; unknown variables " + strings.Join(unknown, ", ")
	}

	switch s.name {
	// ---- upstream selection --------------------------------------
	case "proxy_pass":
		e.applyProxyPass(t, s, ctx)
		return
	case "proxy_set_header":
		if len(args) < 2 {
			workaround("proxy_set_header needs a name and a value")
			return
		}
		t.resetOnce("proxy_set_header", func() { o.ProxySetHeaders = nil })
		value := strings.Join(args[1:], " ")
		o.ProxySetHeaders = append(o.ProxySetHeaders, core.HeaderKV{Name: args[0], Value: value})
		if t.websocket != nil && isWebSocketHeader(args[0], value) {
			*t.websocket = true
		}
		note := "request header " + args[0]
		if value == "" {
			note += " (empty value removes the header)"
		}
		mapped(note + varNote(value))
		return
	case "proxy_http_version":
		t.proxy().HTTPVersion = arg(0)
		mapped("upstream HTTP version " + arg(0))
		return
	case "proxy_connect_timeout", "proxy_read_timeout", "proxy_send_timeout":
		secs, err := parseNginxTime(arg(0))
		if err != nil {
			workaround(err.Error())
			return
		}
		switch s.name {
		case "proxy_connect_timeout":
			o.ProxyTimeouts.ConnectSeconds = secs
		case "proxy_read_timeout":
			o.ProxyTimeouts.ReadSeconds = secs
		case "proxy_send_timeout":
			o.ProxyTimeouts.SendSeconds = secs
		}
		mapped(fmt.Sprintf("%s = %ds", s.name, secs))
		return

	// ---- content --------------------------------------------------
	case "root":
		if strings.Contains(arg(0), "$") {
			workaround("variable document root " + arg(0) + " is not migrated")
			p.warnf("%s:%d: variable root %q not migrated", s.file, s.line, arg(0))
			return
		}
		o.Root = arg(0)
		mapped("document root " + arg(0))
		return
	case "index":
		o.Index = strings.Join(args, " ")
		mapped("index files " + o.Index + varNote(args...))
		return
	case "try_files":
		o.TryFiles = append([]string(nil), args...)
		note := "try_files " + strings.Join(args, " ")
		for _, a := range args {
			if strings.HasPrefix(a, "@") {
				note += "; named-location target " + a + " is not exposed as a route"
				p.warnf("%s:%d: try_files target %s is a named location; verify the fallback behaviour", s.file, s.line, a)
			}
		}
		mapped(note)
		return
	case "client_max_body_size":
		size, err := parseSize(arg(0))
		if err != nil {
			workaround(err.Error())
			return
		}
		o.ClientMaxBodyBytes = size
		if size == 0 {
			mapped("client_max_body_size 0 (unlimited)")
		} else {
			mapped(fmt.Sprintf("client_max_body_size = %d bytes", size))
		}
		return
	case "autoindex":
		if v, ok := parseOnOff(arg(0)); ok {
			o.AutoIndex = boolPtr(v)
			mapped("autoindex " + arg(0))
		} else {
			workaround("autoindex expects on/off")
		}
		return
	case "autoindex_format":
		o.AutoIndexFormat = arg(0)
		mapped("autoindex format " + arg(0))
		return
	case "autoindex_localtime":
		if v, ok := parseOnOff(arg(0)); ok {
			o.AutoIndexLocalTime = boolPtr(v)
		}
		mapped("autoindex localtime " + arg(0))
		return
	case "default_type":
		o.DefaultType = arg(0)
		mapped("default type " + arg(0))
		return
	case "types":
		if !s.hasBlock {
			workaround("types without a block")
			return
		}
		if o.Types == nil {
			o.Types = map[string]string{}
		}
		count := 0
		for _, child := range s.block {
			if len(child.args) == 0 {
				continue
			}
			for _, ext := range child.args {
				o.Types[ext] = child.name
				count++
			}
		}
		mapped(fmt.Sprintf("MIME types table: %d extension mappings", count))
		return
	case "charset":
		if arg(0) == "off" {
			o.Charset = ""
		} else {
			o.Charset = arg(0)
		}
		mapped("charset " + arg(0))
		return
	case "charset_types":
		o.CharsetTypes = append([]string(nil), args...)
		mapped("charset types " + strings.Join(args, " "))
		return
	case "etag":
		if v, ok := parseOnOff(arg(0)); ok {
			o.ETag = boolPtr(v)
		}
		mapped("etag " + arg(0))
		return
	case "expires":
		o.Expires = strings.Join(args, " ")
		mapped("expires " + o.Expires)
		return
	case "internal":
		if t.internal != nil {
			*t.internal = true
		}
		workaround("internal location is not exposed as a route; keep it behind the upstream")
		return

	// ---- headers --------------------------------------------------
	case "add_header", "more_set_headers":
		if len(args) < 2 {
			workaround(s.name + " needs a name and a value")
			return
		}
		t.resetOnce("add_header", func() { o.AddHeaders = nil })
		value := args[1]
		note := "response header " + args[0]
		if s.name == "more_set_headers" {
			note += " (headers-more directive transformed to add_header)"
		}
		for _, extra := range args[2:] {
			if extra == "always" {
				note += "; 'always' flag not represented (header set on all responses)"
			} else {
				value += " " + extra
			}
		}
		o.AddHeaders = append(o.AddHeaders, core.HeaderKV{Name: args[0], Value: value})
		if s.name == "more_set_headers" {
			p.note(s, ctx, ClassEquivalent, note+varNote(value))
		} else {
			mapped(note + varNote(value))
		}
		return
	case "add_trailer":
		if len(args) < 2 {
			workaround("add_trailer needs a name and a value")
			return
		}
		t.resetOnce("add_trailer", func() { o.AddTrailers = nil })
		o.AddTrailers = append(o.AddTrailers, core.HeaderKV{Name: args[0], Value: strings.Join(args[1:], " ")})
		mapped("response trailer " + args[0])
		return

	// ---- rewrite module -------------------------------------------
	case "return":
		rule, err := parseReturn(args)
		if err != nil {
			workaround(err.Error())
			return
		}
		o.Return = rule
		mapped(fmt.Sprintf("return %d %s%s", rule.Code, firstNonEmpty(rule.URL, rule.Text), varNote(rule.URL, rule.Text)))
		return
	case "rewrite":
		if len(args) < 2 {
			workaround("rewrite needs a pattern and a replacement")
			return
		}
		rule := core.RewriteRule{Pattern: args[0], Replacement: args[1]}
		if len(args) > 2 {
			rule.Flag = args[2]
			switch rule.Flag {
			case "last", "break", "redirect", "permanent":
			default:
				workaround("unknown rewrite flag " + rule.Flag)
				return
			}
		}
		o.Rewrites = append(o.Rewrites, rule)
		mapped("rewrite " + strings.Join(args, " ") + varNote(rule.Replacement))
		return

	// ---- TLS --------------------------------------------------------
	case "ssl_certificate":
		if t.cert == nil {
			workaround("ssl_certificate is not valid at this level; set it on the server")
			return
		}
		*t.cert = arg(0)
		mapped("certificate path recorded: " + arg(0) + "; validated per hostname in the report")
		return
	case "ssl_certificate_key":
		if t.key == nil {
			workaround("ssl_certificate_key is not valid at this level; set it on the server")
			return
		}
		*t.key = arg(0)
		mapped("private key path recorded (file not read): " + arg(0))
		return
	case "ssl_protocols":
		o.SSLProtocols = append([]string(nil), args...)
		note := "TLS protocols " + strings.Join(args, " ")
		for _, proto := range args {
			if proto == "SSLv2" || proto == "SSLv3" || proto == "TLSv1" || proto == "TLSv1.1" {
				note += "; " + proto + " is weak and YingShield may refuse it"
				p.warnf("%s:%d: ssl_protocols enables weak protocol %s", s.file, s.line, proto)
			}
		}
		mapped(note)
		return
	case "ssl_ciphers":
		o.SSLCiphers = strings.Split(strings.Join(args, ":"), ":")
		mapped("TLS cipher list recorded")
		return
	case "ssl":
		if v, ok := parseOnOff(arg(0)); ok && t.legacySSL != nil {
			*t.legacySSL = v
			p.note(s, ctx, ClassEquivalent, "legacy ssl "+arg(0)+" folded into the listen ssl flag")
		} else {
			workaround("legacy ssl directive could not be folded in at this level")
		}
		return
	case "http2":
		if v, ok := parseOnOff(arg(0)); ok {
			o.HTTP2 = boolPtr(v)
			mapped("http2 " + arg(0))
		} else {
			workaround("http2 expects on/off")
		}
		return

	// ---- access control ---------------------------------------------
	case "allow", "deny":
		t.resetOnce("access", func() { o.AccessRules = nil })
		cidr := arg(0)
		if cidr != "all" && net.ParseIP(cidr) == nil {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				workaround("invalid allow/deny address " + cidr)
				p.warnf("%s:%d: invalid %s address %q", s.file, s.line, s.name, cidr)
				return
			}
		}
		o.AccessRules = append(o.AccessRules, core.AccessRule{Action: s.name, CIDR: cidr})
		mapped(s.name + " " + cidr)
		return
	case "satisfy":
		o.Satisfy = arg(0)
		mapped("satisfy " + arg(0))
		return
	case "auth_basic":
		if arg(0) == "off" {
			o.AuthBasic = nil
			mapped("auth_basic off")
			return
		}
		if o.AuthBasic == nil {
			o.AuthBasic = &core.AuthBasicOptions{}
		}
		o.AuthBasic.Realm = strings.Join(args, " ")
		mapped("basic auth realm " + o.AuthBasic.Realm)
		return
	case "auth_basic_user_file":
		if o.AuthBasic == nil {
			o.AuthBasic = &core.AuthBasicOptions{}
		}
		o.AuthBasic.HtpasswdFile = arg(0)
		mapped("htpasswd file path recorded (file not read by the migrator): " + arg(0))
		return
	case "error_page":
		page, err := parseErrorPage(args)
		if err != nil {
			workaround(err.Error())
			return
		}
		t.resetOnce("error_page", func() { o.ErrorPages = nil })
		o.ErrorPages = append(o.ErrorPages, page)
		mapped("error_page " + strings.Join(args, " "))
		return

	// ---- rate limiting ------------------------------------------------
	case "limit_req":
		if o.LimitReq == nil {
			o.LimitReq = &core.LimitReqOptions{}
		}
		note := e.applyLimitReq(o.LimitReq, args, s)
		mapped(note)
		return
	case "limit_req_status":
		if o.LimitReq == nil {
			o.LimitReq = &core.LimitReqOptions{}
		}
		o.LimitReq.StatusCode, _ = strconv.Atoi(arg(0))
		mapped("limit_req status " + arg(0))
		return
	case "limit_req_dry_run":
		if o.LimitReq == nil {
			o.LimitReq = &core.LimitReqOptions{}
		}
		if v, ok := parseOnOff(arg(0)); ok {
			o.LimitReq.DryRun = v
		}
		mapped("limit_req dry_run " + arg(0))
		return
	case "limit_conn":
		if o.LimitConn == nil {
			o.LimitConn = &core.LimitConnOptions{}
		}
		note := e.applyLimitConn(o.LimitConn, args, s)
		mapped(note)
		return
	case "limit_conn_status":
		if o.LimitConn == nil {
			o.LimitConn = &core.LimitConnOptions{}
		}
		o.LimitConn.StatusCode, _ = strconv.Atoi(arg(0))
		mapped("limit_conn status " + arg(0))
		return
	case "limit_conn_dry_run":
		if o.LimitConn == nil {
			o.LimitConn = &core.LimitConnOptions{}
		}
		if v, ok := parseOnOff(arg(0)); ok {
			o.LimitConn.DryRun = v
		}
		mapped("limit_conn dry_run " + arg(0))
		return

	// ---- gzip ---------------------------------------------------------
	case "gzip":
		if v, ok := parseOnOff(arg(0)); ok {
			t.gzip().Enabled = v
			mapped("gzip " + arg(0))
		} else {
			workaround("gzip expects on/off")
		}
		return
	case "gzip_types":
		t.gzip().Types = append([]string(nil), args...)
		mapped("gzip types " + strings.Join(args, " "))
		return
	case "gzip_comp_level":
		t.gzip().CompLevel, _ = strconv.Atoi(arg(0))
		mapped("gzip compression level " + arg(0))
		return
	case "gzip_min_length":
		if size, err := parseSize(arg(0)); err == nil {
			t.gzip().MinLength = size
		}
		mapped("gzip min length " + arg(0))
		return
	case "gzip_vary":
		if v, ok := parseOnOff(arg(0)); ok {
			t.gzip().Vary = boolPtr(v)
		}
		mapped("gzip vary " + arg(0))
		return
	case "gzip_proxied":
		t.gzip().Proxied = strings.Join(args, " ")
		mapped("gzip proxied " + t.gzip().Proxied)
		return
	case "gzip_disable":
		t.gzip().Disable = append(t.gzip().Disable, args...)
		mapped("gzip disable for user agents matching " + strings.Join(args, " "))
		return
	case "gzip_http_version":
		t.gzip().HTTPVersion = arg(0)
		mapped("gzip http version " + arg(0))
		return
	case "gzip_buffers":
		mapped("gzip buffer tuning accepted; YingShield manages compression buffers")
		return

	// ---- logging --------------------------------------------------------
	case "access_log":
		note := e.applyAccessLog(t, s)
		mapped(note)
		return
	case "error_log":
		o.ErrorLog = arg(0)
		note := "error log " + arg(0)
		if len(args) > 1 {
			note += " (level " + strings.Join(args[1:], " ") + " not represented)"
		}
		mapped(note)
		return
	case "log_format":
		// Definitions are normally collected at http level; accept
		// one here too so a stray definition still resolves.
		e.collectLogFormat(s)
		return

	// ---- real IP ---------------------------------------------------------
	case "set_real_ip_from":
		t.resetOnce("set_real_ip_from", func() { o.SetRealIPFrom = nil })
		o.SetRealIPFrom = append(o.SetRealIPFrom, args...)
		mapped("trusted proxy " + strings.Join(args, " "))
		return
	case "real_ip_header":
		o.RealIPHeader = arg(0)
		mapped("real IP header " + arg(0))
		return
	case "real_ip_recursive":
		if v, ok := parseOnOff(arg(0)); ok {
			o.RealIPRecursive = boolPtr(v)
		}
		mapped("real IP recursive " + arg(0))
		return

	// ---- server behaviour toggles -----------------------------------------
	case "server_tokens":
		if v, ok := parseOnOff(arg(0)); ok {
			o.ServerTokens = boolPtr(v)
			mapped("server_tokens " + arg(0))
		} else {
			workaround("server_tokens value " + arg(0) + " (build) is not represented")
		}
		return
	case "underscores_in_headers", "merge_slashes", "absolute_redirect", "port_in_redirect",
		"sendfile", "tcp_nopush", "tcp_nodelay":
		v, ok := parseOnOff(arg(0))
		if !ok {
			workaround(s.name + " expects on/off")
			return
		}
		switch s.name {
		case "underscores_in_headers":
			o.UnderscoresInHeaders = boolPtr(v)
		case "merge_slashes":
			o.MergeSlashes = boolPtr(v)
		case "absolute_redirect":
			o.AbsoluteRedirect = boolPtr(v)
		case "port_in_redirect":
			o.PortInRedirect = boolPtr(v)
		case "sendfile":
			o.Sendfile = boolPtr(v)
		case "tcp_nopush":
			o.TCPNopush = boolPtr(v)
		case "tcp_nodelay":
			o.TCPNodelay = boolPtr(v)
		}
		mapped(s.name + " " + arg(0))
		return
	case "open_file_cache":
		if arg(0) == "off" {
			o.OpenFileCache = boolPtr(false)
		} else {
			o.OpenFileCache = boolPtr(true)
		}
		mapped("open file cache " + strings.Join(args, " ") + " (accepted; OS page cache covers it)")
		return
	case "keepalive_timeout":
		if secs, err := parseNginxTime(arg(0)); err == nil {
			o.KeepaliveTimeoutSeconds = secs
		}
		note := "keepalive timeout " + arg(0)
		if len(args) > 1 {
			note += " (header timeout " + args[1] + " not represented)"
		}
		mapped(note)
		return
	case "keepalive_requests":
		o.KeepaliveRequests, _ = strconv.Atoi(arg(0))
		mapped("keepalive requests " + arg(0))
		return
	case "client_header_timeout", "client_body_timeout":
		secs, err := parseNginxTime(arg(0))
		if err != nil {
			workaround(err.Error())
			return
		}
		if s.name == "client_header_timeout" {
			o.ClientHeaderTimeoutSeconds = secs
		} else {
			o.ClientBodyTimeoutSeconds = secs
		}
		mapped(fmt.Sprintf("%s = %ds", s.name, secs))
		return
	case "client_header_buffer_size", "client_body_buffer_size":
		size, err := parseSize(arg(0))
		if err != nil {
			workaround(err.Error())
			return
		}
		if s.name == "client_header_buffer_size" {
			o.ClientHeaderBufferBytes = size
		} else {
			o.ClientBodyBufferBytes = size
		}
		mapped(fmt.Sprintf("%s = %d bytes", s.name, size))
		return
	case "large_client_header_buffers":
		if len(args) == 2 {
			if size, err := parseSize(args[1]); err == nil {
				o.ClientHeaderBufferBytes = size
			}
		}
		p.note(s, ctx, ClassEquivalent, "large client header buffers folded into client_header_buffer_bytes (per-buffer size)")
		return
	}

	// Proxy option family (proxy_buffering, proxy_cache_*, ...).
	if e.applyProxyOption(t, s, ctx) {
		return
	}

	// Application-server protocols deserve a loud warning: dropping
	// one silently breaks the site (the classic php-fpm location).
	switch s.name {
	case "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass":
		entry := lookup(s.name)
		p.note(s, ctx, entry.class, entry.note)
		p.warnf("%s:%d: %s %s is not auto-migrated; run the application behind an HTTP upstream", s.file, s.line, s.name, strings.Join(args, " "))
		return
	case "auth_request":
		entry := lookup(s.name)
		p.note(s, ctx, entry.class, entry.note)
		p.warnf("%s:%d: auth_request subrequest authorization is not auto-migrated; the location would lose its access control", s.file, s.line)
		return
	}

	// Definition blocks: summarize, do not note every row.
	if s.hasBlock && summarizeBlocks[s.name] {
		entry := lookup(s.name)
		p.note(s, ctx, entry.class,
			fmt.Sprintf("%s (%d entries)", entry.note, len(s.block)))
		return
	}

	// Everything else: catalog classification, children listed.
	entry := lookup(s.name)
	p.note(s, ctx, entry.class, entry.note)
	if s.hasBlock {
		e.recurseUnsupported(s, ctx)
	}
}

// isWebSocketHeader detects the Upgrade handshake headers.
func isWebSocketHeader(name, value string) bool {
	switch strings.ToLower(name) {
	case "upgrade":
		return strings.Contains(value, "$http_upgrade") || strings.EqualFold(value, "websocket")
	case "connection":
		return strings.Contains(strings.ToLower(value), "upgrade")
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// parseReturn parses return [code] [url|text] and return url.
func parseReturn(args []string) (*core.ReturnRule, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("return with no arguments")
	}
	if code, err := strconv.Atoi(args[0]); err == nil {
		if code < 100 || code > 599 {
			return nil, fmt.Errorf("invalid return code %d", code)
		}
		rule := &core.ReturnRule{Code: code}
		if len(args) > 1 {
			rest := strings.Join(args[1:], " ")
			if isRedirectCode(code) || looksLikeURL(rest) {
				rule.URL = rest
			} else {
				rule.Text = rest
			}
		}
		return rule, nil
	}
	// return url; implies 302.
	if looksLikeURL(args[0]) {
		return &core.ReturnRule{Code: 302, URL: strings.Join(args, " ")}, nil
	}
	return nil, fmt.Errorf("cannot parse return %s", strings.Join(args, " "))
}

func isRedirectCode(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

func looksLikeURL(s string) bool {
	return strings.Contains(s, "://") || strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "$") || strings.HasPrefix(s, "#")
}

// parseErrorPage parses error_page code... [=response] uri.
func parseErrorPage(args []string) (core.ErrorPage, error) {
	if len(args) < 2 {
		return core.ErrorPage{}, fmt.Errorf("error_page needs codes and a URI")
	}
	page := core.ErrorPage{URI: args[len(args)-1]}
	for _, a := range args[:len(args)-1] {
		if strings.HasPrefix(a, "=") {
			page.ResponseCode, _ = strconv.Atoi(strings.TrimPrefix(a, "="))
			continue
		}
		code, err := strconv.Atoi(a)
		if err != nil {
			return core.ErrorPage{}, fmt.Errorf("invalid error_page code %q", a)
		}
		page.Codes = append(page.Codes, code)
	}
	if len(page.Codes) == 0 {
		return core.ErrorPage{}, fmt.Errorf("error_page with no codes")
	}
	return page, nil
}

// applyLimitReq merges one limit_req directive into opts.
func (e *env) applyLimitReq(opts *core.LimitReqOptions, args []string, s stmt) string {
	var notes []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "zone="):
			opts.Zone = strings.TrimPrefix(a, "zone=")
			if z, ok := e.limitReqZones[opts.Zone]; ok {
				opts.RatePerSecond = z.ratePerSecond
				opts.Key = z.key
			} else {
				notes = append(notes, "zone "+opts.Zone+" is not defined by any limit_req_zone")
				e.p.warnf("%s:%d: limit_req zone %q has no limit_req_zone definition; rate unknown", s.file, s.line, opts.Zone)
			}
		case strings.HasPrefix(a, "burst="):
			opts.Burst, _ = strconv.Atoi(strings.TrimPrefix(a, "burst="))
		case a == "nodelay":
			opts.NoDelay = true
		case strings.HasPrefix(a, "delay="):
			notes = append(notes, "delay parameter not represented")
		default:
			notes = append(notes, "parameter "+a+" not represented")
		}
	}
	note := fmt.Sprintf("limit_req zone=%s rate=%g r/s burst=%d", opts.Zone, opts.RatePerSecond, opts.Burst)
	if len(notes) > 0 {
		note += " (" + strings.Join(notes, "; ") + ")"
	}
	return note
}

// applyLimitConn merges one limit_conn directive into opts.
func (e *env) applyLimitConn(opts *core.LimitConnOptions, args []string, s stmt) string {
	var notes []string
	for _, a := range args {
		// nginx syntax is "limit_conn zone max;" — the zone name
		// is bare, unlike limit_req's zone=name.
		if n, err := strconv.Atoi(a); err == nil {
			opts.Max = n
			continue
		}
		opts.Zone = strings.TrimPrefix(a, "zone=")
		if key, ok := e.limitConnZones[opts.Zone]; ok {
			opts.Key = key
		} else {
			notes = append(notes, "zone "+opts.Zone+" is not defined by any limit_conn_zone")
			e.p.warnf("%s:%d: limit_conn zone %q has no limit_conn_zone definition", s.file, s.line, opts.Zone)
		}
	}
	note := fmt.Sprintf("limit_conn zone=%s max=%d", opts.Zone, opts.Max)
	if len(notes) > 0 {
		note += " (" + strings.Join(notes, "; ") + ")"
	}
	return note
}

// applyAccessLog parses access_log path [format] [params...].
func (e *env) applyAccessLog(t *target, s stmt) string {
	o := t.opts
	if len(s.args) == 0 {
		return "access_log with no path"
	}
	o.AccessLog = s.args[0]
	note := "access log " + s.args[0]
	var params []string
	for _, a := range s.args[1:] {
		if strings.Contains(a, "=") {
			params = append(params, a)
			continue
		}
		// A bare word is a log format name.
		if format, ok := e.logFormats[a]; ok {
			o.LogFormat = format
			note += " with format " + a + " (resolved)"
		} else if a == "combined" || a == "main" {
			o.LogFormat = a
			note += " with built-in format " + a
		} else {
			o.LogFormat = a
			note += " with format " + a + " (no log_format definition found)"
			e.p.warnf("%s:%d: access_log format %q has no log_format definition", s.file, s.line, a)
		}
	}
	if len(params) > 0 {
		note += "; parameters not represented: " + strings.Join(params, ", ")
	}
	return note
}
