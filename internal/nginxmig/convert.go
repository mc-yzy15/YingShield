package nginxmig

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/zone"
)

// env carries the cross-references a configuration defines for
// itself: upstream groups, limit zones and log formats, all of which
// may be defined after their first use.
type env struct {
	p              *parser
	upstreams      map[string]*upstreamDef
	limitReqZones  map[string]limitReqZone
	limitConnZones map[string]string // zone name -> key template
	logFormats     map[string]string
}

type upstreamDef struct {
	servers          []core.UpstreamServer
	lb               string
	hashKey          string
	keepalive        int
	keepaliveTimeout int
}

type limitReqZone struct {
	key           string
	ratePerSecond float64
}

// serverModel is one nginx server block before it is fanned out into
// one SiteDetail per server_name.
type serverModel struct {
	names         []nameInfo
	rawNames      []string
	hasServerName bool
	listens       []Listen
	legacySSL     bool
	opts          core.SiteOptions
	upstream      string
	upstreams     []core.UpstreamServer
	locations     []core.Location
	cert, key     string
	websocket     bool
	file          string
	line          int
}

// convert turns parsed statements into the migration report.
func (p *parser) convert(stmts []stmt) *Report {
	e := &env{
		p:              p,
		upstreams:      map[string]*upstreamDef{},
		limitReqZones:  map[string]limitReqZone{},
		limitConnZones: map[string]string{},
		logFormats:     map[string]string{},
	}
	var httpStmts []stmt
	var topServers []stmt
	for _, s := range stmts {
		switch {
		case s.name == "http" && s.hasBlock:
			p.note(s, "main", ClassMapped, "http block")
			httpStmts = append(httpStmts, s.block...)
		case s.name == "events" && s.hasBlock:
			p.note(s, "main", ClassMapped, "event processing settings; YingShield manages its own")
			for _, child := range s.block {
				entry := lookup(child.name)
				p.note(child, "events", entry.class, entry.note)
				e.recurseUnsupported(child, "events")
			}
		case s.name == "server" && s.hasBlock:
			p.warnf("%s:%d: server block outside http; treated as an http server", s.file, s.line)
			topServers = append(topServers, s)
		case s.name == "upstream" && s.hasBlock:
			e.collectUpstream(s, "main")
		default:
			entry := lookup(s.name)
			p.note(s, "main", entry.class, entry.note)
			if s.name == "load_module" {
				p.warnf("%s:%d: load_module %s cannot be loaded; directives from it are reported as unknown", s.file, s.line, strings.Join(s.args, " "))
			}
			e.recurseUnsupported(s, "main")
		}
	}

	// First pass over http: collect definitions and separate the
	// inheritable defaults from the server blocks, so references
	// resolve regardless of definition order.
	var defaultStmts, serverStmts []stmt
	for _, s := range httpStmts {
		switch {
		case s.name == "server" && s.hasBlock:
			serverStmts = append(serverStmts, s)
		case s.name == "upstream" && s.hasBlock:
			e.collectUpstream(s, "http")
		case s.name == "limit_req_zone":
			e.collectLimitReqZone(s)
		case s.name == "limit_conn_zone":
			e.collectLimitConnZone(s)
		case s.name == "log_format":
			e.collectLogFormat(s)
		default:
			defaultStmts = append(defaultStmts, s)
		}
	}
	serverStmts = append(serverStmts, topServers...)

	// http-level defaults: applied once, cloned into each server.
	defaultOpts := core.SiteOptions{}
	var defaultCert, defaultKey string
	var defaultLegacySSL, defaultWS bool
	dt := &target{
		opts: &defaultOpts, cert: &defaultCert, key: &defaultKey,
		legacySSL: &defaultLegacySSL, websocket: &defaultWS, env: e, seen: map[string]bool{},
	}
	for _, s := range defaultStmts {
		e.applyDirective(dt, s, "http")
	}

	var models []*serverModel
	for _, s := range serverStmts {
		models = append(models, e.convertServer(s, defaultOpts, defaultCert, defaultKey, defaultLegacySSL))
	}

	details, zones := e.applyQuota(models)
	p.checkCertificates(details)
	return &Report{
		SourceFiles: p.sourceFiles,
		Zones:       zones,
		Sites:       details,
		Supported:   p.supported,
		Unsupported: p.unsupported,
		Matrix:      p.matrix(),
		Warnings:    p.warnings,
	}
}

// recurseUnsupported notes every child of an unhandled block as
// unsupported-in-context, so directives inside stream/mail/if/unknown
// blocks are listed individually instead of vanishing with the block.
// Definition-style blocks (map, geo, types, ...) are summarized by
// their caller and never reach here.
func (e *env) recurseUnsupported(s stmt, ctx string) {
	if !s.hasBlock {
		return
	}
	childCtx := ctx + ">" + s.name
	for _, child := range s.block {
		e.p.note(child, childCtx, ClassUnsupported,
			fmt.Sprintf("inside %s block, which is not migrated", s.name))
		e.recurseUnsupported(child, childCtx)
	}
}

// collectUpstream registers one upstream block.
func (e *env) collectUpstream(s stmt, ctx string) {
	p := e.p
	if len(s.args) != 1 {
		p.note(s, ctx, ClassUnsupported, "upstream block without exactly one name")
		p.warnf("%s:%d: upstream block needs exactly one name; skipped", s.file, s.line)
		return
	}
	name := s.args[0]
	def := &upstreamDef{}
	if existing, dup := e.upstreams[name]; dup {
		p.warnf("%s:%d: duplicate upstream %q; later definition wins", s.file, s.line, name)
		_ = existing
	}
	e.upstreams[name] = def
	p.note(s, ctx, ClassMapped, fmt.Sprintf("upstream group %q", name))
	uctx := ctx + ">upstream " + name
	for _, child := range s.block {
		switch child.name {
		case "server":
			e.collectUpstreamServer(def, child, uctx)
		case "least_conn", "ip_hash", "random":
			def.lb = child.name
			p.note(child, uctx, ClassMapped, "load-balancing method "+child.name)
		case "hash":
			def.lb = "hash"
			if len(child.args) > 0 {
				def.hashKey = child.args[0]
			}
			note := "hash load balancing on " + def.hashKey
			for _, a := range child.args[1:] {
				note += "; parameter " + a + " not represented"
			}
			p.note(child, uctx, ClassMapped, note)
		case "keepalive":
			if len(child.args) == 1 {
				if n, err := strconv.Atoi(child.args[0]); err == nil {
					def.keepalive = n
				}
			}
			p.note(child, uctx, ClassMapped, "upstream keepalive connections")
		case "keepalive_timeout":
			if len(child.args) >= 1 {
				if secs, err := parseNginxTime(child.args[0]); err == nil {
					def.keepaliveTimeout = secs
				}
			}
			p.note(child, uctx, ClassMapped, "upstream keepalive timeout")
		case "keepalive_requests", "keepalive_time":
			p.note(child, uctx, ClassMapped, "upstream keepalive tuning accepted as a no-op")
		default:
			entry := lookup(child.name)
			p.note(child, uctx, entry.class, entry.note)
			e.recurseUnsupported(child, uctx)
		}
	}
	if len(def.servers) == 0 {
		p.warnf("%s:%d: upstream %q has no usable servers", s.file, s.line, name)
	}
}

// collectUpstreamServer parses one "server addr params;" line inside
// an upstream block.
func (e *env) collectUpstreamServer(def *upstreamDef, s stmt, ctx string) {
	p := e.p
	if len(s.args) == 0 {
		p.note(s, ctx, ClassUnsupported, "upstream server with no address")
		return
	}
	addr := s.args[0]
	if strings.HasPrefix(addr, "unix:") {
		p.note(s, ctx, ClassWorkaround, "unix-socket upstream server is not migrated; expose the app on a TCP port")
		p.warnf("%s:%d: upstream server %s is a unix socket; skipped", s.file, s.line, addr)
		return
	}
	srv := core.UpstreamServer{URL: addr} // scheme filled in at proxy_pass
	var notes []string
	down := false
	for _, param := range s.args[1:] {
		key, val, hasVal := strings.Cut(param, "=")
		switch {
		case param == "backup":
			srv.Backup = true
		case param == "down":
			down = true
		case key == "weight" && hasVal:
			srv.Weight, _ = strconv.Atoi(val)
		case key == "max_fails" && hasVal:
			srv.MaxFails, _ = strconv.Atoi(val)
		case key == "fail_timeout" && hasVal:
			srv.FailTimeoutSeconds, _ = parseNginxTime(val)
		case key == "slow_start" && hasVal:
			srv.SlowStartSeconds, _ = parseNginxTime(val)
		case key == "max_conns" && hasVal:
			srv.MaxConns, _ = strconv.Atoi(val)
		case param == "resolve":
			notes = append(notes, "resolve parameter not represented; address resolved at import")
		case key == "service" && hasVal:
			notes = append(notes, "SRV service lookup not represented")
		default:
			notes = append(notes, "parameter "+param+" not represented")
		}
	}
	if down {
		p.note(s, ctx, ClassMapped, "server marked down; excluded from the migrated group")
		p.warnf("%s:%d: upstream server %s is marked down; excluded", s.file, s.line, addr)
		return
	}
	def.servers = append(def.servers, srv)
	note := "upstream server " + addr
	if len(notes) > 0 {
		note += " (" + strings.Join(notes, "; ") + ")"
	}
	p.note(s, ctx, ClassMapped, note)
}

// collectLimitReqZone parses limit_req_zone $key zone=name:size rate=Nr/s.
func (e *env) collectLimitReqZone(s stmt) {
	p := e.p
	var z limitReqZone
	var zoneName string
	for _, a := range s.args {
		switch {
		case strings.HasPrefix(a, "$"):
			z.key = a
		case strings.HasPrefix(a, "zone="):
			zoneName, _, _ = strings.Cut(strings.TrimPrefix(a, "zone="), ":")
		case strings.HasPrefix(a, "rate="):
			rate := strings.TrimPrefix(a, "rate=")
			switch {
			case strings.HasSuffix(rate, "r/s"):
				z.ratePerSecond, _ = strconv.ParseFloat(strings.TrimSuffix(rate, "r/s"), 64)
			case strings.HasSuffix(rate, "r/m"):
				if v, err := strconv.ParseFloat(strings.TrimSuffix(rate, "r/m"), 64); err == nil {
					z.ratePerSecond = v / 60
				}
			}
		}
	}
	if zoneName == "" {
		p.note(s, "http", ClassUnsupported, "limit_req_zone without a zone=name:size parameter")
		return
	}
	e.limitReqZones[zoneName] = z
	p.note(s, "http", ClassMapped, fmt.Sprintf("limit_req zone %q: key %s, rate %g r/s", zoneName, z.key, z.ratePerSecond))
}

// collectLimitConnZone parses limit_conn_zone $key zone=name:size.
func (e *env) collectLimitConnZone(s stmt) {
	p := e.p
	var key, zoneName string
	for _, a := range s.args {
		switch {
		case strings.HasPrefix(a, "$"):
			key = a
		case strings.HasPrefix(a, "zone="):
			zoneName, _, _ = strings.Cut(strings.TrimPrefix(a, "zone="), ":")
		}
	}
	if zoneName == "" {
		p.note(s, "http", ClassUnsupported, "limit_conn_zone without a zone=name:size parameter")
		return
	}
	e.limitConnZones[zoneName] = key
	p.note(s, "http", ClassMapped, fmt.Sprintf("limit_conn zone %q: key %s", zoneName, key))
}

// collectLogFormat registers a named log format. nginx concatenates
// the format strings without separators.
func (e *env) collectLogFormat(s stmt) {
	p := e.p
	if len(s.args) < 2 {
		p.note(s, "http", ClassUnsupported, "log_format needs a name and a format")
		return
	}
	name := s.args[0]
	format := strings.Join(s.args[1:], "")
	// An optional escape= parameter precedes the format.
	if strings.HasPrefix(s.args[1], "escape=") && len(s.args) > 2 {
		format = strings.Join(s.args[2:], "")
	}
	e.logFormats[name] = format
	note := fmt.Sprintf("log format %q registered", name)
	if unknown := unknownVariables(format); len(unknown) > 0 {
		note += "; unknown variables " + strings.Join(unknown, ", ")
		p.warnf("%s:%d: log_format %q uses variables YingShield does not expand: %s", s.file, s.line, name, strings.Join(unknown, ", "))
	}
	p.note(s, "http", ClassMapped, note)
}

// convertServer converts one server block, inheriting http defaults.
func (e *env) convertServer(s stmt, defaults core.SiteOptions, defaultCert, defaultKey string, defaultLegacySSL bool) *serverModel {
	p := e.p
	m := &serverModel{
		opts:      cloneOptions(defaults),
		cert:      defaultCert,
		key:       defaultKey,
		legacySSL: defaultLegacySSL,
		file:      s.file,
		line:      s.line,
	}
	p.note(s, "http", ClassMapped, "server block")
	t := &target{
		opts: &m.opts, upstream: &m.upstream, upstreams: &m.upstreams,
		cert: &m.cert, key: &m.key, legacySSL: &m.legacySSL,
		websocket: &m.websocket, env: e, seen: map[string]bool{},
	}
	for _, child := range s.block {
		switch {
		case child.name == "listen" && !child.hasBlock:
			e.applyListen(m, child)
		case child.name == "server_name" && !child.hasBlock:
			m.hasServerName = true
			for _, raw := range child.args {
				m.rawNames = append(m.rawNames, raw)
				n := classifyName(raw)
				m.names = append(m.names, n)
				if strings.HasPrefix(raw, ".") && !n.regex {
					// ".example.com" also serves the bare domain.
					bare := classifyName(strings.TrimPrefix(raw, "."))
					m.names = append(m.names, bare)
				}
			}
			p.note(child, "http>server", ClassMapped,
				"server names: "+strings.Join(child.args, ", "))
		case child.name == "location" && child.hasBlock:
			e.convertLocation(m, child, "http>server")
		default:
			e.applyDirective(t, child, "http>server")
		}
	}
	if len(m.listens) == 0 {
		p.warnf("%s:%d: server block has no listen directive; nginx would default to port 80", s.file, s.line)
	}
	ssl := m.legacySSL
	for _, l := range m.listens {
		ssl = ssl || l.SSL
		if l.HTTP2 && m.opts.HTTP2 == nil {
			m.opts.HTTP2 = boolPtr(true)
		}
		if l.ProxyProtocol {
			if m.opts.Proxy == nil {
				m.opts.Proxy = &core.ProxyOptions{}
			}
			m.opts.Proxy.Protocol = boolPtr(true)
		}
	}
	if ssl && m.cert == "" {
		p.warnf("%s:%d: SSL server without ssl_certificate; YingShield ACME can issue a certificate for the hostname", s.file, s.line)
	}
	if (m.cert == "") != (m.key == "") {
		p.warnf("%s:%d: ssl_certificate and ssl_certificate_key must both be set to import the existing certificate", s.file, s.line)
	}
	if !m.hasServerName {
		p.warnf("%s:%d: server block has no server_name (default server); it cannot become a YingShield site and is marked rejected", s.file, s.line)
	}
	return m
}

func (e *env) applyListen(m *serverModel, s stmt) {
	p := e.p
	l, unrepresented, err := parseListen(s.args)
	if err != nil {
		p.note(s, "http>server", ClassWorkaround, err.Error()+"; listen socket not migrated")
		p.warnf("%s:%d: %v", s.file, s.line, err)
		return
	}
	m.listens = append(m.listens, l)
	note := fmt.Sprintf("listen %s:%d", l.Addr, l.Port)
	if l.SSL {
		note += " ssl"
	}
	if l.DefaultServer {
		note += " default_server"
	}
	if l.HTTP2 {
		note += " http2"
	}
	if l.ProxyProtocol {
		note += " proxy_protocol (mapped to proxy protocol option)"
	}
	if len(unrepresented) > 0 {
		note += "; not represented: " + strings.Join(unrepresented, ", ")
	}
	p.note(s, "http>server", ClassMapped, note)
}

// convertLocation converts one location block, flattening nested
// locations (core.Location has no children) with a warning.
func (e *env) convertLocation(m *serverModel, s stmt, ctx string) {
	p := e.p
	modifier, path := "", ""
	switch len(s.args) {
	case 1:
		path = s.args[0]
	case 2:
		modifier, path = s.args[0], s.args[1]
	default:
		p.note(s, ctx, ClassUnsupported, "location with other than one or two arguments")
		e.recurseUnsupported(s, ctx)
		return
	}
	locCtx := ctx + ">location " + strings.TrimSpace(modifier+" "+path)
	if strings.HasPrefix(path, "@") {
		p.note(s, ctx, ClassWorkaround, "named location "+path+" is only reachable via try_files/error_page and is not exposed as a route")
		p.warnf("%s:%d: named location %s not migrated as a route; check try_files/error_page targets that reference it", s.file, s.line, path)
		e.recurseUnsupported(s, ctx)
		return
	}
	loc := core.Location{Path: path, Modifier: modifier}
	internal := false
	ws := false
	t := &target{
		opts: &loc.SiteOptions, upstream: &loc.Upstream, upstreams: &loc.Upstreams,
		websocket: &ws, internal: &internal, env: e, seen: map[string]bool{},
	}
	p.note(s, ctx, ClassMapped, "location "+strings.TrimSpace(modifier+" "+path))
	for _, child := range s.block {
		if child.name == "location" && child.hasBlock {
			p.warnf("%s:%d: nested location inside %s flattened into the site location list; verify matching order", child.file, child.line, path)
			e.convertLocation(m, child, locCtx)
			continue
		}
		e.applyDirective(t, child, locCtx)
	}
	if ws {
		m.websocket = true
	}
	if internal {
		p.warnf("%s:%d: location %s is marked internal; not exposed as a route", s.file, s.line, path)
		return
	}
	m.locations = append(m.locations, loc)
}

// applyQuota fans server models out into per-host details and applies
// Community Edition limits: one zone, ten hosts, no wildcards.
// Rejected hosts stay in the report with a reason; accepted hosts
// form the single imported zone.
func (e *env) applyQuota(models []*serverModel) ([]SiteDetail, []core.ZoneConfig) {
	p := e.p
	var details []SiteDetail
	seenHosts := map[string]bool{}
	selectedZone := ""
	accepted := 0
	var zoneSites []core.Site

	reject := func(d *SiteDetail, reason string) {
		d.Rejected = true
		d.RejectReason = reason
	}

	for _, m := range models {
		names := m.names
		if len(names) == 0 {
			names = []nameInfo{{catchAll: true}}
		}
		for _, n := range names {
			d := SiteDetail{
				Host:         n.host,
				ServerNames:  m.rawNames,
				Wildcard:     n.wildcard,
				IsIP:         n.isIP,
				Listens:      m.listens,
				CertFile:     m.cert,
				KeyFile:      m.key,
				SSLProtocols: m.opts.SSLProtocols,
				WebSocket:    m.websocket,
				AccessLog:    m.opts.AccessLog,
				ErrorLog:     m.opts.ErrorLog,
				SourceFile:   m.file,
				SourceLine:   m.line,
			}
			for _, l := range m.listens {
				d.SSL = d.SSL || l.SSL
				d.DefaultServer = d.DefaultServer || l.DefaultServer
			}
			d.SSL = d.SSL || m.legacySSL
			host := n.host
			if n.catchAll || n.regex {
				host = n.raw
			}
			d.Site = core.Site{
				Host:        host,
				Upstream:    m.upstream,
				Upstreams:   m.upstreams,
				Locations:   m.locations,
				SiteOptions: m.opts,
			}
			switch {
			case !m.hasServerName:
				d.Host = ""
				reject(&d, "server block has no server_name (default server); YingShield sites are hostname-based")
			case n.catchAll:
				reject(&d, "catch-all server_name \"_\" cannot become a hostname site")
				p.warnf("%s:%d: catch-all server_name %q rejected", m.file, m.line, n.raw)
			case n.regex:
				reject(&d, "regex server_name is not supported; list hostnames explicitly")
				p.warnf("%s:%d: regex server_name %q rejected", m.file, m.line, n.raw)
			case n.wildcard:
				reject(&d, "wildcard hostnames are not allowed in Community Edition; list hostnames explicitly")
			case n.host == "":
				reject(&d, "empty server_name")
			case seenHosts[n.host]:
				reject(&d, "duplicate hostname; the first server block wins")
				p.warnf("%s:%d: duplicate server_name %q; first definition wins", m.file, m.line, n.host)
			default:
				seenHosts[n.host] = true
				z := zone.RegistrableDomain(n.host)
				if selectedZone == "" && z != "" {
					selectedZone = z
				}
				switch {
				case z == "":
					reject(&d, fmt.Sprintf("%q is not a registrable hostname (bare public suffix or invalid)", n.host))
				case z != selectedZone:
					reject(&d, fmt.Sprintf("Community Edition allows %d zone; %q belongs to zone %q but %q was selected first", ceMaxZones, n.host, z, selectedZone))
				case accepted >= ceMaxHosts:
					reject(&d, fmt.Sprintf("Community Edition allows at most %d hostnames per zone", ceMaxHosts))
				default:
					accepted++
					zoneSites = append(zoneSites, d.Site)
					if n.isIP {
						p.warnf("%s:%d: %q is a bare IP; it forms its own zone and counts against the one-zone limit", m.file, m.line, n.host)
					}
					if !siteHasAction(d.Site) {
						p.warnf("%s:%d: site %q has no upstream, root, return or location action; set an upstream before importing", m.file, m.line, n.host)
					}
				}
			}
			details = append(details, d)
		}
	}
	var zones []core.ZoneConfig
	if len(zoneSites) > 0 {
		zones = []core.ZoneConfig{{Zone: selectedZone, Sites: zoneSites}}
	}
	return details, zones
}

func siteHasAction(s core.Site) bool {
	if s.Upstream != "" || len(s.Upstreams) > 0 || s.Root != "" || s.Return != nil {
		return true
	}
	for _, loc := range s.Locations {
		if loc.Upstream != "" || len(loc.Upstreams) > 0 || loc.Root != "" || loc.Return != nil {
			return true
		}
	}
	return false
}

// cloneOptions deep-copies the pointer/slice/map fields so per-server
// overrides never mutate the http defaults.
func cloneOptions(o core.SiteOptions) core.SiteOptions {
	out := o
	out.TryFiles = append([]string(nil), o.TryFiles...)
	out.Rewrites = append([]core.RewriteRule(nil), o.Rewrites...)
	out.AddHeaders = append([]core.HeaderKV(nil), o.AddHeaders...)
	out.AddTrailers = append([]core.HeaderKV(nil), o.AddTrailers...)
	out.ProxySetHeaders = append([]core.HeaderKV(nil), o.ProxySetHeaders...)
	out.AccessRules = append([]core.AccessRule(nil), o.AccessRules...)
	out.ErrorPages = append([]core.ErrorPage(nil), o.ErrorPages...)
	out.CharsetTypes = append([]string(nil), o.CharsetTypes...)
	out.SetRealIPFrom = append([]string(nil), o.SetRealIPFrom...)
	out.SSLProtocols = append([]string(nil), o.SSLProtocols...)
	out.SSLCiphers = append([]string(nil), o.SSLCiphers...)
	if o.Types != nil {
		out.Types = make(map[string]string, len(o.Types))
		for k, v := range o.Types {
			out.Types[k] = v
		}
	}
	if o.Proxy != nil {
		px := *o.Proxy
		px.CacheBypass = append([]string(nil), o.Proxy.CacheBypass...)
		px.CacheNoCache = append([]string(nil), o.Proxy.CacheNoCache...)
		px.CacheUseStale = append([]string(nil), o.Proxy.CacheUseStale...)
		px.IgnoreHeaders = append([]string(nil), o.Proxy.IgnoreHeaders...)
		px.HideHeaders = append([]string(nil), o.Proxy.HideHeaders...)
		px.PassHeaders = append([]string(nil), o.Proxy.PassHeaders...)
		px.NextUpstream = append([]string(nil), o.Proxy.NextUpstream...)
		px.Redirects = append([]core.ProxyRedirect(nil), o.Proxy.Redirects...)
		px.CookiePath = append([]core.CookieRewrite(nil), o.Proxy.CookiePath...)
		px.CookieDomain = append([]core.CookieRewrite(nil), o.Proxy.CookieDomain...)
		px.CookieFlags = append([]core.CookieFlagRewrite(nil), o.Proxy.CookieFlags...)
		px.SSLProtocols = append([]string(nil), o.Proxy.SSLProtocols...)
		px.SSLCiphers = append([]string(nil), o.Proxy.SSLCiphers...)
		out.Proxy = &px
	}
	if o.Gzip != nil {
		g := *o.Gzip
		g.Types = append([]string(nil), o.Gzip.Types...)
		g.Disable = append([]string(nil), o.Gzip.Disable...)
		out.Gzip = &g
	}
	if o.AuthBasic != nil {
		a := *o.AuthBasic
		a.Users = append([]core.BasicUser(nil), o.AuthBasic.Users...)
		out.AuthBasic = &a
	}
	if o.LimitReq != nil {
		l := *o.LimitReq
		out.LimitReq = &l
	}
	if o.LimitConn != nil {
		l := *o.LimitConn
		out.LimitConn = &l
	}
	if o.Return != nil {
		r := *o.Return
		out.Return = &r
	}
	return out
}
