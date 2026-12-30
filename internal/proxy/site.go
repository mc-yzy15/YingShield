package proxy

// Site compilation and request dispatch: nginx server/location
// semantics on top of the WAF pipeline. The pipeline (inspection,
// challenge) runs first in Handler.ServeHTTP; this file owns
// everything after an allow verdict — rewrites, location matching,
// access rules, auth, limits, body-size cap, static files,
// try_files, upstream load balancing with next_upstream retries,
// caching, gzip and error_page interception.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func boolVal(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// compiledOptions is one effective (site or merged location)
// option block with everything precompiled for the request path.
type compiledOptions struct {
	opts      core.SiteOptions
	pool      *upstreamPool
	transport http.RoundTripper
	proxies   map[*poolServer]*httputil.ReverseProxy

	access    []accessRule
	auth      *authChecker
	limitReq  *limitReqState
	limitConn *limitConnState
	realIP    *realIPConfig

	errorPages  map[int]core.ErrorPage
	rewrites    []compiledRewrite
	gzipTypes   map[string]bool
	gzipAll     bool
	gzipDisable []*regexp.Regexp

	cookiePath   []cookieRewriteRule
	cookieDomain []cookieRewriteRule
	cookieFlags  []cookieFlagRule
	redirects    []redirectRule

	keepServerHeader bool
	accessLog        *fileLogger
	errorLog         *fileLogger
	cacheNamespace   string
}

func (e *compiledOptions) gzipTypeMatches(ct string) bool {
	if e.gzipAll {
		return true
	}
	if e.gzipTypes[ct] {
		return true
	}
	if i := strings.Index(ct, "/"); i > 0 {
		return e.gzipTypes[ct[:i]+"/*"]
	}
	return false
}

func (e *compiledOptions) proxyOptions() *core.ProxyOptions {
	if e.opts.Proxy != nil {
		return e.opts.Proxy
	}
	return &core.ProxyOptions{}
}

type compiledRewrite struct {
	re   *regexp.Regexp
	rule core.RewriteRule
}

type compiledLocation struct {
	loc   core.Location
	regex *regexp.Regexp
	eff   *compiledOptions
}

type siteHandler struct {
	site      core.Site
	eff       *compiledOptions
	locations []*compiledLocation
	cache     *responseCache
	valid     bool
}

// siteCompiler holds per-site shared state while compiling:
// limit zones (shared by name), log files, and the response cache.
type siteCompiler struct {
	dialGuard      UpstreamDialGuard
	cache          *responseCache
	limitReqZones  map[string]*limitReqState
	limitConnZones map[string]*limitConnState
	loggers        map[string]*fileLogger
	valid          bool
}

func compileSite(site core.Site, dialGuard UpstreamDialGuard) *siteHandler {
	c := &siteCompiler{
		dialGuard:      dialGuard,
		cache:          newResponseCache(),
		limitReqZones:  make(map[string]*limitReqState),
		limitConnZones: make(map[string]*limitConnState),
		loggers:        make(map[string]*fileLogger),
		valid:          true,
	}
	h := &siteHandler{site: site, cache: c.cache}
	sitePool, ok := compilePool(site.Upstream, site.Upstreams)
	if !ok {
		c.valid = false
	}
	h.eff = c.compileOptions(site.SiteOptions, sitePool)
	h.eff.cacheNamespace = "0:"
	siteHasAction := sitePool != nil || site.Root != "" || site.Return != nil
	locationHasAction := false
	for _, loc := range site.Locations {
		cl := &compiledLocation{loc: loc}
		switch loc.Modifier {
		case "~", "~*":
			pattern := loc.Path
			if loc.Modifier == "~*" {
				pattern = "(?i)" + pattern
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				c.valid = false
			} else {
				cl.regex = re
			}
		case "", "=", "^~":
			if !strings.HasPrefix(loc.Path, "/") {
				c.valid = false
			}
		default:
			c.valid = false
		}
		pool := sitePool
		if loc.Upstream != "" || len(loc.Upstreams) > 0 {
			locPool, ok := compilePool(loc.Upstream, loc.Upstreams)
			if !ok {
				c.valid = false
			}
			pool = locPool
			locationHasAction = true
		}
		if loc.Root != "" || loc.Return != nil {
			locationHasAction = true
		}
		merged := mergeOptions(site.SiteOptions, loc.SiteOptions)
		// Server rewrites already ran before location selection;
		// the location phase runs only the location's own set.
		merged.Rewrites = loc.Rewrites
		// A site-level return must not shadow a location that
		// defines its own action (upstream/root); it is inherited
		// only by action-less locations.
		if loc.Return == nil && (loc.Upstream != "" || len(loc.Upstreams) > 0 || loc.Root != "") {
			merged.Return = nil
		}
		// A location defining its own upstream does not inherit
		// the site's try_files (the common server-root +
		// location-proxy_pass shape); an explicit location
		// try_files still applies, with @upstream fallback.
		if len(loc.TryFiles) == 0 && (loc.Upstream != "" || len(loc.Upstreams) > 0) {
			merged.TryFiles = nil
		}
		cl.eff = c.compileOptions(merged, pool)
		cl.eff.cacheNamespace = strconv.Itoa(len(h.locations)+1) + ":"
		h.locations = append(h.locations, cl)
	}
	if !siteHasAction && !locationHasAction {
		c.valid = false
	}
	h.valid = c.valid
	return h
}

func (c *siteCompiler) logger(path string) *fileLogger {
	if path == "" || path == "off" {
		return nil
	}
	if l, ok := c.loggers[path]; ok {
		return l
	}
	l := newFileLogger(path)
	c.loggers[path] = l
	return l
}

func (c *siteCompiler) compileOptions(opts core.SiteOptions, pool *upstreamPool) *compiledOptions {
	eff := &compiledOptions{opts: opts, pool: pool}
	if opts.Root != "" && !filepath.IsAbs(opts.Root) {
		c.valid = false
	}
	access, ok := compileAccessRules(opts.AccessRules)
	if !ok {
		c.valid = false
	}
	eff.access = access
	eff.auth = compileAuth(opts.AuthBasic)
	if opts.LimitReq != nil {
		if opts.LimitReq.Zone != "" {
			if state, exists := c.limitReqZones[opts.LimitReq.Zone]; exists {
				eff.limitReq = state
			} else {
				eff.limitReq = newLimitReqState(opts.LimitReq)
				c.limitReqZones[opts.LimitReq.Zone] = eff.limitReq
			}
		} else {
			eff.limitReq = newLimitReqState(opts.LimitReq)
		}
	}
	if opts.LimitConn != nil {
		if opts.LimitConn.Zone != "" {
			if state, exists := c.limitConnZones[opts.LimitConn.Zone]; exists {
				eff.limitConn = state
			} else {
				eff.limitConn = newLimitConnState(opts.LimitConn)
				c.limitConnZones[opts.LimitConn.Zone] = eff.limitConn
			}
		} else {
			eff.limitConn = newLimitConnState(opts.LimitConn)
		}
	}
	realIP, ok := compileRealIP(&opts)
	if !ok {
		c.valid = false
	}
	eff.realIP = realIP
	if len(opts.ErrorPages) > 0 {
		eff.errorPages = make(map[int]core.ErrorPage)
		for _, page := range opts.ErrorPages {
			for _, code := range page.Codes {
				eff.errorPages[code] = page
			}
		}
	}
	for _, rule := range opts.Rewrites {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			c.valid = false
			continue
		}
		eff.rewrites = append(eff.rewrites, compiledRewrite{re: re, rule: rule})
	}
	if opts.Gzip != nil {
		types := opts.Gzip.Types
		if len(types) == 0 {
			types = []string{"text/html"}
		}
		eff.gzipTypes = make(map[string]bool, len(types))
		for _, t := range types {
			if t == "*" {
				eff.gzipAll = true
			}
			eff.gzipTypes[strings.ToLower(t)] = true
		}
		for _, d := range opts.Gzip.Disable {
			if d == "msie6" {
				eff.gzipDisable = append(eff.gzipDisable,
					regexp.MustCompile(`(?i)MSIE [1-6]\.`))
				continue
			}
			re, err := regexp.Compile(d)
			if err != nil {
				c.valid = false
				continue
			}
			eff.gzipDisable = append(eff.gzipDisable, re)
		}
	}
	if p := opts.Proxy; p != nil {
		eff.cookiePath = compileCookieRewrites(cookieInputs(p.CookiePath))
		eff.cookieDomain = compileCookieRewrites(cookieInputs(p.CookieDomain))
		for _, f := range p.CookieFlags {
			re, err := regexp.Compile(f.Name)
			if err != nil {
				c.valid = false
				continue
			}
			eff.cookieFlags = append(eff.cookieFlags, cookieFlagRule{regex: re, flags: f.Flags})
		}
		for _, r := range p.Redirects {
			eff.redirects = append(eff.redirects, redirectRule{
				from: r.From, to: r.To, off: r.From == "off",
			})
		}
		for _, name := range p.PassHeaders {
			if strings.EqualFold(name, "Server") &&
				(opts.ServerTokens == nil || *opts.ServerTokens) {
				eff.keepServerHeader = true
			}
		}
	}
	eff.accessLog = c.logger(opts.AccessLog)
	eff.errorLog = c.logger(opts.ErrorLog)
	transport, ok := buildTransport(eff, c.dialGuard)
	if !ok {
		c.valid = false
	}
	eff.transport = transport
	if pool != nil {
		eff.proxies = make(map[*poolServer]*httputil.ReverseProxy)
		for _, tier := range [][]*poolServer{pool.primaries, pool.backups} {
			for _, srv := range tier {
				eff.proxies[srv] = buildReverseProxy(eff, srv)
			}
		}
	}
	return eff
}

func cookieInputs(rules []core.CookieRewrite) []cookieRewriteInput {
	out := make([]cookieRewriteInput, 0, len(rules))
	for _, r := range rules {
		out = append(out, cookieRewriteInput{from: r.From, to: r.To})
	}
	return out
}

// mergeOptions applies nginx inheritance: a location value wins
// when set; slices replace wholesale (a location with any
// add_header inherits none of the server's, and so on).
func mergeOptions(site, loc core.SiteOptions) core.SiteOptions {
	out := site
	if loc.Root != "" {
		out.Root = loc.Root
	}
	if loc.Index != "" {
		out.Index = loc.Index
	}
	if loc.AutoIndex != nil {
		out.AutoIndex = loc.AutoIndex
	}
	if loc.AutoIndexFormat != "" {
		out.AutoIndexFormat = loc.AutoIndexFormat
	}
	if loc.AutoIndexLocalTime != nil {
		out.AutoIndexLocalTime = loc.AutoIndexLocalTime
	}
	if len(loc.TryFiles) > 0 {
		out.TryFiles = loc.TryFiles
	}
	if loc.Return != nil {
		out.Return = loc.Return
	}
	if len(loc.Rewrites) > 0 {
		out.Rewrites = loc.Rewrites
	}
	if len(loc.AddHeaders) > 0 {
		out.AddHeaders = loc.AddHeaders
	}
	if len(loc.AddTrailers) > 0 {
		out.AddTrailers = loc.AddTrailers
	}
	if len(loc.ProxySetHeaders) > 0 {
		out.ProxySetHeaders = loc.ProxySetHeaders
	}
	if loc.ClientMaxBodyBytes != 0 {
		out.ClientMaxBodyBytes = loc.ClientMaxBodyBytes
	}
	if loc.ProxyTimeouts.ConnectSeconds != 0 {
		out.ProxyTimeouts.ConnectSeconds = loc.ProxyTimeouts.ConnectSeconds
	}
	if loc.ProxyTimeouts.ReadSeconds != 0 {
		out.ProxyTimeouts.ReadSeconds = loc.ProxyTimeouts.ReadSeconds
	}
	if loc.ProxyTimeouts.SendSeconds != 0 {
		out.ProxyTimeouts.SendSeconds = loc.ProxyTimeouts.SendSeconds
	}
	out.Proxy = mergeProxyOptions(site.Proxy, loc.Proxy)
	if loc.UpstreamLB != "" {
		out.UpstreamLB = loc.UpstreamLB
	}
	if loc.UpstreamHashKey != "" {
		out.UpstreamHashKey = loc.UpstreamHashKey
	}
	if loc.Gzip != nil {
		out.Gzip = loc.Gzip
	}
	if loc.Expires != "" {
		out.Expires = loc.Expires
	}
	if loc.ETag != nil {
		out.ETag = loc.ETag
	}
	if loc.Charset != "" {
		out.Charset = loc.Charset
	}
	if len(loc.CharsetTypes) > 0 {
		out.CharsetTypes = loc.CharsetTypes
	}
	if len(loc.Types) > 0 {
		out.Types = loc.Types
	}
	if loc.DefaultType != "" {
		out.DefaultType = loc.DefaultType
	}
	if len(loc.AccessRules) > 0 {
		out.AccessRules = loc.AccessRules
	}
	if loc.AuthBasic != nil {
		out.AuthBasic = loc.AuthBasic
	}
	if loc.Satisfy != "" {
		out.Satisfy = loc.Satisfy
	}
	if len(loc.ErrorPages) > 0 {
		out.ErrorPages = loc.ErrorPages
	}
	if loc.LimitReq != nil {
		out.LimitReq = loc.LimitReq
	}
	if loc.LimitConn != nil {
		out.LimitConn = loc.LimitConn
	}
	if loc.LogFormat != "" {
		out.LogFormat = loc.LogFormat
	}
	if loc.AccessLog != "" {
		out.AccessLog = loc.AccessLog
	}
	if loc.ErrorLog != "" {
		out.ErrorLog = loc.ErrorLog
	}
	if loc.ServerTokens != nil {
		out.ServerTokens = loc.ServerTokens
	}
	if loc.UnderscoresInHeaders != nil {
		out.UnderscoresInHeaders = loc.UnderscoresInHeaders
	}
	if loc.RealIPHeader != "" {
		out.RealIPHeader = loc.RealIPHeader
		out.SetRealIPFrom = loc.SetRealIPFrom
		out.RealIPRecursive = loc.RealIPRecursive
	}
	if loc.ClientHeaderTimeoutSeconds != 0 {
		out.ClientHeaderTimeoutSeconds = loc.ClientHeaderTimeoutSeconds
	}
	if loc.ClientBodyTimeoutSeconds != 0 {
		out.ClientBodyTimeoutSeconds = loc.ClientBodyTimeoutSeconds
	}
	if loc.ClientHeaderBufferBytes != 0 {
		out.ClientHeaderBufferBytes = loc.ClientHeaderBufferBytes
	}
	if loc.ClientBodyBufferBytes != 0 {
		out.ClientBodyBufferBytes = loc.ClientBodyBufferBytes
	}
	if loc.KeepaliveTimeoutSeconds != 0 {
		out.KeepaliveTimeoutSeconds = loc.KeepaliveTimeoutSeconds
	}
	if loc.KeepaliveRequests != 0 {
		out.KeepaliveRequests = loc.KeepaliveRequests
	}
	if len(loc.SSLProtocols) > 0 {
		out.SSLProtocols = loc.SSLProtocols
	}
	if len(loc.SSLCiphers) > 0 {
		out.SSLCiphers = loc.SSLCiphers
	}
	if loc.HTTP2 != nil {
		out.HTTP2 = loc.HTTP2
	}
	if loc.Sendfile != nil {
		out.Sendfile = loc.Sendfile
	}
	if loc.TCPNopush != nil {
		out.TCPNopush = loc.TCPNopush
	}
	if loc.TCPNodelay != nil {
		out.TCPNodelay = loc.TCPNodelay
	}
	if loc.OpenFileCache != nil {
		out.OpenFileCache = loc.OpenFileCache
	}
	if loc.AbsoluteRedirect != nil {
		out.AbsoluteRedirect = loc.AbsoluteRedirect
	}
	if loc.PortInRedirect != nil {
		out.PortInRedirect = loc.PortInRedirect
	}
	if loc.MergeSlashes != nil {
		out.MergeSlashes = loc.MergeSlashes
	}
	return out
}

func mergeProxyOptions(site, loc *core.ProxyOptions) *core.ProxyOptions {
	if site == nil && loc == nil {
		return nil
	}
	out := core.ProxyOptions{}
	if site != nil {
		out = *site
	}
	if loc == nil {
		return &out
	}
	if loc.Buffering != nil {
		out.Buffering = loc.Buffering
	}
	if loc.RequestBuffering != nil {
		out.RequestBuffering = loc.RequestBuffering
	}
	if loc.BufferBytes != 0 {
		out.BufferBytes = loc.BufferBytes
	}
	if loc.BusyBuffersBytes != 0 {
		out.BusyBuffersBytes = loc.BusyBuffersBytes
	}
	if loc.Cache != nil {
		out.Cache = loc.Cache
	}
	if loc.CacheValidSeconds != 0 {
		out.CacheValidSeconds = loc.CacheValidSeconds
	}
	if loc.CacheKey != "" {
		out.CacheKey = loc.CacheKey
	}
	if len(loc.CacheBypass) > 0 {
		out.CacheBypass = loc.CacheBypass
	}
	if len(loc.CacheNoCache) > 0 {
		out.CacheNoCache = loc.CacheNoCache
	}
	if len(loc.CacheUseStale) > 0 {
		out.CacheUseStale = loc.CacheUseStale
	}
	if loc.CacheMinUses != 0 {
		out.CacheMinUses = loc.CacheMinUses
	}
	if loc.CacheHeaders != nil {
		out.CacheHeaders = loc.CacheHeaders
	}
	if len(loc.IgnoreHeaders) > 0 {
		out.IgnoreHeaders = loc.IgnoreHeaders
	}
	if loc.CachePath != "" {
		out.CachePath = loc.CachePath
	}
	if loc.CacheLock != nil {
		out.CacheLock = loc.CacheLock
	}
	if loc.CacheRevalidate != nil {
		out.CacheRevalidate = loc.CacheRevalidate
	}
	if loc.CacheBackgroundUpdate != nil {
		out.CacheBackgroundUpdate = loc.CacheBackgroundUpdate
	}
	if loc.CacheConvertHead != nil {
		out.CacheConvertHead = loc.CacheConvertHead
	}
	if loc.CachePurgeMethod != "" {
		out.CachePurgeMethod = loc.CachePurgeMethod
	}
	if loc.CacheMaxEntries != 0 {
		out.CacheMaxEntries = loc.CacheMaxEntries
	}
	if loc.CacheMaxEntryBytes != 0 {
		out.CacheMaxEntryBytes = loc.CacheMaxEntryBytes
	}
	if len(loc.HideHeaders) > 0 {
		out.HideHeaders = loc.HideHeaders
	}
	if len(loc.PassHeaders) > 0 {
		out.PassHeaders = loc.PassHeaders
	}
	if loc.PassRequestHeaders != nil {
		out.PassRequestHeaders = loc.PassRequestHeaders
	}
	if loc.PassRequestBody != nil {
		out.PassRequestBody = loc.PassRequestBody
	}
	if loc.SetBody != nil {
		out.SetBody = loc.SetBody
	}
	if loc.Method != "" {
		out.Method = loc.Method
	}
	if loc.IgnoreClientAbort != nil {
		out.IgnoreClientAbort = loc.IgnoreClientAbort
	}
	if len(loc.NextUpstream) > 0 {
		out.NextUpstream = loc.NextUpstream
	}
	if loc.NextUpstreamTries != 0 {
		out.NextUpstreamTries = loc.NextUpstreamTries
	}
	if loc.NextUpstreamTimeout != 0 {
		out.NextUpstreamTimeout = loc.NextUpstreamTimeout
	}
	if loc.HTTPVersion != "" {
		out.HTTPVersion = loc.HTTPVersion
	}
	if len(loc.Redirects) > 0 {
		out.Redirects = loc.Redirects
	}
	if len(loc.CookiePath) > 0 {
		out.CookiePath = loc.CookiePath
	}
	if len(loc.CookieDomain) > 0 {
		out.CookieDomain = loc.CookieDomain
	}
	if len(loc.CookieFlags) > 0 {
		out.CookieFlags = loc.CookieFlags
	}
	if loc.SSLVerify != nil {
		out.SSLVerify = loc.SSLVerify
	}
	if loc.SSLTrustedCertificate != "" {
		out.SSLTrustedCertificate = loc.SSLTrustedCertificate
	}
	if loc.SSLName != "" {
		out.SSLName = loc.SSLName
	}
	if loc.SSLServerName != nil {
		out.SSLServerName = loc.SSLServerName
	}
	if len(loc.SSLProtocols) > 0 {
		out.SSLProtocols = loc.SSLProtocols
	}
	if len(loc.SSLCiphers) > 0 {
		out.SSLCiphers = loc.SSLCiphers
	}
	if loc.SSLSessionReuse != nil {
		out.SSLSessionReuse = loc.SSLSessionReuse
	}
	if loc.InterceptErrors != nil {
		out.InterceptErrors = loc.InterceptErrors
	}
	if loc.Bind != "" {
		out.Bind = loc.Bind
	}
	if loc.Protocol != nil {
		out.Protocol = loc.Protocol
	}
	if loc.SocketKeepalive != nil {
		out.SocketKeepalive = loc.SocketKeepalive
	}
	if loc.Keepalive != 0 {
		out.Keepalive = loc.Keepalive
	}
	if loc.KeepaliveTimeoutSecs != 0 {
		out.KeepaliveTimeoutSecs = loc.KeepaliveTimeoutSecs
	}
	return &out
}

// matchLocation applies nginx precedence: exact "=" first, then
// the longest "^~" prefix (which suppresses regex), then regex
// locations in configuration order, then the longest plain prefix.
func (h *siteHandler) matchLocation(uri string) *compiledLocation {
	var longestPrefix, longestCaret *compiledLocation
	for _, cl := range h.locations {
		switch cl.loc.Modifier {
		case "=":
			if cl.loc.Path == uri {
				return cl
			}
		case "^~":
			if strings.HasPrefix(uri, cl.loc.Path) &&
				(longestCaret == nil || len(cl.loc.Path) > len(longestCaret.loc.Path)) {
				longestCaret = cl
			}
		case "":
			if strings.HasPrefix(uri, cl.loc.Path) &&
				(longestPrefix == nil || len(cl.loc.Path) > len(longestPrefix.loc.Path)) {
				longestPrefix = cl
			}
		}
	}
	// A ^~ that is also the longest prefix overall suppresses
	// regex; a longer plain prefix does not (nginx checks the
	// longest prefix match and only skips regex when it is ^~).
	if longestCaret != nil &&
		(longestPrefix == nil || len(longestCaret.loc.Path) >= len(longestPrefix.loc.Path)) {
		return longestCaret
	}
	for _, cl := range h.locations {
		if cl.regex != nil && cl.regex.MatchString(uri) {
			return cl
		}
	}
	if longestPrefix != nil {
		return longestPrefix
	}
	return longestCaret
}

// serve runs the full nginx dispatch for one allowed request. r is
// already sanitised (spoofable headers stripped, forwarding
// headers written) by Handler.ServeHTTP.
func (h *siteHandler) serve(w http.ResponseWriter, r *http.Request, rc *core.RequestContext) {
	vars := &varContext{
		req: r, rc: rc, siteHost: h.site.Host,
		uri: rc.Path, started: rc.StartedAt, cacheStatus: "-",
		cache: h.cache,
	}
	if !h.valid {
		reject(w, "bad gateway", http.StatusBadGateway)
		return
	}
	// merge_slashes (default on): collapse repeated slashes for
	// location matching and upstream/static resolution.
	vars.uri = h.routingPath(vars.uri)
	// Server-level rewrites run before location selection.
	if outcome := h.applyRewrites(w, r, vars, h.eff); outcome != rewriteContinue {
		h.finishEarly(w, r, rc, vars, h.eff)
		return
	}
	eff, loc := h.selectLocation(vars)
	locationURI := vars.uri
	// Location rewrites; "last" re-selects the location, bounded
	// like nginx's internal redirect limit.
	for redirects := 0; loc != nil; redirects++ {
		outcome := h.applyRewrites(w, r, vars, eff)
		if outcome == rewriteResponded {
			h.finishEarly(w, r, rc, vars, eff)
			return
		}
		if outcome == rewriteLast {
			if redirects >= 10 {
				reject(w, "internal server error", http.StatusInternalServerError)
				h.finishEarly(w, r, rc, vars, eff)
				return
			}
			eff, loc = h.selectLocation(vars)
			locationURI = vars.uri
			continue
		}
		break
	}
	_ = loc
	if vars.uri != locationURI && eff.opts.Return == nil {
		target, _ := h.selectLocation(vars)
		if target != eff && !h.checkAccess(w, r, vars, target) {
			h.finishEarly(w, r, rc, vars, eff)
			return
		}
	}
	vars.root = eff.opts.Root
	r.URL.Path = vars.uri
	r.URL.RawPath = ""

	// Writer stack: capture <- injector <- gzip <- error buffer.
	capture := &statusRecorder{ResponseWriter: w}
	injector := &injectorWriter{ResponseWriter: capture, eff: eff, vars: vars}
	var stack http.ResponseWriter = injector
	var gzipW *gzipResponseWriter
	if eff.opts.Gzip != nil && eff.opts.Gzip.Enabled {
		gzipW = newGzipWriter(stack, eff, vars, r)
		stack = gzipW
	}
	var errBuf *errorBufferWriter
	if len(eff.errorPages) > 0 {
		interceptErrors := boolVal(eff.proxyOptions().InterceptErrors, false)
		errBuf = newErrorBufferWriter(stack, func(status int) bool {
			if _, ok := eff.errorPages[status]; !ok {
				return false
			}
			// Upstream error statuses are only intercepted with
			// proxy_intercept_errors; YingShield-generated errors
			// always are.
			return !vars.fromUpstream || interceptErrors
		})
		stack = errBuf
	}

	h.dispatch(stack, r, rc, vars, eff, false)

	if errBuf != nil && errBuf.buffered() {
		page := eff.errorPages[errBuf.status]
		originalStatus := errBuf.status
		errBuf.reset()
		vars.fromUpstream = false
		h.serveErrorPage(stack, r, rc, vars, eff, page, originalStatus)
		if errBuf.buffered() {
			// The error page itself produced an interceptable
			// status; commit it as-is (one level, like nginx).
			errBuf.commit()
		}
	}
	if gzipW != nil {
		gzipW.finish()
	}
	injector.setTrailers()
	vars.status = capture.Status()
	vars.bodyBytes = capture.Bytes()
	if vars.bodyBytes < 0 {
		vars.bodyBytes = 0
	}
	h.writeAccessLog(eff, vars)
	if vars.status >= 500 {
		h.writeErrorLog(eff, vars, "response status "+strconv.Itoa(vars.status))
	}
}

// finishEarly logs responses produced before the writer stack
// exists (server/location rewrite redirects). Status was recorded
// in vars by applyRewrites' caller path via the response itself;
// here we only have vars, so log with what is known.
func (h *siteHandler) finishEarly(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, eff *compiledOptions) {
	h.writeAccessLog(eff, vars)
}

// selectLocation matches vars.uri and returns the effective
// options (site options when no location matches).
func (h *siteHandler) selectLocation(vars *varContext) (*compiledOptions, *compiledLocation) {
	vars.uri = h.routingPath(vars.uri)
	if cl := h.matchLocation(vars.uri); cl != nil {
		return cl.eff, cl
	}
	return h.eff, nil
}

func (h *siteHandler) routingPath(uri string) string {
	if strings.HasSuffix(uri, "/.") || strings.HasSuffix(uri, "/..") ||
		strings.Contains(uri, "/./") || strings.Contains(uri, "/../") {
		trailing := strings.HasSuffix(uri, "/") || strings.HasSuffix(uri, "/.") || strings.HasSuffix(uri, "/..")
		uri = path.Clean(uri)
		if trailing {
			uri = ensureTrailingSlash(uri)
		}
	}
	if boolVal(h.eff.opts.MergeSlashes, true) {
		uri = mergeSlashes(uri)
	}
	return uri
}

type rewriteOutcome int

const (
	rewriteContinue rewriteOutcome = iota
	rewriteLast
	rewriteResponded
)

// applyRewrites runs one rewrite set against vars.uri. Redirect
// outcomes write the response directly (through the injector-less
// early path for server rewrites; location rewrites also run
// before the stack exists, so add_header does not apply to rewrite
// redirects — nginx applies add_header there; the difference is
// documented and the headers are applied manually here).
func (h *siteHandler) applyRewrites(w http.ResponseWriter, r *http.Request, vars *varContext, eff *compiledOptions) rewriteOutcome {
	for _, cr := range eff.rewrites {
		loc := cr.re.FindStringSubmatchIndex(vars.uri)
		if loc == nil {
			continue
		}
		replacement := expandRewriteReplacement(cr, vars.uri, loc, vars)
		// Absolute URL replacement is an external redirect.
		if strings.HasPrefix(replacement, "http://") || strings.HasPrefix(replacement, "https://") {
			code := http.StatusFound
			if cr.rule.Flag == "permanent" {
				code = http.StatusMovedPermanently
			}
			h.writeRedirect(w, r, vars, eff, code, replacement)
			return rewriteResponded
		}
		newURI, newQuery, hasQuery := splitRewriteTarget(replacement)
		if !strings.HasPrefix(newURI, "/") {
			newURI = "/" + newURI
		}
		vars.uri = h.routingPath(newURI)
		if hasQuery {
			r.URL.RawQuery = newQuery
		}
		switch cr.rule.Flag {
		case "redirect":
			h.writeRedirect(w, r, vars, eff, http.StatusFound, h.redirectTarget(r, vars, eff))
			return rewriteResponded
		case "permanent":
			h.writeRedirect(w, r, vars, eff, http.StatusMovedPermanently, h.redirectTarget(r, vars, eff))
			return rewriteResponded
		case "last":
			return rewriteLast
		case "break":
			return rewriteContinue
		}
	}
	return rewriteContinue
}

// expandRewriteReplacement expands $1..$n, ${name} captures and
// $variables in a rewrite replacement.
func expandRewriteReplacement(cr compiledRewrite, uri string, loc []int, vars *varContext) string {
	repl := cr.rule.Replacement
	var b strings.Builder
	names := cr.re.SubexpNames()
	for i := 0; i < len(repl); i++ {
		if repl[i] != '$' || i+1 >= len(repl) {
			b.WriteByte(repl[i])
			continue
		}
		next := repl[i+1]
		switch {
		case next >= '1' && next <= '9':
			n := int(next - '0')
			if 2*n+1 < len(loc) && loc[2*n] >= 0 {
				b.WriteString(uri[loc[2*n]:loc[2*n+1]])
			}
			i++
		case next == '{':
			end := strings.IndexByte(repl[i:], '}')
			if end < 0 {
				b.WriteByte(repl[i])
				continue
			}
			name := repl[i+2 : i+end]
			wrote := false
			for gi, gn := range names {
				if gn == name && gi > 0 && loc[2*gi] >= 0 {
					b.WriteString(uri[loc[2*gi]:loc[2*gi+1]])
					wrote = true
				}
			}
			if !wrote {
				b.WriteString(vars.get(name))
			}
			i += end
		case isVarStartByte(next):
			end := i + 1
			for end < len(repl) && isVarCharByte(repl[end]) {
				end++
			}
			name := repl[i+1 : end]
			wrote := false
			for gi, gn := range names {
				if gn == name && gi > 0 && loc[2*gi] >= 0 {
					b.WriteString(uri[loc[2*gi]:loc[2*gi+1]])
					wrote = true
				}
			}
			if !wrote {
				b.WriteString(vars.get(name))
			}
			i = end - 1
		default:
			b.WriteByte(repl[i])
		}
	}
	return b.String()
}

func splitRewriteTarget(replacement string) (uri, query string, hasQuery bool) {
	if i := strings.Index(replacement, "?"); i >= 0 {
		return replacement[:i], replacement[i+1:], true
	}
	return replacement, "", false
}

// redirectTarget builds the Location for a rewrite redirect,
// honouring absolute_redirect / port_in_redirect.
func (h *siteHandler) redirectTarget(r *http.Request, vars *varContext, eff *compiledOptions) string {
	target := vars.uri
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	return h.absoluteRedirect(r, vars, eff, target)
}

func (h *siteHandler) absoluteRedirect(r *http.Request, vars *varContext, eff *compiledOptions, target string) string {
	if !strings.HasPrefix(target, "/") || !boolVal(eff.opts.AbsoluteRedirect, true) {
		return target
	}
	host := vars.rc.Host
	if boolVal(eff.opts.PortInRedirect, true) {
		if _, port, err := splitHostPort(r.Host); err == nil && port != "" {
			scheme := vars.scheme()
			if !(scheme == "http" && port == "80") && !(scheme == "https" && port == "443") {
				host = host + ":" + port
			}
		}
	}
	return vars.scheme() + "://" + host + target
}

func splitHostPort(host string) (string, string, error) {
	i := strings.LastIndex(host, ":")
	if i < 0 {
		return host, "", fmt.Errorf("no port")
	}
	return host[:i], host[i+1:], nil
}

func (h *siteHandler) writeRedirect(w http.ResponseWriter, r *http.Request, vars *varContext, eff *compiledOptions, code int, location string) {
	for _, kv := range eff.opts.AddHeaders {
		w.Header().Add(http.CanonicalHeaderKey(kv.Name), vars.expand(kv.Value))
	}
	vars.status = code
	w.Header().Set("Location", location)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		fmt.Fprintf(w, "<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n<center><h1>%d %s</h1></center>\r\n</body>\r\n</html>\r\n",
			code, http.StatusText(code), code, http.StatusText(code))
	}
}

func mergeSlashes(uri string) string {
	if !strings.Contains(uri, "//") {
		return uri
	}
	var b strings.Builder
	prevSlash := false
	for i := 0; i < len(uri); i++ {
		if uri[i] == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(uri[i])
	}
	return b.String()
}

// dispatch is the access + content phase for the effective
// options. Internal redirects must also pass the destination's access policy.
func (h *siteHandler) dispatch(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, eff *compiledOptions, internal bool) {
	if internal {
		vars.internalDepth++
		if vars.internalDepth > 10 {
			// error_page / X-Accel-Redirect / index / try_files
			// loop: nginx caps internal redirects at 10 too.
			reject(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}
	r.URL.Path = vars.uri
	r.URL.RawPath = ""
	opts := &eff.opts
	// return runs in the rewrite phase, before access (nginx
	// semantics): a location return answers even when auth_basic
	// is also configured there.
	if opts.Return != nil {
		h.serveReturn(w, r, vars, eff)
		return
	}
	if !h.checkAccess(w, r, vars, eff) {
		return
	}
	if !internal {
		if eff.limitReq != nil && !eff.limitReq.allow(vars) {
			if !eff.limitReq.opts.DryRun {
				w.Header().Set("Retry-After", "1")
				reject(w, "too many requests", eff.limitReq.statusCode())
				return
			}
			h.writeErrorLog(eff, vars, "limit_req dry run: would reject")
		}
		if eff.limitConn != nil {
			release, ok := eff.limitConn.acquire(vars)
			if !ok && !eff.limitConn.opts.DryRun {
				reject(w, "too many connections", eff.limitConn.statusCode())
				return
			}
			defer release()
		}
	}
	if opts.ClientMaxBodyBytes > 0 && r.ContentLength > opts.ClientMaxBodyBytes {
		w.Header().Set("Connection", "close")
		reject(w, "request entity too large", http.StatusRequestEntityTooLarge)
		return
	}
	h.serveContent(w, r, rc, vars, eff)
}

// checkAccess evaluates allow/deny and auth_basic with satisfy
// semantics. Returns false when the response is already written.
func (h *siteHandler) checkAccess(w http.ResponseWriter, r *http.Request, vars *varContext, eff *compiledOptions) bool {
	ipAllowed := accessAllowed(eff.access, vars.rc.ClientIP)
	hasRules := len(eff.access) > 0
	if eff.auth == nil {
		if hasRules && !ipAllowed {
			reject(w, "forbidden", http.StatusForbidden)
			return false
		}
		return true
	}
	user, authed := eff.auth.check(r)
	if authed {
		vars.remoteUser = user
	}
	if eff.opts.Satisfy == "any" {
		if (hasRules && ipAllowed) || authed || !hasRules && authed {
			return true
		}
		if hasRules && !ipAllowed && !authed {
			// nginx satisfy any: denied IP still gets the auth
			// challenge when credentials are absent/wrong.
			eff.auth.challenge(w)
			return false
		}
		eff.auth.challenge(w)
		return false
	}
	// satisfy all (default)
	if hasRules && !ipAllowed {
		reject(w, "forbidden", http.StatusForbidden)
		return false
	}
	if !authed {
		eff.auth.challenge(w)
		return false
	}
	return true
}

func (h *siteHandler) serveReturn(w http.ResponseWriter, r *http.Request, vars *varContext, eff *compiledOptions) {
	ret := eff.opts.Return
	vars.status = ret.Code
	if ret.URL != "" {
		location := vars.expand(ret.URL)
		location = h.absoluteRedirect(r, vars, eff, location)
		w.Header().Set("Location", location)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(ret.Code)
		if r.Method != http.MethodHead {
			fmt.Fprintf(w, "<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n<center><h1>%d %s</h1></center>\r\n</body>\r\n</html>\r\n",
				ret.Code, http.StatusText(ret.Code), ret.Code, http.StatusText(ret.Code))
		}
		return
	}
	text := vars.expand(ret.Text)
	if text == "" && ret.Code >= 400 {
		text = http.StatusText(ret.Code)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(text)))
	w.WriteHeader(ret.Code)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, text)
	}
}

// serveContent chooses static vs proxy for the effective options:
// try_files first when configured, then upstream, then root.
func (h *siteHandler) serveContent(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, eff *compiledOptions) {
	opts := &eff.opts
	if len(opts.TryFiles) > 0 && opts.Root != "" {
		h.serveTryFiles(w, r, rc, vars, eff)
		return
	}
	if eff.pool != nil {
		h.serveProxy(w, r, rc, vars, eff)
		return
	}
	if opts.Root != "" {
		h.serveStatic(w, r, vars, eff, vars.uri)
		return
	}
	reject(w, "not found", http.StatusNotFound)
}

// serveErrorPage redispatches internally to the error page URI,
// preserving the original status unless response_code overrides.
func (h *siteHandler) serveErrorPage(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, eff *compiledOptions, page core.ErrorPage, originalStatus int) {
	uri := page.URI
	if i := strings.Index(uri, "?"); i >= 0 {
		r.URL.RawQuery = uri[i+1:]
		uri = uri[:i]
	}
	vars.uri = uri
	r.URL.Path = uri
	pageEff, _ := h.selectLocation(vars)
	// Keep the original location's writer-level options (headers,
	// gzip) but serve content from the page's location.
	statusOverride := originalStatus
	if page.ResponseCode != 0 {
		statusOverride = page.ResponseCode
	}
	ow := &statusOverrideWriter{ResponseWriter: w, status: statusOverride}
	h.dispatch(ow, r, rc, vars, pageEff, true)
	_ = eff
}

// statusOverrideWriter forces the first final status.
type statusOverrideWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusOverrideWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(w.status)
}

func (w *statusOverrideWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusOverrideWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *statusOverrideWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (h *siteHandler) writeAccessLog(eff *compiledOptions, vars *varContext) {
	if eff.accessLog == nil {
		return
	}
	format := eff.opts.LogFormat
	if format == "" {
		format = `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`
	}
	eff.accessLog.log(vars.expand(format))
}

func (h *siteHandler) writeErrorLog(eff *compiledOptions, vars *varContext, msg string) {
	if eff.errorLog == nil {
		return
	}
	eff.errorLog.log(fmt.Sprintf("%s [%s] %s %s host=%s status=%d request_id=%s",
		time.Now().Format("2006/01/02 15:04:05"), "error", msg,
		vars.get("request"), vars.rc.Host, vars.status, vars.rc.ID))
}
