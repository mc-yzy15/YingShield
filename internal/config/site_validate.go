package config

// Validation and normalisation for the nginx-semantics site
// extension (core.SiteOptions / core.Location / core.ProxyOptions).
// Every new field is validated here so a typo or an unsupported
// nginx construct fails at load time with a named field, instead of
// being silently ignored at request time. The proxy package repeats
// the safety-critical checks (URL shape, regex compilation, root
// containment) so a Site built programmatically without config
// validation still fails closed.

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func validateHealthCheck(check *core.UpstreamHealthCheck, hasPool bool) error {
	if check == nil {
		return nil
	}
	path, err := url.ParseRequestURI(check.Path)
	if !hasPool || err != nil || !strings.HasPrefix(check.Path, "/") || strings.HasPrefix(check.Path, "//") ||
		strings.ContainsAny(check.Path, "?#\\") || path.RawQuery != "" {
		return fmt.Errorf("health_check requires a local upstream pool and an absolute origin path without query or fragment")
	}
	if check.IntervalSeconds < 0 || check.IntervalSeconds > 3600 || check.TimeoutSeconds < 0 || check.TimeoutSeconds > 30 ||
		check.FailureThreshold < 0 || check.FailureThreshold > 20 || check.SuccessThreshold < 0 || check.SuccessThreshold > 20 {
		return fmt.Errorf("health_check interval_seconds, timeout_seconds or thresholds out of range (max 3600, 30 and 20)")
	}
	return nil
}

// Caps that keep a config file from describing an absurd data
// plane. They are far above any real nginx server block.
const (
	maxLocationsPerSite = 256
	maxUpstreamsPerPool = 64
	maxHeadersPerList   = 64
	maxRewritesPerBlock = 64
	maxTryFilesEntries  = 16
	maxAccessRules      = 256
	maxErrorPages       = 64
	maxRegexBytes       = 1024
	maxClientBodyBytes  = 1 << 40 // 1 TiB
	maxTimeoutSeconds   = 86400
	maxBufferBytes      = 1 << 31
)

// hopByHopHeaders must never be set by proxy_set_header/add_header:
// they describe the current connection, and forging them corrupts
// framing (Content-Length, Transfer-Encoding) or smuggles requests.
var hopByHopHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true,
	"te": true, "trailer": true, "transfer-encoding": true,
	"upgrade": true, "content-length": true,
}

// normalizeSite trims whitespace on the nginx-extension string
// fields so validation and the proxy see one form.
func normalizeSite(s *core.Site) {
	for i := range s.Upstreams {
		s.Upstreams[i].URL = strings.TrimSpace(s.Upstreams[i].URL)
	}
	normalizeOptions(&s.SiteOptions)
	for i := range s.Locations {
		loc := &s.Locations[i]
		loc.Path = strings.TrimSpace(loc.Path)
		loc.Modifier = strings.TrimSpace(loc.Modifier)
		loc.Upstream = strings.TrimSpace(loc.Upstream)
		for j := range loc.Upstreams {
			loc.Upstreams[j].URL = strings.TrimSpace(loc.Upstreams[j].URL)
		}
		normalizeOptions(&loc.SiteOptions)
	}
}

func normalizeOptions(o *core.SiteOptions) {
	o.Root = strings.TrimSpace(o.Root)
	o.Index = strings.TrimSpace(o.Index)
	o.Expires = strings.TrimSpace(o.Expires)
	o.Charset = strings.ToLower(strings.TrimSpace(o.Charset))
	o.DefaultType = strings.TrimSpace(o.DefaultType)
	o.Satisfy = strings.ToLower(strings.TrimSpace(o.Satisfy))
	o.UpstreamLB = strings.ToLower(strings.TrimSpace(o.UpstreamLB))
	o.AccessLog = strings.TrimSpace(o.AccessLog)
	o.ErrorLog = strings.TrimSpace(o.ErrorLog)
	o.RealIPHeader = strings.TrimSpace(o.RealIPHeader)
	for i := range o.TryFiles {
		o.TryFiles[i] = strings.TrimSpace(o.TryFiles[i])
	}
	normalizeHeaders(o.AddHeaders)
	normalizeHeaders(o.AddTrailers)
	normalizeHeaders(o.ProxySetHeaders)
	if o.Return != nil {
		o.Return.URL = strings.TrimSpace(o.Return.URL)
	}
	for i := range o.Rewrites {
		o.Rewrites[i].Pattern = strings.TrimSpace(o.Rewrites[i].Pattern)
		o.Rewrites[i].Flag = strings.ToLower(strings.TrimSpace(o.Rewrites[i].Flag))
	}
	for i := range o.AccessRules {
		o.AccessRules[i].Action = strings.ToLower(strings.TrimSpace(o.AccessRules[i].Action))
		o.AccessRules[i].CIDR = strings.TrimSpace(o.AccessRules[i].CIDR)
	}
	for i := range o.ErrorPages {
		o.ErrorPages[i].URI = strings.TrimSpace(o.ErrorPages[i].URI)
	}
}

func normalizeHeaders(hs []core.HeaderKV) {
	for i := range hs {
		hs[i].Name = strings.TrimSpace(hs[i].Name)
		hs[i].Value = strings.TrimSpace(hs[i].Value)
	}
}

// validateSiteNginx validates everything about a site except its
// hostname (validateSiteHost): the action requirement, upstream
// pools, locations, and every SiteOptions field at both levels.
func validateSiteNginx(s core.Site, listenHost string, listenPort int, panelHost string, panelPort int) error {
	ctx := &siteValidateCtx{host: s.Host, listenHost: listenHost, listenPort: listenPort, panelHost: panelHost, panelPort: panelPort}
	if len(s.Locations) > maxLocationsPerSite {
		return fmt.Errorf("config: site %q has %d locations, at most %d allowed", s.Host, len(s.Locations), maxLocationsPerSite)
	}
	if err := ctx.validatePool("upstream", s.Upstream, "upstreams", s.Upstreams); err != nil {
		return err
	}
	if err := validateHealthCheck(s.HealthCheck, s.Upstream != "" || len(s.Upstreams) != 0); err != nil {
		return fmt.Errorf("config: site %q: %w", s.Host, err)
	}
	if err := ctx.validateOptions("site", &s.SiteOptions, s.Root); err != nil {
		return err
	}
	seenLocations := make(map[string]bool)
	limitZones := make(map[string]string)
	noteZone := func(kind, zone, sig string) error {
		if zone == "" {
			return nil
		}
		key := kind + "/" + zone
		if prev, ok := limitZones[key]; ok && prev != sig {
			return fmt.Errorf("config: site %q %s zone %q is defined with conflicting parameters (%s vs %s); a shared limit zone must agree everywhere", s.Host, kind, zone, prev, sig)
		}
		limitZones[key] = sig
		return nil
	}
	if err := noteLimitZones(noteZone, &s.SiteOptions); err != nil {
		return err
	}
	siteHasAction := s.Upstream != "" || len(s.Upstreams) > 0 || s.Root != "" || s.Return != nil
	locationHasAction := false
	for i := range s.Locations {
		loc := &s.Locations[i]
		where := fmt.Sprintf("locations[%d]", i)
		if err := validateLocationShape(s.Host, where, loc); err != nil {
			return err
		}
		key := loc.Modifier + " " + loc.Path
		if seenLocations[key] {
			return fmt.Errorf("config: site %q duplicate location %q (nginx rejects duplicate locations)", s.Host, strings.TrimSpace(key))
		}
		seenLocations[key] = true
		if err := ctx.validatePool(where+".upstream", loc.Upstream, where+".upstreams", loc.Upstreams); err != nil {
			return err
		}
		if err := validateHealthCheck(loc.HealthCheck, loc.Upstream != "" || len(loc.Upstreams) != 0); err != nil {
			return fmt.Errorf("config: site %q %s: %w", s.Host, where, err)
		}
		effectiveRoot := loc.Root
		if effectiveRoot == "" {
			effectiveRoot = s.Root
		}
		if err := ctx.validateOptions(where, &loc.SiteOptions, effectiveRoot); err != nil {
			return err
		}
		if err := noteLimitZones(noteZone, &loc.SiteOptions); err != nil {
			return err
		}
		if loc.Upstream != "" || len(loc.Upstreams) > 0 || loc.Root != "" || loc.Return != nil {
			locationHasAction = true
		}
		// A location try_files needs a root to test files against,
		// its own or the site's (checked in validateOptions via
		// effectiveRoot). A location with no action and no site
		// action to inherit is caught by the site-level check.
	}
	if !siteHasAction && !locationHasAction {
		return fmt.Errorf("config: site %q has no action: set at least one of upstream, upstreams, root or return (on the site or on a location)", s.Host)
	}
	return s.ValidateDecoy()
}

func noteLimitZones(note func(kind, zone, sig string) error, o *core.SiteOptions) error {
	if o.LimitReq != nil {
		sig := fmt.Sprintf("rate=%g burst=%d", o.LimitReq.RatePerSecond, o.LimitReq.Burst)
		if err := note("limit_req", o.LimitReq.Zone, sig); err != nil {
			return err
		}
	}
	if o.LimitConn != nil {
		sig := fmt.Sprintf("max=%d", o.LimitConn.Max)
		if err := note("limit_conn", o.LimitConn.Zone, sig); err != nil {
			return err
		}
	}
	return nil
}

type siteValidateCtx struct {
	host       string
	listenHost string
	listenPort int
	panelHost  string
	panelPort  int
}

// validatePool validates a single upstream plus an upstreams list.
func (c *siteValidateCtx) validatePool(singleField, single, listField string, servers []core.UpstreamServer) error {
	if single != "" {
		if err := validateUpstreamURL(c.host, singleField, single, c.listenHost, c.listenPort, c.panelHost, c.panelPort); err != nil {
			return err
		}
	}
	if len(servers) > maxUpstreamsPerPool {
		return fmt.Errorf("config: site %q %s has %d servers, at most %d allowed", c.host, listField, len(servers), maxUpstreamsPerPool)
	}
	for i, srv := range servers {
		field := fmt.Sprintf("%s[%d]", listField, i)
		if srv.URL == "" {
			return fmt.Errorf("config: site %q %s.url is required", c.host, field)
		}
		if err := validateUpstreamURL(c.host, field+".url", srv.URL, c.listenHost, c.listenPort, c.panelHost, c.panelPort); err != nil {
			return err
		}
		if srv.Weight < 0 || srv.Weight > 100 {
			return fmt.Errorf("config: site %q %s.weight %d out of range (want 1-100, or 0 for the default weight 1)", c.host, field, srv.Weight)
		}
		if srv.MaxFails < 0 || srv.MaxFails > 1000 {
			return fmt.Errorf("config: site %q %s.max_fails %d out of range (want 0-1000)", c.host, field, srv.MaxFails)
		}
		if srv.FailTimeoutSeconds < 0 || srv.FailTimeoutSeconds > maxTimeoutSeconds {
			return fmt.Errorf("config: site %q %s.fail_timeout_seconds %d out of range (want 0-%d)", c.host, field, srv.FailTimeoutSeconds, maxTimeoutSeconds)
		}
		if srv.SlowStartSeconds < 0 || srv.SlowStartSeconds > maxTimeoutSeconds {
			return fmt.Errorf("config: site %q %s.slow_start_seconds %d out of range (want 0-%d)", c.host, field, srv.SlowStartSeconds, maxTimeoutSeconds)
		}
		if srv.MaxConns < 0 || srv.MaxConns > 100000 {
			return fmt.Errorf("config: site %q %s.max_conns %d out of range (want 0-100000)", c.host, field, srv.MaxConns)
		}
	}
	return nil
}

func validateLocationShape(host, where string, loc *core.Location) error {
	switch loc.Modifier {
	case "", "=", "^~", "~", "~*":
	default:
		return fmt.Errorf("config: site %q %s.modifier %q is invalid (want \"\", \"=\", \"^~\", \"~\" or \"~*\")", host, where, loc.Modifier)
	}
	if loc.Path == "" {
		return fmt.Errorf("config: site %q %s.path is required", host, where)
	}
	if len(loc.Path) > maxRegexBytes {
		return fmt.Errorf("config: site %q %s.path exceeds %d bytes", host, where, maxRegexBytes)
	}
	if strings.ContainsAny(loc.Path, " \t\r\n") {
		return fmt.Errorf("config: site %q %s.path %q must not contain whitespace", host, where, loc.Path)
	}
	if loc.Modifier == "~" || loc.Modifier == "~*" {
		pattern := loc.Path
		if loc.Modifier == "~*" {
			pattern = "(?i)" + pattern
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("config: site %q %s.path %q is not a valid regex: %w", host, where, loc.Path, err)
		}
		return nil
	}
	if !strings.HasPrefix(loc.Path, "/") {
		return fmt.Errorf("config: site %q %s.path %q must start with / (only regex locations ~ and ~* take a pattern)", host, where, loc.Path)
	}
	if strings.ContainsAny(loc.Path, "?#\\") {
		return fmt.Errorf("config: site %q %s.path %q must not contain ?, # or backslashes", host, where, loc.Path)
	}
	return nil
}

// validateOptions validates one SiteOptions block. effectiveRoot is
// the root try_files would resolve against (location root falling
// back to site root).
func (c *siteValidateCtx) validateOptions(where string, o *core.SiteOptions, effectiveRoot string) error {
	host := c.host
	if o.Root != "" {
		if !filepath.IsAbs(o.Root) {
			return fmt.Errorf("config: site %q %s.root %q must be an absolute path", host, where, o.Root)
		}
		if hasControl(o.Root) {
			return fmt.Errorf("config: site %q %s.root must not contain control characters", host, where)
		}
	}
	for _, idx := range strings.Fields(o.Index) {
		if strings.HasPrefix(idx, "/") {
			// Absolute index URI: internal redirect target.
			if strings.ContainsAny(idx, "?#\\") || hasControl(idx) {
				return fmt.Errorf("config: site %q %s.index %q is not a valid URI", host, where, idx)
			}
			continue
		}
		if !filepath.IsLocal(idx) {
			return fmt.Errorf("config: site %q %s.index %q must be a local file name without .. or a leading /", host, where, idx)
		}
	}
	switch o.AutoIndexFormat {
	case "", "html", "json", "xml":
	default:
		return fmt.Errorf("config: site %q %s.autoindex_format %q is invalid (want html, json or xml)", host, where, o.AutoIndexFormat)
	}
	if err := validateTryFiles(host, where, o.TryFiles, effectiveRoot); err != nil {
		return err
	}
	if o.Return != nil {
		if err := validateReturn(host, where+".return", o.Return); err != nil {
			return err
		}
	}
	if err := validateRewrites(host, where, o.Rewrites); err != nil {
		return err
	}
	for _, list := range []struct {
		name string
		hs   []core.HeaderKV
	}{
		{"add_headers", o.AddHeaders},
		{"add_trailers", o.AddTrailers},
		{"proxy_set_headers", o.ProxySetHeaders},
	} {
		if err := validateHeaderList(host, where+"."+list.name, list.hs); err != nil {
			return err
		}
	}
	if o.ClientMaxBodyBytes < 0 || o.ClientMaxBodyBytes > maxClientBodyBytes {
		return fmt.Errorf("config: site %q %s.client_max_body_bytes %d out of range (want 0 for unlimited, at most %d)", host, where, o.ClientMaxBodyBytes, int64(maxClientBodyBytes))
	}
	for _, t := range []struct {
		name string
		secs int
	}{
		{"proxy_timeouts.connect_seconds", o.ProxyTimeouts.ConnectSeconds},
		{"proxy_timeouts.read_seconds", o.ProxyTimeouts.ReadSeconds},
		{"proxy_timeouts.send_seconds", o.ProxyTimeouts.SendSeconds},
		{"client_header_timeout_seconds", o.ClientHeaderTimeoutSeconds},
		{"client_body_timeout_seconds", o.ClientBodyTimeoutSeconds},
		{"keepalive_timeout_seconds", o.KeepaliveTimeoutSeconds},
	} {
		if t.secs < 0 || t.secs > maxTimeoutSeconds {
			return fmt.Errorf("config: site %q %s.%s %d out of range (want 0 for the default, at most %d)", host, where, t.name, t.secs, maxTimeoutSeconds)
		}
	}
	for _, b := range []struct {
		name string
		n    int64
	}{
		{"client_header_buffer_bytes", o.ClientHeaderBufferBytes},
		{"client_body_buffer_bytes", o.ClientBodyBufferBytes},
	} {
		if b.n < 0 || b.n > maxBufferBytes {
			return fmt.Errorf("config: site %q %s.%s %d out of range (want 0 for the default, at most %d)", host, where, b.name, b.n, int64(maxBufferBytes))
		}
	}
	if o.KeepaliveRequests < 0 || o.KeepaliveRequests > 1000000 {
		return fmt.Errorf("config: site %q %s.keepalive_requests %d out of range (want 0-1000000)", host, where, o.KeepaliveRequests)
	}
	switch o.UpstreamLB {
	case "", "round_robin", "least_conn", "ip_hash", "random", "hash":
	default:
		return fmt.Errorf("config: site %q %s.upstream_lb %q is invalid (want round_robin, least_conn, ip_hash, random or hash)", host, where, o.UpstreamLB)
	}
	if o.UpstreamHashKey != "" {
		if err := validateTemplate(host, where+".upstream_hash_key", o.UpstreamHashKey); err != nil {
			return err
		}
	}
	if o.Proxy != nil {
		if err := validateProxyOptions(host, where+".proxy", o.Proxy); err != nil {
			return err
		}
	}
	if o.Gzip != nil {
		if err := validateGzip(host, where+".gzip", o.Gzip); err != nil {
			return err
		}
	}
	if err := validateExpires(host, where, o.Expires); err != nil {
		return err
	}
	if o.Charset != "" && o.Charset != "off" && !validCharsetName(o.Charset) {
		return fmt.Errorf("config: site %q %s.charset %q is not a valid charset name (or \"off\")", host, where, o.Charset)
	}
	for _, ct := range o.CharsetTypes {
		if !validMediaType(ct) {
			return fmt.Errorf("config: site %q %s.charset_types entry %q is not a valid media type", host, where, ct)
		}
	}
	for ext, mt := range o.Types {
		if ext == "" || strings.ContainsAny(ext, "/. \t") {
			return fmt.Errorf("config: site %q %s.types key %q must be a bare file extension such as \"html\"", host, where, ext)
		}
		if !validMediaType(mt) {
			return fmt.Errorf("config: site %q %s.types[%q] %q is not a valid media type", host, where, ext, mt)
		}
	}
	if o.DefaultType != "" && !validMediaType(o.DefaultType) {
		return fmt.Errorf("config: site %q %s.default_type %q is not a valid media type", host, where, o.DefaultType)
	}
	if err := validateAccessRules(host, where, o.AccessRules); err != nil {
		return err
	}
	if o.AuthBasic != nil {
		if err := validateAuthBasic(host, where+".auth_basic", o.AuthBasic); err != nil {
			return err
		}
	}
	switch o.Satisfy {
	case "", "all", "any":
	default:
		return fmt.Errorf("config: site %q %s.satisfy %q is invalid (want all or any)", host, where, o.Satisfy)
	}
	if err := validateErrorPages(host, where, o.ErrorPages); err != nil {
		return err
	}
	if o.LimitReq != nil {
		if err := validateLimitReq(host, where+".limit_req", o.LimitReq); err != nil {
			return err
		}
	}
	if o.LimitConn != nil {
		if err := validateLimitConn(host, where+".limit_conn", o.LimitConn); err != nil {
			return err
		}
	}
	if o.LogFormat != "" {
		if err := validateTemplate(host, where+".log_format", o.LogFormat); err != nil {
			return err
		}
		if hasControlExceptTab(o.LogFormat) {
			return fmt.Errorf("config: site %q %s.log_format must not contain control characters", host, where)
		}
	}
	for _, lf := range []struct{ name, path string }{
		{"access_log", o.AccessLog}, {"error_log", o.ErrorLog},
	} {
		if lf.path == "" || lf.path == "off" {
			continue
		}
		if !filepath.IsAbs(lf.path) || hasControl(lf.path) {
			return fmt.Errorf("config: site %q %s.%s %q must be \"off\" or an absolute file path", host, where, lf.name, lf.path)
		}
	}
	if o.RealIPHeader != "" {
		if !validHeaderName(o.RealIPHeader) {
			return fmt.Errorf("config: site %q %s.real_ip_header %q is not a valid header name", host, where, o.RealIPHeader)
		}
		if len(o.SetRealIPFrom) == 0 {
			return fmt.Errorf("config: site %q %s.real_ip_header is set but set_real_ip_from is empty: trusting %s from any peer would let clients forge their IP (list the trusted proxy addresses/CIDRs in set_real_ip_from)", host, where, o.RealIPHeader)
		}
	}
	for _, from := range o.SetRealIPFrom {
		if err := validateIPOrCIDR(from); err != nil {
			return fmt.Errorf("config: site %q %s.set_real_ip_from entry %q: %v", host, where, from, err)
		}
	}
	if err := validateSSLProtocols(host, where+".ssl_protocols", o.SSLProtocols); err != nil {
		return err
	}
	if err := validateSSLCiphers(host, where+".ssl_ciphers", o.SSLCiphers); err != nil {
		return err
	}
	return nil
}

func validateTryFiles(host, where string, entries []string, effectiveRoot string) error {
	if len(entries) == 0 {
		return nil
	}
	if len(entries) > maxTryFilesEntries {
		return fmt.Errorf("config: site %q %s.try_files has %d entries, at most %d allowed", host, where, len(entries), maxTryFilesEntries)
	}
	if effectiveRoot == "" {
		return fmt.Errorf("config: site %q %s.try_files requires a root (on the location or the site) to test files against", host, where)
	}
	for i, e := range entries {
		last := i == len(entries)-1
		switch {
		case e == "":
			return fmt.Errorf("config: site %q %s.try_files[%d] is empty", host, where, i)
		case strings.HasPrefix(e, "@"):
			if e == "@upstream" && last {
				continue // YingShield extension: fall back to the upstream pool
			}
			return fmt.Errorf("config: site %q %s.try_files[%d] %q: named locations (@name) are not supported; use =404, a fallback URI, or @upstream to fall back to the upstream pool", host, where, i, e)
		case strings.HasPrefix(e, "="):
			if !last {
				return fmt.Errorf("config: site %q %s.try_files[%d] %q: a =code entry is only allowed last", host, where, i, e)
			}
			code, err := strconv.Atoi(e[1:])
			if err != nil || code < 200 || code > 599 {
				return fmt.Errorf("config: site %q %s.try_files[%d] %q is not a valid =code (want =200 to =599)", host, where, i, e)
			}
		case strings.HasPrefix(e, "$uri"):
			rest := e[len("$uri"):]
			if rest != "" && rest != "/" && !strings.HasPrefix(rest, "/") {
				return fmt.Errorf("config: site %q %s.try_files[%d] %q: only $uri, $uri/ and $uri/<path> forms are supported", host, where, i, e)
			}
			if hasDotDotSegment(rest) {
				return fmt.Errorf("config: site %q %s.try_files[%d] %q must not contain .. segments", host, where, i, e)
			}
		case strings.HasPrefix(e, "/"):
			if strings.ContainsAny(e, "?#\\") || hasControl(e) || hasDotDotSegment(e) {
				return fmt.Errorf("config: site %q %s.try_files[%d] %q is not a valid URI path", host, where, i, e)
			}
		default:
			return fmt.Errorf("config: site %q %s.try_files[%d] %q must be $uri, $uri/, an absolute URI path, =code, or @upstream", host, where, i, e)
		}
	}
	return nil
}

func validateReturn(host, where string, r *core.ReturnRule) error {
	if r.Code < 200 || r.Code > 599 {
		return fmt.Errorf("config: site %q %s.code %d out of range (want 200-599)", host, where, r.Code)
	}
	if r.URL != "" && r.Text != "" {
		return fmt.Errorf("config: site %q %s sets both url and text; nginx return takes one or the other", host, where)
	}
	if r.URL != "" {
		if r.Code < 300 || r.Code > 399 {
			return fmt.Errorf("config: site %q %s.url requires a 3xx code, got %d (use text for a response body)", host, where, r.Code)
		}
		if strings.ContainsAny(r.URL, " \t\r\n\\") || hasControl(r.URL) {
			return fmt.Errorf("config: site %q %s.url %q must not contain whitespace, backslashes or control characters", host, where, r.URL)
		}
		if !strings.HasPrefix(r.URL, "/") && !strings.HasPrefix(r.URL, "http://") &&
			!strings.HasPrefix(r.URL, "https://") && !strings.HasPrefix(r.URL, "$") {
			return fmt.Errorf("config: site %q %s.url %q must be an absolute path, an http(s) URL, or start with a $variable", host, where, r.URL)
		}
		if err := validateTemplate(host, where+".url", r.URL); err != nil {
			return err
		}
	}
	if r.Text != "" {
		if hasControlExceptTabNewline(r.Text) {
			return fmt.Errorf("config: site %q %s.text must not contain control characters", host, where)
		}
		if err := validateTemplate(host, where+".text", r.Text); err != nil {
			return err
		}
	}
	return nil
}

func validateRewrites(host, where string, rules []core.RewriteRule) error {
	if len(rules) > maxRewritesPerBlock {
		return fmt.Errorf("config: site %q %s.rewrites has %d rules, at most %d allowed", host, where, len(rules), maxRewritesPerBlock)
	}
	for i, r := range rules {
		field := fmt.Sprintf("%s.rewrites[%d]", where, i)
		if r.Pattern == "" || len(r.Pattern) > maxRegexBytes {
			return fmt.Errorf("config: site %q %s.pattern is required and at most %d bytes", host, field, maxRegexBytes)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("config: site %q %s.pattern %q is not a valid regex: %w", host, field, r.Pattern, err)
		}
		if r.Replacement == "" {
			return fmt.Errorf("config: site %q %s.replacement is required", host, field)
		}
		if strings.ContainsAny(r.Replacement, " \t\r\n\\") || hasControl(r.Replacement) {
			return fmt.Errorf("config: site %q %s.replacement %q must not contain whitespace, backslashes or control characters", host, field, r.Replacement)
		}
		switch r.Flag {
		case "", "last", "break", "redirect", "permanent":
		default:
			return fmt.Errorf("config: site %q %s.flag %q is invalid (want last, break, redirect, permanent or empty)", host, field, r.Flag)
		}
		if err := validateRewriteReplacement(host, field+".replacement", r.Replacement, re); err != nil {
			return err
		}
	}
	return nil
}

// validateRewriteReplacement checks $1..$n captures against the
// pattern's group count and $variables against the known set.
func validateRewriteReplacement(host, field, repl string, re *regexp.Regexp) error {
	groups := re.NumSubexp()
	names := make(map[string]bool)
	for _, n := range re.SubexpNames() {
		if n != "" {
			names[n] = true
		}
	}
	for i := 0; i < len(repl); i++ {
		if repl[i] != '$' || i+1 >= len(repl) {
			continue
		}
		next := repl[i+1]
		switch {
		case next >= '0' && next <= '9':
			n := int(next - '0')
			if n == 0 || n > groups {
				return fmt.Errorf("config: site %q %s %q references capture $%d but the pattern has %d group(s)", host, field, repl, n, groups)
			}
			i++
		case next == '{':
			end := strings.IndexByte(repl[i:], '}')
			if end < 0 {
				return fmt.Errorf("config: site %q %s %q has an unclosed ${...}", host, field, repl)
			}
			name := repl[i+2 : i+end]
			if name == "" || (!names[name] && !core.KnownVariable(name)) {
				return fmt.Errorf("config: site %q %s %q references unknown capture/variable ${%s}", host, field, repl, name)
			}
			i += end
		case isVarStart(next):
			end := i + 1
			for end < len(repl) && isVarChar(repl[end]) {
				end++
			}
			name := repl[i+1 : end]
			if !names[name] && !core.KnownVariable(name) {
				return fmt.Errorf("config: site %q %s %q references unknown variable $%s", host, field, repl, name)
			}
			i = end - 1
		}
	}
	return nil
}

func validateHeaderList(host, where string, hs []core.HeaderKV) error {
	if len(hs) > maxHeadersPerList {
		return fmt.Errorf("config: site %q %s has %d entries, at most %d allowed", host, where, len(hs), maxHeadersPerList)
	}
	for i, h := range hs {
		field := fmt.Sprintf("%s[%d]", where, i)
		if !validHeaderName(h.Name) {
			return fmt.Errorf("config: site %q %s.name %q is not a valid HTTP header name", host, field, h.Name)
		}
		if hopByHopHeaders[strings.ToLower(h.Name)] {
			return fmt.Errorf("config: site %q %s.name %q is a hop-by-hop/framing header and must not be set here", host, field, h.Name)
		}
		if hasControlExceptTab(h.Value) {
			return fmt.Errorf("config: site %q %s.value must not contain control characters (CR/LF would split the response)", host, field)
		}
		if err := validateTemplate(host, field+".value", h.Value); err != nil {
			return err
		}
	}
	return nil
}

// validateTemplate rejects unknown $variables and stray capture
// references in a template that is not a rewrite replacement.
func validateTemplate(host, field, s string) error {
	for _, name := range core.ScanVariables(s) {
		if !core.KnownVariable(name) {
			return fmt.Errorf("config: site %q %s %q references unknown variable $%s", host, field, s, name)
		}
	}
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '$' && s[i+1] >= '0' && s[i+1] <= '9' {
			return fmt.Errorf("config: site %q %s %q references capture $%c, which only exists in rewrite replacements", host, field, s, s[i+1])
		}
	}
	return nil
}

func validateProxyOptions(host, where string, p *core.ProxyOptions) error {
	if p.BufferBytes < 0 || p.BufferBytes > maxBufferBytes {
		return fmt.Errorf("config: site %q %s.buffer_bytes %d out of range (want 0-%d)", host, where, p.BufferBytes, int64(maxBufferBytes))
	}
	if p.BusyBuffersBytes < 0 || p.BusyBuffersBytes > maxBufferBytes {
		return fmt.Errorf("config: site %q %s.busy_buffers_bytes %d out of range (want 0-%d)", host, where, p.BusyBuffersBytes, int64(maxBufferBytes))
	}
	if p.CacheValidSeconds < 0 || p.CacheValidSeconds > maxTimeoutSeconds*365 {
		return fmt.Errorf("config: site %q %s.cache_valid_seconds %d out of range", host, where, p.CacheValidSeconds)
	}
	if p.CacheKey != "" {
		if err := validateTemplate(host, where+".cache_key", p.CacheKey); err != nil {
			return err
		}
	}
	for _, list := range []struct {
		name string
		vals []string
	}{
		{"cache_bypass", p.CacheBypass}, {"cache_no_cache", p.CacheNoCache},
	} {
		for i, v := range list.vals {
			if err := validateTemplate(host, fmt.Sprintf("%s.%s[%d]", where, list.name, i), v); err != nil {
				return err
			}
		}
	}
	for _, v := range p.CacheUseStale {
		switch v {
		case "error", "timeout", "updating", "http_403", "http_404",
			"http_429", "http_500", "http_502", "http_503", "http_504", "off":
		default:
			return fmt.Errorf("config: site %q %s.cache_use_stale entry %q is invalid", host, where, v)
		}
	}
	if p.CacheMinUses < 0 || p.CacheMinUses > 1000 {
		return fmt.Errorf("config: site %q %s.cache_min_uses %d out of range (want 0-1000)", host, where, p.CacheMinUses)
	}
	if p.CachePath != "" && !filepath.IsAbs(p.CachePath) {
		return fmt.Errorf("config: site %q %s.cache_path %q must be an absolute path", host, where, p.CachePath)
	}
	if p.CacheMaxEntries < 0 || p.CacheMaxEntries > 1000000 {
		return fmt.Errorf("config: site %q %s.cache_max_entries %d out of range", host, where, p.CacheMaxEntries)
	}
	if p.CacheMaxEntryBytes < 0 || p.CacheMaxEntryBytes > maxBufferBytes {
		return fmt.Errorf("config: site %q %s.cache_max_entry_bytes %d out of range", host, where, p.CacheMaxEntryBytes)
	}
	for _, list := range []struct {
		name string
		vals []string
	}{
		{"hide_headers", p.HideHeaders}, {"pass_headers", p.PassHeaders},
		{"ignore_headers", p.IgnoreHeaders},
	} {
		if len(list.vals) > maxHeadersPerList {
			return fmt.Errorf("config: site %q %s.%s has too many entries", host, where, list.name)
		}
		for _, name := range list.vals {
			if !validHeaderName(name) {
				return fmt.Errorf("config: site %q %s.%s entry %q is not a valid HTTP header name", host, where, list.name, name)
			}
		}
	}
	if p.SetBody != nil {
		if err := validateTemplate(host, where+".set_body", *p.SetBody); err != nil {
			return err
		}
	}
	if p.Method != "" && !validHTTPMethod(p.Method) {
		return fmt.Errorf("config: site %q %s.method %q is not a valid HTTP method token", host, where, p.Method)
	}
	for _, v := range p.NextUpstream {
		switch v {
		case "error", "timeout", "invalid_header", "http_403", "http_404",
			"http_429", "http_500", "http_502", "http_503", "http_504",
			"non_idempotent", "off":
		default:
			return fmt.Errorf("config: site %q %s.next_upstream entry %q is invalid", host, where, v)
		}
	}
	if p.NextUpstreamTries < 0 || p.NextUpstreamTries > maxUpstreamsPerPool {
		return fmt.Errorf("config: site %q %s.next_upstream_tries %d out of range (want 0-%d)", host, where, p.NextUpstreamTries, maxUpstreamsPerPool)
	}
	if p.NextUpstreamTimeout < 0 || p.NextUpstreamTimeout > maxTimeoutSeconds {
		return fmt.Errorf("config: site %q %s.next_upstream_timeout_seconds %d out of range", host, where, p.NextUpstreamTimeout)
	}
	switch p.HTTPVersion {
	case "", "1.0", "1.1", "2":
	default:
		return fmt.Errorf("config: site %q %s.http_version %q is invalid (want 1.0, 1.1 or 2)", host, where, p.HTTPVersion)
	}
	for i, r := range p.Redirects {
		if r.From == "" || (r.From != "off" && r.To == "") {
			return fmt.Errorf("config: site %q %s.redirects[%d] needs from and to (or from \"off\")", host, where, i)
		}
		if strings.ContainsAny(r.From+r.To, " \t\r\n\\") {
			return fmt.Errorf("config: site %q %s.redirects[%d] must not contain whitespace or backslashes", host, where, i)
		}
	}
	for _, list := range []struct {
		name string
		vals []core.CookieRewrite
	}{
		{"cookie_path", p.CookiePath}, {"cookie_domain", p.CookieDomain},
	} {
		for i, r := range list.vals {
			if r.From == "" {
				return fmt.Errorf("config: site %q %s.%s[%d].from is required", host, where, list.name, i)
			}
			if strings.HasPrefix(r.From, "~") {
				pattern := strings.TrimPrefix(strings.TrimPrefix(r.From, "~*"), "~")
				if strings.HasPrefix(r.From, "~*") {
					pattern = "(?i)" + pattern
				}
				if _, err := regexp.Compile(pattern); err != nil {
					return fmt.Errorf("config: site %q %s.%s[%d].from %q is not a valid regex: %w", host, where, list.name, i, r.From, err)
				}
			}
			if strings.ContainsAny(r.To, " \t\r\n;") {
				return fmt.Errorf("config: site %q %s.%s[%d].to %q must not contain whitespace or semicolons", host, where, list.name, i, r.To)
			}
		}
	}
	for i, f := range p.CookieFlags {
		if f.Name == "" {
			return fmt.Errorf("config: site %q %s.cookie_flags[%d].name is required", host, where, i)
		}
		if _, err := regexp.Compile(f.Name); err != nil {
			return fmt.Errorf("config: site %q %s.cookie_flags[%d].name %q is not a valid regex: %w", host, where, i, f.Name, err)
		}
		if strings.ContainsAny(f.Flags, "\r\n") {
			return fmt.Errorf("config: site %q %s.cookie_flags[%d].flags must not contain CR/LF", host, where, i)
		}
	}
	if p.SSLTrustedCertificate != "" && !filepath.IsAbs(p.SSLTrustedCertificate) {
		return fmt.Errorf("config: site %q %s.ssl_trusted_certificate %q must be an absolute path", host, where, p.SSLTrustedCertificate)
	}
	if p.SSLName != "" {
		if err := validateTemplate(host, where+".ssl_name", p.SSLName); err != nil {
			return err
		}
		if strings.ContainsAny(p.SSLName, "/: \t") {
			return fmt.Errorf("config: site %q %s.ssl_name %q must be a bare hostname or $variable", host, where, p.SSLName)
		}
	}
	if err := validateSSLProtocols(host, where+".ssl_protocols", p.SSLProtocols); err != nil {
		return err
	}
	if err := validateSSLCiphers(host, where+".ssl_ciphers", p.SSLCiphers); err != nil {
		return err
	}
	if p.Bind != "" && net.ParseIP(p.Bind) == nil {
		return fmt.Errorf("config: site %q %s.bind %q must be an IP address to bind outgoing connections to", host, where, p.Bind)
	}
	if p.Keepalive < 0 || p.Keepalive > 10000 {
		return fmt.Errorf("config: site %q %s.keepalive %d out of range (want 0-10000)", host, where, p.Keepalive)
	}
	if p.KeepaliveTimeoutSecs < 0 || p.KeepaliveTimeoutSecs > maxTimeoutSeconds {
		return fmt.Errorf("config: site %q %s.keepalive_timeout_seconds %d out of range", host, where, p.KeepaliveTimeoutSecs)
	}
	if p.CachePurgeMethod != "" && !validHTTPMethod(p.CachePurgeMethod) {
		return fmt.Errorf("config: site %q %s.cache_purge_method %q is not a valid HTTP method token", host, where, p.CachePurgeMethod)
	}
	return nil
}

func validateGzip(host, where string, g *core.GzipOptions) error {
	for _, t := range g.Types {
		if t != "*" && !validMediaType(t) {
			return fmt.Errorf("config: site %q %s.types entry %q is not a valid media type (or \"*\")", host, where, t)
		}
	}
	if g.MinLength < 0 || g.MinLength > 1<<20 {
		return fmt.Errorf("config: site %q %s.min_length %d out of range (want 0-%d)", host, where, g.MinLength, 1<<20)
	}
	if g.CompLevel < 0 || g.CompLevel > 9 {
		return fmt.Errorf("config: site %q %s.comp_level %d out of range (want 1-9, or 0 for the default 1)", host, where, g.CompLevel)
	}
	switch g.Proxied {
	case "", "any", "no-cache", "no-store", "private", "expired", "auth", "off":
	default:
		return fmt.Errorf("config: site %q %s.proxied %q is invalid (want any, no-cache, no-store, private, expired, auth or off)", host, where, g.Proxied)
	}
	for _, d := range g.Disable {
		if d == "msie6" {
			continue
		}
		if _, err := regexp.Compile(d); err != nil {
			return fmt.Errorf("config: site %q %s.disable entry %q is not a valid regex: %w", host, where, d, err)
		}
	}
	switch g.HTTPVersion {
	case "", "1.0", "1.1":
	default:
		return fmt.Errorf("config: site %q %s.http_version %q is invalid (want 1.0 or 1.1)", host, where, g.HTTPVersion)
	}
	return nil
}

// validateExpires accepts nginx expires values: off, epoch, max,
// [modified] [+|-]N[smhdwMy], and @HH:MM[:SS] time of day.
func validateExpires(host, where, v string) error {
	if v == "" {
		return nil
	}
	rest := strings.TrimSpace(strings.TrimPrefix(v, "modified"))
	switch rest {
	case "off", "epoch", "max":
		return nil
	}
	if strings.HasPrefix(rest, "@") {
		parts := strings.Split(rest[1:], ":")
		if len(parts) < 2 || len(parts) > 3 {
			return fmt.Errorf("config: site %q %s.expires %q is not a valid @HH:MM[:SS] time", host, where, v)
		}
		limits := []int{23, 59, 59}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > limits[i] || len(p) != 2 {
				return fmt.Errorf("config: site %q %s.expires %q is not a valid @HH:MM[:SS] time", host, where, v)
			}
		}
		return nil
	}
	if _, ok := parseExpiresDuration(rest); !ok {
		return fmt.Errorf("config: site %q %s.expires %q is invalid (want off, epoch, max, a duration such as 30d or -1h, or @HH:MM)", host, where, v)
	}
	return nil
}

// parseExpiresDuration parses [+-]N[smhdwMy] into seconds.
func parseExpiresDuration(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	neg := false
	if s[0] == '+' || s[0] == '-' {
		neg = s[0] == '-'
		s = s[1:]
	}
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 's':
	case 'm':
		mult = 60
	case 'h':
		mult = 3600
	case 'd':
		mult = 86400
	case 'w':
		mult = 7 * 86400
	case 'M':
		mult = 30 * 86400
	case 'y':
		mult = 365 * 86400
	default:
		// Bare number: nginx treats it as seconds only with an
		// explicit sign in some forms; accept plain seconds.
		if s[len(s)-1] < '0' || s[len(s)-1] > '9' {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		if neg {
			n = -n
		}
		return n, true
	}
	n, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	n *= mult
	if neg {
		n = -n
	}
	return n, true
}

func validateAccessRules(host, where string, rules []core.AccessRule) error {
	if len(rules) > maxAccessRules {
		return fmt.Errorf("config: site %q %s.access_rules has %d entries, at most %d allowed", host, where, len(rules), maxAccessRules)
	}
	for i, r := range rules {
		if r.Action != "allow" && r.Action != "deny" {
			return fmt.Errorf("config: site %q %s.access_rules[%d].action %q is invalid (want allow or deny)", host, where, i, r.Action)
		}
		if r.CIDR == "all" {
			continue
		}
		if err := validateIPOrCIDR(r.CIDR); err != nil {
			return fmt.Errorf("config: site %q %s.access_rules[%d].cidr %q: %v", host, where, i, r.CIDR, err)
		}
	}
	return nil
}

func validateAuthBasic(host, where string, a *core.AuthBasicOptions) error {
	if a.Realm == "" {
		return fmt.Errorf("config: site %q %s.realm is required (auth_basic realm text)", host, where)
	}
	if hasControl(a.Realm) || strings.Contains(a.Realm, "\"") {
		return fmt.Errorf("config: site %q %s.realm must not contain control characters or quotes", host, where)
	}
	if a.HtpasswdFile != "" && !filepath.IsAbs(a.HtpasswdFile) {
		return fmt.Errorf("config: site %q %s.htpasswd_file %q must be an absolute path", host, where, a.HtpasswdFile)
	}
	if a.HtpasswdFile == "" && len(a.Users) == 0 {
		return fmt.Errorf("config: site %q %s needs htpasswd_file and/or users", host, where)
	}
	seen := make(map[string]bool)
	for i, u := range a.Users {
		if u.Username == "" || strings.ContainsAny(u.Username, ":\r\n") {
			return fmt.Errorf("config: site %q %s.users[%d].username %q is invalid", host, where, i, u.Username)
		}
		if seen[u.Username] {
			return fmt.Errorf("config: site %q %s.users has duplicate username %q", host, where, u.Username)
		}
		seen[u.Username] = true
		if err := validatePasswordHash(u.PasswordHash); err != nil {
			return fmt.Errorf("config: site %q %s.users[%d].password_hash: %v", host, where, i, err)
		}
	}
	return nil
}

// validatePasswordHash accepts the htpasswd formats the proxy can
// verify: bcrypt, apr1 and {SHA}. Anything else (including
// plaintext and sha512crypt $6$) is rejected here for inline users
// so the operator learns at load time, not at first login.
func validatePasswordHash(h string) error {
	switch {
	case strings.HasPrefix(h, "$2y$"), strings.HasPrefix(h, "$2a$"), strings.HasPrefix(h, "$2b$"):
		if len(h) != 60 {
			return fmt.Errorf("bcrypt hash must be 60 characters")
		}
		return nil
	case strings.HasPrefix(h, "$apr1$"):
		parts := strings.Split(h, "$")
		if len(parts) != 4 || parts[2] == "" || len(parts[3]) != 22 {
			return fmt.Errorf("malformed apr1 hash (want $apr1$<salt>$<22-char hash>)")
		}
		return nil
	case strings.HasPrefix(h, "{SHA}"):
		if len(h) != len("{SHA}")+28 {
			return fmt.Errorf("{SHA} hash must be base64 SHA-1 (28 characters after {SHA})")
		}
		return nil
	default:
		return fmt.Errorf("unsupported password hash format (want bcrypt $2y$, apr1 $apr1$, or {SHA}; plaintext and $6$ sha512crypt are not accepted)")
	}
}

func validateErrorPages(host, where string, pages []core.ErrorPage) error {
	if len(pages) > maxErrorPages {
		return fmt.Errorf("config: site %q %s.error_pages has %d entries, at most %d allowed", host, where, len(pages), maxErrorPages)
	}
	seen := make(map[int]bool)
	for i, p := range pages {
		if len(p.Codes) == 0 {
			return fmt.Errorf("config: site %q %s.error_pages[%d].codes is required", host, where, i)
		}
		for _, code := range p.Codes {
			if code < 300 || code > 599 {
				return fmt.Errorf("config: site %q %s.error_pages[%d].codes entry %d out of range (want 300-599)", host, where, i, code)
			}
			if seen[code] {
				return fmt.Errorf("config: site %q %s.error_pages defines code %d twice", host, where, code)
			}
			seen[code] = true
		}
		if strings.HasPrefix(p.URI, "@") {
			return fmt.Errorf("config: site %q %s.error_pages[%d].uri %q: named locations (@name) are not supported; use an internal URI such as /50x.html", host, where, i, p.URI)
		}
		if !strings.HasPrefix(p.URI, "/") || strings.ContainsAny(p.URI, "\\") || hasControl(p.URI) {
			return fmt.Errorf("config: site %q %s.error_pages[%d].uri %q must be an absolute URI path", host, where, i, p.URI)
		}
		if p.ResponseCode != 0 && (p.ResponseCode < 200 || p.ResponseCode > 599) {
			return fmt.Errorf("config: site %q %s.error_pages[%d].response_code %d out of range (want 200-599, or 0 to keep the original code)", host, where, i, p.ResponseCode)
		}
	}
	return nil
}

func validateLimitReq(host, where string, l *core.LimitReqOptions) error {
	if l.RatePerSecond <= 0 || l.RatePerSecond > 1e6 {
		return fmt.Errorf("config: site %q %s.rate_per_second %g out of range (want > 0, at most 1e6; nginx 10r/s is 10, 30r/m is 0.5)", host, where, l.RatePerSecond)
	}
	if l.Burst < 0 || l.Burst > 1000000 {
		return fmt.Errorf("config: site %q %s.burst %d out of range (want 0-1000000)", host, where, l.Burst)
	}
	if l.StatusCode != 0 && (l.StatusCode < 400 || l.StatusCode > 599) {
		return fmt.Errorf("config: site %q %s.status_code %d out of range (want 400-599, default 503)", host, where, l.StatusCode)
	}
	if l.Key != "" {
		if err := validateTemplate(host, where+".key", l.Key); err != nil {
			return err
		}
	}
	return nil
}

func validateLimitConn(host, where string, l *core.LimitConnOptions) error {
	if l.Max < 1 || l.Max > 1000000 {
		return fmt.Errorf("config: site %q %s.max %d out of range (want 1-1000000)", host, where, l.Max)
	}
	if l.StatusCode != 0 && (l.StatusCode < 400 || l.StatusCode > 599) {
		return fmt.Errorf("config: site %q %s.status_code %d out of range (want 400-599, default 503)", host, where, l.StatusCode)
	}
	if l.Key != "" {
		if err := validateTemplate(host, where+".key", l.Key); err != nil {
			return err
		}
	}
	return nil
}

func validateSSLProtocols(host, where string, protos []string) error {
	for _, p := range protos {
		switch p {
		case "TLSv1.2", "TLSv1.3":
		case "TLSv1", "TLSv1.1", "SSLv2", "SSLv3":
			return fmt.Errorf("config: site %q %s entry %q is refused: YingShield serves TLS 1.2+ only (Go's TLS stack and current browser policy have dropped %s)", host, where, p, p)
		default:
			return fmt.Errorf("config: site %q %s entry %q is invalid (want TLSv1.2 and/or TLSv1.3)", host, where, p)
		}
	}
	return nil
}

func validateSSLCiphers(host, where string, ciphers []string) error {
	known := make(map[string]bool)
	for _, cs := range tls.CipherSuites() {
		known[cs.Name] = true
	}
	for _, cs := range tls.InsecureCipherSuites() {
		known[cs.Name] = true
	}
	for _, name := range ciphers {
		if !known[name] {
			return fmt.Errorf("config: site %q %s entry %q is not a Go TLS cipher suite name (TLS 1.3 suites are not configurable in Go; use TLS 1.2 suite names such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)", host, where, name)
		}
	}
	return nil
}

// --- small shared validators ---

func validateIPOrCIDR(s string) error {
	if strings.Contains(s, "/") {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("not a valid CIDR range")
		}
		return nil
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("not a valid IP address or CIDR range")
	}
	return nil
}

// validHeaderName reports whether s is an RFC 7230 token usable as
// a header name.
func validHeaderName(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

func validHTTPMethod(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validMediaType(s string) bool {
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				strings.ContainsRune("!#$&^_.+-*", rune(c))) {
				return false
			}
		}
	}
	return true
}

func validCharsetName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasControlExceptTab(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\t' {
			return true
		}
	}
	return false
}

func hasControlExceptTabNewline(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\t' && r != '\n' {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isVarStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isVarChar(c byte) bool {
	return isVarStart(c) || (c >= '0' && c <= '9')
}

// HeaderNameCanonical is exported for the proxy package's reuse of
// the same header-name rule when compiling sites directly.
func HeaderNameCanonical(name string) string {
	return http.CanonicalHeaderKey(name)
}
