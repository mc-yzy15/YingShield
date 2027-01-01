package proxy

// Response-side nginx semantics: add_header/add_trailer injection,
// expires, charset, server_tokens, gzip compression, and the
// buffering writer that makes error_page interception possible
// without delaying successful streaming responses.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// --- add_header / expires / charset injector ---

// injectorWriter applies add_header (always semantics: every
// status, including errors and 101), expires, charset and
// server_tokens at the moment the final status is written, so
// $variables in header values see upstream results. It sits
// directly above the client writer; upstream headers copied by the
// reverse proxy are already in the shared header map, so add_header
// values are added alongside them, nginx-style.
type injectorWriter struct {
	http.ResponseWriter
	eff         *compiledOptions
	vars        *varContext
	out         *requestOutcome
	wroteHeader bool
	hijacked    bool
}

func (w *injectorWriter) inject() {
	h := w.Header()
	opts := &w.eff.opts
	for _, kv := range opts.AddHeaders {
		h.Add(http.CanonicalHeaderKey(kv.Name), w.vars.expand(kv.Value))
	}
	if len(opts.AddTrailers) > 0 {
		names := make([]string, 0, len(opts.AddTrailers))
		for _, kv := range opts.AddTrailers {
			names = append(names, http.CanonicalHeaderKey(kv.Name))
		}
		h.Add("Trailer", strings.Join(names, ", "))
	}
	if opts.ServerTokens != nil && *opts.ServerTokens {
		h.Set("Server", "YingShield")
	} else if !w.eff.keepServerHeader {
		h.Del("Server")
	}
	applyExpires(h, opts.Expires, w.vars)
	applyCharset(h, opts)
}

func (w *injectorWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		w.out.status = status
		w.inject()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *injectorWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *injectorWriter) ReadFrom(r io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(writerOnly{w}, r)
}

type writerOnly struct{ io.Writer }

func (w *injectorWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	flushResponseWriter(w.ResponseWriter)
}

func (w *injectorWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if !w.wroteHeader {
		// WebSocket upgrade: the reverse proxy writes the 101
		// response itself from this header map, so inject first.
		w.wroteHeader = true
		w.out.status = http.StatusSwitchingProtocols
		w.inject()
	}
	w.hijacked = true
	return hijackResponseWriter(w.ResponseWriter)
}

func (w *injectorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// setTrailers writes add_trailer values after the body. They ride
// the TrailerPrefix mechanism so they can be set after WriteHeader.
func (w *injectorWriter) setTrailers() {
	if w.hijacked {
		return
	}
	for _, kv := range w.eff.opts.AddTrailers {
		w.Header().Set(http.TrailerPrefix+http.CanonicalHeaderKey(kv.Name), w.vars.expand(kv.Value))
	}
}

// applyExpires implements the expires directive. It only sets
// Cache-Control when the response does not already carry one
// (upstream/static freshness wins); Expires is set alongside.
func applyExpires(h http.Header, expires string, vars *varContext) {
	if expires == "" || expires == "off" {
		return
	}
	status := 0
	if vars.out != nil {
		status = vars.out.status
	}
	switch status {
	case 200, 201, 204, 206, 301, 302, 303, 304, 307, 308:
	default:
		return
	}
	rest := strings.TrimSpace(strings.TrimPrefix(expires, "modified"))
	modified := strings.HasPrefix(expires, "modified")
	now := time.Now()
	var expiry time.Time
	var cacheControl string
	switch rest {
	case "epoch":
		expiry = time.Unix(0, 0).UTC()
		cacheControl = "no-cache"
	case "max":
		expiry = time.Date(2037, 12, 31, 23, 55, 55, 0, time.UTC)
		cacheControl = "max-age=315360000"
	default:
		if strings.HasPrefix(rest, "@") {
			expiry = nextTimeOfDay(rest[1:], now)
			cacheControl = "max-age=" + strconv.FormatInt(int64(time.Until(expiry).Seconds()), 10)
			break
		}
		secs, ok := parseExpiresSeconds(rest)
		if !ok {
			return
		}
		base := now
		if modified {
			if lm := h.Get("Last-Modified"); lm != "" {
				if t, err := http.ParseTime(lm); err == nil {
					base = t
				}
			}
		}
		expiry = base.Add(time.Duration(secs) * time.Second)
		if secs < 0 {
			cacheControl = "no-cache"
		} else {
			cacheControl = "max-age=" + strconv.FormatInt(secs, 10)
		}
	}
	h.Set("Expires", expiry.UTC().Format(http.TimeFormat))
	if h.Get("Cache-Control") == "" && cacheControl != "" {
		h.Set("Cache-Control", cacheControl)
	}
}

func nextTimeOfDay(spec string, now time.Time) time.Time {
	parts := strings.Split(spec, ":")
	hour, _ := strconv.Atoi(parts[0])
	minute := 0
	second := 0
	if len(parts) > 1 {
		minute, _ = strconv.Atoi(parts[1])
	}
	if len(parts) > 2 {
		second, _ = strconv.Atoi(parts[2])
	}
	t := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, second, 0, now.Location())
	if !t.After(now) {
		t = t.Add(24 * time.Hour)
	}
	return t
}

// parseExpiresSeconds parses [+-]N[smhdwMy] (config validates the
// same grammar at load time).
func parseExpiresSeconds(s string) (int64, bool) {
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

// applyCharset appends the configured charset to matching
// Content-Types that do not already declare one. (nginx also
// transcodes bodies between charsets; YingShield only labels —
// transcoding arbitrary upstream bytes is documented as out of
// scope in the support matrix.)
func applyCharset(h http.Header, opts *core.SiteOptions) {
	if opts.Charset == "" || opts.Charset == "off" {
		return
	}
	ct := h.Get("Content-Type")
	if ct == "" || strings.Contains(strings.ToLower(ct), "charset=") {
		return
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	types := opts.CharsetTypes
	if len(types) == 0 {
		types = []string{"text/html"}
	}
	for _, t := range types {
		if strings.EqualFold(t, mediaType) {
			h.Set("Content-Type", ct+"; charset="+opts.Charset)
			return
		}
	}
}

// --- gzip ---

type gzipResponseWriter struct {
	http.ResponseWriter
	eff  *compiledOptions
	vars *varContext
	out  *requestOutcome
	req  *http.Request

	status        int
	headerWritten bool // status decided (buffering or passed through)
	decided       bool
	compress      bool
	gz            *gzip.Writer
	buf           bytes.Buffer
	plainBytes    int64
	hijacked      bool
	finished      bool
}

func newGzipWriter(next http.ResponseWriter, eff *compiledOptions, vars *varContext, out *requestOutcome, req *http.Request) *gzipResponseWriter {
	return &gzipResponseWriter{ResponseWriter: next, eff: eff, vars: vars, out: out, req: req}
}

func (w *gzipResponseWriter) minLength() int64 {
	if w.eff.opts.Gzip != nil && w.eff.opts.Gzip.MinLength > 0 {
		return w.eff.opts.Gzip.MinLength
	}
	return 20
}

// eligible decides from status and headers whether compression may
// apply at all; the length decision happens on first bytes.
func (w *gzipResponseWriter) eligible(status int) bool {
	g := w.eff.opts.Gzip
	if g == nil || !g.Enabled || w.req.Method == http.MethodHead {
		return false
	}
	switch status {
	case 200, 201, 202, 203:
	default:
		return false
	}
	if !acceptsGzip(w.req) {
		return false
	}
	h := w.Header()
	if h.Get("Content-Encoding") != "" {
		return false
	}
	if strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(h.Get("Content-Type"), ";")[0]))
	if ct == "" {
		ct = "text/html"
	}
	if !w.eff.gzipTypeMatches(ct) {
		return false
	}
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n < w.minLength() {
			return false
		}
	}
	if g.HTTPVersion == "1.1" && !w.req.ProtoAtLeast(1, 1) {
		return false
	}
	ua := w.req.UserAgent()
	for _, re := range w.eff.gzipDisable {
		if re.MatchString(ua) {
			return false
		}
	}
	// gzip_proxied: only compress responses to proxied requests
	// when the condition matches. A request is proxied when it
	// carries Via (original headers are in rc).
	if len(rcHeaderValues(w.vars.rc, "Via")) > 0 {
		switch g.Proxied {
		case "any":
		case "", "off":
			return false
		case "no-cache":
			if !strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-cache") {
				return false
			}
		case "no-store":
			if !strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-store") {
				return false
			}
		case "private":
			if !strings.Contains(strings.ToLower(h.Get("Cache-Control")), "private") {
				return false
			}
		case "expired":
			exp := h.Get("Expires")
			t, err := http.ParseTime(exp)
			if exp == "" || (err == nil && time.Now().Before(t)) {
				return false
			}
		case "auth":
			if w.req.Header.Get("Authorization") == "" {
				return false
			}
		}
	}
	return true
}

func acceptsGzip(r *http.Request) bool {
	for _, line := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(line, ",") {
			name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") &&
				!strings.EqualFold(strings.TrimSpace(name), "*") {
				continue
			}
			q := 1.0
			for _, p := range strings.Split(params, ";") {
				p = strings.TrimSpace(p)
				if strings.HasPrefix(p, "q=") {
					if v, err := strconv.ParseFloat(p[2:], 64); err == nil {
						q = v
					}
				}
			}
			if q > 0 {
				return true
			}
		}
	}
	return false
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.headerWritten {
		return
	}
	w.headerWritten = true
	w.status = status
	if !w.eligible(status) {
		w.decided = true
		w.compress = false
		w.ResponseWriter.WriteHeader(status)
	}
	// Eligible: hold the status until the length decision.
}

func (w *gzipResponseWriter) startGzip() {
	w.decided = true
	w.compress = true
	h := w.Header()
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	h.Del("Accept-Ranges")
	if etag := h.Get("ETag"); etag != "" && !strings.HasPrefix(etag, "W/") {
		h.Set("ETag", "W/"+etag)
	}
	if w.eff.opts.Gzip != nil && w.eff.opts.Gzip.Vary != nil && *w.eff.opts.Gzip.Vary {
		h.Add("Vary", "Accept-Encoding")
	}
	level := gzip.DefaultCompression
	if w.eff.opts.Gzip != nil && w.eff.opts.Gzip.CompLevel >= 1 && w.eff.opts.Gzip.CompLevel <= 9 {
		level = w.eff.opts.Gzip.CompLevel
	}
	w.gz, _ = gzip.NewWriterLevel(w.ResponseWriter, level)
	w.ResponseWriter.WriteHeader(w.status)
	if w.buf.Len() > 0 {
		_, _ = w.gz.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

func (w *gzipResponseWriter) startIdentity() {
	w.decided = true
	w.compress = false
	w.ResponseWriter.WriteHeader(w.status)
	if w.buf.Len() > 0 {
		_, _ = w.ResponseWriter.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

func (w *gzipResponseWriter) Write(p []byte) (int, error) {
	if !w.headerWritten {
		w.WriteHeader(http.StatusOK)
	}
	w.plainBytes += int64(len(p))
	if !w.decided {
		w.buf.Write(p)
		if int64(w.buf.Len()) >= w.minLength() {
			w.startGzip()
		}
		return len(p), nil
	}
	if w.compress {
		return w.gz.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *gzipResponseWriter) Flush() {
	if w.hijacked {
		return
	}
	if !w.headerWritten {
		w.WriteHeader(http.StatusOK)
	}
	if !w.decided {
		// Streaming: a flush before min_length still compresses,
		// otherwise SSE through gzip would stall in the buffer.
		w.startGzip()
	}
	if w.compress && w.gz != nil {
		_ = w.gz.Flush()
	}
	flushResponseWriter(w.ResponseWriter)
}

func (w *gzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	w.decided = true
	return hijackResponseWriter(w.ResponseWriter)
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// finish flushes the decision at end of dispatch.
func (w *gzipResponseWriter) finish() {
	if w.finished || w.hijacked {
		return
	}
	w.finished = true
	if !w.headerWritten {
		w.WriteHeader(http.StatusOK)
	}
	if !w.decided {
		if int64(w.buf.Len()) >= w.minLength() {
			w.startGzip()
		} else {
			w.startIdentity()
		}
	}
	if w.compress && w.gz != nil {
		_ = w.gz.Close()
		if w.plainBytes > 0 {
			// $gzip_ratio is approximate here (compressed size is
			// counted by the capture writer below); serve()
			// refines it after finish.
			w.out.gzipRatio = ""
		}
	}
}

// --- error_page buffer ---

const errorPageBufferCap = 1 << 20

// errorBufferWriter holds a response only when its status is
// interceptable by error_page; every other status commits
// immediately, so streaming is unaffected for successful
// responses. A flush or an over-cap body commits and gives up
// interception for this response.
type errorBufferWriter struct {
	next        http.ResponseWriter
	intercept   func(status int) bool
	header      http.Header
	status      int
	buf         bytes.Buffer
	committed   bool
	hijacked    bool
	wroteHeader bool
}

func newErrorBufferWriter(next http.ResponseWriter, intercept func(int) bool) *errorBufferWriter {
	return &errorBufferWriter{next: next, intercept: intercept, header: make(http.Header)}
}

func (w *errorBufferWriter) Header() http.Header {
	if w.committed {
		return w.next.Header()
	}
	return w.header
}

func (w *errorBufferWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.next.WriteHeader(status)
		return
	}
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = status
	if !w.intercept(status) {
		w.commit()
	}
}

func (w *errorBufferWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.committed {
		return w.next.Write(p)
	}
	n, _ := w.buf.Write(p)
	if w.buf.Len() > errorPageBufferCap {
		w.commit()
	}
	return n, nil
}

// buffered reports whether a complete interceptable response is
// being held for serve() to replace or commit.
func (w *errorBufferWriter) buffered() bool {
	return w.wroteHeader && !w.committed && !w.hijacked
}

func (w *errorBufferWriter) commit() {
	if w.committed {
		return
	}
	w.committed = true
	dst := w.next.Header()
	for name, values := range w.header {
		dst[name] = append([]string(nil), values...)
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	w.next.WriteHeader(status)
	if w.buf.Len() > 0 {
		_, _ = w.next.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

// reset discards the buffered response for error_page redispatch.
func (w *errorBufferWriter) reset() {
	w.header = make(http.Header)
	w.status = 0
	w.buf.Reset()
	w.wroteHeader = false
}

func (w *errorBufferWriter) Flush() {
	if w.hijacked {
		return
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.buffered() {
		// Interceptable status: absorb flushes (the reverse
		// proxy flushes after every write when streaming) until
		// the body completes or exceeds the buffer cap. A
		// streaming error response is buffered, which is the
		// price of error_page interception; successful statuses
		// commit at WriteHeader and stream untouched.
		return
	}
	if !w.committed {
		w.commit()
	}
	flushResponseWriter(w.next)
}

func (w *errorBufferWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	// Merge buffered headers into the real map: the reverse proxy
	// writes the 101 response from Header() after hijacking.
	dst := w.next.Header()
	for name, values := range w.header {
		dst[name] = append([]string(nil), values...)
	}
	w.committed = true
	w.hijacked = true
	return hijackResponseWriter(w.next)
}

func (w *errorBufferWriter) Unwrap() http.ResponseWriter { return w.next }

// --- cookie / redirect rewriting (proxy_cookie_*, proxy_redirect) ---

type cookieRewriteRule struct {
	from  string
	to    string
	regex *regexp.Regexp
}

func compileCookieRewrites(rules []cookieRewriteInput) []cookieRewriteRule {
	out := make([]cookieRewriteRule, 0, len(rules))
	for _, r := range rules {
		rule := cookieRewriteRule{from: r.from, to: r.to}
		if strings.HasPrefix(r.from, "~") {
			pattern := strings.TrimPrefix(r.from, "~")
			if strings.HasPrefix(pattern, "*") {
				pattern = "(?i)" + pattern[1:]
			}
			if re, err := regexp.Compile(pattern); err == nil {
				rule.regex = re
			}
		}
		out = append(out, rule)
	}
	return out
}

type cookieRewriteInput struct{ from, to string }

// rewriteSetCookie applies proxy_cookie_path/domain/flags to one
// Set-Cookie value.
func rewriteSetCookie(value string, pathRules, domainRules []cookieRewriteRule, flagRules []cookieFlagRule) string {
	parts := strings.Split(value, ";")
	if len(parts) == 0 {
		return value
	}
	name := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
	for i := 1; i < len(parts); i++ {
		attr := strings.TrimSpace(parts[i])
		attrName, attrVal, hasVal := strings.Cut(attr, "=")
		switch {
		case strings.EqualFold(attrName, "Path") && hasVal:
			parts[i] = " Path=" + applyCookieRules(attrVal, pathRules)
		case strings.EqualFold(attrName, "Domain") && hasVal:
			parts[i] = " Domain=" + applyCookieRules(attrVal, domainRules)
		}
	}
	out := strings.Join(parts, ";")
	for _, rule := range flagRules {
		if rule.regex != nil && rule.regex.MatchString(name) {
			out += "; " + rule.flags
		}
	}
	return out
}

func applyCookieRules(value string, rules []cookieRewriteRule) string {
	for _, rule := range rules {
		if rule.regex != nil {
			if rule.regex.MatchString(value) {
				return rule.regex.ReplaceAllString(value, rule.to)
			}
			continue
		}
		if strings.HasPrefix(value, rule.from) {
			return rule.to + value[len(rule.from):]
		}
	}
	return value
}

type cookieFlagRule struct {
	regex *regexp.Regexp
	flags string
}

// rewriteRedirect applies proxy_redirect rules to a Location
// value. The default (no rules) rewrites an upstream-absolute
// Location back to the public host, which is what nginx does with
// proxy_redirect default.
func rewriteRedirect(location string, rules []redirectRule, upstream *urlParts, publicScheme, publicHost string) string {
	if location == "" {
		return location
	}
	for _, rule := range rules {
		if rule.off {
			return location
		}
		if strings.HasPrefix(location, rule.from) {
			return rule.to + location[len(rule.from):]
		}
	}
	if len(rules) > 0 {
		return location
	}
	// Default: http://upstream-host[:port]/... -> scheme://public/...
	if upstream != nil && strings.HasPrefix(location, upstream.prefix) {
		return publicScheme + "://" + publicHost + location[len(upstream.prefix):]
	}
	return location
}

type redirectRule struct {
	from string
	to   string
	off  bool
}

type urlParts struct {
	prefix string // scheme://host
}
