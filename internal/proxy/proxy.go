// Package proxy is YingShield's data plane: it routes requests by
// Host to the configured site upstream, builds the shared
// core.RequestContext once per request, asks the inspection pipeline
// for a decision, and either proxies the request or answers with the
// decision's rejection.
//
// The real ALTCHA challenge page is integrated later; for now a
// challenge decision is answered 503 with an X-YingShield-Challenge
// header so clients and tests can tell it apart from a plain block.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// InspectFunc is the pipeline entry point the proxy calls per request.
// It matches core.Module.Inspect so the pipeline can be passed directly.
type InspectFunc func(ctx context.Context, rc *core.RequestContext) core.Decision

// Option configures a Handler.
type Option func(*Handler)

// WithTrustProxy controls whether X-Forwarded-For is honoured when
// determining the client IP. It is off by default: a client that can
// reach YingShield directly could otherwise spoof its address and
// evade IP-based rules and rate limits. Enable it only when
// YingShield itself sits behind exactly one trusted reverse proxy or
// CDN that appends the peer address it observed to X-Forwarded-For.
// The client IP is then the last entry in the chain — the one the
// trusted proxy appended. Entries further left may have been supplied
// by the client itself and are never trusted for identity. Use
// WithTrustedProxyHops when more than one trusted proxy appends.
func WithTrustProxy(trust bool) Option {
	return func(h *Handler) {
		h.trustProxy = trust
		if trust && h.trustedHops < 1 {
			h.trustedHops = 1
		}
	}
}

// WithTrustedProxyHops trusts X-Forwarded-For appended by the given
// number of trusted proxies in front of YingShield. The client IP is
// the entry that many positions from the right of the chain; anything
// to its left is client-controlled. A value below 1 disables trust.
func WithTrustedProxyHops(hops int) Option {
	return func(h *Handler) {
		h.trustedHops = hops
		h.trustProxy = hops >= 1
	}
}

// WithChallengeHandler serves human-verification challenges instead of
// the default 503 response when the pipeline returns ActionChallenge.
func WithChallengeHandler(handler http.Handler) Option {
	return func(h *Handler) { h.challenge = handler }
}

// DefaultMaxBodyInspectBytes is how much of a request body is read
// into core.RequestContext.Body for inspection (64 KiB). The full
// body is always restored for the upstream, however large.
const DefaultMaxBodyInspectBytes = 64 << 10

// WithMaxBodyInspectBytes overrides the body inspection limit.
// A value <= 0 disables body inspection entirely (rc.Body stays
// empty); the body is then streamed through untouched.
func WithMaxBodyInspectBytes(n int64) Option {
	return func(h *Handler) { h.maxBodyInspect = n }
}

type route struct {
	zone  string
	proxy *httputil.ReverseProxy // nil when the upstream URL is invalid
}

// Handler routes by Host to per-site reverse proxies. It is safe for
// concurrent use; the route table is immutable after New.
type Handler struct {
	routes         map[string]*route // normalised hostname -> route
	inspect        InspectFunc
	trustProxy     bool
	trustedHops    int
	challenge      http.Handler
	maxBodyInspect int64
}

// New builds a Handler from zone configuration. inspect may be nil,
// in which case every known-host request is proxied (observation
// setups and tests). A site whose upstream URL does not parse, or is
// not http/https with a host, still claims its hostname but answers
// 502, so misconfiguration is visible instead of silently 404ing.
func New(zones []core.ZoneConfig, inspect InspectFunc, opts ...Option) http.Handler {
	h := &Handler{
		routes:         make(map[string]*route),
		inspect:        inspect,
		maxBodyInspect: DefaultMaxBodyInspectBytes,
	}
	for _, opt := range opts {
		opt(h)
	}
	for _, z := range zones {
		for _, site := range z.Sites {
			host := normaliseHost(site.Host)
			if host == "" {
				continue
			}
			zone := strings.ToLower(strings.TrimSpace(z.Zone))
			if zone == "" {
				zone = zoneFallback(host)
			}
			h.routes[host] = &route{zone: zone, proxy: newReverseProxy(site.Upstream)}
		}
	}
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil {
		reject(w, "bad request", http.StatusBadRequest)
		return
	}
	// CONNECT asks for a raw tunnel to an authority, not an HTTP
	// resource on a protected site. Forwarding it would turn the
	// upstream into an open relay and bypass path inspection.
	if r.Method == http.MethodConnect {
		reject(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Duplicate singleton headers are ambiguous: inspection reads the
	// first value while some upstream stacks read the last, which is
	// a classic smuggling gap. Legitimate clients send one.
	if len(r.Header.Values("User-Agent")) > 1 {
		reject(w, "bad request", http.StatusBadRequest)
		return
	}
	host := normaliseHost(r.Host)
	rt, ok := h.routes[host]
	if !ok {
		reject(w, "unknown host", http.StatusNotFound)
		return
	}

	rc := h.requestContext(r, host, rt.zone)
	w.Header().Set("X-YingShield-Request-ID", rc.ID)

	// Bound how long a client may stall while sending its body
	// (slowloris uploads), including the inspection read below.
	// The deadline is pushed forward on every successful read, so
	// large but progressing uploads are fine. Unsupported (tests,
	// HTTP/2 streams) is not an error.
	controller := http.NewResponseController(w)
	if r.Body != nil && r.Body != http.NoBody {
		_ = controller.SetReadDeadline(time.Now().Add(bodyIdleTimeout))
		r.Body = &idleDeadlineReader{
			ReadCloser: r.Body,
			controller: controller,
			timeout:    bodyIdleTimeout,
		}
		defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	}

	if h.inspect != nil {
		if err := h.populateBody(r, rc); err != nil {
			// Body could not be read whole (client vanished,
			// truncated upload). Fail closed: never proxy a
			// body inspection could not see the start of.
			slog.Warn("yingshield: reading request body for inspection failed",
				"request_id", rc.ID, "host", rc.Host, "error", err)
			reject(w, "bad request", http.StatusBadRequest)
			return
		}
		decision := h.inspectSafely(r.Context(), rc)
		switch decision.Action {
		case core.ActionAllow, core.ActionLog:
			// Proxy below. Log is observation mode: never blocks.
		case core.ActionBlock:
			// Generic body on purpose: do not leak rule details
			// (module, rule ID, reason) to the client.
			reject(w, "blocked", http.StatusForbidden)
			return
		case core.ActionRateLimit:
			w.Header().Set("Retry-After", "60")
			reject(w, "rate limited", http.StatusTooManyRequests)
			return
		case core.ActionChallenge:
			w.Header().Set("X-YingShield-Challenge", "required")
			w.Header().Set("Cache-Control", "no-store")
			if h.challenge != nil {
				h.serveChallenge(w, r, rc)
				return
			}
			reject(w, "challenge required", http.StatusServiceUnavailable)
			return
		default:
			// Unknown action: fail closed rather than proxying a
			// request some module tried to verdict on.
			reject(w, "blocked", http.StatusForbidden)
			return
		}
	}

	if rt.proxy == nil {
		reject(w, "bad gateway", http.StatusBadGateway)
		return
	}
	r = h.sanitiseInbound(r, rc)
	rt.proxy.ServeHTTP(w, r)
}

// reject writes a generic, non-cacheable error. WAF verdicts must
// never be stored by a shared cache and replayed to other clients.
func reject(w http.ResponseWriter, msg string, status int) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, msg, status)
}

// inspectSafely fails closed if a module panics: a buggy rule must
// not take the connection (or, via net/http recovery, the request
// log) down with it, and must never result in proxying.
func (h *Handler) inspectSafely(ctx context.Context, rc *core.RequestContext) (decision core.Decision) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("yingshield: inspection module panicked",
				"request_id", rc.ID, "host", rc.Host, "panic", rec)
			decision = core.Decision{Action: core.ActionBlock, Module: "proxy", Reason: "inspection panic"}
		}
	}()
	return h.inspect(ctx, rc)
}

func (h *Handler) serveChallenge(w http.ResponseWriter, r *http.Request, rc *core.RequestContext) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("yingshield: challenge handler panicked",
				"request_id", rc.ID, "host", rc.Host, "panic", rec)
			reject(w, "challenge required", http.StatusServiceUnavailable)
		}
	}()
	h.challenge.ServeHTTP(w, r)
}

// spoofableHeaders are client-identity and request-override headers
// that some upstream stacks trust. A directly connected client must
// never be able to set them; YingShield writes its own forwarding
// headers in sanitiseInbound instead.
var spoofableHeaders = []string{
	"Forwarded",
	"X-Forwarded",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"X-Forwarded-Server",
	"X-Forwarded-Ssl",
	"X-Real-IP",
	"X-Client-IP",
	"X-Originating-IP",
	"X-Remote-IP",
	"X-Remote-Addr",
	"CF-Connecting-IP",
	"True-Client-IP",
	"Via",
	// Path/host override headers honoured by some frameworks and
	// IIS: letting these through would let a client ask inspection
	// about one path and the upstream about another.
	"X-Original-URL",
	"X-Rewrite-URL",
	"X-Original-Host",
	"X-Host",
}

// sanitiseInbound clones the request, strips spoofable headers
// (including any X-YingShield-* the client invented), and writes
// forwarding headers derived from what YingShield actually observed.
func (h *Handler) sanitiseInbound(r *http.Request, rc *core.RequestContext) *http.Request {
	r = r.Clone(r.Context())
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	for _, hdr := range spoofableHeaders {
		r.Header.Del(hdr)
	}
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-yingshield-") {
			r.Header.Del(name)
		}
	}
	// X-Forwarded-For: the sanitised trusted chain (valid IPs only)
	// plus the immediate peer, or just the peer when untrusted.
	chain := []string{}
	if h.trustProxy {
		chain = append(chain, parseXFF(rc.Headers)...)
	}
	if peer := peerIP(r.RemoteAddr); peer != "" {
		chain = append(chain, peer)
	}
	if len(chain) > 0 {
		r.Header.Set("X-Forwarded-For", strings.Join(chain, ", "))
	}
	r.Header.Set("X-Forwarded-Host", r.Host)
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	} else if h.trustProxy {
		// Behind a TLS-terminating trusted proxy the inbound
		// X-Forwarded-Proto is the only record of the outer scheme.
		if p := strings.ToLower(strings.TrimSpace(rc.Headers.Get("X-Forwarded-Proto"))); p == "http" || p == "https" {
			proto = p
		}
	}
	r.Header.Set("X-Forwarded-Proto", proto)
	return r
}

// requestContext builds the shared per-request context. Headers are
// cloned so modules cannot mutate the inbound request through it.
func (h *Handler) requestContext(r *http.Request, host, zone string) *core.RequestContext {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	return &core.RequestContext{
		ID:          newRequestID(),
		StartedAt:   time.Now(),
		Zone:        zone,
		Host:        host,
		ClientIP:    h.clientIP(r),
		Method:      r.Method,
		Path:        path,
		Query:       r.URL.RawQuery,
		UserAgent:   r.UserAgent(),
		Headers:     r.Header.Clone(),
		ContentType: r.Header.Get("Content-Type"),
	}
}

// populateBody reads up to maxBodyInspect bytes of the request body
// into rc.Body for inspection, then restores the body so the
// upstream receives it byte-for-byte, however large: the inspected
// prefix is replayed from memory and the remainder streams from the
// client untouched (chunked uploads included; ContentLength and
// Transfer-Encoding semantics are preserved).
//
// The body is inspected raw, exactly as sent. Content-Encoding
// (gzip etc.) is NOT decoded: decompressing would invite zip bombs
// and break byte-exact restoration, so modules that care must check
// the Content-Encoding header and treat compressed bodies as opaque.
//
// Genuine WebSocket handshakes are skipped: they carry no inspectable
// body and reading would stall the handshake. rc.Body stays empty
// and BodyTruncated stays false for them. Anything else wearing an
// Upgrade header is inspected like a normal request (see
// isUpgradeRequest), so a forged header cannot smuggle a body past
// inspection.
func (h *Handler) populateBody(r *http.Request, rc *core.RequestContext) error {
	if h.maxBodyInspect <= 0 || r.Body == nil || r.Body == http.NoBody || isUpgradeRequest(r) {
		return nil
	}
	// Read one byte past the limit so truncation is detected
	// exactly, without consuming the rest of a large upload.
	prefix, err := io.ReadAll(io.LimitReader(r.Body, h.maxBodyInspect+1))
	if err != nil {
		return err
	}
	if int64(len(prefix)) > h.maxBodyInspect {
		rc.BodyTruncated = true
		rc.Body = prefix[:h.maxBodyInspect]
	} else {
		rc.Body = prefix
	}
	// Restore: replay everything read (including the truncation
	// probe byte), then stream the remainder. Close still closes
	// the underlying client body.
	r.Body = &restoredBody{
		Reader: io.MultiReader(bytes.NewReader(prefix), r.Body),
		closer: r.Body,
	}
	return nil
}

// restoredBody replays the inspected prefix before the live remainder.
type restoredBody struct {
	io.Reader
	closer io.Closer
}

func (b *restoredBody) Close() error { return b.closer.Close() }

// isUpgradeRequest reports whether r is a genuine WebSocket
// handshake whose body may be skipped: a GET with no body
// (ContentLength == 0 and no Transfer-Encoding; chunked bodies are inspected), an Upgrade header naming websocket
// (case-insensitive), and "upgrade" in the Connection token list.
// A forged Upgrade header on any other shape — a POST, a request
// carrying a body, another protocol — returns false, so the body
// is read and inspected normally instead of being waved through
// to an upstream that ignores the header.
func isUpgradeRequest(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, line := range r.Header.Values("Connection") {
		for _, token := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// parseXFF returns every syntactically valid IP in X-Forwarded-For,
// across all header lines, in order. Invalid entries (obfuscated
// identifiers, hostnames, ports) are dropped rather than trusted.
func parseXFF(h http.Header) []string {
	var out []string
	for _, line := range h.Values("X-Forwarded-For") {
		for _, entry := range strings.Split(line, ",") {
			entry = strings.TrimSpace(entry)
			// Tolerate a bracketed IPv6 literal; reject anything
			// else that is not a bare IP.
			entry = strings.TrimPrefix(strings.TrimSuffix(entry, "]"), "[")
			if ip := net.ParseIP(entry); ip != nil {
				out = append(out, ip.String())
			}
		}
	}
	return out
}

// peerIP extracts the canonical IP from a RemoteAddr, or "".
func peerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

func (h *Handler) clientIP(r *http.Request) string {
	if h.trustProxy && h.trustedHops >= 1 {
		chain := parseXFF(r.Header)
		// The trusted proxies appended the last trustedHops
		// entries; the first of those is the address the nearest
		// trusted proxy observed, i.e. the client. Everything to
		// its left could have been written by the client itself.
		if len(chain) >= h.trustedHops {
			return chain[len(chain)-h.trustedHops]
		}
		// Chain shorter than the trusted hop count means the
		// request did not arrive through the expected proxies;
		// fall back to the immediate peer rather than trusting
		// a client-written entry.
	}
	if peer := peerIP(r.RemoteAddr); peer != "" {
		return peer
	}
	return r.RemoteAddr
}

const (
	// bodyIdleTimeout bounds stalls while a client uploads. It is
	// an idle timeout, not a total one: progress resets it.
	bodyIdleTimeout = 60 * time.Second
	// responseIdleTimeout bounds stalls from the upstream mid-body.
	// Generous because SSE/LLM streams may pause between tokens,
	// but a permanently silent upstream must not pin a connection
	// and goroutine forever.
	responseIdleTimeout = 5 * time.Minute
)

// upstreamTransport is shared by all routes. The defaults in
// http.DefaultTransport are wrong for a WAF data plane: they honour
// HTTP_PROXY from the environment (silently rerouting upstream
// traffic), allow only 2 idle connections per host, and have no
// response-header timeout, so a slowloris upstream can pin
// connections indefinitely.
var upstreamTransport = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // always dial the configured upstream directly
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 10 * time.Second
	// LLM APIs can take a while to produce the first token; two
	// minutes is generous without being unbounded.
	tr.ResponseHeaderTimeout = 2 * time.Minute
	tr.ExpectContinueTimeout = time.Second
	tr.MaxIdleConns = 256
	tr.MaxIdleConnsPerHost = 64
	tr.IdleConnTimeout = 90 * time.Second
	tr.MaxResponseHeaderBytes = 1 << 20
	return tr
}()

// newReverseProxy returns nil for an unusable upstream URL.
func newReverseProxy(upstream string) *httputil.ReverseProxy {
	target, err := url.Parse(strings.TrimSpace(upstream))
	if err != nil || target.Host == "" ||
		(target.Scheme != "http" && target.Scheme != "https") {
		return nil
	}
	// Credentials in the upstream URL would be turned into an
	// Authorization header by the transport, and a query string
	// would be merged into every request. Neither is a legitimate
	// way to configure a site upstream; strip both. A path prefix
	// is kept: mounting an upstream under a prefix is legitimate.
	target.User = nil
	target.RawQuery = ""
	target.ForceQuery = false
	target.Fragment = ""
	target.RawFragment = ""
	return &httputil.ReverseProxy{
		Transport: upstreamTransport,
		// Flush immediately so streaming responses (SSE, LLM token
		// streams) are not buffered by the WAF.
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// ReverseProxy deletes forwarding headers from the
			// outbound request before Rewrite. Restore the values
			// sanitiseInbound derived from observed addresses —
			// not SetXForwarded, which would trust inbound values
			// and append the peer a second time.
			for _, name := range []string{
				"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
			} {
				if value := pr.In.Header.Get(name); value != "" {
					pr.Out.Header.Set(name, value)
				}
			}
			// Transparent to the upstream: keep the public Host so
			// virtual-host routing behind YingShield still works.
			pr.Out.Host = pr.In.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			// An upstream must not spoof YingShield's own signals:
			// restore the request ID set before proxying and drop
			// any challenge header it invented.
			// Upstream headers are copied over the handler's, so
			// deleting the upstream copies preserves ours.
			resp.Header.Del("X-YingShield-Request-ID")
			resp.Header.Del("X-YingShield-Challenge")
			if resp.Body != nil && resp.StatusCode != http.StatusSwitchingProtocols {
				resp.Body = newIdleTimeoutReader(resp.Body, responseIdleTimeout)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Warn("yingshield: upstream request failed",
				"host", r.Host, "method", r.Method, "error", err)
			reject(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

// idleDeadlineReader extends the connection read deadline on every
// successful read, bounding idle time without capping total upload
// size or duration.
type idleDeadlineReader struct {
	io.ReadCloser
	controller *http.ResponseController
	timeout    time.Duration
}

func (r *idleDeadlineReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		_ = r.controller.SetReadDeadline(time.Now().Add(r.timeout))
	}
	return n, err
}

// idleTimeoutReader closes the body if no bytes arrive within the
// timeout, so a stalled upstream cannot pin the connection forever.
type idleTimeoutReader struct {
	io.ReadCloser
	timeout time.Duration
	once    sync.Once
	mu      sync.Mutex
	timer   *time.Timer
}

func newIdleTimeoutReader(body io.ReadCloser, timeout time.Duration) *idleTimeoutReader {
	r := &idleTimeoutReader{ReadCloser: body, timeout: timeout}
	r.mu.Lock()
	r.timer = time.AfterFunc(timeout, func() { _ = r.expire() })
	r.mu.Unlock()
	return r
}

// expire closes the underlying body when the idle timer fires. It
// must not touch r.timer: it can run before the constructor has
// finished assigning it.
func (r *idleTimeoutReader) expire() error {
	var err error
	r.once.Do(func() { err = r.ReadCloser.Close() })
	return err
}

func (r *idleTimeoutReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.mu.Lock()
	if r.timer != nil {
		if n > 0 {
			r.timer.Reset(r.timeout)
		}
		if err != nil {
			r.timer.Stop()
		}
	}
	r.mu.Unlock()
	return n, err
}

func (r *idleTimeoutReader) Close() error {
	r.mu.Lock()
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	return r.expire()
}

// normaliseHost lower-cases a Host header value and strips any port
// and trailing dot, so routing is case- and port-insensitive. It
// returns "" for anything that is not a plausible hostname or IP
// literal — embedded slashes, userinfo, whitespace, empty labels or
// a non-numeric port — so malformed Host headers can never route,
// and a site configured with such a host never claims traffic.
func normaliseHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, port, err := net.SplitHostPort(host); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return ""
		}
		host = h
	} else if strings.Contains(host, ":") {
		// Either a bare IPv6 literal (no port) or garbage such as
		// "example.com:80:80". Only the literal is acceptable.
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			return ip.String()
		}
		return ""
	}
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if host == "" || len(host) > 253 {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return host
}

// zoneFallback derives a zone from the last two DNS labels. This is a
// deliberately simple fallback for when ZoneConfig.Zone is empty: it
// is wrong for multi-part public suffixes (example.com.cn would yield
// "com.cn"). Proper public-suffix handling lives in internal/zone;
// configured zones always win over this fallback.
func zoneFallback(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// newRequestID returns 16 random bytes as hex. crypto/rand failure
// is effectively impossible on supported platforms; if it ever
// happened, a timestamp keeps IDs non-empty rather than panicking in
// the request path.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}
