// Package proxy is YingShield's data plane: it routes requests by
// Host to the configured site upstream, builds the shared
// core.RequestContext once per request, asks the inspection pipeline
// for a decision, and either proxies the request or answers with the
// decision's rejection.
//
// A challenge decision is served by the original proof-of-work
// challenge handler (internal/challenge, wired via
// WithChallengeHandler); without one it is answered 503 with an
// X-YingShield-Challenge header so clients and tests can tell it
// apart from a plain block.
package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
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

// MaxBodyInspectBytes is the hard ceiling on the inspection limit
// (1 MiB, matching the config layer's maximum). The limit feeds
// arithmetic that must not overflow — limit+1 for the truncation
// probe, limit*decompressInspectFactor for the gzip cap — and
// bounds per-request prefix memory under the concurrency cap. An
// unclamped value near math.MaxInt64 overflowed limit+1 negative,
// the prefix read returned empty, and the body was proxied
// uninspected: a fail-open from a config typo. Values above the
// ceiling are clamped to it, never honoured.
const MaxBodyInspectBytes = 1 << 20

// WithMaxBodyInspectBytes overrides the body inspection limit.
// A value <= 0 disables body inspection entirely (rc.Body stays
// empty); the body is then streamed through untouched. A value
// above MaxBodyInspectBytes is clamped to it.
func WithMaxBodyInspectBytes(n int64) Option {
	return func(h *Handler) { h.maxBodyInspect = clampBodyInspectBytes(n) }
}

func clampBodyInspectBytes(n int64) int64 {
	if n > MaxBodyInspectBytes {
		return MaxBodyInspectBytes
	}
	return n
}

// DefaultBodyPrefixTimeout bounds the total time spent reading the
// inspection prefix, however steadily the client drips bytes. The
// idle timeout alone lets a client pin a connection, goroutine and
// prefix buffer indefinitely at 1 byte per idle window (slowloris);
// the total cap means the prefix — at most the inspection limit,
// 64 KiB by default — must arrive within this window or the request
// is rejected 408 before inspection. 30s still allows ~2 KiB/s
// uploads at the default limit.
const DefaultBodyPrefixTimeout = 30 * time.Second

// WithBodyPrefixTimeout overrides the total prefix-read deadline.
// A value <= 0 keeps the default: the cap is a security bound, not
// something a stray zero should silently remove.
func WithBodyPrefixTimeout(d time.Duration) Option {
	return func(h *Handler) {
		if d > 0 {
			h.bodyPrefixTimeout = d
		}
	}
}

// DefaultMaxConcurrentBodyReads bounds how many requests may be
// reading their inspection prefix at once. Each in-flight prefix
// holds up to the inspection limit in memory, so unbounded
// concurrency is unbounded memory; excess requests are rejected
// 503 immediately rather than queued (a queue would just pin the
// goroutines the cap exists to protect).
//
// The cap is additionally shared out per client IP: one source
// may hold at most maxConcurrentBodyReadsPerIP of the slots, so a
// single slowloris source cannot saturate the global cap and 503
// every other client's uploads site-wide — it only 503s itself
// past its share, leaving the rest of the slots for everyone else.
const DefaultMaxConcurrentBodyReads = 512

// maxConcurrentBodyReadsPerIP is one client IP's share of the
// prefix-read slots: an eighth of the total (64 of the default
// 512), at least 2 so small caps stay usable, never more than the
// total itself.
func maxConcurrentBodyReadsPerIP(total int) int {
	share := total / 8
	if share < 2 {
		share = 2
	}
	if share > total {
		share = total
	}
	return share
}

// WithMaxConcurrentBodyReads overrides the prefix-read concurrency
// cap. A value <= 0 keeps the default.
func WithMaxConcurrentBodyReads(n int) Option {
	return func(h *Handler) {
		if n > 0 {
			h.maxConcurrentBodyReads = n
		}
	}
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
	postResponse   PostResponseFunc // nil: no reporting, w unwrapped
	maxBodyInspect int64

	bodyPrefixTimeout      time.Duration
	maxConcurrentBodyReads int
	// Prefix-read concurrency accounting, guarded by bodyReadMu:
	// bodyInFlight is the global count, bodyByIP the per-client-IP
	// counts (entries deleted at zero, so the map is bounded by
	// the number of IPs with reads actually in flight).
	bodyReadMu   sync.Mutex
	bodyInFlight int
	bodyByIP     map[string]int
}

// acquireBodyReadSlot takes a prefix-read slot for clientIP, or
// reports false when the global cap or the IP's share is full.
// The caller must releaseBodyReadSlot exactly once on success.
func (h *Handler) acquireBodyReadSlot(clientIP string) bool {
	h.bodyReadMu.Lock()
	defer h.bodyReadMu.Unlock()
	if h.bodyInFlight >= h.maxConcurrentBodyReads ||
		h.bodyByIP[clientIP] >= maxConcurrentBodyReadsPerIP(h.maxConcurrentBodyReads) {
		return false
	}
	h.bodyInFlight++
	h.bodyByIP[clientIP]++
	return true
}

func (h *Handler) releaseBodyReadSlot(clientIP string) {
	h.bodyReadMu.Lock()
	defer h.bodyReadMu.Unlock()
	h.bodyInFlight--
	if h.bodyByIP[clientIP] <= 1 {
		delete(h.bodyByIP, clientIP)
	} else {
		h.bodyByIP[clientIP]--
	}
}

// New builds a Handler from zone configuration. inspect may be nil,
// in which case every known-host request is proxied (observation
// setups and tests). A site whose upstream URL does not parse, or is
// not http/https with a host, still claims its hostname but answers
// 502, so misconfiguration is visible instead of silently 404ing.
func New(zones []core.ZoneConfig, inspect InspectFunc, opts ...Option) http.Handler {
	h := &Handler{
		routes:                 make(map[string]*route),
		inspect:                inspect,
		maxBodyInspect:         DefaultMaxBodyInspectBytes,
		bodyPrefixTimeout:      DefaultBodyPrefixTimeout,
		maxConcurrentBodyReads: DefaultMaxConcurrentBodyReads,
	}
	for _, opt := range opts {
		opt(h)
	}
	// Clamp again after options: the ceiling is a security bound,
	// not something option ordering should be able to defeat.
	h.maxBodyInspect = clampBodyInspectBytes(h.maxBodyInspect)
	h.bodyByIP = make(map[string]int)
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
	if h.postResponse != nil {
		// Wrap and defer immediately: every exit path below —
		// proxied, blocked, challenged, rate-limited, body-read
		// failure, bad gateway — then reports exactly once, with
		// the same rc the pipeline inspected.
		rec := &statusRecorder{ResponseWriter: w}
		w = rec
		defer h.reportPostResponse(rc, rec)
	}
	w.Header().Set("X-YingShield-Request-ID", rc.ID)

	// Bound how long a client may stall while sending its body
	// (slowloris uploads), including the inspection read below.
	// The idle deadline is pushed forward on every successful
	// read, so large but progressing uploads are fine — but during
	// the prefix read it may never pass the total prefix deadline
	// (notAfter), so steady dripping cannot pin the connection
	// past bodyPrefixTimeout. Unsupported (tests, HTTP/2 streams)
	// is not an error; populateBody enforces the total cap with
	// its own timer as well.
	//
	// The deadline is deliberately never cleared on handler
	// return: net/http resets it before the next request on a
	// reused connection (and its background read clears it once
	// the body is consumed), while clearing it here would leave
	// the server's post-handler drain of an unread body — the
	// writeHeader/finishRequest body Close, which reads up to
	// 256 KiB looking for EOF before the response is flushed —
	// unbounded. A slowloris client dripping into that drain
	// then pins the connection and goroutines indefinitely and
	// never receives its 408.
	controller := http.NewResponseController(w)
	var bodyReader *idleDeadlineReader
	if r.Body != nil && r.Body != http.NoBody {
		_ = controller.SetReadDeadline(time.Now().Add(bodyIdleTimeout))
		bodyReader = &idleDeadlineReader{
			ReadCloser: r.Body,
			controller: controller,
			timeout:    bodyIdleTimeout,
		}
		if h.inspect != nil && h.maxBodyInspect > 0 && !isUpgradeRequest(r) {
			bodyReader.notAfter = time.Now().Add(h.bodyPrefixTimeout)
			_ = controller.SetReadDeadline(bodyReader.deadline(time.Now()))
		}
		r.Body = bodyReader
	}

	if h.inspect != nil {
		if err := h.populateBody(r, rc); err != nil {
			// Body could not be read whole (client vanished,
			// truncated upload, slowloris drip, or the prefix
			// concurrency cap is saturated). Fail closed: never
			// proxy a body inspection could not see the start of.
			slog.Warn("yingshield: reading request body for inspection failed",
				"request_id", rc.ID, "host", rc.Host, "error", err)
			// The body is unread and this connection cannot be
			// reused: say so, and expire the read deadline now.
			// Connection: close makes net/http skip its
			// drain-before-headers of the remaining body, and
			// the expired deadline makes every other drain of
			// it — readBodyPrefix's body Close goroutine, the
			// server's finishRequest Close — fail immediately
			// instead of consuming a slowloris drip while the
			// rejection sits unflushed behind the body lock.
			w.Header().Set("Connection", "close")
			_ = controller.SetReadDeadline(time.Now())
			switch {
			case errors.Is(err, errBodyPrefixTimeout):
				reject(w, "request timeout", http.StatusRequestTimeout)
			case errors.Is(err, errBodyReadBusy):
				w.Header().Set("Retry-After", "1")
				reject(w, "service unavailable", http.StatusServiceUnavailable)
			default:
				reject(w, "bad request", http.StatusBadRequest)
			}
			return
		}
		// Prefix phase over: lift the total cap and re-arm the
		// idle deadline from now, so inspection time cannot eat
		// into the remainder's idle budget and fail an allowed
		// large upload mid-stream.
		if bodyReader != nil {
			bodyReader.notAfter = time.Time{}
			_ = controller.SetReadDeadline(time.Now().Add(bodyIdleTimeout))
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
	if bodyReader != nil {
		// Inspection may have taken a while (cloud model); the
		// remainder's idle budget starts at forwarding, not at
		// the last prefix read.
		_ = controller.SetReadDeadline(time.Now().Add(bodyIdleTimeout))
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

// Body-inspection markers the proxy writes into rc.Headers (never
// forwarded upstream: sanitiseInbound strips x-yingshield-*). They
// are the contract that keeps one blindness fact scored by exactly
// one layer (review High1):
//
//   - bodyOpaqueHeader: the proxy already scored the body as not
//     fully inspectable (value = the opaque rule ID). Rules and
//     argument extraction must not score the same truncation /
//     encoding again.
//   - bodyInspectedHeader: the proxy fully decompressed a gzip
//     body, so rc.Body is complete plaintext despite the
//     Content-Encoding header; no layer may score the encoding.
//
// requestContext strips any client-supplied copies, so only the
// proxy can set them.
const (
	bodyOpaqueHeader    = "X-YingShield-Body-Opaque"
	bodyInspectedHeader = "X-YingShield-Body-Inspected"
)

// requestContext builds the shared per-request context. Headers are
// cloned so modules cannot mutate the inbound request through it.
func (h *Handler) requestContext(r *http.Request, host, zone string) *core.RequestContext {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	headers := r.Header.Clone()
	if headers != nil {
		headers.Del(bodyOpaqueHeader)
		headers.Del(bodyInspectedHeader)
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
		Headers:     headers,
		ContentType: r.Header.Get("Content-Type"),
	}
}

var (
	// errBodyPrefixTimeout: the inspection prefix did not arrive
	// within the total deadline (slowloris drip). Answered 408.
	errBodyPrefixTimeout = errors.New("proxy: body inspection prefix read timed out")
	// errBodyReadBusy: the prefix-read concurrency cap is full.
	// Answered 503; the request is not queued.
	errBodyReadBusy = errors.New("proxy: too many concurrent body prefix reads")
)

// populateBody reads up to maxBodyInspect bytes of the request body
// into rc.Body for inspection, then restores the body so the
// upstream receives it byte-for-byte, however large: the inspected
// prefix is replayed from memory and the remainder streams from the
// client untouched (chunked uploads included; ContentLength and
// Transfer-Encoding semantics are preserved). Forwarding starts as
// soon as the prefix is full — the remainder is never waited for —
// so large/streaming uploads are delayed by at most one prefix.
// A body smaller than the limit is necessarily waited out to EOF
// before inspection (inspecting a partial small body and forwarding
// the rest uninspected would be a bypass); interactive uploads that
// expect a response before finishing sending are bounded by the
// total prefix deadline and then rejected, not held indefinitely.
//
// The prefix read is bounded three ways: the idle deadline, a total
// deadline (bodyPrefixTimeout, however steady the drip), and a
// concurrency cap (global plus per-client-IP share, see
// acquireBodyReadSlot) bounding prefix memory.
//
// Content-Encoding: a single gzip encoding is decompressed for
// inspection under strict bounds (see inspectGzipPrefix) so a
// compressed payload cannot walk past body rules an upstream would
// decode; the upstream still receives the original compressed bytes
// byte-for-byte. Anything that cannot be fully inspected — other
// encodings, invalid gzip, plaintext past the inspection limit, a
// zip-bomb compression ratio — is marked opaque with a risk-score
// decision on rc (see markBodyOpaque) instead of silently looking
// like a clean empty body. The proxy owns that score: the markers
// above tell rules/args not to score the same fact a second time,
// and a fully decompressed gzip body is marked inspected so its
// Content-Encoding header alone never scores. Plain (identity)
// truncation is the one case the proxy does not score — rules own
// it (ScoreBodyTruncated), args only report the reason.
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
	if !h.acquireBodyReadSlot(rc.ClientIP) {
		return errBodyReadBusy
	}
	defer h.releaseBodyReadSlot(rc.ClientIP)
	// Read one byte past the limit so truncation is detected
	// exactly, without consuming the rest of a large upload.
	prefix, err := readBodyPrefix(r.Body, h.maxBodyInspect+1, h.bodyPrefixTimeout)
	if err != nil {
		return err
	}
	rawTruncated := int64(len(prefix)) > h.maxBodyInspect
	inspectPrefix := prefix
	if rawTruncated {
		inspectPrefix = prefix[:h.maxBodyInspect]
	}
	switch encodings := contentEncodings(r.Header); {
	case len(encodings) == 0:
		rc.Body = inspectPrefix
		rc.BodyTruncated = rawTruncated
	case len(encodings) == 1 && (encodings[0] == "gzip" || encodings[0] == "x-gzip"):
		h.inspectGzipPrefix(rc, prefix, rawTruncated)
	default:
		// Encodings we do not decode (br, deflate, zstd, stacked
		// encodings): modules see the raw prefix, but the body is
		// opaque to inspection and must carry that signal.
		rc.Body = inspectPrefix
		rc.BodyTruncated = rawTruncated
		markBodyOpaque(rc, "unsupported_content_encoding",
			"request body uses a content encoding inspection does not decode", opaqueBodyScore)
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

// readBodyPrefix reads up to limit bytes with a total deadline.
// The connection read deadline is the primary enforcement (armed by
// ServeHTTP, clamped to the same total cap); the timer here is the
// backstop for transports where SetReadDeadline is unsupported
// (HTTP/2 streams, tests). On timeout the body is closed to unblock
// the reader goroutine; the close runs in its own goroutine because
// closing a server request body can itself wait on the pending
// read, and the handler must answer 408 regardless. The result
// channel is buffered, so an abandoned reader never blocks on send,
// and its buffer is exclusively its own.
//
// The connection deadline and the timer expire at the same total
// cap, so either may report first: a read timeout from the reader
// goroutine is the same event as the timer firing and is mapped
// to errBodyPrefixTimeout, lest the select race answer a
// slowloris drip 400 instead of 408.
func readBodyPrefix(body io.ReadCloser, limit int64, timeout time.Duration) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		var buf bytes.Buffer
		if limit > 0 && limit <= 4<<20 {
			buf.Grow(int(limit)) // one allocation, no doubling peak
		}
		_, err := io.Copy(&buf, io.LimitReader(body, limit))
		done <- result{buf.Bytes(), err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-done:
		if isReadTimeout(res.err) {
			return nil, errBodyPrefixTimeout
		}
		return res.data, res.err
	case <-timer.C:
		go func() { _ = body.Close() }()
		return nil, errBodyPrefixTimeout
	}
}

// isReadTimeout reports whether err is a connection/stream read
// deadline expiry, as opposed to a genuine body error.
func isReadTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// contentEncodings returns the normalised Content-Encoding tokens
// in order, dropping identity (no encoding). An empty result means
// the body is sent as-is.
func contentEncodings(h http.Header) []string {
	var out []string
	for _, line := range h.Values("Content-Encoding") {
		for _, token := range strings.Split(line, ",") {
			token = strings.ToLower(strings.TrimSpace(token))
			if token != "" && token != "identity" {
				out = append(out, token)
			}
		}
	}
	return out
}

const (
	// opaqueBodyScore is the risk contribution recorded when a
	// body could not be fully inspected. It is the whole score
	// for that fact — rules and args add nothing for the same
	// truncation/encoding (see the body markers) — and at 40 it
	// stays below the standard (medium) challenge threshold of
	// 60 on its own: compressed uploads are legitimate, merely
	// uninspectable, so a small br body must not be challenged.
	opaqueBodyScore = 40
	// zipBombScore is recorded instead when the compression ratio
	// itself is abusive.
	zipBombScore = 60
	// maxDecompressRatio caps plaintext:compressed for inspection.
	// Ordinary text/JSON gzip runs well under 20:1; past 100:1 the
	// body is a decompression bomb shape whatever it contains.
	maxDecompressRatio = 100
	// decompressInspectFactor bounds decompressed bytes held for
	// inspection to this multiple of the inspection limit. The
	// headroom past the limit exists so a bomb's ratio can be
	// measured, not just its first limit bytes; memory per request
	// stays a small constant multiple of the configured limit and
	// the concurrency cap bounds the total.
	decompressInspectFactor = 4
)

// inspectGzipPrefix decompresses the raw prefix under strict bounds
// and puts the plaintext (up to the inspection limit) in rc.Body so
// body rules see what an upstream decoder would. Decompression
// output is hard-capped, so a zip bomb costs bounded memory and
// CPU; exceeding the output cap, the ratio cap, or arriving
// truncated/invalid marks the body opaque with a score signal.
// The raw prefix is untouched: restoration stays byte-exact.
func (h *Handler) inspectGzipPrefix(rc *core.RequestContext, prefix []byte, rawTruncated bool) {
	plainCap := h.maxBodyInspect * decompressInspectFactor
	plain, complete, err := decompressGzipBounded(prefix, plainCap)
	if err != nil && len(plain) == 0 && !rawTruncated {
		// The whole body is present yet does not decode: not
		// actually gzip despite the header, and inspection cannot
		// see inside whatever the upstream makes of it. (A
		// truncated prefix decoding to nothing is just truncated,
		// handled below.)
		inspectPrefix := prefix
		if rawTruncated {
			inspectPrefix = prefix[:h.maxBodyInspect]
		}
		rc.Body = inspectPrefix
		rc.BodyTruncated = rawTruncated
		markBodyOpaque(rc, "invalid_gzip_body",
			"request body claims gzip content encoding but does not decode", opaqueBodyScore)
		return
	}
	// Ratio is measured on plaintext produced from the compressed
	// prefix actually read — but decompression stops at the cap,
	// which would cap the measured ratio too (a 1000:1 bomb reads
	// as cap/compressed). When the whole body fit in the prefix,
	// the gzip trailer's ISIZE states the true expansion, so use
	// whichever is larger. A lying ISIZE only ever scores its own
	// request; a small ISIZE cannot hide expansion, which the cap
	// and truncated marking already bound. A floor avoids flagging
	// tiny bodies where header overhead skews the ratio.
	expanded := int64(len(plain))
	if !rawTruncated {
		if isize, ok := gzipISize(prefix); ok && isize > expanded {
			expanded = isize
		}
	}
	bomb := expanded > 8<<10 &&
		expanded > maxDecompressRatio*int64(max(len(prefix), 1))
	truncated := rawTruncated || !complete || int64(len(plain)) > h.maxBodyInspect
	rc.Body = plain
	if int64(len(rc.Body)) > h.maxBodyInspect {
		rc.Body = rc.Body[:h.maxBodyInspect]
	}
	rc.BodyTruncated = truncated
	switch {
	case bomb:
		markBodyOpaque(rc, "gzip_zip_bomb_ratio",
			"gzip request body exceeds the decompression ratio cap", zipBombScore)
	case truncated:
		markBodyOpaque(rc, "gzip_body_partially_inspected",
			"gzip request body plaintext exceeds the inspection limit", opaqueBodyScore)
	default:
		// Fully decompressed: rc.Body is the complete plaintext.
		// Mark it so no later layer scores the Content-Encoding
		// header for a body it can in fact fully see.
		if rc.Headers != nil {
			rc.Headers.Del(bodyOpaqueHeader)
			rc.Headers.Set(bodyInspectedHeader, "gzip")
		}
	}
}

// decompressGzipBounded gunzips prefix, returning at most cap+1
// bytes (the extra byte proves overflow). complete reports whether
// the gzip stream ended cleanly within the prefix; a truncated
// stream yields the plaintext decoded so far with complete=false
// rather than an error, so rules still see the inspected part.
func decompressGzipBounded(prefix []byte, capBytes int64) (plain []byte, complete bool, err error) {
	zr, err := gzip.NewReader(bytes.NewReader(prefix))
	if err != nil {
		return nil, false, err
	}
	defer zr.Close()
	var buf bytes.Buffer
	if capBytes > 0 && capBytes <= 16<<20 {
		buf.Grow(int(capBytes) + 1)
	}
	_, copyErr := io.Copy(&buf, io.LimitReader(zr, capBytes+1))
	plain = buf.Bytes()
	if int64(len(plain)) > capBytes {
		return plain, false, nil // overflow: more plaintext exists
	}
	if copyErr != nil {
		// Truncated or corrupt mid-stream: keep what decoded.
		return plain, false, copyErr
	}
	return plain, true, nil
}

// gzipISize returns the uncompressed size (mod 2^32) from the gzip
// trailer of a complete single- or multi-member stream held whole
// in prefix. For multi-member streams it is the last member's size
// only, hence a lower bound — exactly how inspectGzipPrefix uses it.
func gzipISize(prefix []byte) (int64, bool) {
	if len(prefix) < 18 || prefix[0] != 0x1f || prefix[1] != 0x8b {
		return 0, false
	}
	tail := prefix[len(prefix)-4:]
	return int64(uint32(tail[0]) | uint32(tail[1])<<8 |
		uint32(tail[2])<<16 | uint32(tail[3])<<24), true
}

// markBodyOpaque records the not-fully-inspected signal as a scored
// log decision on rc before the pipeline runs, so TotalScore and
// the pipeline's threshold see it and later modules can react.
// ActionLog never blocks by itself: opacity is risk evidence, not
// a verdict. (core's contract has the pipeline appending decisions;
// the proxy seeds this one because only it knows the body could
// not be inspected, and there is no other scoring channel.)
func markBodyOpaque(rc *core.RequestContext, ruleID, reason string, score int) {
	rc.Decisions = append(rc.Decisions, core.Decision{
		Action: core.ActionLog,
		Module: "proxy",
		RuleID: ruleID,
		Reason: reason,
		Score:  score,
	})
	if rc.Headers != nil {
		// Overwrite, never trust: requestContext already stripped
		// any client-supplied markers, and sanitiseInbound strips
		// x-yingshield-* from the outbound request regardless.
		rc.Headers.Del(bodyInspectedHeader)
		rc.Headers.Set(bodyOpaqueHeader, ruleID)
	}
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
// size. While notAfter is set (the inspection-prefix phase) the
// deadline may never pass it, which caps total prefix-read time
// however steadily bytes drip in; ServeHTTP clears it once the
// prefix is in, so the streamed remainder is idle-bounded only.
type idleDeadlineReader struct {
	io.ReadCloser
	controller *http.ResponseController
	timeout    time.Duration
	notAfter   time.Time
}

// deadline is the read deadline to arm at now: idle timeout from
// now, clamped to the total cap when one is set.
func (r *idleDeadlineReader) deadline(now time.Time) time.Time {
	d := now.Add(r.timeout)
	if !r.notAfter.IsZero() && r.notAfter.Before(d) {
		d = r.notAfter
	}
	return d
}

func (r *idleDeadlineReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		_ = r.controller.SetReadDeadline(r.deadline(time.Now()))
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
