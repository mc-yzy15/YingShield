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
	"bufio"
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
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/challenge"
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

// WithTrustedProxyCIDRs restricts forwarded-header trust to direct
// peers inside the given prefixes (review 高4). Hop-count trust
// alone assumes the listen port is unreachable except through the
// trusted proxies; if a client can reach YingShield directly, it
// can write its own X-Forwarded-For and spoof the identity rate
// limits and audit logs key on. With CIDRs set, X-Forwarded-For
// (and X-Forwarded-Proto) are honoured only when the immediate
// peer is inside one of them, and the chain forwarded upstream is
// rebuilt from the trusted suffix only — client-written entries
// left of the trusted hops never propagate. Setting a non-empty
// list also enables trust (one hop unless WithTrustedProxyHops
// says otherwise, in either option order); an empty list clears
// the restriction, leaving hop-count trust as configured.
// Prefixes are masked; invalid prefixes are dropped.
func WithTrustedProxyCIDRs(cidrs []netip.Prefix) Option {
	return func(h *Handler) {
		h.trustedProxyCIDRs = nil
		for _, p := range cidrs {
			if !p.IsValid() {
				continue
			}
			// Unmap 4-in-6 so Contains matches the unmapped
			// peer address form used at request time.
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			p = p.Masked()
			h.trustedProxyCIDRs = append(h.trustedProxyCIDRs, p)
		}
		if len(h.trustedProxyCIDRs) > 0 {
			h.trustProxy = true
			if h.trustedHops < 1 {
				h.trustedHops = 1
			}
		}
	}
}

// WithStrictBodyInspection makes body-inspection blindness a hard
// rejection instead of a challenge-level score (review 高2):
// a body past the inspection limit is answered 413 and a body in
// an encoding inspection cannot decode (or claiming gzip it does
// not decode as) is answered 415, before the pipeline runs.
// The default (off) keeps large/compressed uploads working: the
// same blindness scores opaqueBodyScore (60, the medium challenge
// threshold), so the request must pass human verification — or
// accumulate no other signal and be challenged on this alone —
// rather than being refused outright. Strict mode suits routes
// whose legitimate bodies always fit the inspection limit; it
// requires body inspection to be enabled (a non-nil inspect func
// and WithMaxBodyInspectBytes > 0), otherwise there is no
// inspection to be strict about.
func WithStrictBodyInspection(strict bool) Option {
	return func(h *Handler) { h.strictBodyInspection = strict }
}

// UpstreamDialGuard decides whether an upstream dial to the given
// resolved IP and port may proceed. It is consulted for every
// address DNS returns, after resolution and before connecting, so
// a hostname that resolves (or rebinds) to a denied address is
// refused at dial time — the check config-time hostname comparison
// cannot make (review 中1). Returning false for every resolved
// address fails the dial (502 upstream).
type UpstreamDialGuard func(ip netip.Addr, port int) bool

// WithUpstreamDialGuard installs the dial guard for all upstream
// transports. The intended use is denying YingShield's own
// listeners (panel and data-plane ports on loopback/local
// addresses) so a misconfigured or DNS-rebound upstream cannot
// loop back into the WAF or reach the panel through it. There is
// deliberately no built-in default denial: an upstream on
// 127.0.0.1:8080 is a legitimate, common deployment, and only the
// caller knows which local ports are YingShield's own. A nil
// guard allows every dial.
func WithUpstreamDialGuard(guard UpstreamDialGuard) Option {
	return func(h *Handler) { h.dialGuard = guard }
}

// DefaultMaxConcurrentForwards bounds requests being forwarded
// (proxied or served) at once across all sites. The prefix-read
// cap bounds inspection memory, but the forwarding phase —
// streaming responses, slow-reading clients, long-lived LLM/SSE
// connections — otherwise pins a goroutine and two connections
// per request without limit (review 中3). Excess requests are
// rejected 503 immediately rather than queued.
const DefaultMaxConcurrentForwards = 1024

// DefaultMaxConcurrentForwardsPerIP is one client IP's share of
// the forwarding slots, so a single source cannot saturate the
// global cap and 503 every other client. It is generous for NAT
// egress (many humans behind one address) while still bounding
// one source's connection pinning.
const DefaultMaxConcurrentForwardsPerIP = 128

// WithMaxConcurrentForwards overrides the global forwarding
// concurrency cap. A value <= 0 keeps the default.
func WithMaxConcurrentForwards(n int) Option {
	return func(h *Handler) {
		if n > 0 {
			h.maxConcurrentForwards = n
		}
	}
}

// WithMaxConcurrentForwardsPerIP overrides one client IP's share
// of the forwarding slots. A value <= 0 keeps the default.
func WithMaxConcurrentForwardsPerIP(n int) Option {
	return func(h *Handler) {
		if n > 0 {
			h.maxConcurrentForwardsPerIP = n
		}
	}
}

// DefaultForwardWriteIdleTimeout bounds how long a single
// downstream write may block (client not reading) during
// forwarding. It is re-armed before every write/flush, so a
// streaming response that keeps producing — or pauses between
// tokens, however long — is unaffected; only a write that makes
// no progress for the whole window fails and frees the
// connection (review 中3).
const DefaultForwardWriteIdleTimeout = 60 * time.Second

// WithForwardWriteIdleTimeout overrides the downstream write
// idle bound. A value <= 0 keeps the default.
func WithForwardWriteIdleTimeout(d time.Duration) Option {
	return func(h *Handler) {
		if d > 0 {
			h.forwardWriteIdleTimeout = d
		}
	}
}

// WithChallengeHandler serves human-verification challenges instead of
// the default 503 response when the pipeline returns ActionChallenge.
func WithChallengeHandler(handler http.Handler) Option {
	return func(h *Handler) { h.challenge = handler }
}

func WithChallengeVerificationLimit(limit InspectFunc) Option {
	return func(h *Handler) { h.challengeLimit = limit }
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
	zone string
	site *siteHandler
}

// Handler routes by Host to per-site reverse proxies. It is safe for
// concurrent use; the route table is immutable after New.
type Handler struct {
	routes            map[string]*route // normalised hostname -> route
	decoys            *decoySnapshot
	inspect           InspectFunc
	trustProxy        bool
	trustedHops       int
	trustedProxyCIDRs []netip.Prefix // nil: peer not checked
	challenge         http.Handler
	challengeLimit    InspectFunc
	postResponse      PostResponseFunc // nil: no reporting, w unwrapped
	maxBodyInspect    int64

	strictBodyInspection bool
	dialGuard            UpstreamDialGuard

	bodyPrefixTimeout      time.Duration
	maxConcurrentBodyReads int
	// Prefix-read concurrency accounting, guarded by bodyReadMu:
	// bodyInFlight is the global count, bodyByIP the per-client-IP
	// counts (entries deleted at zero, so the map is bounded by
	// the number of IPs with reads actually in flight).
	bodyReadMu   sync.Mutex
	bodyInFlight int
	bodyByIP     map[string]int

	// Forwarding concurrency accounting (review 中3), same shape
	// as the prefix-read accounting above.
	maxConcurrentForwards      int
	maxConcurrentForwardsPerIP int
	forwardWriteIdleTimeout    time.Duration
	forwardMu                  sync.Mutex
	forwardInFlight            int
	forwardByIP                map[string]int
}

// acquireForwardSlot takes a forwarding slot for clientIP, or
// reports false when the global cap or the IP's share is full.
// The caller must releaseForwardSlot exactly once on success.
func (h *Handler) acquireForwardSlot(clientIP string) bool {
	h.forwardMu.Lock()
	defer h.forwardMu.Unlock()
	if h.forwardInFlight >= h.maxConcurrentForwards ||
		h.forwardByIP[clientIP] >= h.maxConcurrentForwardsPerIP {
		return false
	}
	h.forwardInFlight++
	h.forwardByIP[clientIP]++
	return true
}

func (h *Handler) releaseForwardSlot(clientIP string) {
	h.forwardMu.Lock()
	defer h.forwardMu.Unlock()
	h.forwardInFlight--
	if h.forwardByIP[clientIP] <= 1 {
		delete(h.forwardByIP, clientIP)
	} else {
		h.forwardByIP[clientIP]--
	}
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
	return NewHandler(zones, inspect, opts...)
}

func NewHandler(zones []core.ZoneConfig, inspect InspectFunc, opts ...Option) *Handler {
	h := &Handler{
		routes:                     make(map[string]*route),
		inspect:                    inspect,
		maxBodyInspect:             DefaultMaxBodyInspectBytes,
		bodyPrefixTimeout:          DefaultBodyPrefixTimeout,
		maxConcurrentBodyReads:     DefaultMaxConcurrentBodyReads,
		maxConcurrentForwards:      DefaultMaxConcurrentForwards,
		maxConcurrentForwardsPerIP: DefaultMaxConcurrentForwardsPerIP,
		forwardWriteIdleTimeout:    DefaultForwardWriteIdleTimeout,
	}
	for _, opt := range opts {
		opt(h)
	}
	// Clamp again after options: the ceiling is a security bound,
	// not something option ordering should be able to defeat.
	h.maxBodyInspect = clampBodyInspectBytes(h.maxBodyInspect)
	h.bodyByIP = make(map[string]int)
	h.forwardByIP = make(map[string]int)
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
			h.routes[host] = &route{zone: zone, site: compileSite(site, h.dialGuard)}
		}
	}
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil {
		reject(w, "bad request", http.StatusBadRequest)
		return
	}
	if h.decoys != nil && h.decoys.serveReceiver(w, r) {
		return
	}
	// CONNECT asks for a raw tunnel to an authority, not an HTTP
	// resource on a protected site. Forwarding it would turn the
	// upstream into an open relay and bypass path inspection.
	if r.Method == http.MethodConnect {
		reject(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Opaque != "" {
		reject(w, "bad request", http.StatusBadRequest)
		return
	}
	// Duplicate singleton headers are ambiguous: inspection reads the
	// first value while some upstream stacks read the last, which is
	// a classic smuggling gap. Legitimate clients send one.
	for _, name := range []string{"User-Agent", "Content-Type", "Authorization"} {
		if len(r.Header.Values(name)) > 1 {
			reject(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	host := normaliseHost(r.Host)
	rt, ok := h.routes[host]
	if !ok {
		reject(w, "unknown host", http.StatusNotFound)
		return
	}

	// underscores_in_headers off (explicit): drop headers whose
	// names contain underscores before inspection, like nginx.
	// Unset keeps YingShield's historical pass-through.
	if rt.site.eff.opts.UnderscoresInHeaders != nil &&
		!*rt.site.eff.opts.UnderscoresInHeaders {
		for name := range r.Header {
			if strings.Contains(name, "_") {
				r.Header.Del(name)
			}
		}
	}
	// real_ip_header: when the peer is a trusted proxy, the
	// client IP comes from the configured header.
	realClientIP := ""
	if rt.site.eff.realIP != nil {
		realClientIP = rt.site.eff.realIP.clientIP(r)
	}
	rc := h.requestContext(r, host, rt.zone, realClientIP)
	verifying := h.challenge != nil && challenge.IsVerificationRequest(r)
	if h.decoys != nil && !verifying && h.decoys.serve(w, r, rc) {
		return
	}
	if h.postResponse != nil && !verifying {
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
	idleTimeout := bodyIdleTimeout
	if secs := rt.site.eff.opts.ClientBodyTimeoutSeconds; secs > 0 {
		// client_body_timeout: idle bound between body reads.
		idleTimeout = time.Duration(secs) * time.Second
	}
	var bodyReader *idleDeadlineReader
	if r.Body != nil && r.Body != http.NoBody {
		_ = controller.SetReadDeadline(time.Now().Add(idleTimeout))
		bodyReader = &idleDeadlineReader{
			ReadCloser: r.Body,
			controller: controller,
			timeout:    idleTimeout,
		}
		if verifying || (h.inspect != nil && h.maxBodyInspect > 0 && !isUpgradeRequest(r)) {
			bodyReader.notAfter = time.Now().Add(h.bodyPrefixTimeout)
			_ = controller.SetReadDeadline(bodyReader.deadline(time.Now()))
		}
		r.Body = bodyReader
	}
	if verifying {
		if h.challengeLimit != nil && h.challengeLimit(r.Context(), rc).Action == core.ActionRateLimit {
			w.Header().Set("Retry-After", "60")
			reject(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		if !h.acquireBodyReadSlot(rc.ClientIP) {
			w.Header().Set("Retry-After", "1")
			reject(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		defer h.releaseBodyReadSlot(rc.ClientIP)
		h.serveChallenge(w, r, rc)
		return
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
			case errors.Is(err, errStrictBodyTooLarge):
				reject(w, "request entity too large", http.StatusRequestEntityTooLarge)
			case errors.Is(err, errStrictBodyEncoding):
				reject(w, "unsupported media type", http.StatusUnsupportedMediaType)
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
			_ = controller.SetReadDeadline(time.Now().Add(idleTimeout))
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

	if bodyReader != nil {
		// Inspection may have taken a while (cloud model); the
		// remainder's idle budget starts at forwarding, not at
		// the last prefix read.
		_ = controller.SetReadDeadline(time.Now().Add(idleTimeout))
	}
	// Forwarding concurrency bound (review 中3): the whole
	// dispatch — upstream streaming, static serving, upgrades —
	// holds one slot, so slow-reading clients and long-lived
	// streams cannot pin unbounded goroutines/connections.
	// Rejected here, before any upstream connection is made.
	if !h.acquireForwardSlot(rc.ClientIP) {
		w.Header().Set("Retry-After", "1")
		reject(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer h.releaseForwardSlot(rc.ClientIP)
	r = h.sanitiseInbound(r, rc, realClientIP)
	// Downstream write idle bound: re-armed on every write, so
	// only a client that stops reading mid-response is cut.
	ww := &writeIdleDeadlineWriter{
		ResponseWriter: w,
		controller:     controller,
		timeout:        h.forwardWriteIdleTimeout,
	}
	rt.site.serve(ww, r, rc)
	// Clear the write deadline before returning: it must not
	// leak into the next request on a reused connection (an
	// expired leftover would fail that response's first write).
	// The response is complete at this point; net/http's final
	// flush of its small buffer is not the pinning risk the
	// deadline exists for. On a hijacked connection this errors
	// and is ignored — the tunnel owns the socket by then.
	_ = controller.SetWriteDeadline(time.Time{})
}

// writeIdleDeadlineWriter rolls the connection write deadline
// forward on every write/flush/header, bounding how long one
// downstream write may block on a non-reading client without
// capping total response time or inter-token gaps (the deadline
// is re-armed before each write, so idle time between writes
// never counts against it). It deliberately does not implement
// io.ReaderFrom: the writer stack above then copies through
// Write, which is what rolls the deadline.
type writeIdleDeadlineWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
	timeout    time.Duration
}

func (w *writeIdleDeadlineWriter) arm() {
	_ = w.controller.SetWriteDeadline(time.Now().Add(w.timeout))
}

func (w *writeIdleDeadlineWriter) WriteHeader(status int) {
	w.arm()
	w.ResponseWriter.WriteHeader(status)
}

func (w *writeIdleDeadlineWriter) Write(p []byte) (int, error) {
	w.arm()
	return w.ResponseWriter.Write(p)
}

func (w *writeIdleDeadlineWriter) Flush() {
	w.arm()
	_ = w.controller.Flush()
}

// Hijack clears the write deadline first: a WebSocket tunnel is
// long-lived by design and must not inherit a deadline armed for
// the handshake response. The tunnel still holds a forwarding
// slot for its whole life, which is the bound that applies.
func (w *writeIdleDeadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	_ = w.controller.SetWriteDeadline(time.Time{})
	return w.controller.Hijack()
}

func (w *writeIdleDeadlineWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *writeIdleDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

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
		if recover() != nil {
			slog.Error("yingshield: inspection module panicked",
				"request_id", rc.ID, "host", rc.Host)
			decision = core.Decision{Action: core.ActionBlock, Module: "proxy", Reason: "inspection panic"}
		}
	}()
	return h.inspect(ctx, rc)
}

func (h *Handler) serveChallenge(w http.ResponseWriter, r *http.Request, rc *core.RequestContext) {
	defer func() {
		if recover() != nil {
			slog.Error("yingshield: challenge handler panicked",
				"request_id", rc.ID, "host", rc.Host)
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
func (h *Handler) sanitiseInbound(r *http.Request, rc *core.RequestContext, realClientIP string) *http.Request {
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
	// X-Forwarded-For is rebuilt from the trusted part of the
	// inbound chain only (review 高4): the last trustedHops
	// entries are the ones trusted proxies appended; anything
	// left of them was written by the client and never propagates
	// upstream, where some stacks would trust it as identity.
	// When the peer is not a trusted proxy at all, the chain is
	// just the peer. The peer itself is appended last, as the
	// nearest hop this request actually arrived from.
	chain := []string{}
	if h.trustsForwardedHeaders(r) {
		chain = append(chain, trustedForwardedChain(rc.Headers, h.trustedHops)...)
	}
	if realClientIP != "" {
		// real_ip_header applied: the observed client is the
		// real IP, not the trusted proxy peer.
		chain = append(chain, realClientIP)
	} else if peer := peerIP(r.RemoteAddr); peer != "" {
		chain = append(chain, peer)
	}
	if len(chain) > 0 {
		r.Header.Set("X-Forwarded-For", strings.Join(chain, ", "))
	}
	r.Header.Set("X-Forwarded-Host", r.Host)
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	} else if h.trustsForwardedHeaders(r) {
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
func (h *Handler) requestContext(r *http.Request, host, zone, realClientIP string) *core.RequestContext {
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
		ClientIP:    clientIPOr(h, r, realClientIP),
		Method:      r.Method,
		Path:        path,
		EscapedPath: r.URL.EscapedPath(),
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
	// errStrictBodyTooLarge: strict body inspection and the body
	// (or its decompressed plaintext) exceeds the inspection
	// limit. Answered 413.
	errStrictBodyTooLarge = errors.New("proxy: request body exceeds inspection limit (strict mode)")
	// errStrictBodyEncoding: strict body inspection and the body
	// encoding cannot be decoded for inspection. Answered 415.
	errStrictBodyEncoding = errors.New("proxy: request body encoding not inspectable (strict mode)")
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
// byte-for-byte. Anything that cannot be fully inspected — plain
// truncation past the inspection limit, other encodings, invalid
// gzip, gzip plaintext past the limit, a zip-bomb compression
// ratio — is marked opaque with a risk-score decision on rc (see
// markBodyOpaque) instead of silently looking like a clean body:
// forwarding content inspection never saw at a merely advisory
// score is fail-open (review 高2). The score is challenge-level
// (opaqueBodyScore), and WithStrictBodyInspection turns the same
// blindness into a hard 413/415. The proxy owns that score: the
// markers above tell rules/args not to score the same fact a
// second time, and a fully decompressed gzip body is marked
// inspected so its Content-Encoding header alone never scores.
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
		if rawTruncated {
			// The tail past the prefix is forwarded unseen:
			// pad-then-payload is the classic shape. Challenge-
			// level score by default, 413 in strict mode.
			if h.strictBodyInspection {
				return errStrictBodyTooLarge
			}
			markBodyOpaque(rc, "body_truncated_at_inspection_limit",
				"request body exceeds the inspection limit; tail not inspected", opaqueBodyScore)
		}
	case len(encodings) == 1 && (encodings[0] == "gzip" || encodings[0] == "x-gzip"):
		if err := h.inspectGzipPrefix(rc, prefix, rawTruncated); err != nil {
			return err
		}
	default:
		// Encodings we do not decode (br, deflate, zstd, stacked
		// encodings): modules see the raw prefix, but the body is
		// opaque to inspection and must carry that signal. An
		// empty body is opaque in name only — nothing to hide.
		rc.Body = inspectPrefix
		rc.BodyTruncated = rawTruncated
		if len(prefix) > 0 {
			if h.strictBodyInspection {
				return errStrictBodyEncoding
			}
			markBodyOpaque(rc, "unsupported_content_encoding",
				"request body uses a content encoding inspection does not decode", opaqueBodyScore)
		}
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
	// truncation/encoding (see the body markers). At 60 it
	// reaches the standard (medium) challenge threshold on its
	// own (review 高2): content the WAF never saw must not be
	// forwarded on an advisory score an attacker can simply
	// accept. The trade-off is deliberate — a legitimate upload
	// past the inspection limit, or in an encoding inspection
	// does not decode, is challenged (human verification, then
	// forwarded whole) rather than waved through or refused;
	// WithStrictBodyInspection is the refuse-outright variant,
	// and raising the inspection limit is the no-challenge
	// variant for sites whose bodies legitimately run large.
	opaqueBodyScore = 60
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
func (h *Handler) inspectGzipPrefix(rc *core.RequestContext, prefix []byte, rawTruncated bool) error {
	if len(prefix) == 0 {
		// Empty body wearing a gzip header: nothing exists that
		// inspection could be blind to.
		rc.Body = prefix
		return nil
	}
	plainCap := h.maxBodyInspect * decompressInspectFactor
	plain, complete, err := decompressGzipBounded(prefix, plainCap)
	if err != nil && len(plain) == 0 && !rawTruncated {
		// The whole body is present yet does not decode: not
		// actually gzip despite the header, and inspection cannot
		// see inside whatever the upstream makes of it. (A
		// truncated prefix decoding to nothing is just truncated,
		// handled below.)
		if h.strictBodyInspection {
			return errStrictBodyEncoding
		}
		rc.Body = prefix
		rc.BodyTruncated = rawTruncated
		markBodyOpaque(rc, "invalid_gzip_body",
			"request body claims gzip content encoding but does not decode", opaqueBodyScore)
		return nil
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
		if h.strictBodyInspection {
			return errStrictBodyTooLarge
		}
		markBodyOpaque(rc, "gzip_zip_bomb_ratio",
			"gzip request body exceeds the decompression ratio cap", zipBombScore)
	case truncated:
		if h.strictBodyInspection {
			return errStrictBodyTooLarge
		}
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
	return nil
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

// parseForwardedIPs preserves the positions of invalid entries as empty strings.
func parseForwardedIPs(values []string) []string {
	var out []string
	for _, line := range values {
		for _, entry := range strings.Split(line, ",") {
			entry = strings.TrimSpace(entry)
			// Tolerate a bracketed IPv6 literal; reject anything
			// else that is not a bare IP.
			entry = strings.TrimPrefix(strings.TrimSuffix(entry, "]"), "[")
			if ip := net.ParseIP(entry); ip != nil {
				out = append(out, ip.String())
			} else {
				out = append(out, "")
			}
		}
	}
	return out
}

func trustedForwardedChain(headers http.Header, hops int) []string {
	chain := parseForwardedIPs(headers.Values("X-Forwarded-For"))
	if len(chain) < hops {
		return nil
	}
	chain = chain[len(chain)-hops:]
	for _, ip := range chain {
		if ip == "" {
			return nil
		}
	}
	return chain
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

// trustsForwardedHeaders reports whether this request's
// forwarded headers may be honoured: trust is configured and,
// when trusted-proxy CIDRs are set, the immediate peer is inside
// one of them (review 高4). A direct client outside the CIDRs
// gets no say in its own identity, however it writes XFF.
func (h *Handler) trustsForwardedHeaders(r *http.Request) bool {
	if !h.trustProxy || h.trustedHops < 1 {
		return false
	}
	if len(h.trustedProxyCIDRs) == 0 {
		return true
	}
	peer, err := netip.ParseAddr(peerIP(r.RemoteAddr))
	if err != nil {
		return false
	}
	peer = peer.Unmap()
	for _, prefix := range h.trustedProxyCIDRs {
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

func (h *Handler) clientIP(r *http.Request) string {
	if h.trustsForwardedHeaders(r) {
		chain := trustedForwardedChain(r.Header, h.trustedHops)
		// The trusted proxies appended the last trustedHops
		// entries; the first of those is the address the nearest
		// trusted proxy observed, i.e. the client. Everything to
		// its left could have been written by the client itself.
		if len(chain) > 0 {
			return chain[0]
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

// clientIPOr prefers a real_ip_header-derived client IP over the
// trust-proxy/peer derivation.
func clientIPOr(h *Handler, r *http.Request, realClientIP string) string {
	if realClientIP != "" {
		return realClientIP
	}
	return h.clientIP(r)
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
	// deadline is the current idle expiry, guarded by mu. The
	// timer callback re-checks it under the lock (review 低2):
	// a callback that started before a successful read pushed
	// the deadline out must not close a body that is actively
	// delivering — timer.Reset alone cannot retract a callback
	// already running.
	deadline time.Time
	closed   bool
}

func newIdleTimeoutReader(body io.ReadCloser, timeout time.Duration) *idleTimeoutReader {
	r := &idleTimeoutReader{
		ReadCloser: body,
		timeout:    timeout,
		deadline:   time.Now().Add(timeout),
	}
	r.mu.Lock()
	r.timer = time.AfterFunc(timeout, r.onTimer)
	r.mu.Unlock()
	return r
}

// onTimer closes the body only if the idle deadline has actually
// passed at the moment the lock is taken; if a read extended it
// after this callback was scheduled, the timer is re-armed for
// the remainder instead.
func (r *idleTimeoutReader) onTimer() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if remaining := time.Until(r.deadline); remaining > 0 {
		r.timer.Reset(remaining)
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.mu.Unlock()
	_ = r.expire()
}

// expire closes the underlying body exactly once.
func (r *idleTimeoutReader) expire() error {
	var err error
	r.once.Do(func() { err = r.ReadCloser.Close() })
	return err
}

func (r *idleTimeoutReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.mu.Lock()
	if !r.closed && r.timer != nil {
		if n > 0 {
			r.deadline = time.Now().Add(r.timeout)
			r.timer.Reset(r.timeout)
		}
		if err != nil {
			r.closed = true
			r.timer.Stop()
		}
	}
	r.mu.Unlock()
	return n, err
}

func (r *idleTimeoutReader) Close() error {
	r.mu.Lock()
	r.closed = true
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
