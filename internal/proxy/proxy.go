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
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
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
// YingShield itself sits behind a trusted reverse proxy or CDN that
// sets (and sanitises) the header.
func WithTrustProxy(trust bool) Option {
	return func(h *Handler) { h.trustProxy = trust }
}

// WithChallengeHandler serves human-verification challenges instead of
// the default 503 response when the pipeline returns ActionChallenge.
func WithChallengeHandler(handler http.Handler) Option {
	return func(h *Handler) { h.challenge = handler }
}

type route struct {
	zone  string
	proxy *httputil.ReverseProxy // nil when the upstream URL is invalid
}

// Handler routes by Host to per-site reverse proxies. It is safe for
// concurrent use; the route table is immutable after New.
type Handler struct {
	routes     map[string]*route // normalised hostname -> route
	inspect    InspectFunc
	trustProxy bool
	challenge  http.Handler
}

// New builds a Handler from zone configuration. inspect may be nil,
// in which case every known-host request is proxied (observation
// setups and tests). A site whose upstream URL does not parse, or is
// not http/https with a host, still claims its hostname but answers
// 502, so misconfiguration is visible instead of silently 404ing.
func New(zones []core.ZoneConfig, inspect InspectFunc, opts ...Option) http.Handler {
	h := &Handler{
		routes:  make(map[string]*route),
		inspect: inspect,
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
	host := normaliseHost(r.Host)
	rt, ok := h.routes[host]
	if !ok {
		http.Error(w, "unknown host", http.StatusNotFound)
		return
	}

	rc := h.requestContext(r, host, rt.zone)
	w.Header().Set("X-YingShield-Request-ID", rc.ID)

	if h.inspect != nil {
		decision := h.inspect(r.Context(), rc)
		switch decision.Action {
		case core.ActionAllow, core.ActionLog:
			// Proxy below. Log is observation mode: never blocks.
		case core.ActionBlock:
			// Generic body on purpose: do not leak rule details
			// (module, rule ID, reason) to the client.
			http.Error(w, "blocked", http.StatusForbidden)
			return
		case core.ActionRateLimit:
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		case core.ActionChallenge:
			w.Header().Set("X-YingShield-Challenge", "required")
			if h.challenge != nil {
				h.challenge.ServeHTTP(w, r)
				return
			}
			http.Error(w, "challenge required", http.StatusServiceUnavailable)
			return
		default:
			// Unknown action: fail closed rather than proxying a
			// request some module tried to verdict on.
			http.Error(w, "blocked", http.StatusForbidden)
			return
		}
	}

	if rt.proxy == nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	if !h.trustProxy {
		// Do not let a directly-connected client smuggle a spoofed
		// forwarding chain to the upstream; ReverseProxy adds the
		// real chain back via SetXForwarded.
		r = r.Clone(r.Context())
		for _, hdr := range []string{
			"Forwarded",
			"X-Forwarded-For",
			"X-Forwarded-Host",
			"X-Forwarded-Proto",
		} {
			r.Header.Del(hdr)
		}
	}
	rt.proxy.ServeHTTP(w, r)
}

// requestContext builds the shared per-request context. Headers are
// cloned so modules cannot mutate the inbound request through it.
func (h *Handler) requestContext(r *http.Request, host, zone string) *core.RequestContext {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	return &core.RequestContext{
		ID:        newRequestID(),
		StartedAt: time.Now(),
		Zone:      zone,
		Host:      host,
		ClientIP:  h.clientIP(r),
		Method:    r.Method,
		Path:      path,
		Query:     r.URL.RawQuery,
		UserAgent: r.UserAgent(),
		Headers:   r.Header.Clone(),
	}
}

func (h *Handler) clientIP(r *http.Request) string {
	if h.trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// The left-most entry is the original client as
			// recorded by the first trusted proxy.
			first, _, _ := strings.Cut(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(first)); ip != nil {
				return ip.String()
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// newReverseProxy returns nil for an unusable upstream URL.
func newReverseProxy(upstream string) *httputil.ReverseProxy {
	target, err := url.Parse(strings.TrimSpace(upstream))
	if err != nil || target.Host == "" ||
		(target.Scheme != "http" && target.Scheme != "https") {
		return nil
	}
	return &httputil.ReverseProxy{
		// Flush immediately so streaming responses (SSE, LLM token
		// streams) are not buffered by the WAF.
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
			// Transparent to the upstream: keep the public Host so
			// virtual-host routing behind YingShield still works.
			pr.Out.Host = pr.In.Host
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

// normaliseHost lower-cases a Host header value and strips any port
// and trailing dot, so routing is case- and port-insensitive.
func normaliseHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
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
