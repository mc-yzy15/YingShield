package proxy

// One proxy attempt: the ReverseProxy hooks, the per-attempt state
// they share with the dispatch loop, cache capture and header
// processing all live behind proxyAttempt. serveProxy keeps only
// pool selection, deadlines and health recording; the attempt
// reports one closed outcome value.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

type attemptContextKey struct{}

// proxyAttempt carries one upstream attempt's outcome from the
// ReverseProxy hooks back to the dispatch loop, which decides
// whether proxy_next_upstream retries another server.
type proxyAttempt struct {
	vars   *varContext
	out    *requestOutcome
	eff    *compiledOptions
	server *poolServer
	cache  *responseCache

	allowRetry    bool // another attempt may follow; suppress the error response
	failed        bool
	err           error
	status        int
	accelRedirect string
	revalidated   bool

	cacheKey        string
	revalidate      *cacheEntry
	staleEntry      *cacheEntry
	useStale        bool
	noStore         bool
	cacheUses       int
	headConvert     bool
	errorSuppressed bool
	bodyTracker     *bodyLimitTracker
	cacheCapturing  bool
	started         time.Time
}

// attemptOutcome is the closed result of one attempt. serveProxy
// switches on it instead of reading the attempt's flag fields.
type attemptOutcome int

const (
	attemptDelivered attemptOutcome = iota
	attemptRetry
	attemptAccelRedirect
	attemptRevalidated
	attemptUseStale
	attemptFailed
)

var (
	errNextUpstream    = errors.New("proxy: next upstream")
	errAccelRedirect   = errors.New("proxy: X-Accel-Redirect")
	errCacheRevalidate = errors.New("proxy: cache revalidated")
	errUseStale        = errors.New("proxy: cache use stale")
)

func attemptFromContext(ctx context.Context) *proxyAttempt {
	if ctx == nil {
		return nil
	}
	a, _ := ctx.Value(attemptContextKey{}).(*proxyAttempt)
	return a
}

// outcome classifies the attempt's final state. Deadline handling
// and stale fallback on a non-retryable failure stay in serveProxy.
func (a *proxyAttempt) outcome(p *core.ProxyOptions) attemptOutcome {
	switch {
	case a.revalidated && a.revalidate != nil:
		return attemptRevalidated
	case a.accelRedirect != "":
		return attemptAccelRedirect
	case a.useStale && a.staleEntry != nil:
		return attemptUseStale
	case !a.failed:
		return attemptDelivered
	case a.allowRetry && nextUpstreamAllows(p.NextUpstream, a.err, a.status):
		return attemptRetry
	default:
		return attemptFailed
	}
}

func (a *proxyAttempt) responseCache() *responseCache {
	if a == nil {
		return nil
	}
	return a.cache
}

// staleMatches reports whether proxy_cache_use_stale permits serving
// the stale entry for this attempt's outcome.
func (a *proxyAttempt) staleMatches(p *core.ProxyOptions) bool {
	if a == nil {
		return false
	}
	for _, v := range p.CacheUseStale {
		switch v {
		case "error":
			if a.err != nil && !isTimeoutErr(a.err) {
				return true
			}
		case "timeout":
			if a.err != nil && isTimeoutErr(a.err) {
				return true
			}
		case "updating":
			if a.out != nil && !a.out.cacheRefresh {
				return true
			}
		default:
			if strings.HasPrefix(v, "http_") && a.status != 0 {
				if code, err := strconv.Atoi(v[len("http_"):]); err == nil && code == a.status {
					return true
				}
			}
		}
	}
	return false
}

// handleError is the ReverseProxy ErrorHandler: records the failure,
// suppresses the response when the dispatch loop must decide
// (retry/stale/internal redirect) or writes the final 502/413.
func (a *proxyAttempt) handleError(w http.ResponseWriter, r *http.Request, err error) {
	if a == nil {
		logUpstreamFailure(r, err)
		reject(w, "bad gateway", http.StatusBadGateway)
		return
	}
	if a.bodyTracker != nil && a.bodyTracker.overflow.Load() {
		a.failed = true
		a.err = err
		w.Header().Set("Connection", "close")
		reject(w, "request entity too large", http.StatusRequestEntityTooLarge)
		return
	}
	a.failed = true
	a.err = err
	switch {
	case errors.Is(err, errAccelRedirect),
		errors.Is(err, errCacheRevalidate),
		errors.Is(err, errUseStale):
		a.errorSuppressed = true
		return
	case a.allowRetry || a.staleEntry != nil:
		// The dispatch loop decides: retry, stale, or its own 502.
		a.errorSuppressed = true
		return
	}
	logUpstreamFailure(r, err)
	reject(w, "bad gateway", http.StatusBadGateway)
}

func logUpstreamFailure(request *http.Request, err error) {
	slog.Warn("yingshield: upstream request failed", "host", decoy.RedactCanaries(request.Host),
		"method", decoy.RedactCanaries(request.Method), "error", decoy.RedactCanaries(err.Error()))
}

// rewrite is the ReverseProxy Rewrite hook: upstream URL, forwarding
// and proxy_set_header expansion, HTTP version and cache
// revalidation headers.
func (a *proxyAttempt) rewrite(pr *httputil.ProxyRequest, eff *compiledOptions, srv *poolServer) {
	p := eff.proxyOptions()
	pr.SetURL(srv.target)
	var vars *varContext
	if a != nil {
		vars = a.vars
	}
	if p.PassRequestHeaders != nil && !*p.PassRequestHeaders {
		pr.Out.Header = make(http.Header)
	} else {
		// ReverseProxy deletes forwarding headers from the outbound
		// request before Rewrite. Restore the values sanitiseInbound
		// derived from observed addresses — not SetXForwarded, which
		// would trust inbound values.
		for _, name := range []string{
			"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		} {
			if value := pr.In.Header.Get(name); value != "" {
				pr.Out.Header.Set(name, value)
			}
		}
	}
	pr.Out.Host = pr.In.Host
	for _, kv := range eff.opts.ProxySetHeaders {
		value := kv.Value
		if vars != nil {
			value = vars.expand(value)
		}
		name := http.CanonicalHeaderKey(kv.Name)
		switch {
		case name == "Host":
			pr.Out.Host = value
		case value == "":
			pr.Out.Header.Del(name)
		default:
			pr.Out.Header.Set(name, value)
		}
	}
	switch p.HTTPVersion {
	case "1.0":
		pr.Out.Proto = "HTTP/1.0"
		pr.Out.ProtoMajor, pr.Out.ProtoMinor = 1, 0
		pr.Out.Close = true
	case "1.1":
		pr.Out.Proto = "HTTP/1.1"
		pr.Out.ProtoMajor, pr.Out.ProtoMinor = 1, 1
	case "2":
		pr.Out.Proto = "HTTP/2.0"
		pr.Out.ProtoMajor, pr.Out.ProtoMinor = 2, 0
	}
	if boolVal(p.IgnoreClientAbort, false) && (a == nil || a.out == nil || !a.out.cacheRefresh) {
		pr.Out = pr.Out.WithContext(context.WithoutCancel(pr.Out.Context()))
	}
	if a != nil && a.revalidate != nil {
		if a.revalidate.etag != "" {
			pr.Out.Header.Set("If-None-Match", a.revalidate.etag)
		}
		if a.revalidate.lastMod != "" {
			pr.Out.Header.Set("If-Modified-Since", a.revalidate.lastMod)
		}
	}
}

// modifyUpstreamResponse resolves the attempt from the response's
// request context and runs ModifyResponse. Kept as the package entry
// point for direct callers and benchmarks.
func modifyUpstreamResponse(eff *compiledOptions, srv *poolServer, resp *http.Response) error {
	var attempt *proxyAttempt
	if resp.Request != nil {
		attempt = attemptFromContext(resp.Request.Context())
	}
	return attempt.modifyResponse(eff, srv, resp)
}

// modifyResponse is the ModifyResponse hook: retry/stale/accel
// interception, header processing, cache capture and response
// buffering.
func (a *proxyAttempt) modifyResponse(eff *compiledOptions, srv *poolServer, resp *http.Response) error {
	p := eff.proxyOptions()
	if a != nil {
		a.status = resp.StatusCode
		if a.out != nil {
			a.out.fromUpstream = true
			a.out.upstreamStatus = resp.StatusCode
			a.out.upstreamAddr = srv.addr()
		}
	}
	if a != nil && a.revalidate != nil && resp.StatusCode == http.StatusNotModified {
		a.revalidated = true
		return errCacheRevalidate
	}
	// X-Accel-Redirect: internal redirect, unless ignored.
	if a != nil && !headerIgnored(p, "X-Accel-Redirect") {
		if uri := resp.Header.Get("X-Accel-Redirect"); uri != "" &&
			strings.HasPrefix(uri, "/") {
			a.accelRedirect = uri
			return errAccelRedirect
		}
	}
	// proxy_cache_use_stale for error statuses: serve stale instead
	// of passing the error through.
	if a != nil && a.staleEntry != nil && a.staleMatches(p) {
		a.useStale = true
		a.failed = true
		return errUseStale
	}
	// proxy_next_upstream on status: only intercepted when a retry is
	// actually possible; the last server's error response passes
	// through to the client.
	if a != nil && a.allowRetry && nextUpstreamAllows(p.NextUpstream, nil, resp.StatusCode) {
		a.failed = true
		return errNextUpstream
	}

	if resp.Body == nil || resp.StatusCode == http.StatusSwitchingProtocols {
		processResponseHeaders(eff, srv, resp, a)
		return nil
	}
	// Response idle timeout (proxy_read_timeout between reads, or the
	// built-in streaming bound) wraps the raw body first, so the
	// buffering read below is bounded too.
	idle := responseIdleTimeout
	if eff.opts.ProxyTimeouts.ReadSeconds > 0 {
		idle = time.Duration(eff.opts.ProxyTimeouts.ReadSeconds) * time.Second
	}
	resp.Body = newIdleTimeoutReader(resp.Body, idle)

	// Decide cache storage before body handling.
	var storeTTL time.Duration
	store := false
	cache := a.responseCache()
	readyToStore := a != nil && a.out != nil && cache != nil
	if readyToStore && a.cacheKey != "" && !a.noStore && resp.Request != nil {
		if ttl, ok := cacheStoreAllowed(eff, resp); ok {
			minUses := p.CacheMinUses
			if (minUses <= 1 || a.cacheUses >= minUses) && cache.beginCapture() {
				store, storeTTL = true, ttl
				a.cacheCapturing = true
			}
		}
	}
	processResponseHeaders(eff, srv, resp, a)
	if store && !headerIgnored(p, "X-Accel-Expires") {
		if secs, err := strconv.Atoi(resp.Header.Get("X-Accel-Expires")); err == nil && secs > 0 {
			storeTTL = time.Duration(secs) * time.Second
		}
	}
	var headerSnapshot http.Header
	if store {
		headerSnapshot = resp.Header.Clone()
	}
	storeEntry := func(body []byte) {
		if a == nil {
			return
		}
		cache := a.responseCache()
		if cache == nil {
			return
		}
		now := time.Now()
		cache.store(a.cacheKey, &cacheEntry{
			status:    resp.StatusCode,
			header:    headerSnapshot,
			body:      append([]byte(nil), body...),
			storedAt:  now,
			expiresAt: now.Add(storeTTL),
			etag:      headerSnapshot.Get("ETag"),
			lastMod:   headerSnapshot.Get("Last-Modified"),
		}, p.CacheMaxEntries)
	}

	buffering := boolVal(p.Buffering, false)
	headConvert := a != nil && a.headConvert
	maxEntry := p.CacheMaxEntryBytes
	if maxEntry <= 0 {
		maxEntry = defaultCacheMaxEntryBytes
	}
	maxEntry = min(maxEntry, maxCacheBytes/maxCacheCaptures)

	if buffering || headConvert {
		limit := p.BufferBytes
		if limit <= 0 {
			limit = 64 << 10
		}
		if p.BusyBuffersBytes > 0 && p.BusyBuffersBytes < limit {
			limit = p.BusyBuffersBytes
		}
		if headConvert && store && maxEntry > limit {
			limit = maxEntry
		}
		body, complete, err := readUpTo(resp.Body, limit)
		if err != nil {
			return err
		}
		if complete {
			if store && int64(len(body)) <= maxEntry {
				storeEntry(body)
			}
			resp.ContentLength = int64(len(body))
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
			if headConvert {
				resp.Body = http.NoBody
			} else {
				resp.Body = io.NopCloser(bytes.NewReader(body))
			}
			return nil
		}
		// Over the buffer cap: stream the rest, teeing into the cache
		// capture when storing.
		rest := io.MultiReader(bytes.NewReader(body), resp.Body)
		resp.Body = &multiReadCloser{Reader: rest, closer: resp.Body}
		if store {
			resp.Body = &captureReader{
				ReadCloser: resp.Body, cap: maxEntry, onStore: storeEntry,
			}
		}
		if headConvert {
			resp.Body = &discardReadCloser{ReadCloser: resp.Body}
		}
	} else if store {
		resp.Body = &captureReader{
			ReadCloser: resp.Body, cap: maxEntry, onStore: storeEntry,
		}
	}

	return nil
}
