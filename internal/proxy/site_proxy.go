package proxy

// The proxy content path: cache lookup, request preparation
// (proxy_method/set_body/pass_request_body/request_buffering,
// client_max_body_size streaming cap), the upstream attempt loop
// (load balancing + proxy_next_upstream + backup), and the
// per-server ReverseProxy with proxy_* response processing.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// bodyLimitTracker records whether the streaming body cap tripped,
// so the attempt loop can answer 413 instead of 502.
type bodyLimitTracker struct{ overflow atomic.Bool }

type trackingBody struct {
	io.ReadCloser
	tracker *bodyLimitTracker
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		b.tracker.overflow.Store(true)
	}
	return n, err
}

func (h *siteHandler) serveProxy(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, out *requestOutcome, eff *compiledOptions, cache *responseCache) {
	p := eff.proxyOptions()
	cacheEnabled := boolVal(p.Cache, false) && !isUpgradeRequest(r)

	if cacheEnabled && p.CachePurgeMethod != "" && r.Method == p.CachePurgeMethod {
		key := cacheKeyFor(eff, vars)
		if cache.purge(key) {
			out.cacheStatus = "PURGE"
			w.WriteHeader(http.StatusOK)
		} else {
			reject(w, "not found", http.StatusNotFound)
		}
		return
	}

	var (
		cacheKey    string
		staleEntry  *cacheEntry
		revalidate  *cacheEntry
		cacheUses   int
		noStore     bool
		releaseLock func()
	)
	if cacheEnabled && cacheableRequest(eff, r, vars, out) {
		cacheKey = cacheKeyFor(eff, vars)
		if len(cacheKey) > maxCacheKeyBytes {
			cacheKey = ""
			out.cacheStatus = "BYPASS"
		}
	}
	if cacheKey != "" {
		if p.CacheMinUses > 1 {
			cacheUses = cache.noteUse(cacheKey)
		}
		for _, cond := range p.CacheNoCache {
			if vars.truthy(cond) {
				noStore = true
			}
		}
		if entry := cache.get(cacheKey); entry != nil {
			if entry.fresh(time.Now()) && !out.cacheRefresh {
				out.fromUpstream = true
				serveCacheEntry(w, r, entry, "HIT", vars, out)
				return
			}
			staleEntry = entry
			if boolVal(p.CacheBackgroundUpdate, false) && useStaleHas(p, "updating") && !out.cacheRefresh {
				out.fromUpstream = true
				serveCacheEntry(w, r, entry, "UPDATING", vars, out)
				if cache.beginUpdate(cacheKey) {
					refreshVars := *vars
					refreshOut := *out
					refreshVars.out = &refreshOut
					refreshVars.req = r.Clone(context.Background())
					refreshVars.req.Body = nil
					refreshVars.req.GetBody = nil
					refreshRC := *rc
					refreshRC.Headers = rc.Headers.Clone()
					refreshRC.Body = nil
					refreshRC.Decisions = nil
					refreshVars.rc = &refreshRC
					go h.refreshCache(refreshVars, eff, cacheKey, cache)
				}
				return
			}
			if boolVal(p.CacheRevalidate, false) && (entry.etag != "" || entry.lastMod != "") {
				revalidate = entry
			}
		}
		if boolVal(p.CacheLock, false) && staleEntry == nil && !out.cacheRefresh {
			var waited bool
			releaseLock, waited = cache.lock(cacheKey, 5*time.Second)
			defer releaseLock()
			if waited {
				if entry := cache.get(cacheKey); entry != nil && entry.fresh(time.Now()) {
					out.fromUpstream = true
					serveCacheEntry(w, r, entry, "HIT", vars, out)
					return
				}
			}
		}
		if out.cacheStatus == "-" || out.cacheStatus == "" {
			if staleEntry != nil {
				out.cacheStatus = "EXPIRED"
			} else {
				out.cacheStatus = "MISS"
			}
		}
	}

	out.headConvert = cacheKey != "" && r.Method == http.MethodHead
	replayable, tracker, cleanup, prepStatus := h.prepareProxyRequest(w, r, vars, out, eff)
	defer cleanup()
	if prepStatus != 0 {
		if prepStatus == http.StatusRequestEntityTooLarge {
			w.Header().Set("Connection", "close")
			reject(w, "request entity too large", prepStatus)
		} else {
			reject(w, "bad gateway", prepStatus)
		}
		return
	}

	pool := eff.pool
	tries := p.NextUpstreamTries
	if tries <= 0 || tries > pool.size() {
		tries = pool.size()
	}
	var deadline time.Time
	if p.NextUpstreamTimeout > 0 {
		deadline = time.Now().Add(time.Duration(p.NextUpstreamTimeout) * time.Second)
	}
	lbKey := vars.rc.ClientIP
	if eff.opts.UpstreamLB == "hash" && eff.opts.UpstreamHashKey != "" {
		lbKey = vars.expand(eff.opts.UpstreamHashKey)
	}
	idempotent := isIdempotentMethod(r.Method)
	exclude := make(map[*poolServer]bool)
	var lastAttempt *proxyAttempt
	for attemptNo := 0; attemptNo < tries; attemptNo++ {
		var body io.ReadCloser
		if r.GetBody != nil {
			var err error
			body, err = r.GetBody()
			if err != nil {
				slog.Warn("yingshield: replaying request body failed", "host", vars.rc.Host, "error", err)
				lastAttempt = &proxyAttempt{vars: vars, out: out, err: err, errorSuppressed: true}
				break
			}
		}
		srv := pool.pick(eff.opts.UpstreamLB, lbKey, exclude)
		if srv == nil {
			if body != nil {
				_ = body.Close()
			}
			break
		}
		exclude[srv] = true
		attempt := &proxyAttempt{
			vars: vars, out: out, eff: eff, server: srv, cache: cache,
			cacheKey: cacheKey, revalidate: revalidate,
			staleEntry: staleEntry, noStore: noStore,
			cacheUses: cacheUses, bodyTracker: tracker,
			headConvert: out.headConvert,
			started:     time.Now(),
		}
		moreCandidates := pool.size() > len(exclude)
		attempt.allowRetry = replayable && moreCandidates && attemptNo+1 < tries &&
			(idempotent || nextUpstreamNonIdempotent(p.NextUpstream))
		reqClone := r.Clone(context.WithValue(r.Context(), attemptContextKey{}, attempt))
		if r.GetBody != nil {
			reqClone.Body = body
		}
		func() {
			defer pool.end(srv)
			defer func() {
				if attempt.cacheCapturing {
					cache.endCapture()
				}
			}()
			eff.proxies[srv].ServeHTTP(w, reqClone)
		}()
		out.upstreamAddr = srv.addr()
		out.upstreamTime += time.Since(attempt.started)
		healthSuccess := !attempt.failed &&
			!nextUpstreamAllows(p.NextUpstream, nil, attempt.status)
		pool.record(srv, healthSuccess)
		lastAttempt = attempt

		outcome := attempt.outcome(p)
		switch outcome {
		case attemptRevalidated:
			// Refresh freshness and serve the stored response.
			ttl := time.Duration(p.CacheValidSeconds) * time.Second
			if ttl <= 0 {
				ttl = time.Minute
			}
			refreshed := *revalidate
			refreshed.storedAt = time.Now()
			refreshed.expiresAt = refreshed.storedAt.Add(ttl)
			cache.store(cacheKey, &refreshed, p.CacheMaxEntries)
			out.fromUpstream = true
			serveCacheEntry(w, r, &refreshed, "REVALIDATED", vars, out)
			return
		case attemptAccelRedirect:
			h.serveAccelRedirect(w, r, rc, vars, out, attempt.accelRedirect)
			return
		case attemptUseStale:
			out.fromUpstream = true
			serveCacheEntry(w, r, staleEntry, "STALE", vars, out)
			return
		case attemptDelivered:
			return // response written
		}
		if tracker != nil && tracker.overflow.Load() {
			if attempt.errorSuppressed {
				w.Header().Set("Connection", "close")
				reject(w, "request entity too large", http.StatusRequestEntityTooLarge)
			}
			return
		}
		if outcome == attemptRetry && (deadline.IsZero() || time.Now().Before(deadline)) {
			// Retry the next server (primary or backup tier).
			continue
		}
		if staleEntry != nil && attempt.staleMatches(p) {
			out.fromUpstream = true
			serveCacheEntry(w, r, staleEntry, "STALE", vars, out)
			return
		}
		if attempt.errorSuppressed {
			reject(w, "bad gateway", http.StatusBadGateway)
		}
		return
	}
	// No server available or tries exhausted with every error
	// suppressed for a retry that never came.
	if staleEntry != nil && lastAttempt != nil && lastAttempt.staleMatches(p) {
		out.fromUpstream = true
		serveCacheEntry(w, r, staleEntry, "STALE", vars, out)
		return
	}
	if lastAttempt == nil || lastAttempt.errorSuppressed {
		reject(w, "bad gateway", http.StatusBadGateway)
	}
}

func (h *siteHandler) serveAccelRedirect(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, out *requestOutcome, uri string) {
	if i := strings.Index(uri, "?"); i >= 0 {
		r.URL.RawQuery = uri[i+1:]
		uri = uri[:i]
	}
	out.uri = uri
	r.URL.Path = uri
	out.fromUpstream = false
	pageEff, _ := h.selectLocation(out)
	h.dispatch(w, r, rc, vars, out, pageEff, true)
}

// refreshCache is the proxy_cache_background_update worker: fetch
// through the normal proxy path into a discard writer; the cache
// store happens in ModifyResponse.
func (h *siteHandler) refreshCache(vars varContext, eff *compiledOptions, key string, cache *responseCache) {
	defer cache.endUpdate(key)
	defer func() { _ = recover() }()
	out := vars.out
	out.cacheRefresh = true
	out.cacheStatus = "UPDATING"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req := vars.req.Clone(ctx)
	req.ContentLength = 0
	h.serveProxy(newDiscardWriter(), req, vars.rc, &vars, out, eff, cache)
}

func isIdempotentMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut,
		http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

func useStaleHas(p *core.ProxyOptions, what string) bool {
	for _, v := range p.CacheUseStale {
		if v == what {
			return true
		}
	}
	return false
}

// prepareProxyRequest applies proxy_method, proxy_set_body,
// proxy_pass_request_body, proxy_cache_convert_head,
// proxy_request_buffering and the streaming client_max_body_size
// cap. It reports whether the body can be replayed for
// next_upstream retries.
func (h *siteHandler) prepareProxyRequest(w http.ResponseWriter, r *http.Request, vars *varContext, out *requestOutcome, eff *compiledOptions) (replayable bool, tracker *bodyLimitTracker, cleanup func(), status int) {
	p := eff.proxyOptions()
	cleanup = func() {}
	out.origMethod = r.Method
	if p.Method != "" {
		r.Method = p.Method
	}
	// proxy_cache_convert_head: fetch as GET, discard the body
	// after caching (handled in ModifyResponse).
	if out.headConvert {
		r.Method = http.MethodGet
	}
	if p.SetBody != nil {
		body := []byte(vars.expand(*p.SetBody))
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
		r.Header.Del("Content-Length")
		return true, nil, cleanup, 0
	}
	if p.PassRequestBody != nil && !*p.PassRequestBody {
		r.Body = http.NoBody
		r.ContentLength = 0
		r.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
		return true, nil, cleanup, 0
	}
	hasBody := r.Body != nil && r.Body != http.NoBody
	if boolVal(p.RequestBuffering, false) && hasBody && !isUpgradeRequest(r) {
		body, getBody, clean, err := spoolRequestBody(r, eff)
		if err != nil {
			clean()
			if errors.Is(err, errBodyTooLarge) {
				return false, nil, cleanup, http.StatusRequestEntityTooLarge
			}
			slog.Warn("yingshield: buffering request body failed", "host", vars.rc.Host, "error", err)
			return false, nil, cleanup, http.StatusBadGateway
		}
		r.Body = body
		r.GetBody = getBody
		return true, nil, clean, 0
	}
	if eff.opts.ClientMaxBodyBytes > 0 && hasBody && !isUpgradeRequest(r) {
		tracker = &bodyLimitTracker{}
		r.Body = &trackingBody{
			ReadCloser: http.MaxBytesReader(w, r.Body, eff.opts.ClientMaxBodyBytes),
			tracker:    tracker,
		}
	}
	replayable = !hasBody || r.GetBody != nil
	return replayable, tracker, cleanup, 0
}

var errBodyTooLarge = errors.New("proxy: request body too large")

// spoolRequestBody reads the whole request body for
// proxy_request_buffering: up to client_body_buffer_size in
// memory, spilling to a temp file beyond that (nginx
// client_body_temp_path behaviour), enforcing client_max_body_size
// while reading.
func spoolRequestBody(r *http.Request, eff *compiledOptions) (io.ReadCloser, func() (io.ReadCloser, error), func(), error) {
	memCap := eff.opts.ClientBodyBufferBytes
	if memCap <= 0 {
		memCap = 64 << 10
	}
	limit := eff.opts.ClientMaxBodyBytes
	if limit <= 0 {
		// Hard cap so request_buffering cannot fill the disk
		// when client_max_body_size is unlimited.
		limit = 1 << 30
	}
	var buf bytes.Buffer
	var file *os.File
	cleanup := func() {
		if file != nil {
			name := file.Name()
			_ = file.Close()
			_ = os.Remove(name)
		}
	}
	reader := r.Body
	if limit > 0 {
		reader = io.NopCloser(io.LimitReader(r.Body, limit+1))
	}
	tmp := make([]byte, 32<<10)
	var total int64
	for {
		n, err := reader.Read(tmp)
		if n > 0 {
			total += int64(n)
			if limit > 0 && total > limit {
				return nil, nil, cleanup, errBodyTooLarge
			}
			if file != nil {
				if _, werr := file.Write(tmp[:n]); werr != nil {
					return nil, nil, cleanup, werr
				}
			} else if int64(buf.Len()+n) > memCap {
				f, ferr := os.CreateTemp("", "yingshield-body-*")
				if ferr != nil {
					return nil, nil, cleanup, ferr
				}
				file = f
				if _, werr := file.Write(buf.Bytes()); werr != nil {
					return nil, nil, cleanup, werr
				}
				buf.Reset()
				if _, werr := file.Write(tmp[:n]); werr != nil {
					return nil, nil, cleanup, werr
				}
			} else {
				buf.Write(tmp[:n])
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, cleanup, err
		}
	}
	r.ContentLength = total
	if file != nil {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return nil, nil, cleanup, err
		}
		name := file.Name()
		getBody := func() (io.ReadCloser, error) { return os.Open(name) }
		return file, getBody, cleanup, nil
	}
	data := buf.Bytes()
	getBody := func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	body, _ := getBody()
	return body, getBody, cleanup, nil
}

// buildReverseProxy constructs the ReverseProxy for one upstream
// server under one effective option block.
func buildReverseProxy(eff *compiledOptions, srv *poolServer) *httputil.ReverseProxy {
	p := eff.proxyOptions()
	flushInterval := time.Duration(-1) // stream (SSE/LLM tokens)
	if boolVal(p.Buffering, false) {
		flushInterval = 0
	}
	return &httputil.ReverseProxy{
		Transport:     eff.transport,
		FlushInterval: flushInterval,
		Rewrite: func(pr *httputil.ProxyRequest) {
			attemptFromContext(pr.In.Context()).rewrite(pr, eff, srv)
		},
		ModifyResponse: func(resp *http.Response) error {
			return modifyUpstreamResponse(eff, srv, resp)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			attemptFromContext(r.Context()).handleError(w, r, err)
		},
	}
}

type multiReadCloser struct {
	io.Reader
	closer io.Closer
}

func (m *multiReadCloser) Close() error { return m.closer.Close() }

type discardReadCloser struct{ io.ReadCloser }

// Read drains the underlying body (so cache capture completes)
// but reports EOF to the client copy: HEAD responses have no body.
func (d *discardReadCloser) Read(p []byte) (int, error) {
	_, _ = io.Copy(io.Discard, d.ReadCloser)
	return 0, io.EOF
}

// readUpTo reads at most limit+1 bytes; complete means EOF was
// reached within the limit.
func readUpTo(body io.ReadCloser, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		_ = body.Close()
		return nil, false, err
	}
	if int64(len(data)) > limit {
		// Incomplete: the caller streams the remainder from the
		// still-open body after these bytes.
		return data, false, nil
	}
	_ = body.Close()
	return data, true, nil
}

func headerIgnored(p *core.ProxyOptions, name string) bool {
	for _, h := range p.IgnoreHeaders {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return false
}

// processResponseHeaders applies proxy_hide_header/pass_header,
// proxy_cookie_* and proxy_redirect, and strips YingShield's own
// signals so an upstream cannot spoof them.
func processResponseHeaders(eff *compiledOptions, srv *poolServer, resp *http.Response, attempt *proxyAttempt) {
	p := eff.proxyOptions()
	resp.Header.Del("X-YingShield-Request-ID")
	resp.Header.Del("X-YingShield-Challenge")
	pass := make(map[string]bool)
	for _, name := range p.PassHeaders {
		pass[http.CanonicalHeaderKey(name)] = true
	}
	// nginx does not pass Date, Server, X-Pad or X-Accel-* by
	// default; proxy_pass_header re-enables them individually.
	for name := range resp.Header {
		if pass[name] {
			continue
		}
		if name == "Date" || name == "Server" || name == "X-Pad" ||
			strings.HasPrefix(name, "X-Accel-") {
			delete(resp.Header, name)
		}
	}
	for _, name := range p.HideHeaders {
		canonical := http.CanonicalHeaderKey(name)
		if !pass[canonical] {
			resp.Header.Del(canonical)
		}
	}
	if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 &&
		(len(eff.cookiePath) > 0 || len(eff.cookieDomain) > 0 || len(eff.cookieFlags) > 0) {
		resp.Header.Del("Set-Cookie")
		for _, cookie := range cookies {
			resp.Header.Add("Set-Cookie",
				rewriteSetCookie(cookie, eff.cookiePath, eff.cookieDomain, eff.cookieFlags))
		}
	}
	if location := resp.Header.Get("Location"); location != "" && attempt != nil && attempt.vars != nil {
		resp.Header.Set("Location", rewriteRedirect(location, eff.redirects,
			&urlParts{prefix: srv.target.Scheme + "://" + srv.target.Host},
			attempt.vars.scheme(), attempt.vars.req.Host))
	}
}
