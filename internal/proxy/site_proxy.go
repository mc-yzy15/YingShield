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
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

var errUseStale = errors.New("proxy: cache use stale")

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

func (h *siteHandler) serveProxy(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, eff *compiledOptions) {
	p := eff.proxyOptions()
	cacheEnabled := boolVal(p.Cache, false) && !isUpgradeRequest(r)

	if cacheEnabled && p.CachePurgeMethod != "" && r.Method == p.CachePurgeMethod {
		key := cacheKeyFor(eff, vars)
		if h.cache.purge(key) {
			vars.cacheStatus = "PURGE"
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
	if cacheEnabled && cacheableRequest(eff, r, vars) {
		cacheKey = cacheKeyFor(eff, vars)
		if len(cacheKey) > maxCacheKeyBytes {
			cacheKey = ""
			vars.cacheStatus = "BYPASS"
		}
	}
	if cacheKey != "" {
		if p.CacheMinUses > 1 {
			cacheUses = h.cache.noteUse(cacheKey)
		}
		for _, cond := range p.CacheNoCache {
			if vars.truthy(cond) {
				noStore = true
			}
		}
		if entry := h.cache.get(cacheKey); entry != nil {
			if entry.fresh(time.Now()) && !vars.cacheRefresh {
				vars.fromUpstream = true
				serveCacheEntry(w, r, entry, "HIT", vars)
				return
			}
			staleEntry = entry
			if boolVal(p.CacheBackgroundUpdate, false) && useStaleHas(p, "updating") && !vars.cacheRefresh {
				vars.fromUpstream = true
				serveCacheEntry(w, r, entry, "UPDATING", vars)
				if h.cache.beginUpdate(cacheKey) {
					refreshVars := *vars
					refreshVars.req = r.Clone(context.Background())
					refreshVars.req.Body = nil
					refreshVars.req.GetBody = nil
					refreshRC := *rc
					refreshRC.Headers = rc.Headers.Clone()
					refreshRC.Body = nil
					refreshRC.Decisions = nil
					refreshVars.rc = &refreshRC
					go h.refreshCache(refreshVars, eff, cacheKey)
				}
				return
			}
			if boolVal(p.CacheRevalidate, false) && (entry.etag != "" || entry.lastMod != "") {
				revalidate = entry
			}
		}
		if boolVal(p.CacheLock, false) && staleEntry == nil && !vars.cacheRefresh {
			var waited bool
			releaseLock, waited = h.cache.lock(cacheKey, 5*time.Second)
			defer releaseLock()
			if waited {
				if entry := h.cache.get(cacheKey); entry != nil && entry.fresh(time.Now()) {
					vars.fromUpstream = true
					serveCacheEntry(w, r, entry, "HIT", vars)
					return
				}
			}
		}
		if vars.cacheStatus == "-" || vars.cacheStatus == "" {
			if staleEntry != nil {
				vars.cacheStatus = "EXPIRED"
			} else {
				vars.cacheStatus = "MISS"
			}
		}
	}

	vars.headConvert = cacheKey != "" && r.Method == http.MethodHead
	replayable, tracker, cleanup, prepStatus := h.prepareProxyRequest(w, r, vars, eff)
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
	var lastAttempt *attemptState
	for attemptNo := 0; attemptNo < tries; attemptNo++ {
		var body io.ReadCloser
		if r.GetBody != nil {
			var err error
			body, err = r.GetBody()
			if err != nil {
				slog.Warn("yingshield: replaying request body failed", "host", vars.rc.Host, "error", err)
				lastAttempt = &attemptState{vars: vars, err: err, errorSuppressed: true}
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
		attempt := &attemptState{
			vars: vars, eff: eff, server: srv,
			cacheKey: cacheKey, revalidate: revalidate,
			staleEntry: staleEntry, noStore: noStore,
			cacheUses: cacheUses, bodyTracker: tracker,
			headConvert: vars.headConvert,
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
					h.cache.endCapture()
				}
			}()
			eff.proxies[srv].ServeHTTP(w, reqClone)
		}()
		vars.upstreamAddr = srv.addr()
		vars.upstreamTime += time.Since(attempt.started)
		healthSuccess := !attempt.failed &&
			!nextUpstreamAllows(p.NextUpstream, nil, attempt.status)
		pool.record(srv, healthSuccess)
		lastAttempt = attempt

		if attempt.revalidated && revalidate != nil {
			// Refresh freshness and serve the stored response.
			ttl := time.Duration(p.CacheValidSeconds) * time.Second
			if ttl <= 0 {
				ttl = time.Minute
			}
			refreshed := *revalidate
			refreshed.storedAt = time.Now()
			refreshed.expiresAt = refreshed.storedAt.Add(ttl)
			h.cache.store(cacheKey, &refreshed, p.CacheMaxEntries)
			vars.fromUpstream = true
			serveCacheEntry(w, r, &refreshed, "REVALIDATED", vars)
			return
		}
		if attempt.accelRedirect != "" {
			h.serveAccelRedirect(w, r, rc, vars, attempt.accelRedirect)
			return
		}
		if attempt.useStale && staleEntry != nil {
			vars.fromUpstream = true
			serveCacheEntry(w, r, staleEntry, "STALE", vars)
			return
		}
		if !attempt.failed {
			return // response written
		}
		if tracker != nil && tracker.overflow.Load() {
			if attempt.errorSuppressed {
				w.Header().Set("Connection", "close")
				reject(w, "request entity too large", http.StatusRequestEntityTooLarge)
			}
			return
		}
		canRetry := attempt.allowRetry &&
			nextUpstreamAllows(p.NextUpstream, attempt.err, attempt.status) &&
			(deadline.IsZero() || time.Now().Before(deadline))
		if !canRetry {
			if staleEntry != nil && useStaleMatches(p, attempt) {
				vars.fromUpstream = true
				serveCacheEntry(w, r, staleEntry, "STALE", vars)
				return
			}
			if attempt.errorSuppressed {
				reject(w, "bad gateway", http.StatusBadGateway)
			}
			return
		}
		// Retry the next server (primary or backup tier).
	}
	// No server available or tries exhausted with every error
	// suppressed for a retry that never came.
	if staleEntry != nil && lastAttempt != nil && useStaleMatches(p, lastAttempt) {
		vars.fromUpstream = true
		serveCacheEntry(w, r, staleEntry, "STALE", vars)
		return
	}
	if lastAttempt == nil || lastAttempt.errorSuppressed {
		reject(w, "bad gateway", http.StatusBadGateway)
	}
}

func (h *siteHandler) serveAccelRedirect(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, uri string) {
	if i := strings.Index(uri, "?"); i >= 0 {
		r.URL.RawQuery = uri[i+1:]
		uri = uri[:i]
	}
	vars.uri = uri
	r.URL.Path = uri
	vars.fromUpstream = false
	pageEff, _ := h.selectLocation(vars)
	h.dispatch(w, r, rc, vars, pageEff, true)
}

// refreshCache is the proxy_cache_background_update worker: fetch
// through the normal proxy path into a discard writer; the cache
// store happens in ModifyResponse.
func (h *siteHandler) refreshCache(vars varContext, eff *compiledOptions, key string) {
	defer h.cache.endUpdate(key)
	defer func() { _ = recover() }()
	vars.cacheRefresh = true
	vars.cacheStatus = "UPDATING"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req := vars.req.Clone(ctx)
	req.ContentLength = 0
	h.serveProxy(&discardWriter{header: make(http.Header)}, req, vars.rc, &vars, eff)
}

type discardWriter struct {
	header http.Header
	status int
}

func (d *discardWriter) Header() http.Header         { return d.header }
func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardWriter) WriteHeader(status int)      { d.status = status }
func (d *discardWriter) Flush()                      {}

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

func useStaleMatches(p *core.ProxyOptions, attempt *attemptState) bool {
	for _, v := range p.CacheUseStale {
		switch v {
		case "error":
			if attempt.err != nil && !isTimeoutErr(attempt.err) {
				return true
			}
		case "timeout":
			if attempt.err != nil && isTimeoutErr(attempt.err) {
				return true
			}
		case "updating":
			if !attempt.vars.cacheRefresh {
				return true
			}
		default:
			if strings.HasPrefix(v, "http_") && attempt.status != 0 {
				if code, err := strconv.Atoi(v[len("http_"):]); err == nil && code == attempt.status {
					return true
				}
			}
		}
	}
	return false
}

// prepareProxyRequest applies proxy_method, proxy_set_body,
// proxy_pass_request_body, proxy_cache_convert_head,
// proxy_request_buffering and the streaming client_max_body_size
// cap. It reports whether the body can be replayed for
// next_upstream retries.
func (h *siteHandler) prepareProxyRequest(w http.ResponseWriter, r *http.Request, vars *varContext, eff *compiledOptions) (replayable bool, tracker *bodyLimitTracker, cleanup func(), status int) {
	p := eff.proxyOptions()
	cleanup = func() {}
	vars.origMethod = r.Method
	if p.Method != "" {
		r.Method = p.Method
	}
	// proxy_cache_convert_head: fetch as GET, discard the body
	// after caching (handled in ModifyResponse).
	if vars.headConvert {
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
			pr.SetURL(srv.target)
			attempt := attemptFromContext(pr.In.Context())
			var vars *varContext
			if attempt != nil {
				vars = attempt.vars
			}
			if p.PassRequestHeaders != nil && !*p.PassRequestHeaders {
				pr.Out.Header = make(http.Header)
			} else {
				// ReverseProxy deletes forwarding headers from
				// the outbound request before Rewrite. Restore
				// the values sanitiseInbound derived from
				// observed addresses — not SetXForwarded, which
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
			if boolVal(p.IgnoreClientAbort, false) && (vars == nil || !vars.cacheRefresh) {
				pr.Out = pr.Out.WithContext(context.WithoutCancel(pr.Out.Context()))
			}
			if attempt != nil && attempt.revalidate != nil {
				if attempt.revalidate.etag != "" {
					pr.Out.Header.Set("If-None-Match", attempt.revalidate.etag)
				}
				if attempt.revalidate.lastMod != "" {
					pr.Out.Header.Set("If-Modified-Since", attempt.revalidate.lastMod)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			return modifyUpstreamResponse(eff, srv, resp)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			attempt := attemptFromContext(r.Context())
			if attempt != nil && attempt.bodyTracker != nil && attempt.bodyTracker.overflow.Load() {
				attempt.failed = true
				attempt.err = err
				w.Header().Set("Connection", "close")
				reject(w, "request entity too large", http.StatusRequestEntityTooLarge)
				return
			}
			if attempt != nil {
				attempt.failed = true
				attempt.err = err
				switch {
				case errors.Is(err, errAccelRedirect),
					errors.Is(err, errCacheRevalidate),
					errors.Is(err, errUseStale):
					attempt.errorSuppressed = true
					return
				case attempt.allowRetry || attempt.staleEntry != nil:
					// The dispatch loop decides: retry, stale,
					// or its own 502.
					attempt.errorSuppressed = true
					return
				}
			}
			slog.Warn("yingshield: upstream request failed",
				"host", r.Host, "method", r.Method, "error", err)
			reject(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

// modifyUpstreamResponse is the ModifyResponse hook: retry/stale/
// accel interception, header processing, cache capture and
// response buffering.
func modifyUpstreamResponse(eff *compiledOptions, srv *poolServer, resp *http.Response) error {
	p := eff.proxyOptions()
	var attempt *attemptState
	if resp.Request != nil {
		attempt = attemptFromContext(resp.Request.Context())
	}
	if attempt != nil {
		attempt.status = resp.StatusCode
		attempt.vars.fromUpstream = true
		attempt.vars.upstreamStatus = resp.StatusCode
		attempt.vars.upstreamAddr = srv.addr()
	}
	if attempt != nil && attempt.revalidate != nil &&
		resp.StatusCode == http.StatusNotModified {
		attempt.revalidated = true
		return errCacheRevalidate
	}
	// X-Accel-Redirect: internal redirect, unless ignored.
	if attempt != nil && !headerIgnored(p, "X-Accel-Redirect") {
		if uri := resp.Header.Get("X-Accel-Redirect"); uri != "" &&
			strings.HasPrefix(uri, "/") {
			attempt.accelRedirect = uri
			return errAccelRedirect
		}
	}
	// proxy_cache_use_stale for error statuses: serve stale
	// instead of passing the error through.
	if attempt != nil && attempt.staleEntry != nil &&
		useStaleMatches(p, attempt) {
		attempt.useStale = true
		attempt.failed = true
		return errUseStale
	}
	// proxy_next_upstream on status: only intercepted when a
	// retry is actually possible; the last server's error
	// response passes through to the client.
	if attempt != nil && attempt.allowRetry &&
		nextUpstreamAllows(p.NextUpstream, nil, resp.StatusCode) {
		attempt.failed = true
		return errNextUpstream
	}

	if resp.Body == nil || resp.StatusCode == http.StatusSwitchingProtocols {
		processResponseHeaders(eff, srv, resp, attempt)
		return nil
	}
	// Response idle timeout (proxy_read_timeout between reads, or
	// the built-in streaming bound) wraps the raw body first, so
	// the buffering read below is bounded too.
	idle := responseIdleTimeout
	if eff.opts.ProxyTimeouts.ReadSeconds > 0 {
		idle = time.Duration(eff.opts.ProxyTimeouts.ReadSeconds) * time.Second
	}
	resp.Body = newIdleTimeoutReader(resp.Body, idle)

	// Decide cache storage before body handling.
	var storeTTL time.Duration
	store := false
	if attempt != nil && attempt.cacheKey != "" && !attempt.noStore && attempt.vars != nil && attempt.vars.cache != nil &&
		resp.Request != nil {
		if ttl, ok := cacheStoreAllowed(eff, resp); ok {
			minUses := p.CacheMinUses
			if (minUses <= 1 || attempt.cacheUses >= minUses) && attempt.vars.cache.beginCapture() {
				store, storeTTL = true, ttl
				attempt.cacheCapturing = true
			}
		}
	}
	processResponseHeaders(eff, srv, resp, attempt)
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
		if attempt == nil || attempt.vars == nil {
			return
		}
		// The cache lives on the site handler; reach it through
		// the attempt's vars back-reference.
		cache := attempt.vars.cache
		if cache == nil {
			return
		}
		now := time.Now()
		cache.store(attempt.cacheKey, &cacheEntry{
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
	headConvert := attempt != nil && attempt.headConvert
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
		// Over the buffer cap: stream the rest, teeing into the
		// cache capture when storing.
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
func processResponseHeaders(eff *compiledOptions, srv *poolServer, resp *http.Response, attempt *attemptState) {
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
	if location := resp.Header.Get("Location"); location != "" && attempt != nil {
		resp.Header.Set("Location", rewriteRedirect(location, eff.redirects,
			&urlParts{prefix: srv.target.Scheme + "://" + srv.target.Host},
			attempt.vars.scheme(), attempt.vars.req.Host))
	}
}
