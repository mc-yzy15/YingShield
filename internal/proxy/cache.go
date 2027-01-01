package proxy

// proxy_cache: an in-memory response cache with nginx semantics —
// cache key template, freshness from proxy_cache_valid or upstream
// Cache-Control/Expires (proxy_cache_headers), bypass/no_cache
// conditions, use_stale, min_uses, lock, revalidate and background
// update. Entries live in memory (proxy_cache_path is accepted for
// migration); the cache is per-site and bounded by entry count and
// per-entry size with oldest-first eviction.

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCacheMaxEntries    = 1024
	defaultCacheMaxEntryBytes = 8 << 20
	maxCacheBytes             = 64 << 20
	maxCacheKeyBytes          = 8 << 10
	maxCacheUpdates           = 16
	maxCacheCaptures          = 8
)

type cacheEntry struct {
	status    int
	header    http.Header
	body      []byte
	storedAt  time.Time
	expiresAt time.Time
	etag      string
	lastMod   string
}

func (e *cacheEntry) fresh(now time.Time) bool { return now.Before(e.expiresAt) }

func (e *cacheEntry) size(key string) int {
	size := len(key) + len(e.body) + len(e.etag) + len(e.lastMod) + 256
	for name, values := range e.header {
		size += len(name) + 64
		for _, value := range values {
			size += len(value) + 16
		}
	}
	return size
}

type responseCache struct {
	mu       sync.Mutex
	entries  map[string]*cacheEntry
	order    []string // insertion order for eviction
	uses     map[string]int
	locks    map[string]chan struct{}
	updating map[string]bool
	bytes    int
	captures int
}

func newResponseCache() *responseCache {
	return &responseCache{
		entries:  make(map[string]*cacheEntry),
		uses:     make(map[string]int),
		locks:    make(map[string]chan struct{}),
		updating: make(map[string]bool),
	}
}

func (c *responseCache) get(key string) *cacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[key]
}

func (c *responseCache) noteUse(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.uses[key] == 0 && len(c.uses) >= defaultCacheMaxEntries {
		clear(c.uses)
	}
	c.uses[key]++
	return c.uses[key]
}

func (c *responseCache) store(key string, entry *cacheEntry, maxEntries int) {
	if maxEntries <= 0 {
		maxEntries = defaultCacheMaxEntries
	}
	size := entry.size(key)
	if size > maxCacheBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.entries[key]; old != nil {
		c.bytes -= old.size(key)
	} else {
		c.order = append(c.order, key)
	}
	c.entries[key] = entry
	c.bytes += size
	for len(c.entries) > maxEntries || c.bytes > maxCacheBytes {
		oldest := c.order[0]
		c.order[0] = ""
		c.order = c.order[1:]
		c.bytes -= c.entries[oldest].size(oldest)
		delete(c.entries, oldest)
	}
}

func (c *responseCache) purge(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[key]
	if entry == nil {
		return false
	}
	c.bytes -= entry.size(key)
	delete(c.entries, key)
	if index := slices.Index(c.order, key); index >= 0 {
		c.order = slices.Delete(c.order, index, index+1)
	}
	return true
}

// lock implements proxy_cache_lock: one fetcher per key, others
// wait for it (bounded), then re-check the cache.
func (c *responseCache) lock(key string, timeout time.Duration) (release func(), waited bool) {
	c.mu.Lock()
	if ch, held := c.locks[key]; held {
		c.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(timeout):
		}
		return func() {}, true
	}
	ch := make(chan struct{})
	c.locks[key] = ch
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			delete(c.locks, key)
			c.mu.Unlock()
			close(ch)
		})
	}, false
}

func (c *responseCache) beginUpdate(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.updating[key] || len(c.updating) >= maxCacheUpdates {
		return false
	}
	c.updating[key] = true
	return true
}

func (c *responseCache) endUpdate(key string) {
	c.mu.Lock()
	delete(c.updating, key)
	c.mu.Unlock()
}

func (c *responseCache) beginCapture() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.captures >= maxCacheCaptures {
		return false
	}
	c.captures++
	return true
}

func (c *responseCache) endCapture() {
	c.mu.Lock()
	c.captures--
	c.mu.Unlock()
}

// cacheKeyFor expands the configured key template; the default is
// partitioned by location, with scheme, forwarded Host and the effective URI.
func cacheKeyFor(eff *compiledOptions, vars *varContext) string {
	if eff.opts.Proxy != nil && eff.opts.Proxy.CacheKey != "" {
		return eff.cacheNamespace + vars.expand(eff.opts.Proxy.CacheKey)
	}
	return eff.cacheNamespace + vars.scheme() + "://" + vars.req.Host + vars.req.URL.RequestURI()
}

// cacheableRequest reports whether this request may be served from
// or stored into the cache at all.
func cacheableRequest(eff *compiledOptions, r *http.Request, vars *varContext, out *requestOutcome) bool {
	p := eff.opts.Proxy
	if p == nil || !boolVal(p.Cache, false) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if (r.Method == http.MethodHead && !boolVal(p.CacheConvertHead, true)) ||
		r.ContentLength != 0 || len(r.TransferEncoding) > 0 ||
		(r.Body != nil && r.Body != http.NoBody) ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("X-API-Key")) != 0 ||
		(p.Method != "" && p.Method != http.MethodGet) {
		out.cacheStatus = "BYPASS"
		return false
	}
	for _, cond := range p.CacheBypass {
		if vars.truthy(cond) {
			out.cacheStatus = "BYPASS"
			return false
		}
	}
	cc := cacheControl(r.Header)
	if strings.Contains(cc, "no-cache") || strings.Contains(cc, "no-store") {
		out.cacheStatus = "BYPASS"
		return false
	}
	return true
}

// cacheStoreAllowed decides, from the upstream response, whether
// it may be stored, and for how long. It honours
// proxy_cache_headers (default on: upstream Cache-Control/Expires/
// Set-Cookie govern) and proxy_ignore_headers.
func cacheStoreAllowed(eff *compiledOptions, resp *http.Response) (ttl time.Duration, ok bool) {
	p := eff.opts.Proxy
	switch resp.StatusCode {
	case 200, 203, 204, 300, 301, 302, 307, 308, 404, 410:
	default:
		return 0, false
	}
	ignore := make(map[string]bool)
	for _, h := range p.IgnoreHeaders {
		ignore[http.CanonicalHeaderKey(h)] = true
	}
	honourHeaders := p.CacheHeaders == nil || *p.CacheHeaders
	if honourHeaders {
		if !ignore["Set-Cookie"] && len(resp.Header.Values("Set-Cookie")) > 0 {
			return 0, false
		}
		if !ignore["Vary"] && len(resp.Header.Values("Vary")) != 0 {
			return 0, false
		}
		cc := cacheControl(resp.Header)
		if !ignore["Cache-Control"] {
			if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") ||
				strings.Contains(cc, "private") {
				return 0, false
			}
		}
		if ttl, found := freshnessTTL(resp, ignore); found {
			// max-age=0 / already-expired responses are still
			// stored (immediately stale) so revalidate and
			// use_stale have something to work with.
			if ttl < 0 {
				ttl = 0
			}
			return ttl, true
		}
	}
	if p.CacheValidSeconds > 0 {
		return time.Duration(p.CacheValidSeconds) * time.Second, true
	}
	if honourHeaders {
		// No freshness information and no proxy_cache_valid:
		// nginx would not cache.
		return 0, false
	}
	return 10 * time.Minute, true
}

func cacheControl(header http.Header) string {
	return strings.ToLower(strings.Join(header.Values("Cache-Control"), ","))
}

// freshnessTTL extracts s-maxage/max-age or Expires.
func freshnessTTL(resp *http.Response, ignore map[string]bool) (time.Duration, bool) {
	if !ignore["Cache-Control"] {
		cc := cacheControl(resp.Header)
		for _, directive := range []string{"s-maxage=", "max-age="} {
			if i := strings.Index(cc, directive); i >= 0 {
				rest := cc[i+len(directive):]
				end := strings.IndexAny(rest, ", ")
				if end >= 0 {
					rest = rest[:end]
				}
				if secs, err := strconv.Atoi(strings.Trim(rest, "\"")); err == nil {
					return time.Duration(secs) * time.Second, true
				}
			}
		}
	}
	if !ignore["Expires"] {
		if exp := resp.Header.Get("Expires"); exp != "" {
			if t, err := http.ParseTime(exp); err == nil {
				return time.Until(t), true
			}
			return 0, true // unparseable Expires means already stale
		}
	}
	return 0, false
}

// captureReader tees a response body into memory up to a cap and
// stores it as a cache entry when the body completes within the
// cap. Oversized or truncated bodies are simply not cached; the
// client stream is never delayed or altered.
type captureReader struct {
	io.ReadCloser
	buf     bytes.Buffer
	cap     int64
	over    bool
	done    bool
	onStore func(body []byte)
}

func (c *captureReader) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 && !c.over {
		if int64(c.buf.Len()+n) > c.cap {
			c.over = true
			c.buf = bytes.Buffer{}
		} else {
			c.buf.Write(p[:n])
		}
	}
	if err == io.EOF && !c.over && !c.done {
		c.done = true
		if c.onStore != nil {
			c.onStore(c.buf.Bytes())
		}
	}
	return n, err
}

func (c *captureReader) Close() error { return c.ReadCloser.Close() }

// serveCacheEntry writes a cached response. HEAD gets headers
// only. Age is set like a shared cache.
func serveCacheEntry(w http.ResponseWriter, r *http.Request, entry *cacheEntry, status string, vars *varContext, out *requestOutcome) {
	out.cacheStatus = status
	out.upstreamStatus = entry.status
	for name, values := range entry.header {
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		w.Header()[name] = append([]string(nil), values...)
	}
	age := int(time.Since(entry.storedAt).Seconds())
	if age < 0 {
		age = 0
	}
	w.Header().Set("Age", strconv.Itoa(age))
	w.Header().Set("Content-Length", strconv.Itoa(len(entry.body)))
	w.WriteHeader(entry.status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(entry.body)
	}
}
