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

type responseCache struct {
	mu       sync.Mutex
	entries  map[string]*cacheEntry
	order    []string // insertion order for eviction
	uses     map[string]int
	locks    map[string]chan struct{}
	updating map[string]bool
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
	c.uses[key]++
	return c.uses[key]
}

func (c *responseCache) store(key string, entry *cacheEntry, maxEntries int) {
	if maxEntries <= 0 {
		maxEntries = defaultCacheMaxEntries
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists {
		c.order = append(c.order, key)
	}
	c.entries[key] = entry
	for len(c.entries) > maxEntries && len(c.order) > 0 {
		oldest := c.order[0]
		c.order[0] = ""
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
}

func (c *responseCache) purge(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok {
		return false
	}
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
	if c.updating[key] {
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

// cacheKeyFor expands the configured key template; the default is
// nginx's common $scheme$proxy_host$request_uri form, here
// scheme + site host + request URI.
func cacheKeyFor(eff *compiledOptions, vars *varContext) string {
	if eff.opts.Proxy != nil && eff.opts.Proxy.CacheKey != "" {
		return vars.expand(eff.opts.Proxy.CacheKey)
	}
	return vars.scheme() + "://" + vars.siteHost + vars.get("request_uri")
}

// cacheableRequest reports whether this request may be served from
// or stored into the cache at all.
func cacheableRequest(eff *compiledOptions, r *http.Request, vars *varContext) bool {
	p := eff.opts.Proxy
	if p == nil || !boolVal(p.Cache, false) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	for _, cond := range p.CacheBypass {
		if vars.truthy(cond) {
			vars.cacheStatus = "BYPASS"
			return false
		}
	}
	cc := strings.ToLower(r.Header.Get("Cache-Control"))
	if strings.Contains(cc, "no-cache") || strings.Contains(cc, "no-store") {
		vars.cacheStatus = "BYPASS"
		return false
	}
	return true
}

// cacheStoreAllowed decides, from the upstream response, whether
// it may be stored, and for how long. It honours
// proxy_cache_headers (default on: upstream Cache-Control/Expires/
// Set-Cookie govern) and proxy_ignore_headers.
func cacheStoreAllowed(eff *compiledOptions, req *http.Request, resp *http.Response) (ttl time.Duration, ok bool) {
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
		if vary := resp.Header.Get("Vary"); vary != "" && !ignore["Vary"] {
			// Only Accept-Encoding variance is safe here (gzip
			// runs outside the cache); anything else could serve
			// one client's variant to another.
			for _, field := range strings.Split(vary, ",") {
				if !strings.EqualFold(strings.TrimSpace(field), "Accept-Encoding") {
					return 0, false
				}
			}
		}
		cc := strings.ToLower(resp.Header.Get("Cache-Control"))
		if !ignore["Cache-Control"] {
			if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") ||
				strings.Contains(cc, "private") {
				return 0, false
			}
			if req.Header.Get("Authorization") != "" &&
				!strings.Contains(cc, "public") && !strings.Contains(cc, "s-maxage") &&
				!strings.Contains(cc, "must-revalidate") {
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

// freshnessTTL extracts s-maxage/max-age or Expires.
func freshnessTTL(resp *http.Response, ignore map[string]bool) (time.Duration, bool) {
	if !ignore["Cache-Control"] {
		cc := strings.ToLower(resp.Header.Get("Cache-Control"))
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
			c.buf.Reset()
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
func serveCacheEntry(w http.ResponseWriter, r *http.Request, entry *cacheEntry, status string, vars *varContext) {
	vars.cacheStatus = status
	vars.upstreamStatus = entry.status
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
