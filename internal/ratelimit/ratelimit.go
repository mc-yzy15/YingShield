// Package ratelimit implements a concurrent-safe token-bucket rate
// limiter for YingShield Community Edition.
//
// The limiter is a pipeline module (core.Module) that tracks two
// dimensions per request: per client IP and per client IP + path.
// Either dimension exhausting its bucket rejects the request with
// core.ActionRateLimit. The same limiter also exposes a low-level
// Allow(key) API for callers that need quota on an arbitrary key,
// e.g. SMS verification codes or login attempts per account.
//
// Each bucket holds up to `limit` tokens and refills continuously at
// limit/window tokens per unit time, so bursts up to limit are
// admitted and the sustained rate is limit per window. Rejected
// requests consume no tokens.
//
// Buckets are expired lazily: no background goroutine is started.
// Idle buckets (refilled to full and untouched for at least one
// window) are swept opportunistically during normal operation and
// can also be removed explicitly with Cleanup.
package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// ScoreRateLimited is the risk score contributed when a request is
// rejected for exceeding the limit.
const ScoreRateLimited = 50

// sweepThreshold is the bucket count above which normal operations
// opportunistically sweep idle buckets.
const sweepThreshold = 1024

// defaultMaxBuckets is a hard cap on tracked buckets. Without it an
// attacker rotating source IPs or request paths (each creating new
// buckets) grows the map without bound inside one window: memory
// exhaustion from unauthenticated traffic. Once the cap is reached,
// new keys share one overflow bucket instead of allocating: they are
// still rate limited collectively, existing buckets keep their exact
// quota, and memory stays bounded. Legitimate new clients arriving
// during a key-explosion attack share the overflow quota (degraded,
// not fully blocked) until idle buckets expire.
const defaultMaxBuckets = 65536

// maxStoredKeyLen bounds the memory one bucket key can occupy. Paths
// and caller keys are attacker-controlled and can be kilobytes long;
// longer keys are stored as their SHA-256 digest.
const maxStoredKeyLen = 160

type bucket struct {
	tokens float64
	last   time.Time // last refill/accounting time
	seen   time.Time // last access time, for expiry
}

// Limiter is a token-bucket rate limiter. It is safe for concurrent
// use. The zero value is not usable; construct with New.
type Limiter struct {
	limit  int
	window time.Duration
	// rate is limit/window in tokens per nanosecond, precomputed
	// in New so refillLocked does no division on the hot path.
	// limit/window are immutable after New.
	rate float64

	mu         sync.Mutex
	buckets    map[string]*bucket
	overflow   *bucket // shared bucket for new keys once the cap is hit
	maxBuckets int
	lastSweep  time.Time
	now        func() time.Time
}

// Compile-time check that Limiter satisfies the pipeline contract.
var _ core.Module = (*Limiter)(nil)

// New returns a Limiter admitting bursts of up to limit requests and
// a sustained rate of limit requests per window, per key.
//
// A non-positive limit or window disables limiting: every request is
// allowed. This keeps a misconfigured Community Edition install from
// rejecting all traffic.
func New(limit int, window time.Duration) *Limiter {
	l := &Limiter{
		limit:      limit,
		window:     window,
		buckets:    make(map[string]*bucket),
		maxBuckets: defaultMaxBuckets,
		now:        time.Now,
	}
	if l.enabled() {
		l.rate = float64(limit) / float64(window)
	}
	return l
}

// Name returns the module name used in decisions and logs.
func (l *Limiter) Name() string { return "ratelimit" }

// Limit returns the configured burst/sustained limit per window.
func (l *Limiter) Limit() int { return l.limit }

// Window returns the configured refill window.
func (l *Limiter) Window() time.Duration { return l.window }

func (l *Limiter) enabled() bool { return l.limit > 0 && l.window > 0 }

// Inspect checks the request against both the per-IP bucket and the
// per-IP+path bucket. If either is exhausted the request is rejected
// with core.ActionRateLimit and no tokens are consumed; otherwise one
// token is consumed from each bucket and the request is allowed.
func (l *Limiter) Inspect(_ context.Context, rc *core.RequestContext) core.Decision {
	if !l.enabled() || rc == nil {
		return core.Decision{Action: core.ActionAllow, Module: l.Name()}
	}
	ip := normalizeIP(rc.ClientIP)
	reqPath := normalizePath(rc.Path)

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.maybeSweepLocked(now)

	ipBucket := l.ipBucketLocked(ip, now)
	pathBucket := l.pathBucketLocked(ip, reqPath, now)
	l.refillLocked(ipBucket, now)
	l.refillLocked(pathBucket, now)

	if pathBucket.tokens < 1 {
		return l.rejectLocked("rate-limit-ip-path",
			fmt.Sprintf("rate limit exceeded for %s on %s (%d per %s)", ip, reqPath, l.limit, l.window))
	}
	if ipBucket.tokens < 1 {
		return l.rejectLocked("rate-limit-ip",
			fmt.Sprintf("rate limit exceeded for %s (%d per %s)", ip, l.limit, l.window))
	}
	ipBucket.tokens--
	if pathBucket != ipBucket {
		pathBucket.tokens--
	}
	return core.Decision{Action: core.ActionAllow, Module: l.Name()}
}

// Allow consumes one token from the bucket for key and reports
// whether the operation is within quota. It is the low-level API for
// non-request quotas, e.g. Allow("sms:"+phone) or
// Allow("login:"+account). Keys are namespaced separately from the
// per-IP buckets used by Inspect. An empty key is never allowed.
// A disabled limiter (see New) allows every non-empty key.
func (l *Limiter) Allow(key string) bool {
	if key == "" {
		return false
	}
	if !l.enabled() {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.maybeSweepLocked(now)
	b := l.keyBucketLocked(key, now)
	l.refillLocked(b, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Cleanup removes buckets that have refilled to full and have been
// idle for at least one window. It returns the number removed.
// Cleanup is optional; idle buckets are also swept opportunistically.
func (l *Limiter) Cleanup() int {
	if !l.enabled() {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.lastSweep = now
	return l.sweepLocked(now)
}

// Len returns the number of buckets currently tracked. It is mainly
// useful for tests and operational introspection.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) rejectLocked(ruleID, reason string) core.Decision {
	return core.Decision{
		Action: core.ActionRateLimit,
		Module: l.Name(),
		RuleID: ruleID,
		Reason: reason,
		Score:  ScoreRateLimited,
	}
}

// The three *BucketLocked helpers are the hot-path entry points.
// Each first tries an inline map lookup with the concatenated key
// written out in the index expression: the compiler serves such
// lookups from a small stack buffer instead of allocating the
// concatenated string, so an existing bucket is found with zero
// allocations (the path key's prefix is kept to "p:" so a typical
// ip+path key fits that buffer). Only a miss — bucket creation,
// overflow, or an overlong key that bucketLocked must hash —
// pays for building the key string. Key namespaces: "ip:" per-IP,
// "p:" per-IP+path, "key:" Allow keys; the prefixes keep the
// three dimensions from ever colliding in the one map.
func (l *Limiter) ipBucketLocked(ip string, now time.Time) *bucket {
	if len(ip)+len("ip:") <= maxStoredKeyLen {
		if b, ok := l.buckets["ip:"+ip]; ok {
			return b
		}
	}
	return l.bucketLocked("ip:"+ip, now)
}

func (l *Limiter) pathBucketLocked(ip, reqPath string, now time.Time) *bucket {
	if len(ip)+len(reqPath)+len("p:\x00") <= maxStoredKeyLen {
		if b, ok := l.buckets["p:"+ip+"\x00"+reqPath]; ok {
			return b
		}
	}
	return l.bucketLocked("p:"+ip+"\x00"+reqPath, now)
}

func (l *Limiter) keyBucketLocked(key string, now time.Time) *bucket {
	if len(key)+len("key:") <= maxStoredKeyLen {
		if b, ok := l.buckets["key:"+key]; ok {
			return b
		}
	}
	return l.bucketLocked("key:"+key, now)
}

// bucketLocked returns the bucket for key, creating a full one if
// needed. now is the caller's already-read clock: re-reading it
// here would cost a syscall-adjacent time.Now per bucket creation
// and, worse, stamp a new bucket slightly AFTER the refill
// accounting of the request that created it. Callers must hold l.mu.
func (l *Limiter) bucketLocked(key string, now time.Time) *bucket {
	if len(key) > maxStoredKeyLen {
		sum := sha256.Sum256([]byte(key))
		key = "h:" + hex.EncodeToString(sum[:])
	}
	if b, ok := l.buckets[key]; ok {
		return b
	}
	if l.maxBuckets > 0 && len(l.buckets) >= l.maxBuckets {
		if l.overflow == nil {
			l.overflow = &bucket{tokens: float64(l.limit), last: now, seen: now}
		}
		return l.overflow
	}
	b := &bucket{tokens: float64(l.limit), last: now, seen: now}
	l.buckets[key] = b
	return b
}

// normalizeIP canonicalises the client address for bucketing:
// equivalent spellings (IPv4-mapped IPv6, expanded/compressed IPv6,
// zone suffixes) share one bucket, and IPv6 clients are grouped by
// /64 so address rotation inside a typical delegated prefix cannot
// mint fresh quotas. Unparseable values are used verbatim (bounded
// later by key hashing); empty becomes "unknown".
func normalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "unknown"
	}
	if i := strings.LastIndex(ip, "%"); i >= 0 {
		ip = ip[:i]
	}
	if isCanonicalIPv4(ip) {
		// The overwhelmingly common case: already the exact
		// string net.ParseIP(...).To4().String() would produce,
		// so return it allocation-free.
		return ip
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// normalizePath collapses spellings that reach the same backend
// handler into one per-path bucket: duplicate slashes, dot segments,
// a trailing slash, and percent-encoded unreserved characters.
// Without this, /login, //login, /login/, /./login and /%6cogin each
// get a fresh per-path quota. Case is preserved (paths may be
// case-sensitive upstream); the per-IP bucket still caps totals.
func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	if isCleanPath(p) {
		// Already exactly what the slow path would return:
		// absolute, no query/fragment, no escapes to decode,
		// no duplicate slashes or dot segments for path.Clean
		// to collapse, no trailing slash to strip. Return the
		// caller's string untouched (zero allocations) — this
		// is the shape of nearly every real request path.
		return p
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = decodeUnreserved(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// isCleanPath reports whether p is already in normalizePath's
// output form. The checks mirror path.Clean's rewriting rules
// exactly for absolute paths: Clean only changes a path by
// collapsing "//", removing "." segments, resolving ".." segments
// (which requires a preceding segment, but any ".." segment is
// rejected here regardless — conservative, just slower), and
// stripping a trailing slash. Percent signs are rejected because
// decodeUnreserved might rewrite them; '?'/'#' because they start
// a query/fragment that normalizePath strips.
func isCleanPath(p string) bool {
	if p == "/" {
		return true
	}
	if len(p) < 2 || p[0] != '/' || p[len(p)-1] == '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '%', '?', '#':
			return false
		case '/':
			// "//", "/./" and "/../" all start here; the
			// trailing "/." and "/.." forms are caught by
			// checking what follows the final slash too.
			rest := p[i+1:]
			if rest == "" || rest[0] == '/' ||
				rest == "." || rest == ".." ||
				strings.HasPrefix(rest, "./") ||
				strings.HasPrefix(rest, "../") {
				return false
			}
		}
	}
	return true
}

// isCanonicalIPv4 reports whether ip is a dotted quad in exactly
// the form net.IP.String produces: four decimal octets, no leading
// zeros (ParseIP rejects those anyway), each <= 255.
func isCanonicalIPv4(ip string) bool {
	parts := 0
	i := 0
	for i < len(ip) {
		start := i
		v := 0
		for i < len(ip) && ip[i] >= '0' && ip[i] <= '9' {
			v = v*10 + int(ip[i]-'0')
			if v > 255 {
				return false
			}
			i++
		}
		if i == start || i-start > 3 {
			return false // empty or overlong octet
		}
		if i-start > 1 && ip[start] == '0' {
			return false // leading zero: not canonical
		}
		parts++
		if parts == 4 {
			return i == len(ip)
		}
		if i >= len(ip) || ip[i] != '.' {
			return false
		}
		i++
	}
	return false
}

func decodeUnreserved(p string) string {
	if strings.IndexByte(p, '%') < 0 {
		return p // nothing to decode: pass through, no allocation
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		if p[i] == '%' && i+2 < len(p) {
			if v, ok := fromHex(p[i+1], p[i+2]); ok && isUnreserved(v) {
				b.WriteByte(v)
				i += 2
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

func fromHex(a, b byte) (byte, bool) {
	hi, ok1 := hexVal(a)
	lo, ok2 := hexVal(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return hi<<4 | lo, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func isUnreserved(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' ||
		'0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// refillLocked adds tokens earned since the last accounting and marks
// the bucket as seen. Callers must hold l.mu.
func (l *Limiter) refillLocked(b *bucket, now time.Time) {
	if now.After(b.last) {
		rate := l.rate
		if rate == 0 {
			// Limiter not built via New (struct literal in a
			// test): fall back to computing it. New always
			// precomputes, so the hot path never divides.
			rate = float64(l.limit) / float64(l.window)
		}
		b.tokens += float64(now.Sub(b.last)) * rate
		if max := float64(l.limit); b.tokens > max {
			b.tokens = max
		}
		b.last = now
	}
	b.seen = now
}

// maybeSweepLocked sweeps idle buckets once the map grows large, so
// memory stays bounded under IP churn without a background goroutine.
// Callers must hold l.mu.
func (l *Limiter) maybeSweepLocked(now time.Time) {
	// Throttle: once the map is large but nothing is idle yet, an
	// unthrottled sweep would rescan the whole map on every request
	// while holding the lock, turning the limiter itself into a CPU
	// and contention amplifier under attack.
	if len(l.buckets) > sweepThreshold && now.Sub(l.lastSweep) >= l.window/4 {
		l.lastSweep = now
		l.sweepLocked(now)
	}
}

// sweepLocked deletes buckets idle for at least one window; such a
// bucket would have refilled to full anyway, so deleting it does not
// change any future decision. Callers must hold l.mu.
func (l *Limiter) sweepLocked(now time.Time) int {
	removed := 0
	for key, b := range l.buckets {
		if now.Sub(b.seen) >= l.window {
			delete(l.buckets, key)
			removed++
		}
	}
	return removed
}
