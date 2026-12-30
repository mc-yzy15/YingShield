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
	"fmt"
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

	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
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
	return &Limiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string]*bucket),
		now:     time.Now,
	}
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
	ip := rc.ClientIP
	if ip == "" {
		ip = "unknown"
	}
	path := rc.Path
	if path == "" {
		path = "/"
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.maybeSweepLocked(now)

	ipBucket := l.bucketLocked("ip:" + ip)
	pathBucket := l.bucketLocked("ip+path:" + ip + "\x00" + path)
	l.refillLocked(ipBucket, now)
	l.refillLocked(pathBucket, now)

	if pathBucket.tokens < 1 {
		return l.rejectLocked("rate-limit-ip-path",
			fmt.Sprintf("rate limit exceeded for %s on %s (%d per %s)", ip, path, l.limit, l.window))
	}
	if ipBucket.tokens < 1 {
		return l.rejectLocked("rate-limit-ip",
			fmt.Sprintf("rate limit exceeded for %s (%d per %s)", ip, l.limit, l.window))
	}
	ipBucket.tokens--
	pathBucket.tokens--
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
	b := l.bucketLocked("key:" + key)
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
	return l.sweepLocked(l.now())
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

// bucketLocked returns the bucket for key, creating a full one if
// needed. Callers must hold l.mu.
func (l *Limiter) bucketLocked(key string) *bucket {
	b, ok := l.buckets[key]
	if !ok {
		now := l.now()
		b = &bucket{tokens: float64(l.limit), last: now, seen: now}
		l.buckets[key] = b
	}
	return b
}

// refillLocked adds tokens earned since the last accounting and marks
// the bucket as seen. Callers must hold l.mu.
func (l *Limiter) refillLocked(b *bucket, now time.Time) {
	if now.After(b.last) {
		rate := float64(l.limit) / float64(l.window) // tokens per ns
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
	if len(l.buckets) > sweepThreshold {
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
