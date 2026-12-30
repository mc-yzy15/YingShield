package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// fakeClock is a manually advanced clock for deterministic tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestLimiter(limit int, window time.Duration) (*Limiter, *fakeClock) {
	clock := newFakeClock()
	l := New(limit, window)
	l.now = clock.now
	return l, clock
}

func req(ip, path string) *core.RequestContext {
	return &core.RequestContext{ClientIP: ip, Method: "GET", Path: path}
}

func TestInspectAllowsUpToLimitThenRateLimits(t *testing.T) {
	l, _ := newTestLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		d := l.Inspect(context.Background(), req("1.2.3.4", "/api"))
		if d.Action != core.ActionAllow {
			t.Fatalf("request %d: got %v, want allow (%+v)", i+1, d.Action, d)
		}
		if d.Module != "ratelimit" || d.Score != 0 {
			t.Fatalf("request %d: unexpected decision %+v", i+1, d)
		}
	}
	d := l.Inspect(context.Background(), req("1.2.3.4", "/api"))
	if d.Action != core.ActionRateLimit {
		t.Fatalf("over limit: got %v, want rate_limit", d.Action)
	}
	if d.Score != ScoreRateLimited || d.RuleID == "" || d.Reason == "" {
		t.Fatalf("over limit: incomplete decision %+v", d)
	}
}

func TestInspectPerIPIsolation(t *testing.T) {
	l, _ := newTestLimiter(1, time.Minute)
	if d := l.Inspect(context.Background(), req("1.1.1.1", "/")); d.Action != core.ActionAllow {
		t.Fatalf("first IP: got %v, want allow", d.Action)
	}
	if d := l.Inspect(context.Background(), req("1.1.1.1", "/other")); d.Action != core.ActionRateLimit {
		t.Fatalf("same IP other path shares IP bucket: got %v, want rate_limit", d.Action)
	}
	if d := l.Inspect(context.Background(), req("2.2.2.2", "/")); d.Action != core.ActionAllow {
		t.Fatalf("different IP same path: got %v, want allow", d.Action)
	}
}

func TestInspectRefillsOverWindow(t *testing.T) {
	l, clock := newTestLimiter(2, time.Minute)
	for i := 0; i < 2; i++ {
		l.Inspect(context.Background(), req("1.2.3.4", "/"))
	}
	if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionRateLimit {
		t.Fatalf("exhausted: got %v, want rate_limit", d.Action)
	}
	// Half a window refills half the bucket: exactly one more request.
	clock.advance(30 * time.Second)
	if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionAllow {
		t.Fatalf("after half window: got %v, want allow", d.Action)
	}
	if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionRateLimit {
		t.Fatalf("after half window +1: got %v, want rate_limit", d.Action)
	}
	// A full idle window refills to the burst cap, never beyond.
	clock.advance(10 * time.Minute)
	for i := 0; i < 2; i++ {
		if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionAllow {
			t.Fatalf("refilled burst %d: got %v, want allow", i+1, d.Action)
		}
	}
	if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionRateLimit {
		t.Fatalf("burst cap: got %v, want rate_limit", d.Action)
	}
}

func TestRejectedRequestsConsumeNoTokens(t *testing.T) {
	l, clock := newTestLimiter(1, time.Minute)
	l.Inspect(context.Background(), req("1.2.3.4", "/a"))
	// Repeated rejections on another path must not drain anything;
	// after one refill interval the next request succeeds.
	for i := 0; i < 5; i++ {
		l.Inspect(context.Background(), req("1.2.3.4", "/b"))
	}
	clock.advance(time.Minute)
	if d := l.Inspect(context.Background(), req("1.2.3.4", "/b")); d.Action != core.ActionAllow {
		t.Fatalf("after refill: got %v, want allow", d.Action)
	}
}

func TestAllowLowLevelAPI(t *testing.T) {
	l, clock := newTestLimiter(2, time.Hour)
	if !l.Allow("sms:+8613800000000") || !l.Allow("sms:+8613800000000") {
		t.Fatal("first two SMS sends should be allowed")
	}
	if l.Allow("sms:+8613800000000") {
		t.Fatal("third SMS send should be rejected")
	}
	if !l.Allow("sms:+8613900000000") {
		t.Fatal("different key should have its own bucket")
	}
	if !l.Allow("login:alice") {
		t.Fatal("login key should not share the SMS bucket")
	}
	if l.Allow("") {
		t.Fatal("empty key must never be allowed")
	}
	clock.advance(time.Hour)
	if !l.Allow("sms:+8613800000000") {
		t.Fatal("key should refill after the window")
	}
}

func TestAllowKeysDoNotCollideWithIPBuckets(t *testing.T) {
	l, _ := newTestLimiter(1, time.Minute)
	// A low-level key that looks like an IP must not drain the IP bucket.
	if !l.Allow("1.2.3.4") {
		t.Fatal("Allow should succeed")
	}
	if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionAllow {
		t.Fatalf("Inspect after Allow with IP-like key: got %v, want allow", d.Action)
	}
}

func TestDisabledLimiterAllowsEverything(t *testing.T) {
	for _, l := range []*Limiter{New(0, time.Minute), New(10, 0), New(-1, -time.Second)} {
		for i := 0; i < 100; i++ {
			if d := l.Inspect(context.Background(), req("1.2.3.4", "/")); d.Action != core.ActionAllow {
				t.Fatalf("disabled limiter rejected request: %+v", d)
			}
			if !l.Allow("sms:x") {
				t.Fatal("disabled limiter rejected Allow")
			}
		}
	}
}

func TestInspectNilAndEmptyFields(t *testing.T) {
	l, _ := newTestLimiter(1, time.Minute)
	if d := l.Inspect(context.Background(), nil); d.Action != core.ActionAllow {
		t.Fatalf("nil context: got %v, want allow", d.Action)
	}
	if d := l.Inspect(context.Background(), &core.RequestContext{}); d.Action != core.ActionAllow {
		t.Fatalf("empty fields first: got %v, want allow", d.Action)
	}
	if d := l.Inspect(context.Background(), &core.RequestContext{}); d.Action != core.ActionRateLimit {
		t.Fatalf("empty fields second: got %v, want rate_limit", d.Action)
	}
}

func TestCleanupExpiresIdleBuckets(t *testing.T) {
	l, clock := newTestLimiter(5, time.Minute)
	l.Inspect(context.Background(), req("1.2.3.4", "/"))
	l.Allow("sms:x")
	if got := l.Len(); got != 3 { // ip, ip+path, key
		t.Fatalf("Len = %d, want 3", got)
	}
	if removed := l.Cleanup(); removed != 0 {
		t.Fatalf("Cleanup before idle: removed %d, want 0", removed)
	}
	clock.advance(2 * time.Minute)
	if removed := l.Cleanup(); removed != 3 {
		t.Fatalf("Cleanup after idle: removed %d, want 3", removed)
	}
	if got := l.Len(); got != 0 {
		t.Fatalf("Len after Cleanup = %d, want 0", got)
	}
	// Expired keys start again with a full bucket.
	if !l.Allow("sms:x") {
		t.Fatal("Allow after expiry should succeed")
	}
}

func TestConcurrentAllowExactLimit(t *testing.T) {
	const limit = 100
	const workers = 50
	const perWorker = 20       // 1000 attempts against a limit of 100
	l := New(limit, time.Hour) // real clock; window long enough to not refill materially

	var allowed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if l.Allow("login:shared") {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != limit {
		t.Fatalf("concurrent Allow admitted %d, want exactly %d", got, limit)
	}
}

func TestConcurrentInspectExactLimit(t *testing.T) {
	const limit = 100
	const workers = 50
	const perWorker = 20
	l := New(limit, time.Hour)

	var allowed, limited atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				// Same IP, varying paths: the per-IP bucket is the cap.
				d := l.Inspect(context.Background(),
					req("9.9.9.9", fmt.Sprintf("/p%d", i%7)))
				switch d.Action {
				case core.ActionAllow:
					allowed.Add(1)
				case core.ActionRateLimit:
					limited.Add(1)
				default:
					t.Errorf("unexpected action %v", d.Action)
				}
			}
		}(w)
	}
	wg.Wait()
	if got := allowed.Load(); got != limit {
		t.Fatalf("concurrent Inspect admitted %d, want exactly %d", got, limit)
	}
	if got, want := limited.Load(), int64(workers*perWorker-limit); got != want {
		t.Fatalf("concurrent Inspect limited %d, want %d", got, want)
	}
}

func TestConcurrentMixedKeysAndCleanup(t *testing.T) {
	l, clock := newTestLimiter(10, time.Minute)
	var wg sync.WaitGroup
	for w := 0; w < 20; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				l.Allow(fmt.Sprintf("key-%d", w%5))
				l.Inspect(context.Background(),
					req(fmt.Sprintf("10.0.0.%d", w%5), "/x"))
				if i%10 == 0 {
					l.Cleanup()
					_ = l.Len()
				}
			}
		}(w)
	}
	wg.Wait()
	clock.advance(2 * time.Minute)
	l.Cleanup()
	if got := l.Len(); got != 0 {
		t.Fatalf("Len after idle cleanup = %d, want 0", got)
	}
}
