package ratelimit

// Bounds tests: the limiter must stay memory-bounded and keep exact
// quotas under attacker-controlled key churn — key explosion past the
// bucket cap, the shared overflow bucket, IPv6 /64 grouping, path
// variant normalisation, and window-expiry reclamation. Bucket-count
// (Len) assertions are used where admission counts alone could be
// explained by a different bucket than the one under test.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func inspectAllowed(l *Limiter, ip, path string) bool {
	return l.Inspect(context.Background(), req(ip, path)).Action == core.ActionAllow
}

// The production default cap is a hard bound, not a hint: flooding
// distinct keys past it allocates exactly defaultMaxBuckets buckets,
// and every key beyond the cap collectively gets only the overflow
// bucket's quota.
func TestBoundsDefaultCapKeyExplosion(t *testing.T) {
	if defaultMaxBuckets != 65536 {
		t.Fatalf("defaultMaxBuckets = %d, want 65536", defaultMaxBuckets)
	}
	l, _ := newTestLimiter(1, time.Hour)
	if l.maxBuckets != defaultMaxBuckets {
		t.Fatalf("New maxBuckets = %d, want default %d", l.maxBuckets, defaultMaxBuckets)
	}
	const flood = defaultMaxBuckets + 5000
	allowed := 0
	for i := 0; i < flood; i++ {
		if l.Allow(fmt.Sprintf("key-%d", i)) {
			allowed++
		}
	}
	if got := l.Len(); got != defaultMaxBuckets {
		t.Fatalf("Len after flood = %d, want cap %d", got, defaultMaxBuckets)
	}
	// One admission per owned bucket plus exactly one from the shared
	// overflow bucket (limit 1); the other 4999 fresh keys are limited.
	if want := defaultMaxBuckets + 1; allowed != want {
		t.Fatalf("flood admitted %d, want %d", allowed, want)
	}
}

// Concurrent distinct-key explosion: admission total is exact under
// contention — cap owned buckets plus one overflow quota, no more.
func TestBoundsConcurrentKeyExplosionExact(t *testing.T) {
	const capBuckets = 128
	const limit = 3
	const attempts = 5000
	l, _ := newTestLimiter(limit, time.Hour)
	l.maxBuckets = capBuckets

	var allowed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < 50; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < attempts/50; i++ {
				if l.Allow(fmt.Sprintf("key-%d-%d", w, i)) {
					allowed.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	if got := l.Len(); got != capBuckets {
		t.Fatalf("Len = %d, want cap %d", got, capBuckets)
	}
	if got, want := allowed.Load(), int64(capBuckets+limit); got != want {
		t.Fatalf("concurrent explosion admitted %d, want %d (cap + overflow quota)", got, want)
	}
}

// Inspect allocates two buckets per new IP+path pair. Past the cap
// both dimensions fall back to the one overflow bucket, which must be
// charged once per request, not twice — including when the cap is odd
// and a pair straddles it (owned IP bucket, overflow path bucket).
func TestBoundsInspectExplosionOverflowChargedOnce(t *testing.T) {
	for _, tc := range []struct {
		capBuckets int
		limit      int
		wantAllow  int
	}{
		{capBuckets: 100, limit: 3, wantAllow: 53}, // 50 pairs + 3 overflow
		{capBuckets: 101, limit: 3, wantAllow: 53}, // straddling pair + 2 overflow
		{capBuckets: 64, limit: 1, wantAllow: 33},  // 32 pairs + 1 overflow
	} {
		l, _ := newTestLimiter(tc.limit, time.Hour)
		l.maxBuckets = tc.capBuckets
		allowed := 0
		for i := 0; i < 5000; i++ {
			ip := fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&0xff, i&0xff)
			if inspectAllowed(l, ip, fmt.Sprintf("/p%d", i)) {
				allowed++
			}
		}
		if got := l.Len(); got != tc.capBuckets {
			t.Fatalf("cap %d: Len = %d, want %d", tc.capBuckets, got, tc.capBuckets)
		}
		if allowed != tc.wantAllow {
			t.Fatalf("cap %d limit %d: admitted %d, want %d",
				tc.capBuckets, tc.limit, allowed, tc.wantAllow)
		}
	}
}

// Rejected traffic still tries to allocate (a fresh path bucket is
// created before the per-IP check fails), so a single IP spraying
// distinct paths must hit the cap and stop growing — while admissions
// stay at the per-IP limit.
func TestBoundsRejectedPathSprayStillBounded(t *testing.T) {
	l, _ := newTestLimiter(2, time.Hour)
	l.maxBuckets = 64
	allowed := 0
	for i := 0; i < 5000; i++ {
		if inspectAllowed(l, "1.2.3.4", fmt.Sprintf("/spray-%d", i)) {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("path spray admitted %d, want per-IP limit 2", allowed)
	}
	if got := l.Len(); got != 64 {
		t.Fatalf("Len = %d, want cap 64", got)
	}
}

// The overflow bucket is shared across namespaces: Allow keys and
// Inspect IP/path pairs draw from the same collective quota once the
// cap is hit, while buckets created before the cap keep their exact
// remaining quota, untouched by overflow exhaustion.
func TestBoundsOverflowSharedAcrossNamespaces(t *testing.T) {
	l, _ := newTestLimiter(2, time.Hour)
	l.maxBuckets = 4
	for i := 0; i < 4; i++ {
		if !l.Allow(fmt.Sprintf("owned-%d", i)) {
			t.Fatalf("owned-%d should be allowed", i)
		}
	}
	// Exhaust the overflow quota with fresh Allow keys.
	if !l.Allow("fresh-a") || !l.Allow("fresh-b") {
		t.Fatal("first overflow admissions should pass")
	}
	if l.Allow("fresh-c") {
		t.Fatal("overflow quota exhausted: fresh key admitted")
	}
	// A brand-new IP+path pair draws on the same exhausted overflow.
	if d := l.Inspect(context.Background(), req("9.9.9.9", "/new")); d.Action != core.ActionRateLimit {
		t.Fatalf("new pair on exhausted overflow: got %v, want rate_limit", d.Action)
	}
	// Pre-cap buckets keep their remaining token exactly.
	if !l.Allow("owned-0") {
		t.Fatal("owned bucket lost its remaining quota to overflow traffic")
	}
	if l.Allow("owned-0") {
		t.Fatal("owned bucket admitted past its limit")
	}
	if got := l.Len(); got != 4 {
		t.Fatalf("Len = %d, want cap 4 (overflow is not stored in the map)", got)
	}

	// Reverse order: overflow spent via Inspect blocks fresh Allow keys.
	l2, _ := newTestLimiter(2, time.Hour)
	l2.maxBuckets = 4
	for i := 0; i < 4; i++ {
		l2.Allow(fmt.Sprintf("owned-%d", i))
	}
	if !inspectAllowed(l2, "8.8.8.8", "/a") || !inspectAllowed(l2, "8.8.4.4", "/b") {
		t.Fatal("overflow Inspect admissions should pass")
	}
	if inspectAllowed(l2, "8.8.1.1", "/c") {
		t.Fatal("overflow Inspect admitted past quota")
	}
	if l2.Allow("fresh") {
		t.Fatal("fresh Allow key admitted after Inspect spent the overflow quota")
	}
}

// The overflow bucket refills like any other: half a window earns
// half its quota for fresh keys, a full idle window restores it.
func TestBoundsOverflowRefillsOverWindow(t *testing.T) {
	l, clock := newTestLimiter(2, 64*time.Second)
	l.maxBuckets = 2
	l.Allow("owned-a")
	l.Allow("owned-b")
	if !l.Allow("fresh-a") || !l.Allow("fresh-b") || l.Allow("fresh-c") {
		t.Fatal("overflow should admit exactly limit fresh keys")
	}
	clock.advance(32 * time.Second) // half window: one token back
	if !l.Allow("fresh-d") {
		t.Fatal("overflow did not refill after half window")
	}
	if l.Allow("fresh-e") {
		t.Fatal("overflow refilled more than half its quota")
	}
	clock.advance(64 * time.Second) // full idle window: quota restored
	if !l.Allow("fresh-f") || !l.Allow("fresh-g") || l.Allow("fresh-h") {
		t.Fatal("overflow quota not restored after full window")
	}
}

// Equivalent IP spellings canonicalise to one bucket key, and IPv6
// clients group by /64: host-bit rotation inside a delegated prefix
// cannot mint fresh quotas, while a neighbouring /64 is independent.
func TestBoundsNormalizeIPTable(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "unknown"},
		{"   ", "unknown"},
		{"1.2.3.4", "1.2.3.4"},
		{"  1.2.3.4  ", "1.2.3.4"},
		{"::ffff:1.2.3.4", "1.2.3.4"},   // IPv4-mapped
		{"::ffff:0102:0304", "1.2.3.4"}, // IPv4-mapped, hex form
		{"1.2.3.4%eth0", "1.2.3.4"},     // zone suffix stripped
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:0DB8:0001:0002:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:1234:5678:9abc:def0", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"}, // neighbouring /64 differs
		{"fe80::1%eth0", "fe80::/64"},
		{"::1", "::/64"},
		{"not-an-ip", "not-an-ip"}, // unparseable: verbatim, hashed later if long
	} {
		if got := normalizeIP(tc.in); got != tc.want {
			t.Errorf("normalizeIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBoundsIPv6RotationWithin64OneBucket(t *testing.T) {
	l, _ := newTestLimiter(5, time.Hour)
	allowed := 0
	for i := 0; i < 1000; i++ {
		ip := fmt.Sprintf("2001:db8:1:2:%x:%x:%x:%x", i, i*7&0xffff, i*13&0xffff, i*29&0xffff)
		if inspectAllowed(l, ip, "/") {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("/64 rotation admitted %d, want limit 5", allowed)
	}
	// One per-IP bucket + one per-IP+path bucket for the whole /64:
	// rotation allocated nothing per address.
	if got := l.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2 (one /64, one path)", got)
	}
	// Each distinct /64 gets its own quota and its own pair of buckets.
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("2001:db8:%x:%x::1", i+1, i+1)
		if !inspectAllowed(l, ip, "/") {
			t.Fatalf("distinct /64 %s rejected", ip)
		}
	}
	if got := l.Len(); got != 2+10*2 {
		t.Fatalf("Len = %d, want %d", got, 2+10*2)
	}
}

// Path spellings that reach the same handler canonicalise to one
// bucket key; reserved-character encodings and case differences do
// not merge (they may route differently upstream).
func TestBoundsNormalizePathTable(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "/"},
		{"/", "/"},
		{"//", "/"},
		{"login", "/login"},
		{"/login/", "/login"},
		{"//login", "/login"},
		{"/./login", "/login"},
		{"/x/../login", "/login"},
		{"/../login", "/login"},
		{"/a/b/../../c", "/c"},
		{"/a//b///c/", "/a/b/c"},
		{"/%6cogin", "/login"},         // percent-encoded unreserved
		{"/%6C%6f%67%69%6e", "/login"}, // hex case-insensitive
		{"/%2e/login", "/login"},       // encoded dot segment
		{"/a/%2e%2e/login", "/login"},  // encoded dot-dot segment
		{"/login?next=/admin", "/login"},
		{"/login#frag", "/login"},
		{"/login%7e", "/login~"},         // ~ is unreserved
		{"/%2flogin", "/%2flogin"},       // encoded slash stays encoded
		{"/login%3fx=1", "/login%3fx=1"}, // encoded ? is not a query
		{"/Login", "/Login"},             // case preserved
	} {
		if got := normalizePath(tc.in); got != tc.want {
			t.Errorf("normalizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if normalizePath("/Login") == normalizePath("/login") {
		t.Fatal("case variants must not merge into one bucket")
	}
	if normalizePath("/%2flogin") == normalizePath("/login") {
		t.Fatal("encoded-slash path must not merge with /login")
	}
}

// A spray of /login spellings from one IP allocates exactly one
// per-path bucket and admits exactly the limit — the bucket count
// proves the path dimension merged, not just the per-IP cap.
func TestBoundsPathVariantSprayOneBucket(t *testing.T) {
	l, _ := newTestLimiter(3, time.Hour)
	variants := []string{"/login", "//login", "/login/", "/./login", "/%6cogin"}
	for i := 1; i <= 200; i++ {
		variants = append(variants,
			strings.Repeat("/", i)+"login",
			fmt.Sprintf("/login?x=%d", i),
			fmt.Sprintf("/seg%d/../login", i),
			strings.Repeat("/.", i)+"/login",
			"/login"+strings.Repeat("/", i),
		)
	}
	allowed := 0
	for _, p := range variants {
		if inspectAllowed(l, "1.2.3.4", p) {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("path variant spray admitted %d, want limit 3", allowed)
	}
	if got := l.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2 (one IP bucket, one path bucket)", got)
	}
	// Genuinely distinct paths still get distinct buckets.
	for i := 0; i < 5; i++ {
		inspectAllowed(l, "5.6.7.8", fmt.Sprintf("/distinct-%d", i))
	}
	if got := l.Len(); got != 2+1+5 {
		t.Fatalf("Len = %d, want %d", got, 2+1+5)
	}
}

// Stored keys are length-bounded at the exact threshold: a key whose
// namespaced form fits is stored verbatim, one byte over is hashed;
// distinct long keys sharing a long prefix stay distinct buckets.
func TestBoundsStoredKeyLengthBoundary(t *testing.T) {
	l, _ := newTestLimiter(1, time.Hour)
	fits := strings.Repeat("a", maxStoredKeyLen-len("key:"))
	over := strings.Repeat("a", maxStoredKeyLen-len("key:")+1)
	if !l.Allow(fits) || !l.Allow(over) {
		t.Fatal("boundary keys should be allowed")
	}
	if _, ok := l.buckets["key:"+fits]; !ok {
		t.Fatal("key at the length bound should be stored verbatim")
	}
	hashed := 0
	for key := range l.buckets {
		if len(key) > maxStoredKeyLen {
			t.Fatalf("stored key length %d exceeds bound %d", len(key), maxStoredKeyLen)
		}
		if strings.HasPrefix(key, "h:") {
			hashed++
			if len(key) != len("h:")+64 { // SHA-256 hex digest
				t.Fatalf("hashed key length %d, want %d", len(key), len("h:")+64)
			}
		}
	}
	if hashed != 1 {
		t.Fatalf("hashed keys = %d, want 1", hashed)
	}
	// Same long key shares its bucket; a long key differing only at
	// the tail is a different bucket, not a prefix collision.
	if l.Allow(over) {
		t.Fatal("same long key admitted past limit 1")
	}
	if !l.Allow(over + "b") {
		t.Fatal("distinct long key should have its own bucket")
	}
}

// Cleanup expiry is exact at the window boundary: idle for a hair
// under one window survives, idle for exactly one window is removed,
// and the recreated bucket starts with a full burst.
func TestBoundsCleanupWindowBoundaryExact(t *testing.T) {
	l, clock := newTestLimiter(2, time.Minute)
	if !l.Allow("k") || !l.Allow("k") || l.Allow("k") {
		t.Fatal("setup: key should exhaust at limit 2")
	}
	clock.advance(time.Minute - time.Nanosecond)
	if removed := l.Cleanup(); removed != 0 {
		t.Fatalf("Cleanup just before window: removed %d, want 0", removed)
	}
	if got := l.Len(); got != 1 {
		t.Fatalf("Len before boundary = %d, want 1", got)
	}
	clock.advance(time.Nanosecond) // idle exactly one window
	if removed := l.Cleanup(); removed != 1 {
		t.Fatalf("Cleanup at window boundary: removed %d, want 1", removed)
	}
	if got := l.Len(); got != 0 {
		t.Fatalf("Len after boundary cleanup = %d, want 0", got)
	}
	if !l.Allow("k") || !l.Allow("k") || l.Allow("k") {
		t.Fatal("recreated bucket should start with a full burst of 2")
	}
}

// Partial expiry: only buckets idle for a full window are reclaimed;
// a recently active bucket keeps its exact token state (it is neither
// reset to full nor dropped).
func TestBoundsCleanupPartialExpiryKeepsActiveState(t *testing.T) {
	l, clock := newTestLimiter(2, 64*time.Second)
	l.Allow("stale")
	clock.advance(60 * time.Second)
	if !l.Allow("active") || !l.Allow("active") || l.Allow("active") {
		t.Fatal("setup: active key should exhaust at limit 2")
	}
	clock.advance(4 * time.Second) // stale idle 64s, active idle 4s
	if removed := l.Cleanup(); removed != 1 {
		t.Fatalf("Cleanup removed %d, want 1 (only the stale bucket)", removed)
	}
	if got := l.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1", got)
	}
	// Active bucket retained with 0.125 tokens refilled: still limited.
	// Had it been recreated, this would pass with a full burst.
	if l.Allow("active") {
		t.Fatal("active bucket was reset instead of retained")
	}
	clock.advance(28 * time.Second) // total refill since exhaust: 1 token
	if !l.Allow("active") {
		t.Fatal("active bucket did not refill on schedule")
	}
	if l.Allow("active") {
		t.Fatal("active bucket refilled past one token")
	}
}

// A bucket kept busy past its window is never reclaimed mid-use:
// expiry is measured from last access, not from creation. Once it
// finally goes idle for a full window it is removed.
func TestBoundsActiveBucketSurvivesPastWindow(t *testing.T) {
	l, clock := newTestLimiter(2, 64*time.Second)
	l.Allow("k")
	l.Allow("k")
	for i := 0; i < 20; i++ {
		clock.advance(16 * time.Second)
		l.Allow("k") // admitted or not, this is an access
		if removed := l.Cleanup(); removed != 0 {
			t.Fatalf("step %d: busy bucket reclaimed", i)
		}
	}
	if got := l.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1", got)
	}
	clock.advance(64 * time.Second)
	if removed := l.Cleanup(); removed != 1 {
		t.Fatalf("Cleanup after full idle window: removed %d, want 1", removed)
	}
}

// Opportunistic sweeping starts only above sweepThreshold buckets:
// at exactly the threshold idle buckets survive an operation, one
// bucket over it the next operation reclaims them all.
func TestBoundsSweepThresholdBoundary(t *testing.T) {
	l, clock := newTestLimiter(5, time.Minute)
	for i := 0; i < sweepThreshold; i++ {
		l.Allow(fmt.Sprintf("key-%d", i))
	}
	clock.advance(2 * time.Minute) // everything idle past the window
	l.Allow("new-a")               // map at threshold: no sweep yet
	if got := l.Len(); got != sweepThreshold+1 {
		t.Fatalf("Len at threshold = %d, want %d", got, sweepThreshold+1)
	}
	l.Allow("new-b") // over threshold: sweep reclaims the idle buckets
	if got := l.Len(); got != 2 {
		t.Fatalf("Len after sweep = %d, want 2 (new-a, new-b)", got)
	}
}

// Sweeps are throttled to once per window/4 so a large map is not
// rescanned on every request under attack — even when buckets have
// crossed the idle boundary in the meantime. The first operation
// after the throttle interval reclaims them.
func TestBoundsSweepThrottled(t *testing.T) {
	const window = 80 * time.Second
	l, clock := newTestLimiter(5, window)
	const fill = sweepThreshold + 6
	for i := 0; i < fill; i++ {
		l.Allow(fmt.Sprintf("key-%d", i))
	}
	clock.advance(70 * time.Second)
	l.Allow("trigger-1") // sweep runs (nothing idle a full window yet)
	if got := l.Len(); got != fill+1 {
		t.Fatalf("Len = %d, want %d", got, fill+1)
	}
	clock.advance(10 * time.Second) // originals now idle exactly one window
	l.Allow("trigger-2")            // but last sweep was 10s ago (< window/4)
	if got := l.Len(); got != fill+2 {
		t.Fatalf("throttled sweep reclaimed early: Len = %d, want %d", got, fill+2)
	}
	clock.advance(10 * time.Second) // throttle interval elapsed
	l.Allow("trigger-3")
	if got := l.Len(); got != 3 {
		t.Fatalf("Len after unthrottled sweep = %d, want 3 (triggers only)", got)
	}
}

// Expiry frees cap space: after Cleanup reclaims a full map, new keys
// own buckets again instead of sharing overflow, and the overflow
// bucket itself has refilled during the idle window.
func TestBoundsExpiryFreesCapSpace(t *testing.T) {
	l, clock := newTestLimiter(1, time.Minute)
	l.maxBuckets = 4
	for i := 0; i < 4; i++ {
		l.Allow(fmt.Sprintf("owned-%d", i))
	}
	if !l.Allow("overflow-a") || l.Allow("overflow-b") {
		t.Fatal("setup: overflow should admit exactly one fresh key")
	}
	clock.advance(time.Minute)
	if removed := l.Cleanup(); removed != 4 {
		t.Fatalf("Cleanup removed %d, want 4", removed)
	}
	for i := 0; i < 4; i++ {
		if !l.Allow(fmt.Sprintf("new-%d", i)) {
			t.Fatalf("new-%d should own a bucket after reclamation", i)
		}
	}
	if got := l.Len(); got != 4 {
		t.Fatalf("Len = %d, want cap 4 refilled", got)
	}
	if !l.Allow("overflow-c") {
		t.Fatal("overflow bucket did not refill during the idle window")
	}
	if l.Allow("overflow-d") {
		t.Fatal("overflow admitted past its refilled quota")
	}
}

// The same recovery happens without an explicit Cleanup: once the
// map is over the sweep threshold and buckets expire, normal traffic
// reclaims the space and new keys own buckets again.
func TestBoundsOpportunisticSweepFreesCapSpace(t *testing.T) {
	l, clock := newTestLimiter(1, time.Minute)
	l.maxBuckets = sweepThreshold + 76
	for i := 0; i < l.maxBuckets; i++ {
		l.Allow(fmt.Sprintf("key-%d", i))
	}
	if !l.Allow("overflow-a") || l.Allow("overflow-b") {
		t.Fatal("setup: overflow should admit exactly one fresh key")
	}
	clock.advance(time.Minute)
	if !l.Allow("after-expiry") {
		t.Fatal("first key after expiry should be admitted")
	}
	if got := l.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1 (idle map swept by normal traffic)", got)
	}
	for i := 0; i < l.maxBuckets-1; i++ {
		if !l.Allow(fmt.Sprintf("new-%d", i)) {
			t.Fatalf("new-%d should own a bucket after sweep", i)
		}
	}
	if got := l.Len(); got != l.maxBuckets {
		t.Fatalf("Len = %d, want cap %d refilled", got, l.maxBuckets)
	}
	if !l.Allow("overflow-c") || l.Allow("overflow-d") {
		t.Fatal("overflow quota wrong after sweep recovery")
	}
}

// Degenerate inputs allocate nothing: a disabled limiter, an empty
// Allow key, and a nil request context never create buckets, so they
// cannot be used to churn the map either.
func TestBoundsDegenerateInputsAllocateNothing(t *testing.T) {
	disabled := New(0, time.Minute)
	for i := 0; i < 100; i++ {
		disabled.Allow(fmt.Sprintf("key-%d", i))
		inspectAllowed(disabled, "1.2.3.4", "/")
	}
	if got := disabled.Len(); got != 0 {
		t.Fatalf("disabled limiter Len = %d, want 0", got)
	}
	if removed := disabled.Cleanup(); removed != 0 {
		t.Fatalf("disabled Cleanup removed %d, want 0", removed)
	}

	l, _ := newTestLimiter(1, time.Minute)
	if l.Allow("") {
		t.Fatal("empty key must never be allowed")
	}
	if d := l.Inspect(context.Background(), nil); d.Action != core.ActionAllow {
		t.Fatalf("nil context: got %v, want allow", d.Action)
	}
	if got := l.Len(); got != 0 {
		t.Fatalf("Len = %d, want 0 (no allocation for degenerate inputs)", got)
	}
}
