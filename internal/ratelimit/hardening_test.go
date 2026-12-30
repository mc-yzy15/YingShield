package ratelimit

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Path spellings reaching the same handler must share one per-path
// bucket; otherwise /login variants each mint a fresh quota.
func TestPathVariationSharesBucket(t *testing.T) {
	l, _ := newTestLimiter(2, time.Minute)
	variants := []string{"/login", "//login", "/login/", "/./login", "/%6cogin", "/x/../login"}
	allowed := 0
	for _, p := range variants {
		if l.Inspect(context.Background(), req("1.2.3.4", p)).Action.String() == "allow" {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("path variants admitted %d, want exactly limit 2", allowed)
	}
}

// IPv6 rotation inside a /64 and equivalent spellings must not mint
// fresh per-IP quotas.
func TestIPNormalizationSharesBucket(t *testing.T) {
	l, _ := newTestLimiter(2, time.Minute)
	ips := []string{
		"2001:db8:1:2::1",
		"2001:0db8:0001:0002:ffff::99", // same /64, expanded spelling
		"2001:db8:1:2::2",
	}
	allowed := 0
	for _, ip := range ips {
		if l.Inspect(context.Background(), req(ip, "/")).Action.String() == "allow" {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("IPv6 /64 rotation admitted %d, want 2", allowed)
	}
	// A different /64 gets its own quota.
	if d := l.Inspect(context.Background(), req("2001:db8:9:9::1", "/")); d.Action.String() != "allow" {
		t.Fatalf("different /64: got %v, want allow", d.Action)
	}
	// IPv4-mapped IPv6 shares the IPv4 bucket.
	l2, _ := newTestLimiter(1, time.Minute)
	l2.Inspect(context.Background(), req("1.2.3.4", "/"))
	if d := l2.Inspect(context.Background(), req("::ffff:1.2.3.4", "/")); d.Action.String() != "rate_limit" {
		t.Fatalf("v4-mapped: got %v, want rate_limit", d.Action)
	}
}

// Key explosion: distinct IPs/paths/keys inside one window must not
// grow the map past the cap, and overflow keys stay rate limited.
func TestBucketCapAndOverflow(t *testing.T) {
	l, _ := newTestLimiter(3, time.Hour)
	l.maxBuckets = 64
	for i := 0; i < 5000; i++ {
		l.Inspect(context.Background(),
			req(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&0xff, i&0xff),
				fmt.Sprintf("/p%d", i)))
		l.Allow(fmt.Sprintf("key-%d", i))
	}
	if got := l.Len(); got > 64 {
		t.Fatalf("buckets grew to %d, cap is 64", got)
	}
	// New keys after the cap share the overflow bucket (limit 3):
	// the first few may pass, then they are limited, never unlimited.
	allowed := 0
	for i := 0; i < 100; i++ {
		if l.Allow(fmt.Sprintf("fresh-%d", i)) {
			allowed++
		}
	}
	if allowed > 3 {
		t.Fatalf("overflow admitted %d fresh keys, want <= limit 3", allowed)
	}
}

// Attacker-controlled long paths/keys must not be stored verbatim.
func TestLongKeysHashed(t *testing.T) {
	l, _ := newTestLimiter(5, time.Minute)
	long := "/" + strings.Repeat("a", 8192)
	l.Inspect(context.Background(), req("1.2.3.4", long))
	l.Allow(strings.Repeat("k", 8192))
	for key := range l.buckets {
		if len(key) > maxStoredKeyLen {
			t.Fatalf("stored key length %d exceeds bound %d", len(key), maxStoredKeyLen)
		}
	}
}

// Fairness under concurrency with many distinct keys: exact per-key
// admission, no cross-key leakage, race detector clean.
func TestConcurrentDistinctKeysFair(t *testing.T) {
	const keys = 20
	const limit = 10
	l := New(limit, time.Hour)
	var perKey [keys]atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < 40; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				k := (w + i) % keys
				if l.Allow(fmt.Sprintf("acct-%d", k)) {
					perKey[k].Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	for k := 0; k < keys; k++ {
		if got := perKey[k].Load(); got != limit {
			t.Fatalf("key %d admitted %d, want exactly %d", k, got, limit)
		}
	}
}
