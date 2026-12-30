package ratelimit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Benchmarks for the per-request hot path. The limiter is sized so
// no benchmark run exhausts its buckets (rejection formatting is a
// different, cold path); what is measured is the allow path every
// legitimate request pays: IP/path normalisation, two bucket
// lookups, refill arithmetic, all under the mutex.

var benchSink core.Decision
var benchBoolSink bool
var benchStrSink string

// Same IP + same clean path every time: the steady state for a
// popular endpoint behind a NAT / health checker.
func BenchmarkInspectSameIPPath(b *testing.B) {
	l := New(1<<30, time.Minute)
	rc := req("203.0.113.7", "/api/v1/search")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink = l.Inspect(ctx, rc)
	}
}

// Distinct paths from one IP: each iteration creates a fresh
// ip+path bucket (map insert + bucket allocation). Paths cycle
// through a pre-built set so key construction stays out of the
// measurement; the set is large enough that inserts dominate but
// small enough to stay under the bucket cap across reruns of the
// benchmark body. Note the testing framework may run the body
// several times while calibrating b.N, so later runs increasingly
// hit existing buckets — read this as a mixed insert/lookup cost.
func BenchmarkInspectDistinctPaths(b *testing.B) {
	l := New(1<<30, time.Minute)
	paths := make([]string, 8192)
	for i := range paths {
		paths[i] = fmt.Sprintf("/api/v1/items/%d", i)
	}
	rc := req("203.0.113.7", "")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rc.Path = paths[i&(len(paths)-1)]
		benchSink = l.Inspect(ctx, rc)
	}
}

// Allow on an existing key: the low-level quota hot path.
func BenchmarkAllowExistingKey(b *testing.B) {
	l := New(1<<30, time.Minute)
	l.Allow("login:alice@example.com")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchBoolSink = l.Allow("login:alice@example.com")
	}
}

// Path normalisation alone: clean paths should be allocation-free
// pass-throughs; encoded/dirty spellings pay for canonicalisation.
func BenchmarkNormalizePathClean(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchStrSink = normalizePath("/api/v1/search")
	}
}

func BenchmarkNormalizePathDirty(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchStrSink = normalizePath("//api/./v1/%73earch/")
	}
}

func BenchmarkNormalizeIPV4(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchStrSink = normalizeIP("203.0.113.7")
	}
}

func BenchmarkNormalizeIPV6(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchStrSink = normalizeIP("2001:db8:85a3::8a2e:370:7334")
	}
}
