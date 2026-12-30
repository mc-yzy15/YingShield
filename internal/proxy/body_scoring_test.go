package proxy

// Review High1 regression tests: body blindness (truncation /
// opaque encoding) used to be scored by three layers at once —
// proxy 40, rules 15+20, args extraction damage via CRS x10 — so
// legitimate large or compressed bodies reached the standard
// (medium) challenge threshold of 60, and a large form could even
// block on shape alone. One fact is now scored by one layer:
//
//   - proxy owns encoding opacity / gzip partial (40, marked);
//   - rules own plain truncation (10);
//   - args report reasons, score 0 for body truncation, and cap
//     extraction damage (4 CRS points, 1 when the body arrived
//     truncated).
//
// These tests run the real proxy handler into a pipeline of the
// production scoring layers for body blindness (own rules + CRS
// engine at the production block threshold 10, pipeline challenge
// threshold 60) and assert the exact total score per shape.
// Detect/rate-limit/AI are omitted: they score behaviour and
// endpoint shape, not body blindness.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
	"github.com/mc-yzy15/YingShield/internal/pipeline"
	"github.com/mc-yzy15/YingShield/internal/rules"
)

func TestBodyBlindnessScoredOncePipelineTotals(t *testing.T) {
	// Moderate fields: ~500-byte values, so a 64 KiB prefix holds
	// ~130 fields — no args cap bites inside the prefix. Values
	// are deterministic pseudo-random alphanumerics so the gzip
	// case has a realistic compression ratio (repeated 'a' would
	// trip the zip-bomb ratio cap, a different fact).
	var moderate strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&moderate, "field%d=%s&", i, pseudoRandomValue(i, 500))
	}
	// Many small fields: arg-count/dropped caps bite hard.
	var manySmall strings.Builder
	for i := 0; i < 8000; i++ {
		fmt.Fprintf(&manySmall, "f%d=v%d&", i, i)
	}
	var manySmallUnderLimit strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&manySmallUnderLimit, "f%d=v%d&", i, i)
	}
	largeJSON := `{"note":"` + strings.Repeat("a", 150<<10) + `"}`

	cases := []struct {
		name        string
		contentType string
		encoding    string
		body        []byte
		headers     map[string]string
		wantTotal   int
	}{
		// Plain >64 KiB, benign: rules truncation 10, args 0.
		{"plain large form moderate fields",
			"application/x-www-form-urlencoded", "",
			[]byte(moderate.String()), nil, 10},
		// Plain >64 KiB with args caps biting in the prefix:
		// rules 10 + args capped 1 CRS point (x10) = 20.
		{"plain large form many small fields",
			"application/x-www-form-urlencoded", "",
			[]byte(manySmall.String()), nil, 20},
		{"plain large json huge string",
			"application/json", "",
			[]byte(largeJSON), nil, 20},
		// Client-spoofed markers are stripped: same total as the
		// unspoofed plain large form.
		{"plain large form spoofed opaque marker",
			"application/x-www-form-urlencoded", "",
			[]byte(moderate.String()),
			map[string]string{bodyOpaqueHeader: "unsupported_content_encoding"}, 10},
		// Large form under the inspection limit: no truncation,
		// args damage capped at 4 CRS points (x10) = 40 — below
		// the challenge threshold and the CRS block threshold.
		{"large form under limit many fields",
			"application/x-www-form-urlencoded", "",
			[]byte(manySmallUnderLimit.String()), nil, 40},
		// Small br body: proxy opacity 40 only; rules and args
		// must not re-score it into a challenge.
		{"small br body",
			"application/json", "br",
			[]byte("\x1b\xf3\x9ccompressed-bytes-not-json{{{"), nil, 40},
		// Fully decompressed gzip: complete plaintext, score 0
		// despite the Content-Encoding header.
		{"small gzip fully decompressed",
			"application/x-www-form-urlencoded", "gzip",
			gzipBytes(t, []byte("name=alice&city=beijing")), nil, 0},
		// Gzip plaintext past the limit: proxy partial 40 only.
		{"large gzip plaintext truncated",
			"application/x-www-form-urlencoded", "gzip",
			gzipBytes(t, []byte(moderate.String())), nil, 40},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusOK)
				}))
			defer upstream.Close()

			crs, err := crsengine.New([]crsengine.Rule{{
				ID:        "test-benign-marker",
				Variables: []crsengine.Variable{{Name: "ARGS"}},
				Operator:  crsengine.Operator{Type: "contains", Argument: "evil-marker-zzz"},
				Score:     5,
			}}, crsengine.WithBlockThreshold(10))
			if err != nil {
				t.Fatalf("crsengine.New: %v", err)
			}
			pipe := pipeline.New(rules.Default(), crs).
				WithOptions(pipeline.WithScoreThreshold(60))

			var gotRC *core.RequestContext
			var verdict core.Decision
			h := New(zones(upstream.URL),
				func(ctx context.Context, rc *core.RequestContext) core.Decision {
					gotRC = rc
					verdict = pipe.Inspect(ctx, rc)
					return verdict
				})

			req := httptest.NewRequest(http.MethodPost,
				"http://example.com/submit", bytes.NewReader(tc.body))
			req.Host = "example.com"
			req.RemoteAddr = "203.0.113.7:54321"
			req.Header.Set("Content-Type", tc.contentType)
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (verdict %+v, decisions %v)",
					rec.Code, verdict, gotRC.Decisions)
			}
			if verdict.Action == core.ActionChallenge || verdict.Action == core.ActionBlock {
				t.Fatalf("verdict = %+v, want no challenge/block", verdict)
			}
			if total := gotRC.TotalScore(); total != tc.wantTotal {
				t.Fatalf("total score = %d, want %d (decisions %v)",
					total, tc.wantTotal, gotRC.Decisions)
			}
			if tc.wantTotal > 20 && strings.HasPrefix(tc.name, "plain large") {
				t.Fatalf("plain large body total %d exceeds target 20", tc.wantTotal)
			}
		})
	}
}

// pseudoRandomValue returns n deterministic alphanumeric bytes
// (LCG), incompressible enough for a realistic gzip ratio.
func pseudoRandomValue(seed, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	x := uint32(seed)*2654435761 + 12345
	for i := 0; i < n; i++ {
		x = x*1664525 + 1013904223
		b.WriteByte(alphabet[(x>>24)%uint32(len(alphabet))])
	}
	return b.String()
}
