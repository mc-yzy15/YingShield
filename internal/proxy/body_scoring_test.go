package proxy

// Body-blindness scoring tests. Two reviews shaped this:
//
//   - High1 (earlier): blindness was scored by three layers at
//     once — proxy, rules, args extraction damage — so one fact
//     must be scored by exactly one layer (the proxy markers).
//   - 高2 (Codex review): the single score was advisory (40, or
//     10-20 for plain truncation), so content inspection never
//     saw was forwarded fail-open. Blindness now scores 60, the
//     medium challenge threshold: unseen content is challenged,
//     not waved through (WithStrictBodyInspection refuses it
//     outright with 413/415).
//
// Ownership: the proxy owns every blindness fact it can observe
// (plain truncation, opaque encoding, gzip partial — 60, marked);
// rules/args add nothing for the same fact. Args extraction
// damage inside the inspected prefix is a different fact and
// still adds its capped score.
//
// These tests run the real proxy handler into a pipeline of the
// production scoring layers (own rules + CRS engine at the
// production block threshold 10, pipeline challenge threshold
// 60) and assert the exact total score and verdict per shape.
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
		// Plain >64 KiB, benign: proxy truncation 60, args 0.
		{"plain large form moderate fields",
			"application/x-www-form-urlencoded", "",
			[]byte(moderate.String()), nil, 60},
		// Plain >64 KiB with args caps biting in the prefix:
		// proxy 60 + args capped 1 CRS point (x10) = 70.
		{"plain large form many small fields",
			"application/x-www-form-urlencoded", "",
			[]byte(manySmall.String()), nil, 70},
		{"plain large json huge string",
			"application/json", "",
			[]byte(largeJSON), nil, 70},
		// Client-spoofed markers are stripped: same total as the
		// unspoofed plain large form.
		{"plain large form spoofed opaque marker",
			"application/x-www-form-urlencoded", "",
			[]byte(moderate.String()),
			map[string]string{bodyOpaqueHeader: "unsupported_content_encoding"}, 60},
		// Large form under the inspection limit: no truncation,
		// args damage capped at 4 CRS points (x10) = 40 — below
		// the challenge threshold and the CRS block threshold.
		{"large form under limit many fields",
			"application/x-www-form-urlencoded", "",
			[]byte(manySmallUnderLimit.String()), nil, 40},
		// Small br body: proxy opacity 60 only; rules and args
		// must not re-score the same fact on top.
		{"small br body",
			"application/json", "br",
			[]byte("\x1b\xf3\x9ccompressed-bytes-not-json{{{"), nil, 60},
		// Fully decompressed gzip: complete plaintext, score 0
		// despite the Content-Encoding header.
		{"small gzip fully decompressed",
			"application/x-www-form-urlencoded", "gzip",
			gzipBytes(t, []byte("name=alice&city=beijing")), nil, 0},
		// Gzip plaintext past the limit: proxy partial 60 only.
		{"large gzip plaintext truncated",
			"application/x-www-form-urlencoded", "gzip",
			gzipBytes(t, []byte(moderate.String())), nil, 60},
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

			// Blindness at/over the 60 threshold challenges
			// (503 here: no challenge handler wired); fully
			// inspected shapes pass through.
			if tc.wantTotal >= 60 {
				if verdict.Action != core.ActionChallenge {
					t.Fatalf("verdict = %+v, want challenge at total %d (decisions %v)",
						verdict, tc.wantTotal, gotRC.Decisions)
				}
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503 challenge (verdict %+v)",
						rec.Code, verdict)
				}
			} else {
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 (verdict %+v, decisions %v)",
						rec.Code, verdict, gotRC.Decisions)
				}
				if verdict.Action == core.ActionChallenge || verdict.Action == core.ActionBlock {
					t.Fatalf("verdict = %+v, want no challenge/block", verdict)
				}
			}
			if total := gotRC.TotalScore(); total != tc.wantTotal {
				t.Fatalf("total score = %d, want %d (decisions %v)",
					total, tc.wantTotal, gotRC.Decisions)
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
