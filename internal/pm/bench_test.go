package pm

// Complementary benchmarks and correctness tests for the Aho-Corasick
// matcher. pm_test.go already covers the basic overlapping, empty and
// Unicode cases plus a first set of benchmarks; this file adds a
// brute-force oracle check for overlapping matches, sharper empty and
// Unicode edge cases, and paired 512-pattern benchmarks against a
// strings.Contains loop over identical corpora.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// --- Correctness: overlapping patterns ---

// bruteForceMatches enumerates every occurrence of every pattern with
// strings.Index, advancing one byte at a time so self-overlapping
// occurrences are all found. Results are sorted the way FindAll
// documents: end offset ascending, then pattern length descending.
// (Equal end and equal length would mean equal text slices, hence the
// same pattern, so no further tie-break is needed.)
func bruteForceMatches(patterns []string, text string) []Match {
	var out []Match
	for i, p := range patterns {
		for from := 0; from+len(p) <= len(text); {
			j := strings.Index(text[from:], p)
			if j < 0 {
				break
			}
			start := from + j
			out = append(out, Match{Pattern: p, Index: i, Start: start, End: start + len(p)})
			from = start + 1
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].End != out[b].End {
			return out[a].End < out[b].End
		}
		return len(out[a].Pattern) > len(out[b].Pattern)
	})
	return out
}

func TestOverlappingAgainstBruteForce(t *testing.T) {
	cases := []struct {
		patterns []string
		text     string
	}{
		// Suffix/prefix chains: several patterns end at the same byte.
		{[]string{"ababa", "aba", "ba", "a"}, "xababa"},
		// Self-overlapping pattern: "aaa" occurs 3 times in "aaaaa".
		{[]string{"aaa"}, "aaaaa"},
		// Nested suffixes plus a pattern that never matches.
		{[]string{"abcd", "bcd", "cd", "d", "xyz"}, "abcdabcd"},
		// Classic CRS-flavoured overlaps.
		{[]string{"select", "elect", "lec", "union select"}, "union select select"},
		// Single-rune patterns interleaved with longer ones.
		{[]string{"a", "aa", "aaa", "aaaa"}, "aaaaaa"},
	}
	for _, tc := range cases {
		m := mustNew(t, tc.patterns)
		got := m.FindAll(tc.text, 0)
		want := bruteForceMatches(tc.patterns, tc.text)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("patterns %q text %q:\n got %+v\nwant %+v", tc.patterns, tc.text, got, want)
		}
		// A limit must return a strict prefix of the unlimited result.
		if len(want) > 1 {
			limited := m.FindAll(tc.text, len(want)-1)
			if fmt.Sprint(limited) != fmt.Sprint(want[:len(want)-1]) {
				t.Errorf("patterns %q text %q: limit prefix = %+v, want %+v",
					tc.patterns, tc.text, limited, want[:len(want)-1])
			}
		}
	}
}

// --- Correctness: empty pattern / empty list / empty text ---

func TestEmptyPatternAndTextEdges(t *testing.T) {
	// An empty pattern is rejected wherever it sits in the list, and
	// the error names its index.
	for _, patterns := range [][]string{{""}, {"ok", ""}, {"", "ok"}, {"a", "b", ""}} {
		m, err := New(patterns)
		if !errors.Is(err, ErrEmptyPattern) {
			t.Errorf("New(%q) err = %v, want ErrEmptyPattern", patterns, err)
		}
		if m != nil {
			t.Errorf("New(%q) returned a matcher alongside the error", patterns)
		}
	}

	// An empty pattern list (nil or not) is valid and matches nothing,
	// including empty text.
	for _, patterns := range [][]string{nil, {}} {
		m := mustNew(t, patterns)
		if m.Len() != 0 || m.Match("") || m.Match("anything") || m.MatchBytes(nil) {
			t.Errorf("empty matcher (patterns %q) matched something", patterns)
		}
		if got := m.FindAll("anything", 0); got != nil {
			t.Errorf("empty matcher FindAll = %+v, want nil", got)
		}
		if _, ok := m.FindFirst("anything"); ok {
			t.Error("empty matcher FindFirst reported a match")
		}
	}

	// Non-empty patterns never match empty text.
	m := mustNew(t, []string{"a", "瀛盾"})
	if m.Match("") || m.MatchBytes([]byte{}) || m.FindAll("", 0) != nil {
		t.Error("non-empty patterns matched empty text")
	}
	if _, ok := m.FindFirst(""); ok {
		t.Error("FindFirst on empty text reported a match")
	}
}

// --- Correctness: Unicode ---

func TestUnicodeEdges(t *testing.T) {
	// Byte offsets stay exact when multibyte runes precede the match,
	// including a 4-byte emoji and a combining sequence.
	text := "🛡e\u0301瀛盾x"
	m := mustNew(t, []string{"瀛盾", "🛡"})
	got := m.FindAll(text, 0)
	if len(got) != 2 {
		t.Fatalf("FindAll(%q) = %+v, want 2 matches", text, got)
	}
	for _, match := range got {
		if text[match.Start:match.End] != match.Pattern {
			t.Errorf("offsets wrong: %+v slices %q", match, text[match.Start:match.End])
		}
	}
	// 🛡 is 4 bytes, then "e" + combining acute is 1+2 bytes.
	if got[1].Start != 7 || got[1].End != 13 {
		t.Errorf("瀛盾 offsets = [%d,%d), want [7,13)", got[1].Start, got[1].End)
	}

	// Matching is rune-wise with no Unicode normalization: a
	// precomposed é (U+00E9) does not match e + combining acute, and
	// vice versa.
	if mustNew(t, []string{"\u00e9"}).Match("e\u0301") {
		t.Error("precomposed pattern matched decomposed text (unexpected normalization)")
	}
	if mustNew(t, []string{"e\u0301"}).Match("\u00e9") {
		t.Error("decomposed pattern matched precomposed text (unexpected normalization)")
	}

	// Overlapping multibyte patterns: 瀛盾瀛 contains 瀛 twice and
	// 瀛盾 once, with byte offsets on rune boundaries.
	multi := mustNew(t, []string{"瀛", "瀛盾"})
	got = multi.FindAll("瀛盾瀛", 0)
	want := []Match{
		{Pattern: "瀛", Index: 0, Start: 0, End: 3},
		{Pattern: "瀛盾", Index: 1, Start: 0, End: 6},
		{Pattern: "瀛", Index: 0, Start: 6, End: 9},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("multibyte overlap = %+v, want %+v", got, want)
	}
}

func TestUnicodeCaseFoldingEdges(t *testing.T) {
	// Greek sigma: Σ, σ and final ς share one SimpleFold cycle.
	m := mustNew(t, []string{"Σ"}, WithCaseInsensitive(true))
	for _, text := range []string{"Σ", "σ", "ς", "xςy"} {
		if !m.Match(text) {
			t.Errorf("Σ pattern did not fold-match %q", text)
		}
	}
	// Turkish dotted capital İ (U+0130) has no simple fold to i:
	// simple folding must not invent one.
	turkish := mustNew(t, []string{"i"}, WithCaseInsensitive(true))
	if turkish.Match("İ") {
		t.Error("i pattern fold-matched İ; simple folding should not do that")
	}
	if !turkish.Match("I") {
		t.Error("i pattern did not fold-match I")
	}
}

// --- Benchmarks: 512 patterns, Aho-Corasick vs strings.Contains loop ---

// bench512Corpus builds 512 distinct CRS-flavoured phrases and ~8 KiB
// of benign request-like text that contains none of them.
func bench512Corpus() (patterns []string, text string) {
	words := []string{
		"select", "union", "script", "passwd", "admin", "config",
		"backup", "shell", "upload", "eval", "cookie", "token",
		"session", "debug", "proxy", "cache",
	}
	patterns = make([]string, 512)
	for i := range patterns {
		patterns[i] = fmt.Sprintf("%s-%s-%03d", words[i%len(words)], words[(i/len(words))%len(words)], i)
	}
	text = strings.Repeat("GET /index.html?id=12345&lang=zh-CN HTTP/1.1 user-agent mozilla ", 128)
	return patterns, text
}

func containsAny512(patterns []string, text string) bool {
	for _, p := range patterns {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// bench512Pair runs the same boolean question through the automaton
// and through a strings.Contains loop, so the two sub-benchmarks are
// directly comparable: identical patterns, identical text, identical
// expected answer.
func bench512Pair(b *testing.B, text string, want bool) {
	b.Helper()
	patterns, _ := bench512Corpus()
	m, err := New(patterns)
	if err != nil {
		b.Fatal(err)
	}
	if got := m.Match(text); got != want {
		b.Fatalf("setup: Match = %v, want %v (corpus assumption broken)", got, want)
	}
	if got := containsAny512(patterns, text); got != want {
		b.Fatalf("setup: Contains loop = %v, want %v (corpus assumption broken)", got, want)
	}

	b.Run("AhoCorasick", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(text)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if m.Match(text) != want {
				b.Fatal("unexpected result")
			}
		}
	})
	b.Run("ContainsLoop", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(text)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if containsAny512(patterns, text) != want {
				b.Fatal("unexpected result")
			}
		}
	})
}

// No pattern occurs: the Contains loop rescans the whole text 512
// times, the automaton makes one pass. This is the CRS hot path for
// benign traffic.
func Benchmark512PatternsNoMatch(b *testing.B) {
	_, text := bench512Corpus()
	bench512Pair(b, text, false)
}

// The first pattern hits at offset 0: the Contains loop's best case,
// where it stops after a single strings.Contains.
func Benchmark512PatternsEarlyHit(b *testing.B) {
	patterns, text := bench512Corpus()
	bench512Pair(b, patterns[0]+" "+text, true)
}

// Only the last pattern hits, at the very end of the text: the
// Contains loop scans the full text for all 512 patterns before
// succeeding, the automaton still makes one pass.
func Benchmark512PatternsLateHit(b *testing.B) {
	patterns, text := bench512Corpus()
	bench512Pair(b, text+patterns[511], true)
}
