package pm

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func mustNew(t *testing.T, patterns []string, opts ...Option) *Matcher {
	t.Helper()
	m, err := New(patterns, opts...)
	if err != nil {
		t.Fatalf("New(%q): %v", patterns, err)
	}
	return m
}

func TestOverlapping(t *testing.T) {
	m := mustNew(t, []string{"he", "she", "his", "hers"})
	got := m.FindAll("ushers", 0)
	want := []Match{
		{Pattern: "she", Index: 1, Start: 1, End: 4},
		{Pattern: "he", Index: 0, Start: 2, End: 4},
		{Pattern: "hers", Index: 3, Start: 2, End: 6},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("FindAll = %+v, want %+v", got, want)
	}
	if first, ok := m.FindFirst("ushers"); !ok || first != want[0] {
		t.Fatalf("FindFirst = %+v,%v want %+v", first, ok, want[0])
	}
	if !m.Match("ushers") || m.Match("us") || !m.MatchBytes([]byte("ushers")) {
		t.Fatal("Match/MatchBytes wrong")
	}
	// Limit caps output.
	if got := m.FindAll("ushers", 2); len(got) != 2 {
		t.Fatalf("limit: got %d matches", len(got))
	}
}

func TestSuffixChain(t *testing.T) {
	m := mustNew(t, []string{"a", "aa", "aaa"})
	got := m.FindAll("aaa", 0)
	// ends: a | aa,a | aaa,aa,a = 6
	if len(got) != 6 {
		t.Fatalf("got %d matches %+v, want 6", len(got), got)
	}
	if got[5].Pattern != "a" || got[3].Pattern != "aaa" {
		t.Fatalf("order wrong: %+v", got)
	}
}

func TestCaseInsensitiveUnicode(t *testing.T) {
	m := mustNew(t, []string{"Ärger", "STRASSE", "k"}, WithCaseInsensitive(true))
	if !m.Match("viel ärger heute") {
		t.Fatal("Ä/ä fold failed")
	}
	if !m.Match("die strasse") {
		t.Fatal("ASCII fold failed")
	}
	// Kelvin sign U+212A folds with k; offsets must reflect text bytes.
	got := m.FindAll("x\u212ay", 0)
	if len(got) != 1 || got[0].Start != 1 || got[0].End != 4 {
		t.Fatalf("kelvin match = %+v, want start1 end4", got)
	}
	// ß does not fold to ss under simple folding.
	if m.Match("straße") && !m.Match("strasse") {
		t.Fatal("unexpected")
	}
	// Case-sensitive by default.
	cs := mustNew(t, []string{"Ärger"})
	if cs.Match("ärger") {
		t.Fatal("case-sensitive matcher folded")
	}
}

func TestUnicodePatterns(t *testing.T) {
	m := mustNew(t, []string{"瀛盾", "防火墙", "🛡"})
	got := m.FindAll("这是瀛盾防火墙🛡测试", 0)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	for _, match := range got {
		if "这是瀛盾防火墙🛡测试"[match.Start:match.End] != match.Pattern {
			t.Fatalf("offsets wrong: %+v", match)
		}
	}
}

func TestInvalidUTF8(t *testing.T) {
	m := mustNew(t, []string{"\xff\xfe", "\x00abc"})
	if !m.MatchBytes([]byte{0x01, 0xff, 0xfe, 0x02}) {
		t.Fatal("invalid-byte pattern did not match identical bytes")
	}
	if m.MatchBytes([]byte{0x01, 0xff, 0xfd, 0x02}) {
		t.Fatal("distinct invalid bytes conflated")
	}
	if !m.Match("\x00abc") {
		t.Fatal("NUL pattern failed")
	}
}

func TestBoundsAndErrors(t *testing.T) {
	if _, err := New([]string{""}); !errors.Is(err, ErrEmptyPattern) {
		t.Fatalf("empty: %v", err)
	}
	if _, err := New([]string{"a", "b", "c"}, WithMaxPatterns(2)); !errors.Is(err, ErrTooManyPatterns) {
		t.Fatalf("count: %v", err)
	}
	if _, err := New([]string{"abcd"}, WithMaxPatternBytes(3)); !errors.Is(err, ErrPatternTooLong) {
		t.Fatalf("len: %v", err)
	}
	if _, err := New([]string{"abc", "def"}, WithMaxTotalBytes(5)); !errors.Is(err, ErrTotalTooLarge) {
		t.Fatalf("total: %v", err)
	}
	if _, err := New([]string{"a"}, WithMaxPatterns(0)); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("option: %v", err)
	}
	empty := mustNew(t, nil)
	if empty.Match("anything") || empty.Len() != 0 || empty.FindAll("x", 0) != nil {
		t.Fatal("empty matcher misbehaves")
	}
}

func TestDedup(t *testing.T) {
	m := mustNew(t, []string{"Foo", "foo", "FOO", "bar"}, WithCaseInsensitive(true))
	if m.Len() != 2 {
		t.Fatalf("Len=%d patterns=%q", m.Len(), m.Patterns())
	}
	got := m.FindAll("xxFOOxx", 0)
	if len(got) != 1 || got[0].Index != 0 || got[0].Pattern != "Foo" {
		t.Fatalf("dedup match = %+v", got)
	}
	// Patterns() is a copy.
	p := m.Patterns()
	p[0] = "mutated"
	if m.Patterns()[0] == "mutated" {
		t.Fatal("Patterns not copied")
	}
}

func TestAgainstContainsOracle(t *testing.T) {
	patterns := []string{"select", "union", "../", ".env", "wp-admin", "aab", "aa", "瀛"}
	m := mustNew(t, patterns)
	texts := []string{"", "hello", "UNION SELECT", "union select", "aabaab", "x../.env", "瀛盾", "wp-adminx", "aaaa"}
	for _, text := range texts {
		want := false
		for _, p := range patterns {
			if strings.Contains(text, p) {
				want = true
			}
		}
		if got := m.Match(text); got != want {
			t.Errorf("Match(%q)=%v want %v", text, got, want)
		}
		for _, match := range m.FindAll(text, 0) {
			if text[match.Start:match.End] != match.Pattern {
				t.Errorf("bad offsets %+v in %q", match, text)
			}
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	m := mustNew(t, []string{"alpha", "beta", "gamma", "瀛盾"}, WithCaseInsensitive(true))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if !m.Match("xxALPHAxx") || len(m.FindAll("beta gamma", 0)) != 2 {
					t.Error("concurrent match wrong")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// --- Benchmarks: Aho-Corasick vs strings.Contains loop ---

func benchPatterns(n int) []string {
	// CRS-flavoured phrases, all distinct.
	words := []string{"select", "union", "script", "passwd", "admin", "config", "backup", "shell", "upload", "eval"}
	patterns := make([]string, n)
	for i := range patterns {
		patterns[i] = fmt.Sprintf("%s-%s-%d", words[i%len(words)], words[(i/len(words))%len(words)], i)
	}
	return patterns
}

func benchText() string {
	// ~8 KiB of benign request-like text.
	return strings.Repeat("GET /index.html?id=12345&lang=zh-CN HTTP/1.1 user-agent mozilla ", 128)
}

func containsLoop(patterns []string, text string) bool {
	for _, p := range patterns {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

func BenchmarkMatchNoMatch512(b *testing.B) {
	patterns := benchPatterns(512)
	m, err := New(patterns)
	if err != nil {
		b.Fatal(err)
	}
	text := benchText()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if m.Match(text) {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkContainsLoopNoMatch512(b *testing.B) {
	patterns := benchPatterns(512)
	text := benchText()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if containsLoop(patterns, text) {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkMatchLateHit512(b *testing.B) {
	patterns := benchPatterns(512)
	m, err := New(patterns)
	if err != nil {
		b.Fatal(err)
	}
	text := benchText() + patterns[511]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !m.Match(text) {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkContainsLoopLateHit512(b *testing.B) {
	patterns := benchPatterns(512)
	text := benchText() + patterns[511]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !containsLoop(patterns, text) {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkMatchNoMatch8(b *testing.B) {
	patterns := benchPatterns(8)
	m, err := New(patterns)
	if err != nil {
		b.Fatal(err)
	}
	text := benchText()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if m.Match(text) {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkContainsLoopNoMatch8(b *testing.B) {
	patterns := benchPatterns(8)
	text := benchText()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if containsLoop(patterns, text) {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkMatchCaseInsensitive512(b *testing.B) {
	patterns := benchPatterns(512)
	m, err := New(patterns, WithCaseInsensitive(true))
	if err != nil {
		b.Fatal(err)
	}
	text := benchText()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if m.Match(text) {
			b.Fatal("unexpected match")
		}
	}
}
