// Package pm implements an Aho-Corasick multi-pattern matcher for the
// OWASP CRS @pm / @pmf operators: many literal phrases matched against
// one input in a single pass, O(len(text) + matches) regardless of how
// many patterns are loaded. That matters for CRS phrase lists, where a
// strings.Contains loop costs O(patterns × len(text)).
//
// Matching is over runes. The case-insensitive option folds with
// Unicode simple folding (unicode.SimpleFold equivalence classes), so
// "Ä" matches "ä" and the Kelvin sign matches "k". Invalid UTF-8 bytes
// are treated as distinct single-byte symbols, so arbitrary byte
// strings match byte-for-byte.
//
// A Matcher is immutable after New and safe for concurrent use.
package pm

import (
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Bounds. A CRS @pm list is operator-supplied configuration, but the
// matcher still refuses unbounded input so a malformed ruleset cannot
// turn into a memory problem at load time.
const (
	DefaultMaxPatterns     = 10000
	DefaultMaxPatternBytes = 1024
	DefaultMaxTotalBytes   = 1 << 20 // 1 MiB of pattern text
)

var (
	ErrEmptyPattern    = errors.New("pm: empty pattern")
	ErrTooManyPatterns = errors.New("pm: too many patterns")
	ErrPatternTooLong  = errors.New("pm: pattern too long")
	ErrTotalTooLarge   = errors.New("pm: total pattern size too large")
	ErrInvalidOption   = errors.New("pm: invalid option")
)

type options struct {
	caseInsensitive bool
	maxPatterns     int
	maxPatternBytes int
	maxTotalBytes   int
}

// Option configures a Matcher.
type Option func(*options) error

// WithCaseInsensitive folds case (Unicode simple folding) in both
// patterns and text. CRS normally lowercases input with t:lowercase
// before @pm; this option covers lists that must match mixed-case
// input directly.
func WithCaseInsensitive(v bool) Option {
	return func(o *options) error { o.caseInsensitive = v; return nil }
}

// WithMaxPatterns caps the number of patterns (default 10000).
func WithMaxPatterns(n int) Option {
	return func(o *options) error {
		if n <= 0 {
			return fmt.Errorf("%w: max patterns must be positive, got %d", ErrInvalidOption, n)
		}
		o.maxPatterns = n
		return nil
	}
}

// WithMaxPatternBytes caps one pattern's byte length (default 1024).
func WithMaxPatternBytes(n int) Option {
	return func(o *options) error {
		if n <= 0 {
			return fmt.Errorf("%w: max pattern bytes must be positive, got %d", ErrInvalidOption, n)
		}
		o.maxPatternBytes = n
		return nil
	}
}

// WithMaxTotalBytes caps the summed byte length of all patterns
// (default 1 MiB).
func WithMaxTotalBytes(n int) Option {
	return func(o *options) error {
		if n <= 0 {
			return fmt.Errorf("%w: max total bytes must be positive, got %d", ErrInvalidOption, n)
		}
		o.maxTotalBytes = n
		return nil
	}
}

// Match is one pattern occurrence. Start and End are byte offsets in
// the searched text (End exclusive), Index is the pattern's position
// in the slice passed to New.
type Match struct {
	Pattern string
	Index   int
	Start   int
	End     int
}

type node struct {
	next     map[rune]int32
	fail     int32
	dictLink int32 // nearest fail-ancestor with outputs, -1 if none
	out      []int32
	hasOut   bool // out non-empty or dictLink chain has outputs
}

// Matcher is a compiled Aho-Corasick automaton.
type Matcher struct {
	nodes           []node
	rootASCII       [128]int32 // fast root transitions, -1 = stay at root
	patterns        []string   // deduplicated, first occurrence kept
	patternRunes    []int
	originalIndex   []int
	caseInsensitive bool
}

// New compiles patterns into a Matcher. Duplicate patterns (after case
// folding, when enabled) are dropped, keeping the first occurrence and
// its index. An empty pattern is an error: in CRS an empty phrase is a
// ruleset bug, and it would match every input. An empty pattern list
// is allowed and matches nothing.
func New(patterns []string, opts ...Option) (*Matcher, error) {
	o := options{
		maxPatterns:     DefaultMaxPatterns,
		maxPatternBytes: DefaultMaxPatternBytes,
		maxTotalBytes:   DefaultMaxTotalBytes,
	}
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	if len(patterns) > o.maxPatterns {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooManyPatterns, len(patterns), o.maxPatterns)
	}

	m := &Matcher{caseInsensitive: o.caseInsensitive}
	m.nodes = append(m.nodes, node{next: make(map[rune]int32), dictLink: -1})

	seen := make(map[string]bool, len(patterns))
	total := 0
	for i, p := range patterns {
		if p == "" {
			return nil, fmt.Errorf("%w at index %d", ErrEmptyPattern, i)
		}
		if len(p) > o.maxPatternBytes {
			return nil, fmt.Errorf("%w: index %d is %d bytes > %d", ErrPatternTooLong, i, len(p), o.maxPatternBytes)
		}
		total += len(p)
		if total > o.maxTotalBytes {
			return nil, fmt.Errorf("%w: > %d bytes", ErrTotalTooLarge, o.maxTotalBytes)
		}
		runes := m.foldRunes(p)
		key := string(runes)
		if seen[key] {
			continue
		}
		seen[key] = true

		idx := int32(len(m.patterns))
		m.patterns = append(m.patterns, p)
		m.patternRunes = append(m.patternRunes, len(runes))
		m.originalIndex = append(m.originalIndex, i)

		state := int32(0)
		for _, r := range runes {
			next, ok := m.nodes[state].next[r]
			if !ok {
				next = int32(len(m.nodes))
				m.nodes[state].next[r] = next
				m.nodes = append(m.nodes, node{next: make(map[rune]int32), dictLink: -1})
			}
			state = next
		}
		m.nodes[state].out = append(m.nodes[state].out, idx)
	}

	m.buildFailLinks()
	for i := range m.rootASCII {
		m.rootASCII[i] = -1
	}
	for r, child := range m.nodes[0].next {
		if r < 128 {
			m.rootASCII[r] = child
		}
	}
	return m, nil
}

// buildFailLinks computes failure and dictionary-suffix links with a
// breadth-first walk.
func (m *Matcher) buildFailLinks() {
	queue := make([]int32, 0, len(m.nodes))
	for _, child := range m.nodes[0].next {
		m.nodes[child].fail = 0
		queue = append(queue, child)
	}
	m.nodes[0].hasOut = len(m.nodes[0].out) > 0
	for head := 0; head < len(queue); head++ {
		v := queue[head]
		// Dictionary link: fail target if it has outputs, else its link.
		f := m.nodes[v].fail
		if len(m.nodes[f].out) > 0 {
			m.nodes[v].dictLink = f
		} else {
			m.nodes[v].dictLink = m.nodes[f].dictLink
		}
		m.nodes[v].hasOut = len(m.nodes[v].out) > 0 || m.nodes[v].dictLink >= 0

		for r, child := range m.nodes[v].next {
			fail := m.nodes[v].fail
			for fail != 0 {
				if _, ok := m.nodes[fail].next[r]; ok {
					break
				}
				fail = m.nodes[fail].fail
			}
			if next, ok := m.nodes[fail].next[r]; ok && next != child {
				m.nodes[child].fail = next
			} else {
				m.nodes[child].fail = 0
			}
			queue = append(queue, child)
		}
	}
}

// foldRunes decodes s to runes, applying case folding if enabled.
// invalidByteBase offsets invalid UTF-8 bytes into a private rune
// range so each distinct byte is a distinct symbol.
const invalidByteBase = 0x110000

func decodeSymbol(s string) (rune, int) {
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && size == 1 {
		return invalidByteBase + rune(s[0]), 1
	}
	return r, size
}

func decodeSymbolBytes(b []byte) (rune, int) {
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError && size == 1 {
		return invalidByteBase + rune(b[0]), 1
	}
	return r, size
}

func (m *Matcher) foldRunes(s string) []rune {
	runes := make([]rune, 0, len(s))
	for len(s) > 0 {
		r, size := decodeSymbol(s)
		s = s[size:]
		runes = append(runes, m.fold(r))
	}
	return runes
}

func (m *Matcher) fold(r rune) rune {
	if !m.caseInsensitive || r >= invalidByteBase {
		return r
	}
	if r < 128 {
		if 'a' <= r && r <= 'z' {
			return r - ('a' - 'A')
		}
		return r
	}
	// Canonical representative of the SimpleFold cycle: its minimum.
	// SimpleFold cycles through at most a handful of runes.
	min := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < min {
			min = f
		}
	}
	return min
}

// Len returns the number of patterns kept after deduplication.
func (m *Matcher) Len() int { return len(m.patterns) }

// Patterns returns a copy of the deduplicated pattern list.
func (m *Matcher) Patterns() []string {
	out := make([]string, len(m.patterns))
	copy(out, m.patterns)
	return out
}

// CaseInsensitive reports whether case folding is enabled.
func (m *Matcher) CaseInsensitive() bool { return m.caseInsensitive }

// step advances the automaton by one (already folded) rune.
func (m *Matcher) step(state int32, r rune) int32 {
	if state == 0 && r < 128 {
		if next := m.rootASCII[r]; next >= 0 {
			return next
		}
		return 0
	}
	for {
		if next, ok := m.nodes[state].next[r]; ok {
			return next
		}
		if state == 0 {
			return 0
		}
		state = m.nodes[state].fail
	}
}

// Match reports whether any pattern occurs in text. It allocates
// nothing and stops at the first match.
func (m *Matcher) Match(text string) bool {
	if len(m.patterns) == 0 {
		return false
	}
	state := int32(0)
	for len(text) > 0 {
		r, size := decodeSymbol(text)
		text = text[size:]
		state = m.step(state, m.fold(r))
		if m.nodes[state].hasOut {
			return true
		}
	}
	return false
}

// MatchBytes is Match over a byte slice, without converting it.
func (m *Matcher) MatchBytes(text []byte) bool {
	if len(m.patterns) == 0 {
		return false
	}
	state := int32(0)
	for len(text) > 0 {
		r, size := decodeSymbolBytes(text)
		text = text[size:]
		state = m.step(state, m.fold(r))
		if m.nodes[state].hasOut {
			return true
		}
	}
	return false
}

// FindFirst returns the match with the smallest end offset; ties are
// broken toward the longest pattern. ok is false if nothing matches.
func (m *Matcher) FindFirst(text string) (Match, bool) {
	matches := m.find(text, 1)
	if len(matches) == 0 {
		return Match{}, false
	}
	return matches[0], true
}

// FindAll returns matches ordered by end offset ascending, then by
// pattern length descending (so "she" precedes its suffix "he").
// Overlapping matches are all reported. If limit > 0, at most limit
// matches are returned; limit <= 0 means no limit. Callers on a
// request path should pass a limit: pathological pattern sets
// (a, aa, aaa, …) produce O(n × patterns) matches.
func (m *Matcher) FindAll(text string, limit int) []Match {
	return m.find(text, limit)
}

func (m *Matcher) find(text string, limit int) []Match {
	if len(m.patterns) == 0 {
		return nil
	}
	var matches []Match
	// Byte offset of each rune start, so a match's Start can be
	// recovered even when folded runes differ in byte length from the
	// pattern (e.g. Kelvin sign vs k).
	var runeStarts []int
	state := int32(0)
	runeIdx := 0
	for byteIdx := 0; byteIdx < len(text); {
		r, size := decodeSymbol(text[byteIdx:])
		runeStarts = append(runeStarts, byteIdx)
		state = m.step(state, m.fold(r))
		end := byteIdx + size
		byteIdx = end
		for v := state; v >= 0; {
			for _, pi := range m.nodes[v].out {
				startRune := runeIdx - m.patternRunes[pi] + 1
				matches = append(matches, Match{
					Pattern: m.patterns[pi],
					Index:   m.originalIndex[pi],
					Start:   runeStarts[startRune],
					End:     end,
				})
				if limit > 0 && len(matches) >= limit {
					return matches
				}
			}
			v = m.nodes[v].dictLink
		}
		runeIdx++
	}
	return matches
}
