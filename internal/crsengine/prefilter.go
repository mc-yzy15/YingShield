package crsengine

// Required-literal prefilter for rx rules.
//
// The CPU budget bounds how many values a rule examines, but every
// examined value still paid a full RE2 scan: the review's
// 200-cookie flood of benign 100-byte values cost ~21 ms even
// budget-capped, because ~83 rules each regex-scanned dozens of
// filler cookies. Most CRS patterns, however, cannot match a value
// that lacks some literal substring ("union", "<script", "../").
// Extracting that mandatory literal once at load and testing it
// with strings.Contains (SIMD, ~ns on short values) lets benign
// filler skip the regex entirely; a payload necessarily contains
// the literal, so it still reaches the regex and matches. The
// budget is unchanged in role: it bounds the worst case where an
// attacker crafts filler that passes every prefilter.
//
// Soundness is the whole game: the extracted literal must occur in
// EVERY string the pattern can match, or the prefilter would
// become a bypass. The analysis below is deliberately conservative
// — anything it does not fully understand yields no literal (the
// regex always runs), never a guessed one:
//
//   - Only ASCII literals are used. Case-folded literals are
//     stored lowercased and searched in a lowercased copy of the
//     value; the two ASCII letters with non-ASCII fold partners
//     (s/ſ, k/K) additionally accept those partners, since (?i)s
//     matches ſ in RE2.
//   - Alternation yields the union of its branches' literal sets:
//     a match through any branch contains one of that branch's
//     literals, hence one of the union. The prefilter is therefore
//     an any-of set, capped in size; a branch with no provable
//     literal voids the whole set.
//   - Repetition contributes its body's mandatory literal only
//     when it must occur at least once (plus / {n,} with n >= 1),
//     and never extends a contiguous segment: "xa+y" mandates
//     "xa" and "ay" but not "xay".
//   - Character classes contribute only when they match exactly
//     one ASCII rune (or one folded ASCII letter).
//   - Assertions consume nothing, so literals around them stay
//     contiguous; every other construct breaks contiguity.

import (
	"regexp/syntax"
	"strings"
)

// mandatorySet is a set of literals of which every match of a
// (sub)pattern must contain at least one. fold means the
// occurrence may differ in ASCII letter case (lits are stored
// lowercased).
type mandatorySet struct {
	lits []string
	fold bool
	ok   bool
}

// maxPrefilterLiterals caps the any-of set: past this the Contains
// sweep costs more than it saves, and the regex simply runs.
const maxPrefilterLiterals = 48

// requiredLiterals returns the mandatory literal set of pattern,
// or ok=false when none can be proven. The pattern has already
// compiled under RE2; a parse failure here just means no
// prefilter.
func requiredLiterals(pattern string) (lits []string, fold bool, ok bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, false, false
	}
	m := mandatory(re.Simplify())
	if !m.ok || len(m.lits) == 0 || len(m.lits) > maxPrefilterLiterals {
		return nil, false, false
	}
	return m.lits, m.fold, true
}

func mandatory(re *syntax.Regexp) mandatorySet {
	switch re.Op {
	case syntax.OpLiteral:
		if m := literalRunes(re.Rune, re.Flags&syntax.FoldCase != 0); m.ok {
			return mandatorySet{lits: []string{m.lit}, fold: m.fold, ok: true}
		}
		return mandatorySet{}
	case syntax.OpCharClass:
		if m := charClassLiteral(re.Rune); m.ok {
			return mandatorySet{lits: []string{m.lit}, fold: m.fold, ok: true}
		}
		return mandatorySet{}
	case syntax.OpCapture:
		return mandatory(re.Sub[0])
	case syntax.OpPlus:
		return mandatory(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return mandatory(re.Sub[0])
		}
		return mandatorySet{}
	case syntax.OpConcat:
		return mandatoryConcat(re.Sub)
	case syntax.OpAlternate:
		return mandatoryAlternate(re.Sub)
	default:
		// Star, Quest, AnyChar, assertions, empty match: nothing
		// mandatory (assertions are handled by the concat walker,
		// which knows they consume no input).
		return mandatorySet{}
	}
}

// betterSet picks the more selective of two candidate sets: the
// one whose shortest literal is longest (every literal must be
// absent to skip the regex, so the weakest literal dominates),
// then the smaller set.
func betterSet(a, b mandatorySet) mandatorySet {
	if !a.ok {
		return b
	}
	if !b.ok {
		return a
	}
	ma, mb := minLitLen(a.lits), minLitLen(b.lits)
	if mb > ma || (mb == ma && len(b.lits) < len(a.lits)) {
		return b
	}
	return a
}

func minLitLen(lits []string) int {
	n := len(lits[0])
	for _, l := range lits[1:] {
		if len(l) < n {
			n = len(l)
		}
	}
	return n
}

// mandatoryLiteral is one literal piece of a concatenation
// segment (see mandatoryConcat).
type mandatoryLiteral struct {
	lit  string
	fold bool
	ok   bool
}

// literalRunes validates an OpLiteral's runes for prefilter use:
// ASCII only (non-ASCII fold equivalence is not modelled), stored
// lowercased when folded.
func literalRunes(runes []rune, fold bool) mandatoryLiteral {
	if len(runes) == 0 {
		return mandatoryLiteral{}
	}
	var b strings.Builder
	for _, r := range runes {
		if r > 0x7f {
			return mandatoryLiteral{}
		}
		if fold && 'A' <= r && r <= 'Z' {
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return mandatoryLiteral{lit: b.String(), fold: fold, ok: true}
}

// charClassLiteral recognises a class matching exactly one ASCII
// rune, or exactly the two cases of one ASCII letter (the shape
// (?i)a parses to). re.Rune is flattened lo/hi pairs.
func charClassLiteral(pairs []rune) mandatoryLiteral {
	switch {
	case len(pairs) == 2 && pairs[0] == pairs[1] && pairs[0] <= 0x7f:
		return mandatoryLiteral{lit: string(pairs[0]), ok: true}
	case len(pairs) == 4 && pairs[0] == pairs[1] && pairs[2] == pairs[3]:
		lo, hi := pairs[0], pairs[2]
		if 'A' <= lo && lo <= 'Z' && hi == lo+('a'-'A') {
			return mandatoryLiteral{lit: string(hi), fold: true, ok: true}
		}
		if 'a' <= lo && lo <= 'z' && hi == lo-('a'-'A') {
			return mandatoryLiteral{lit: string(lo), fold: true, ok: true}
		}
	}
	return mandatoryLiteral{}
}

// mandatoryConcat walks a concatenation keeping the current run of
// contiguous mandatory literal pieces; any other subexpression
// ends the run but may itself contribute a standalone candidate
// (e.g. "union" and "select" in `union\s+select` — the walker
// keeps the longest segment).
func mandatoryConcat(subs []*syntax.Regexp) mandatorySet {
	var best mandatorySet
	var cur mandatoryLiteral
	flush := func() {
		if cur.ok {
			best = betterSet(best, mandatorySet{
				lits: []string{cur.lit}, fold: cur.fold, ok: true})
		}
		cur = mandatoryLiteral{}
	}
	for _, sub := range subs {
		if isAssertion(sub.Op) {
			continue // consumes nothing; contiguity preserved
		}
		if piece, contiguous := contiguousPiece(sub); contiguous {
			if !piece.ok {
				// A literal we cannot model (non-ASCII): it is
				// still mandatory input, so it breaks the run —
				// pieces either side are not adjacent in a match.
				flush()
				continue
			}
			if cur.ok && cur.fold != piece.fold {
				// Mixed exact/folded pieces: the joined segment
				// is only mandatory case-insensitively if the
				// exact piece is already lowercase-stable... it
				// is not (exact "ABC" + folded "def" matches
				// "ABCDEF", which contains no fold-"abcdef"
				// unless searched folded — folded search does
				// find it). Folded search is sound for both:
				// an exact occurrence is also a folded
				// occurrence. So promote the segment to fold,
				// lowercasing what we have.
				cur.lit = strings.ToLower(cur.lit)
				cur.fold = true
				piece.lit = strings.ToLower(piece.lit)
			}
			if !cur.ok {
				cur = piece
			} else {
				cur.lit += piece.lit
			}
			continue
		}
		flush()
		best = betterSet(best, mandatory(sub))
	}
	flush()
	return best
}

// contiguousPiece reports whether sub is a literal-like piece that
// occupies a fixed position in every match (literal, single-rune
// class, or a capture of one), so it can extend a segment.
func contiguousPiece(re *syntax.Regexp) (mandatoryLiteral, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return literalRunes(re.Rune, re.Flags&syntax.FoldCase != 0), true
	case syntax.OpCharClass:
		m := charClassLiteral(re.Rune)
		return m, m.ok
	case syntax.OpCapture:
		return contiguousPiece(re.Sub[0])
	}
	return mandatoryLiteral{}, false
}

// mandatoryAlternate unions the branches' literal sets: a match
// through branch i contains one of branch i's literals, so it
// contains one of the union. Every branch must contribute, or the
// set would wrongly exclude matches through the silent branch.
// Fold is unified across the set (an exact occurrence is also a
// folded occurrence, so folded search stays sound).
func mandatoryAlternate(subs []*syntax.Regexp) mandatorySet {
	if len(subs) == 0 {
		return mandatorySet{}
	}
	var out mandatorySet
	seen := map[string]bool{}
	for _, sub := range subs {
		branch := mandatory(sub)
		if !branch.ok {
			return mandatorySet{}
		}
		out.fold = out.fold || branch.fold
		for _, lit := range branch.lits {
			if !seen[lit] {
				seen[lit] = true
				out.lits = append(out.lits, lit)
			}
		}
		if len(out.lits) > maxPrefilterLiterals {
			return mandatorySet{}
		}
	}
	if out.fold {
		for i, lit := range out.lits {
			out.lits[i] = strings.ToLower(lit)
		}
	}
	out.ok = len(out.lits) > 0
	return out
}

func isAssertion(op syntax.Op) bool {
	switch op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary,
		syntax.OpEmptyMatch:
		return true
	}
	return false
}

// prefilterPass reports whether value can possibly match a rule
// whose mandatory literal set is lits: it must contain at least
// one. A false result is proof the regex cannot match; a true
// result means only "run the regex". lowered is value lowercased
// (supplied by the caller's cache) and is consulted only for
// folded sets.
func prefilterPass(lits []string, fold bool, value, lowered string) bool {
	hay := value
	if fold {
		hay = lowered
	}
	for _, lit := range lits {
		if strings.Contains(hay, lit) {
			return true
		}
	}
	if fold {
		// RE2 fold equivalence reaches two non-ASCII runes for
		// ASCII letters: (?i)s also matches ſ (U+017F) and (?i)k
		// also matches K (U+212A, which strings.ToLower already
		// maps to k). A value whose only s is ſ could still
		// match, so accept it rather than risk a bypass for a
		// vanishingly rare shape.
		for _, lit := range lits {
			if strings.Contains(lit, "s") && strings.Contains(value, "ſ") {
				return true
			}
			if strings.Contains(lit, "k") && strings.Contains(value, "K") {
				return true
			}
		}
	}
	return false
}
