// Package args extracts inspectable request arguments from a
// core.RequestContext: query string, form bodies (urlencoded and
// multipart), JSON and XML bodies, and cookies.
//
// Extraction is best-effort and bounded. It is written for a WAF
// inspection path, so malformed input must never panic or hang the
// request: parsers return whatever they could recover, caps limit
// count/size/depth, and Result.Truncated reports when a cap bit.
// Values are returned decoded (percent-decoding, JSON string
// unescaping, XML entities) because rules should see what the
// upstream application will see.
//
// Padding resistance (CRS review H2): caps must not be a silent
// evasion primitive. Three mechanisms keep an attacker from
// squeezing the real payload out of the inspected set with filler:
//
//   - Scanning does not stop at the retention caps. Every source is
//     scanned up to Limits.MaxScannedArgs candidates; when the
//     retained set is full, a suspicious candidate evicts the least
//     suspicious retained argument instead of being dropped. Six
//     hundred benign parameters therefore cannot hide a following
//     "union select" — in any source, in any position.
//   - Oversized values are window-truncated (head + tail, plus a
//     window around the first strong keyword hit when that hit is
//     in the middle), so a payload at the tail of a 9 KB value is
//     still inspected instead of being cut off.
//   - Every truncation is perceivable: Result.Truncated,
//     Result.Reasons, dropped/scanned counters, per-Arg Truncated,
//     and Result.Score — an anomaly-score signal the caller is
//     expected to add to the request score. The score is capped
//     (MaxScore) so extraction damage alone can never block or
//     challenge a merely large legitimate form, and the upstream
//     body-truncation fact scores 0 here: rules (plain) or the
//     proxy (encoded) own it — one fact, one layer (review High1).
package args

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Source identifies where an argument came from.
type Source string

const (
	SourceQuery     Source = "query"
	SourceForm      Source = "form"      // application/x-www-form-urlencoded body
	SourceJSON      Source = "json"      // flattened JSON body, Name is a path
	SourceMultipart Source = "multipart" // multipart/form-data field or file
	SourceXML       Source = "xml"       // XML element text or attribute, Name is a path
	SourceCookie    Source = "cookie"
)

// Arg is one extracted name/value pair. For JSON and XML, Name is a
// dotted path (user.tags[0], order.item@id). For multipart file
// parts, Value and Filename both hold the client-supplied filename;
// file contents are not returned.
type Arg struct {
	Name     string
	Value    string
	Source   Source
	Filename string // multipart file parts only
	Bare     bool   // query/form token with no '=' delimiter
	// Truncated is true when this argument's name, value or
	// filename was shortened to fit a cap (window truncation: the
	// retained text is head+tail, not a prefix), or when it was
	// recovered from beyond the depth cap with a partial path.
	// Rules matching this argument did not see all of it.
	Truncated bool
}

// Limits bound extraction work and memory. Zero fields take defaults.
type Limits struct {
	MaxArgs       int // total arguments retained for inspection
	MaxNameBytes  int // per-name cap (window-truncated, not dropped)
	MaxValueBytes int // per-value cap (window-truncated, not dropped)
	MaxTotalBytes int // sum of name+value+filename bytes retained
	MaxDepth      int // JSON/XML nesting depth
	// MaxScannedArgs bounds how many candidate arguments are
	// examined across all sources. Retention caps do not stop the
	// scan (a later suspicious argument evicts benign filler), so
	// this is the hard work bound: past it, extraction stops and
	// reports TruncationScanBudget. It bounds candidate count, not
	// bytes — the caller bounds input size (the proxy caps the
	// inspected body; the HTTP server caps headers/query).
	MaxScannedArgs int
}

// DefaultLimits returns the production caps: generous enough for
// real forms and API payloads, small enough that a hostile body
// cannot turn argument extraction into a memory amplifier.
func DefaultLimits() Limits {
	return Limits{
		MaxArgs:        512,
		MaxNameBytes:   256,
		MaxValueBytes:  8192,
		MaxTotalBytes:  256 << 10,
		MaxDepth:       32,
		MaxScannedArgs: 65536,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxArgs <= 0 {
		l.MaxArgs = d.MaxArgs
	}
	if l.MaxNameBytes <= 0 {
		l.MaxNameBytes = d.MaxNameBytes
	}
	if l.MaxValueBytes <= 0 {
		l.MaxValueBytes = d.MaxValueBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxScannedArgs <= 0 {
		l.MaxScannedArgs = d.MaxScannedArgs
	}
	return l
}

// TruncationReason identifies which cap(s) dropped or shortened
// data during extraction. It is a bitmask: several caps can bite
// on one request.
type TruncationReason uint32

const (
	TruncationNone TruncationReason = 0
	// TruncationArgCount: more candidates than MaxArgs; the least
	// suspicious ones were not retained.
	TruncationArgCount TruncationReason = 1 << (iota - 1)
	// TruncationTotalBytes: retained bytes hit MaxTotalBytes.
	TruncationTotalBytes
	// TruncationValueBytes: a value (or filename) was
	// window-truncated to MaxValueBytes.
	TruncationValueBytes
	// TruncationNameBytes: a name was window-truncated to
	// MaxNameBytes.
	TruncationNameBytes
	// TruncationDepth: JSON/XML nesting exceeded MaxDepth; deep
	// leaves were skipped (suspicious JSON strings beyond the cap
	// are still surfaced, with a partial path).
	TruncationDepth
	// TruncationBody: the proxy already truncated the body
	// (RequestContext.BodyTruncated); the tail was never seen.
	// Reported as a reason but scored 0 in Result.Score: that
	// blindness is owned by rules (plain truncation) or the
	// proxy (encoded/partial), never re-scored here.
	TruncationBody
	// TruncationScanBudget: MaxScannedArgs candidates were
	// examined and extraction stopped; later arguments were not
	// seen at all. This is the padding-attack endgame and scores
	// highest in Result.Score.
	TruncationScanBudget
	// TruncationAborted: extraction stopped early on an internal
	// failure (recovered panic); whatever was retained stands.
	TruncationAborted
)

// Has reports whether reason r is present in the mask.
func (r TruncationReason) Has(other TruncationReason) bool {
	return r&other != 0
}

func (r TruncationReason) String() string {
	if r == TruncationNone {
		return "none"
	}
	var parts []string
	for _, e := range []struct {
		bit  TruncationReason
		name string
	}{
		{TruncationArgCount, "arg-count"},
		{TruncationTotalBytes, "total-bytes"},
		{TruncationValueBytes, "value-bytes"},
		{TruncationNameBytes, "name-bytes"},
		{TruncationDepth, "depth"},
		{TruncationBody, "body"},
		{TruncationScanBudget, "scan-budget"},
		{TruncationAborted, "aborted"},
	} {
		if r.Has(e.bit) {
			parts = append(parts, e.name)
		}
	}
	return strings.Join(parts, "|")
}

// Result is the outcome of one extraction.
type Result struct {
	Args []Arg
	// Truncated is true when any cap (count, size, depth, total,
	// scan budget, upstream body) dropped or shortened data.
	// Inspection must not assume it saw the whole request when
	// this is set; Reasons says which cap bit.
	Truncated bool
	// Reasons is the bitmask of caps that bit.
	Reasons TruncationReason
	// ScannedArgs counts candidate arguments examined, retained
	// or not. ScannedArgs > len(Args) means filler was dropped
	// or evicted to keep suspicious arguments inspectable.
	ScannedArgs int
	// DroppedArgs counts candidates that were not retained,
	// including retained arguments later evicted by a more
	// suspicious candidate.
	DroppedArgs int
	// DroppedSuspicious counts dropped candidates whose suspicion
	// score was at least 2 (keyword-level). Non-zero means the
	// retained set was already full of equally or more suspicious
	// arguments — or a single argument exceeded the total budget.
	DroppedSuspicious int
	// JSONFields records the top-level entries of a JSON object
	// body, in document order, with each entry's JSON kind. It is
	// the schema view: consumers that validate declared parameters
	// need the top-level container kind and raw scalar text, which
	// the flattened Args cannot carry. Empty for non-JSON bodies.
	JSONFields []JSONField
	// ParseErrorsBySource attributes ParseErrors to the source whose
	// parser failed (query, form, json, multipart, xml), so
	// consumers can score "malformed JSON body" separately from
	// "malformed query string".
	ParseErrorsBySource map[Source]int
	// ParseErrors counts body/query parse failures that were
	// recovered from (partial extraction). Zero on clean input.
	ParseErrors int
}

// JSONField is one top-level entry of a JSON object body. Kind is
// one of "string", "number", "bool", "null", "object", "array".
// Text is the scalar text for string/number/bool (and empty for
// containers and null).
type JSONField struct {
	Name string
	Kind string
	Text string
}

const (
	// MaxScore caps Result.Score. Extraction damage is one
	// blindness fact however many caps bit, so the weights below
	// must not stack into a verdict: at 4 the score stays below
	// the CRS default block threshold (5) and the production
	// threshold (10), and maps to at most 40 pipeline points —
	// a large legitimate form alone can neither block nor reach
	// the standard challenge threshold (60). Padding past the
	// scan budget still scores the cap, and suspicious arguments
	// retained by eviction still match rules on their own.
	MaxScore = 4
	// maxScoreBodyTruncated caps the score when the body arrived
	// truncated: caps biting inside the inspected prefix (arg
	// count, value window, a JSON parse cut mid-string) are
	// mostly consequences of the same large body, whose
	// truncation rules/proxy already scored. 1 CRS point = 10
	// pipeline points keeps a benign >64 KiB body at <= 20
	// total (rules 10 + args <= 10).
	maxScoreBodyTruncated = 1
)

// Score returns an anomaly-score signal for the extraction damage
// in this result: 0 for a clean, fully inspected request, rising
// with how much inspection could not see, capped at MaxScore (or
// maxScoreBodyTruncated when the body arrived truncated).
// TruncationBody itself contributes 0 — plain truncation is scored
// by rules, encoded/partial bodies by the proxy; re-scoring it
// here (it used to add a critical-level 5, x10 in the pipeline)
// stacked three layers on one fact and challenged legitimate
// large bodies. Callers add the result to the request's anomaly
// score (CRS-like scale, critical rule hit = 5). It is a signal,
// not a verdict: combine it with rule hits.
func (r Result) Score() int {
	score := 0
	if r.Reasons.Has(TruncationScanBudget) {
		score += 5
	}
	if r.Reasons.Has(TruncationAborted) {
		score += 5
	}
	if r.Reasons.Has(TruncationArgCount) {
		score += 3
	}
	if r.Reasons.Has(TruncationTotalBytes) {
		score += 3
	}
	if r.Reasons.Has(TruncationDepth) {
		score += 3
	}
	if r.Reasons.Has(TruncationValueBytes) {
		score += 2
	}
	if r.Reasons.Has(TruncationNameBytes) {
		score++
	}
	if n := r.DroppedSuspicious * 2; n > 6 {
		score += 6
	} else {
		score += n
	}
	if n := r.DroppedArgs / 256; n > 3 {
		score += 3
	} else {
		score += n
	}
	if r.ParseErrors > 0 {
		score += 2
	}
	cap := MaxScore
	if r.Reasons.Has(TruncationBody) {
		cap = maxScoreBodyTruncated
	}
	if score > cap {
		score = cap
	}
	return score
}

// Values returns every value extracted under name, across sources,
// in extraction order.
func (r Result) Values(name string) []string {
	var out []string
	for _, a := range r.Args {
		if a.Name == name {
			out = append(out, a.Value)
		}
	}
	return out
}

// Get returns the first value for name, or "" if absent.
func (r Result) Get(name string) string {
	for _, a := range r.Args {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

// truncationMarker separates the retained windows of a truncated
// value. It is deliberately not valid in any payload grammar, so a
// rule cannot match across the seam by accident.
const truncationMarker = "\n[truncated]\n"

// truncateWindow shortens s to at most cap bytes keeping the head
// and the tail, so a payload parked at either end survives. When
// matchStart/matchEnd locate a keyword hit outside both windows
// (payload buried in the middle of a long value), a third window
// around the hit is kept as well. The result is exactly cap bytes
// for cap >= 32; smaller caps keep a plain prefix (a marker would
// eat the whole budget).
func truncateWindow(s string, cap, matchStart, matchEnd int) string {
	if len(s) <= cap {
		return s
	}
	if cap < 32 {
		return s[:cap]
	}
	budget := cap - len(truncationMarker)
	head, tail := budget/2, budget-budget/2
	if matchStart < 0 || matchStart < head || matchEnd > len(s)-tail {
		return s[:head] + truncationMarker + s[len(s)-tail:]
	}
	// Three windows: head, match, tail.
	budget = cap - 2*len(truncationMarker)
	head, tail = budget/4, budget/4
	mid := budget - head - tail
	start := matchStart - (mid-(matchEnd-matchStart))/2
	if start < head {
		start = head
	}
	if start+mid > len(s)-tail {
		start = len(s) - tail - mid
	}
	return s[:head] + truncationMarker + s[start:start+mid] +
		truncationMarker + s[len(s)-tail:]
}

// --- Suspicion scoring -------------------------------------------------
//
// Retention priority only: the score decides which arguments stay
// inspectable when caps bite, never whether a request is blocked.
// Benign filler (plain words, numbers, tokens) scores 0; metachars
// score 1-2; attack keywords score 2+; strong phrases 4+. A
// candidate evicts a retained argument only with a strictly higher
// score, so first-come order is preserved among equals.

type suspicion struct {
	score      int
	matchStart int // first strong (else first keyword) hit in the value; -1 if none
	matchEnd   int
}

// SuspicionScore returns the retention-priority score of a
// name/value pair (0 = benign filler). Exported so other inspection
// stages can apply the same priority when they must drop values.
func SuspicionScore(name, value string) int {
	return scoreArg(name, value, "").score
}

func scoreArg(name, value, filename string) suspicion {
	s := suspicion{matchStart: -1, matchEnd: -1}
	classes := 0
	s.score += scanSuspicion(name, false, &s, &classes)
	s.score += scanSuspicion(value, true, &s, &classes)
	if filename != "" && filename != value {
		s.score += scanSuspicion(filename, false, &s, &classes)
	}
	if classes != 0 {
		s.score++
		if popcount(classes) >= 3 {
			s.score++
		}
	}
	if s.score > 12 {
		s.score = 12
	}
	return s
}

func popcount(n int) int {
	c := 0
	for n != 0 {
		n &= n - 1
		c++
	}
	return c
}

// scanSuspicion runs the keyword automaton over s (case-insensitive)
// and returns the summed hit weights. When trackMatch is set, the
// first strong hit (weight >= 3), else the first keyword hit, is
// recorded in out for window truncation. Metachar classes seen are
// OR-ed into classes.
func scanSuspicion(s string, trackMatch bool, out *suspicion, classes *int) int {
	score := 0
	state := int32(0)
	weakStart, weakEnd := -1, -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '<', '>':
			*classes |= 1 << 0
		case '\'', '"':
			*classes |= 1 << 1
		case '`':
			*classes |= 1 << 2
		case ';':
			*classes |= 1 << 3
		case '(', ')':
			*classes |= 1 << 4
		case '{', '}':
			*classes |= 1 << 5
		case '$':
			*classes |= 1 << 6
		case '|':
			*classes |= 1 << 7
		case '\\':
			*classes |= 1 << 8
		case '*':
			*classes |= 1 << 9
		case '#':
			*classes |= 1 << 10
		default:
			if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
				*classes |= 1 << 11
			}
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 128 {
			state = 0
			continue
		}
		state = suspicionAutomaton[state].next[c]
		node := &suspicionAutomaton[state]
		if node.outWeight == 0 {
			continue
		}
		score += node.outWeight
		if trackMatch {
			start := i - node.outLen + 1
			if node.outWeight >= 3 && out.matchStart < 0 {
				out.matchStart, out.matchEnd = start, i+1
			} else if weakStart < 0 {
				weakStart, weakEnd = start, i+1
			}
		}
		if score >= 12 && (!trackMatch || out.matchStart >= 0) {
			// Score is capped anyway; only the match window could
			// still matter, and it is already recorded. Still scan
			// the rest for metachar classes? They add at most 2 to
			// an already-capped score — stop.
			break
		}
	}
	if trackMatch && out.matchStart < 0 && weakStart >= 0 {
		out.matchStart, out.matchEnd = weakStart, weakEnd
	}
	return score
}

// suspicionKeywords are matched case-insensitively as substrings.
// Weights: 5 = near-certain attack fragment, 4 = strong phrase,
// 3 = attack keyword, 2 = weak keyword, 1 = hint. Encoded remnants
// are included because values reach here decoded once; a second
// encoding layer is itself a signal.
var suspicionKeywords = []struct {
	pattern string
	weight  int
}{
	{"union select", 5}, {"union all select", 5}, {"union%20select", 5},
	{"or 1=1", 5}, {"and 1=1", 5}, {"drop table", 5},
	{"information_schema", 5}, {"xp_cmdshell", 5}, {"<?php", 5},
	{"169.254.169.254", 5}, {"metadata.google.internal", 5},
	{"/etc/passwd", 5}, {"<script", 5}, {"%3cscript", 4},
	{"insert into", 4}, {"delete from", 4}, {"into outfile", 4},
	{"load_file", 4}, {"' or ", 4}, {"\" or ", 4}, {"../", 4},
	{"..\\", 4}, {"javascript:", 4}, {"document.cookie", 4},
	{"gopher://", 4}, {"/bin/sh", 4}, {"/bin/bash", 4},
	{"169.254", 4}, {"etc/passwd", 4}, {"aws_secret", 4},
	{"union", 2}, {"select", 2}, {"concat(", 2}, {"char(", 2},
	{"sleep(", 3}, {"benchmark(", 3}, {"waitfor", 3},
	{"onerror", 3}, {"onload", 3}, {"alert(", 3}, {"eval(", 3},
	{"exec(", 3}, {"system(", 3}, {"powershell", 3}, {"cmd.exe", 3},
	{"file://", 3}, {"dict://", 3}, {"${", 3}, {"<%", 3},
	{"%2e%2e", 3}, {".php", 3}, {".jsp", 3}, {".aspx", 3},
	{".war", 3}, {"web.config", 3}, {"private key", 3},
	{"-----begin", 3},
	{"{{", 2}, {"ldap://", 2}, {".asp", 2}, {".exe", 2},
	{".dll", 2}, {".env", 2},
	{"base64", 1}, {"script", 1},
}

// Aho-Corasick automaton over suspicionKeywords with a full goto
// table: one array lookup per byte, no allocation, so scanning
// every candidate (including 65k filler arguments) stays cheap.
type acNode struct {
	next      [128]int32
	fail      int32
	outWeight int // max weight of any pattern ending here (incl. via fail)
	outLen    int // length of that pattern
}

var suspicionAutomaton = buildSuspicionAutomaton()

func buildSuspicionAutomaton() []acNode {
	nodes := make([]acNode, 1)
	for i := range nodes[0].next {
		nodes[0].next[i] = -1
	}
	for _, kw := range suspicionKeywords {
		state := int32(0)
		for i := 0; i < len(kw.pattern); i++ {
			c := kw.pattern[i]
			if nodes[state].next[c] < 0 {
				nodes[state].next[c] = int32(len(nodes))
				nodes = append(nodes, acNode{})
				for j := range nodes[len(nodes)-1].next {
					nodes[len(nodes)-1].next[j] = -1
				}
			}
			state = nodes[state].next[c]
		}
		if kw.weight > nodes[state].outWeight {
			nodes[state].outWeight = kw.weight
			nodes[state].outLen = len(kw.pattern)
		}
	}
	// BFS: failure links + complete the goto table.
	queue := make([]int32, 0, len(nodes))
	for c := 0; c < 128; c++ {
		child := nodes[0].next[c]
		if child < 0 {
			nodes[0].next[c] = 0
		} else {
			nodes[child].fail = 0
			queue = append(queue, child)
		}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		// Inherit output from the failure ancestor.
		if f := nodes[state].fail; nodes[f].outWeight > nodes[state].outWeight {
			nodes[state].outWeight = nodes[f].outWeight
			nodes[state].outLen = nodes[f].outLen
		}
		for c := 0; c < 128; c++ {
			child := nodes[state].next[c]
			if child < 0 {
				nodes[state].next[c] = nodes[nodes[state].fail].next[c]
			} else {
				nodes[child].fail = nodes[nodes[state].fail].next[c]
				queue = append(queue, child)
			}
		}
	}
	return nodes
}

// --- Extractor -----------------------------------------------------------

type retainedArg struct {
	arg   Arg
	score int
	seq   int
	size  int
	dead  bool
}

type extractor struct {
	limits    Limits
	res       Result
	retained  []retainedArg
	live      int
	total     int
	seq       int
	minScore  int
	minValid  bool
	exhausted bool // scan budget spent: parsers must stop feeding
}

func (e *extractor) mark(reason TruncationReason) {
	e.res.Truncated = true
	e.res.Reasons |= reason
}

// parseError records one recovered parse failure and the source it
// came from.
func (e *extractor) parseError(src Source) {
	e.res.ParseErrors++
	if e.res.ParseErrorsBySource == nil {
		e.res.ParseErrorsBySource = map[Source]int{}
	}
	e.res.ParseErrorsBySource[src]++
}

// add examines one candidate argument. It reports whether the
// parser may keep feeding candidates: false only when the scan
// budget is exhausted. A candidate that does not fit the retention
// caps is dropped (and counted) but scanning continues, so a later
// suspicious argument can still evict benign filler.
func (e *extractor) add(a Arg) bool {
	if e.exhausted {
		return false
	}
	e.res.ScannedArgs++
	if e.res.ScannedArgs > e.limits.MaxScannedArgs {
		e.mark(TruncationScanBudget)
		e.res.DroppedArgs++
		if SuspicionScore(a.Name, a.Value) >= 2 {
			e.res.DroppedSuspicious++
		}
		e.exhausted = true
		return false
	}
	susp := scoreArg(a.Name, a.Value, a.Filename)
	if len(a.Name) > e.limits.MaxNameBytes {
		a.Name = truncateWindow(a.Name, e.limits.MaxNameBytes, -1, -1)
		a.Truncated = true
		e.mark(TruncationNameBytes)
	}
	if len(a.Value) > e.limits.MaxValueBytes {
		a.Value = truncateWindow(a.Value, e.limits.MaxValueBytes,
			susp.matchStart, susp.matchEnd)
		a.Truncated = true
		e.mark(TruncationValueBytes)
	}
	if len(a.Filename) > e.limits.MaxValueBytes {
		a.Filename = truncateWindow(a.Filename, e.limits.MaxValueBytes, -1, -1)
		a.Truncated = true
		e.mark(TruncationValueBytes)
	}
	size := len(a.Name) + len(a.Value) + len(a.Filename)
	if size > e.limits.MaxTotalBytes {
		// A single argument larger than the whole budget can never
		// be retained; dropping it is marked and scored, not silent.
		e.mark(TruncationTotalBytes)
		e.drop(susp.score)
		return true
	}
	for e.live >= e.limits.MaxArgs || e.total+size > e.limits.MaxTotalBytes {
		if e.live >= e.limits.MaxArgs {
			e.mark(TruncationArgCount)
		}
		if e.total+size > e.limits.MaxTotalBytes {
			e.mark(TruncationTotalBytes)
		}
		if susp.score <= e.currentMinScore() || !e.evictMin() {
			e.drop(susp.score)
			return true
		}
	}
	e.retained = append(e.retained, retainedArg{
		arg: a, score: susp.score, seq: e.seq, size: size,
	})
	e.seq++
	e.live++
	e.total += size
	if !e.minValid || susp.score < e.minScore {
		e.minScore = susp.score
		e.minValid = true
	}
	// Compact tombstones so a long scan cannot grow the slice
	// without bound (retention is capped, evictions are not).
	if len(e.retained) > 4*e.limits.MaxArgs+1024 {
		live := e.retained[:0]
		for _, r := range e.retained {
			if !r.dead {
				live = append(live, r)
			}
		}
		e.retained = live
	}
	return true
}

func (e *extractor) drop(score int) {
	e.res.DroppedArgs++
	if score >= 2 {
		e.res.DroppedSuspicious++
	}
}

func (e *extractor) currentMinScore() int {
	if e.minValid {
		return e.minScore
	}
	min := 0
	first := true
	for _, r := range e.retained {
		if r.dead {
			continue
		}
		if first || r.score < min {
			min, first = r.score, false
		}
	}
	e.minScore, e.minValid = min, true
	return min
}

// evictMin removes one least-suspicious retained argument (largest
// first among equals, to free total bytes fastest). It reports
// whether anything was evicted.
func (e *extractor) evictMin() bool {
	best := -1
	for i, r := range e.retained {
		if r.dead {
			continue
		}
		if best < 0 || r.score < e.retained[best].score ||
			(r.score == e.retained[best].score && r.size > e.retained[best].size) {
			best = i
		}
	}
	if best < 0 {
		return false
	}
	e.retained[best].dead = true
	e.live--
	e.total -= e.retained[best].size
	e.res.DroppedArgs++
	e.minValid = false
	return true
}

// finish materialises Result.Args from the retained set, in
// original extraction order.
func (e *extractor) finish() {
	live := make([]retainedArg, 0, e.live)
	for _, r := range e.retained {
		if !r.dead {
			live = append(live, r)
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].seq < live[j].seq })
	e.res.Args = make([]Arg, len(live))
	for i, r := range live {
		e.res.Args[i] = r.arg
	}
}

// Extract pulls arguments from rc with DefaultLimits. A nil rc
// yields an empty result.
func Extract(rc *core.RequestContext) Result {
	return ExtractWithLimits(rc, Limits{})
}

// ExtractWithLimits is Extract with caller-supplied caps.
func ExtractWithLimits(rc *core.RequestContext, limits Limits) (res Result) {
	e := &extractor{limits: limits.withDefaults()}
	// Last-resort guard: a parser bug on hostile input must degrade
	// to partial extraction, never crash the request path.
	defer func() {
		if recover() != nil {
			e.res.ParseErrors++
			e.mark(TruncationAborted)
		}
		e.finish()
		res = e.res
	}()
	if rc == nil {
		return e.res
	}
	if rc.BodyTruncated {
		e.mark(TruncationBody)
	}
	e.extractQuery(rc.Query)
	if !bodyOpaqueRaw(rc) {
		e.extractBody(rc)
	}
	e.extractCookies(rc.Headers)
	return e.res
}

// bodyOpaqueRaw reports whether rc.Body is still encoded bytes the
// proxy could not decode (unsupported encoding such as br, or a
// body claiming gzip that does not decode), per the proxy's
// X-YingShield-Body-Opaque marker. Extracting "arguments" from
// compressed bytes would manufacture garbage args and parse-error
// score for a fact the proxy already scored — a small br body
// must not be challenged by its own undecodability twice. The
// gzip-partial/bomb marker values are not raw: rc.Body there is a
// plaintext prefix and is extracted normally. Query and cookie
// extraction is unaffected either way.
func bodyOpaqueRaw(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	switch rc.Headers.Get("X-YingShield-Body-Opaque") {
	case "unsupported_content_encoding", "invalid_gzip_body":
		return true
	}
	return false
}

// parsePairs parses a query-string-shaped payload in wire order.
// Semicolons are treated as separators (some frameworks accept
// them, and Go's ParseQuery would silently drop such pairs —
// exactly what an attacker wants). A pair with a bad escape is
// kept raw and counted, never dropped: dropping it is how a
// payload hides. Wire order matters: retention priority, not name
// sorting, decides what survives the caps.
func (e *extractor) parsePairs(raw string, source Source) {
	for raw != "" {
		var pair string
		if i := strings.IndexAny(raw, "&;"); i >= 0 {
			pair, raw = raw[:i], raw[i+1:]
		} else {
			pair, raw = raw, ""
		}
		if pair == "" {
			continue
		}
		name, value, hasEquals := strings.Cut(pair, "=")
		if !e.add(Arg{
			Name:   e.unescape(name, source),
			Value:  e.unescape(value, source),
			Source: source,
			Bare:   !hasEquals,
		}) {
			return
		}
	}
}

func (e *extractor) unescape(s string, src Source) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	decoded, err := url.QueryUnescape(s)
	if err != nil {
		e.parseError(src)
		return s
	}
	return decoded
}

func (e *extractor) extractQuery(query string) {
	e.parsePairs(strings.TrimPrefix(query, "?"), SourceQuery)
}

func (e *extractor) extractBody(rc *core.RequestContext) {
	body := rc.Body
	if len(body) == 0 || e.exhausted {
		return
	}
	mediaType, params := mediaTypeOf(rc)
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		e.parsePairs(string(body), SourceForm)
	case mediaType == "multipart/form-data":
		e.extractMultipart(body, params["boundary"])
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		e.extractJSON(body)
	case mediaType == "application/xml" || mediaType == "text/xml" ||
		strings.HasSuffix(mediaType, "+xml"):
		e.extractXML(body)
	default:
		// Unknown or missing Content-Type: sniff the shape so a
		// mislabelled body does not slip past inspection. This is
		// over-approximation, which is safe for a WAF.
		trimmed := bytes.TrimSpace(body)
		switch {
		case len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['):
			e.extractJSON(body)
		case len(trimmed) > 0 && trimmed[0] == '<':
			e.extractXML(body)
		case bytes.Contains(body, []byte("=")):
			e.parsePairs(string(body), SourceForm)
		}
	}
}

func mediaTypeOf(rc *core.RequestContext) (string, map[string]string) {
	ct := rc.ContentType
	if ct == "" && rc.Headers != nil {
		ct = rc.Headers.Get("Content-Type")
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		// Salvage the type before the first ';' even if params are junk.
		mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
		return mediaType, nil
	}
	return mediaType, params
}

// extractJSON flattens a JSON document into path/value leaves using
// the token stream, so duplicate keys and document order survive.
// String, number and bool leaves are emitted; nulls are skipped.
func (e *extractor) extractJSON(body []byte) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	complete := e.jsonValue(dec, "", 0, false)
	if !e.exhausted && (!complete || len(bytes.TrimLeft(body[dec.InputOffset():], " \t\r\n")) != 0) {
		e.parseError(SourceJSON)
	}
}

// jsonField records a top-level JSON object entry for the schema
// view. Top-level status is tracked separately from the path because
// valid JSON keys can themselves contain path punctuation.
func (e *extractor) jsonField(path, kind, text string) {
	if path == "" {
		return
	}
	e.res.JSONFields = append(e.res.JSONFields, JSONField{Name: path, Kind: kind, Text: text})
}

// jsonValue consumes one JSON value. It returns false on malformed
// input (whatever was extracted before stands).
func (e *extractor) jsonValue(dec *json.Decoder, path string, depth int, topLevel bool) bool {
	if e.exhausted {
		return false
	}
	if depth > e.limits.MaxDepth {
		e.mark(TruncationDepth)
		return e.jsonSkip(dec, depth, path)
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			if topLevel {
				e.jsonField(path, "object", "")
			}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return false
				}
				key, _ := keyTok.(string)
				child := key
				if path != "" {
					child = path + "." + key
				}
				if !e.jsonValue(dec, child, depth+1, depth == 0) {
					return false
				}
			}
			_, err := dec.Token() // closing }
			return err == nil
		case '[':
			if topLevel {
				e.jsonField(path, "array", "")
			}
			for i := 0; dec.More(); i++ {
				child := path + "[" + strconv.Itoa(i) + "]"
				if !e.jsonValue(dec, child, depth+1, false) {
					return false
				}
			}
			_, err := dec.Token() // closing ]
			return err == nil
		default:
			return false
		}
	case string:
		if topLevel {
			e.jsonField(path, "string", t)
		}
		e.add(Arg{Name: path, Value: t, Source: SourceJSON})
	case json.Number:
		if topLevel {
			e.jsonField(path, "number", t.String())
		}
		e.add(Arg{Name: path, Value: t.String(), Source: SourceJSON})
	case bool:
		if topLevel {
			e.jsonField(path, "bool", strconv.FormatBool(t))
		}
		e.add(Arg{Name: path, Value: strconv.FormatBool(t), Source: SourceJSON})
	case nil:
		// null leaf: nothing inspectable, but the schema view
		// records the kind so a null value is not read as missing.
		if topLevel {
			e.jsonField(path, "null", "")
		}
	default:
		e.add(Arg{Name: path, Value: "", Source: SourceJSON})
	}
	return true
}

// jsonSkip consumes one value without emitting, for depth-capped
// subtrees — except suspicious strings (keys or values), which are
// surfaced under the path where the cap bit, marked Truncated.
// Depth-based hiding must not be free: the payload is either
// inspected or the depth truncation is scored. Depth here is the
// real nesting, bounded by input size; the recursion is capped by
// also refusing absurd depth.
func (e *extractor) jsonSkip(dec *json.Decoder, depth int, path string) bool {
	if depth > 10000 || e.exhausted {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if delim, ok := tok.(json.Delim); ok && (delim == '{' || delim == '[') {
		for dec.More() {
			if delim == '{' {
				keyTok, err := dec.Token() // key
				if err != nil {
					return false
				}
				if key, ok := keyTok.(string); ok {
					e.surfaceDeep(key, path)
				}
			}
			if !e.jsonSkip(dec, depth+1, path) {
				return false
			}
		}
		_, err := dec.Token()
		return err == nil
	}
	if s, ok := tok.(string); ok {
		e.surfaceDeep(s, path)
	}
	return true
}

func (e *extractor) surfaceDeep(s, path string) {
	if SuspicionScore("", s) >= 2 {
		e.add(Arg{Name: path, Value: s, Source: SourceJSON, Truncated: true})
	}
}

func (e *extractor) extractMultipart(body []byte, boundary string) {
	if boundary == "" {
		e.parseError(SourceMultipart)
		return
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			return
		}
		if err != nil {
			e.parseError(SourceMultipart)
			return
		}
		name := part.FormName()
		// part.FileName() strips directory components; inspection
		// wants the raw client-supplied name (../../evil.php is
		// itself a signal), so parse Content-Disposition directly.
		filename := ""
		if _, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition")); err == nil {
			filename = params["filename"]
		}
		if filename == "" {
			filename = part.FileName()
		}
		if filename != "" {
			// File part: surface the filename, discard contents
			// (bounded read so a huge part cannot stall us — the
			// body is already in memory, this just advances).
			_, _ = io.Copy(io.Discard, io.LimitReader(part, int64(e.limits.MaxValueBytes)+1))
			if !e.add(Arg{Name: name, Value: filename, Source: SourceMultipart, Filename: filename}) {
				part.Close()
				return
			}
		} else {
			value := e.readPartValue(part)
			if !e.add(Arg{Name: name, Value: value, Source: SourceMultipart}) {
				part.Close()
				return
			}
		}
		part.Close()
	}
}

// readPartValue reads a multipart field value keeping head and
// tail: up to a scan cap from the start, and if the part is
// longer, the last MaxValueBytes bytes as well, joined by the
// truncation marker. Reading only a prefix would let filler at
// the front of a field hide a payload at its tail. The composed
// value goes through the usual window truncation in add.
func (e *extractor) readPartValue(part io.Reader) string {
	scanCap := 8 * e.limits.MaxValueBytes
	if scanCap < 64<<10 {
		scanCap = 64 << 10
	}
	if scanCap > 1<<20 {
		scanCap = 1 << 20
	}
	if scanCap < e.limits.MaxValueBytes {
		scanCap = e.limits.MaxValueBytes
	}
	data, _ := io.ReadAll(io.LimitReader(part, int64(scanCap)+1))
	if len(data) <= scanCap {
		return string(data)
	}
	tail := &tailBuffer{cap: e.limits.MaxValueBytes}
	if e.limits.MaxValueBytes < len(data) {
		tail.Write(data[len(data)-e.limits.MaxValueBytes:])
	} else {
		tail.Write(data)
	}
	_, _ = io.Copy(tail, part)
	return string(data[:scanCap]) + truncationMarker + tail.String()
}

// tailBuffer keeps only the last cap bytes written to it.
type tailBuffer struct {
	cap int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.cap {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.cap:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.buf) }

// extractXML walks the token stream best-effort: element text becomes
// an arg named by its dotted path, attributes become path@attr.
// Malformed XML yields whatever was complete before the error.
// Element text is accumulated as head+tail windows so filler at
// the front of a huge text node cannot hide its tail.
//
// The path is maintained incrementally and only up to MaxDepth
// elements: beyond the depth cap, elements are counted (so end
// tags balance and deep text/attributes still surface under the
// partial path, with TruncationDepth scored) but never appended
// to the path. The previous implementation pushed a placeholder
// per deep element and re-joined the whole stack on every start
// tag and text flush, so a body of nested "<a>" made extraction
// quadratic in depth (~20k levels fit in a 64 KiB body) — a CPU
// amplifier on the inspection path. Now each token costs O(name)
// regardless of depth.
func (e *extractor) extractXML(body []byte) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	depth := 0         // open elements, including past the depth cap
	path := ""         // dotted path of the first MaxDepth open elements
	var pathLens []int // path length before each retained element
	var head strings.Builder
	tail := &tailBuffer{cap: e.limits.MaxValueBytes}
	textLen := 0
	flush := func() {
		if depth == 0 {
			return
		}
		var value string
		if textLen <= e.limits.MaxValueBytes {
			value = strings.TrimSpace(head.String())
		} else if strings.TrimSpace(head.String()) != "" ||
			strings.TrimSpace(tail.String()) != "" {
			value = strings.TrimSpace(
				head.String() + truncationMarker + tail.String())
		}
		head.Reset()
		tail.buf = tail.buf[:0]
		textLen = 0
		if value != "" {
			e.add(Arg{Name: path, Value: value, Source: SourceXML})
		}
	}
	for {
		if e.exhausted {
			return
		}
		tok, err := dec.Token()
		if err == io.EOF {
			flush()
			return
		}
		if err != nil {
			e.parseError(SourceXML)
			flush()
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			flush()
			depth++
			if depth > e.limits.MaxDepth {
				e.mark(TruncationDepth)
				// Counted for balance, but the path does not
				// grow: deep leaves surface under the partial
				// path instead of a depth-length name.
			} else {
				pathLens = append(pathLens, len(path))
				if path != "" {
					path += "."
				}
				path += t.Name.Local
			}
			for _, attr := range t.Attr {
				e.add(Arg{Name: path + "@" + attr.Name.Local, Value: attr.Value, Source: SourceXML})
			}
		case xml.CharData:
			textLen += len(t)
			if head.Len() < e.limits.MaxValueBytes {
				chunk := string(t)
				if room := e.limits.MaxValueBytes - head.Len(); len(chunk) > room {
					chunk = chunk[:room]
				}
				head.WriteString(chunk)
			}
			tail.Write(t)
			if textLen > e.limits.MaxValueBytes {
				e.mark(TruncationValueBytes)
			}
		case xml.EndElement:
			flush()
			if depth > 0 {
				if depth <= e.limits.MaxDepth && len(pathLens) > 0 {
					path = path[:pathLens[len(pathLens)-1]]
					pathLens = pathLens[:len(pathLens)-1]
				}
				depth--
			}
		}
	}
}

func (e *extractor) extractCookies(headers http.Header) {
	if headers == nil || e.exhausted {
		return
	}
	for _, header := range headers["Cookie"] {
		for _, pair := range strings.Split(header, ";") {
			name, value, found := strings.Cut(strings.TrimSpace(pair), "=")
			name = strings.TrimSpace(name)
			if !found || name == "" {
				continue
			}
			value = strings.TrimSpace(value)
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
			if decoded, err := url.PathUnescape(value); err == nil {
				value = decoded
			}
			if !e.add(Arg{Name: name, Value: value, Source: SourceCookie}) {
				return
			}
		}
	}
}
