// Package crsengine is the runtime evaluator for CRS-style rules.
//
// It intentionally defines its own parsed-rule-like input structs and
// does not depend on any CRS parser package: a parser/converter (in
// another package, merged at integration time) translates SecRule
// syntax into Rule values, and this package evaluates them against a
// core.RequestContext.
//
// Semantics modelled on ModSecurity/OWASP CRS, narrowed to a safe,
// bounded subset:
//
//   - Variables are extracted per request (ARGS, headers, URI, body,
//     cookies, ...), optionally keyed (ARGS:id, REQUEST_HEADERS:Host)
//     or counted (&ARGS).
//   - Transformations apply in order to each extracted value before
//     the operator runs; "none" clears transformations accumulated so
//     far in the list (ModSecurity t:none behaviour). Effective chains
//     are resolved once at load; per request, transformed values are
//     cached across rules sharing a chain, so a value inspected by
//     ninety rules is transformed once per distinct chain, not ninety
//     times.
//   - Operators: rx, contains, pm, streq, beginsWith, endsWith and
//     numeric eq/gt/ge/lt/le (mainly for count variables). Any
//     operator may be negated. pm (and its pmf/pmFromFile spellings,
//     whose phrase data the importer inlines into Argument) matches
//     case-insensitively, as ModSecurity @pm does, via a prebuilt
//     Aho-Corasick automaton (internal/pm): one pass over the value
//     regardless of phrase count. CRS pm rules carry no t:lowercase
//     (934110/934190 are t:none only; 932160 lowercases via t:cmdline
//     while its phrase list contains uppercase entries such as
//     ${HOME}), so case-sensitive matching both missed uppercase
//     payloads and left uppercase phrases permanently dead.
//   - A rule scores at most once per request no matter how many of
//     its variable values match (CRS anomaly-scoring behaviour), and
//     scores accumulate across rules into Result.Score.
//   - Everything is bounded: values, matches and extracted entries
//     are capped so attacker-controlled input cannot turn evaluation
//     into a memory/CPU amplifier. Regexes compile once in New; Go's
//     RE2 has no backtracking, so rx cannot ReDoS, but PCRE-only
//     constructs (lookahead, backreferences) fail to compile and are
//     reported by New instead of silently never matching.
//   - Truncation is scored, never silent (H2). Argument/cookie
//     extraction is internal/args: padding-resistant retention and
//     window truncation, with args.Result.Score() added to the
//     anomaly score (Result.TruncationScore) whenever a cap bit,
//     the body arrived truncated, or parsing was damaged. Likewise
//     a transformation that cannot process its whole input
//     contributes transform.Signal.Score() once per request
//     (Result.TransformScore): cap truncation always, a dropped
//     tail as corroboration when a rule also matched — CRS rules
//     934100/934160 base64-decode every value, so plain-text tails
//     are ubiquitous and scoring them alone would flag every
//     normal request (measured: +2 on a plain browser request).
//   - CPU budget: examining one value under one rule costs
//     checkBaseCost + len(value) units, and a request has a total
//     budget of maxExaminedCostPerRequest units split fairly across
//     all compiled rules (chain children included), so padding one
//     collection cannot starve later rules of their share. rx rules
//     additionally carry a required-literal prefilter (see
//     prefilter.go): benign filler that cannot match skips the RE2
//     scan, so the budget is spent on values that could match, and
//     it bounds the worst case (filler crafted to pass every
//     prefilter) rather than the common one. Within a
//     rule, values are examined in priority order (count/scalars,
//     ARGS, argument names, body, headers, header names, cookies,
//     cookie names) rather than SecRule listing order, so a cookie
//     flood cannot push ARGS values past the per-rule cap. Every rule
//     always examines at least its first (highest-priority) value.
//     Values skipped because a rule's share ran out are counted in
//     Result.SkippedChecks, set Result.BudgetExhausted, and add
//     budgetExhaustedScore to the anomaly score: an over-budget
//     request shape is itself a signal, never a silent free pass for
//     whatever was padded past the budget. Normal requests are far
//     below the budget and unaffected.
//
// The engine is immutable after New and safe for concurrent use.
package crsengine

import (
	"context"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/pm"
	"github.com/mc-yzy15/YingShield/internal/transform"
)

// Variable selects values from the request. Name is case-insensitive
// and may use ModSecurity spelling (REQUEST_HEADERS, ARGS, ...).
// Key, when set, selects one entry of a collection (ARGS:id).
// Exclude lists keys to drop from a collection (ARGS with
// exclusions, mirroring SecRule ARGS|!ARGS:password). Count returns
// the collection size as a single numeric value (&ARGS).
type Variable struct {
	Name    string
	Key     string
	Exclude []string
	Count   bool
}

// Operator is a match test applied to each transformed value.
// Type is one of rx, contains, pm, streq, beginsWith, endsWith,
// eq, gt, ge, lt, le. pm also accepts the pmf/pmFromFile spellings;
// in all three cases Argument is the whitespace-separated phrase
// list (the importer inlines @pmFromFile data files), matched
// case-insensitively as ModSecurity @pm does. Negated inverts the
// result (!@rx in SecRule).
type Operator struct {
	Type     string
	Argument string
	Negated  bool
}

// Rule is one parsed-rule-like unit. Score is the anomaly-score
// contribution when the rule matches (CRS severity points: critical
// 5, error 4, warning 3, notice 2). Message/Tags are carried through
// to Match for logging and panel display only.
type Rule struct {
	ID              string
	Phase           int
	Variables       []Variable
	Operator        Operator
	Transformations []string
	Score           int
	Severity        string
	Message         string
	Tags            []string
	// Children are SecRule chain children: the rule scores only
	// when the parent and every child match (logical AND).
	Children []Rule `json:",omitempty"`
}

// Match records one matching variable value of a rule. Value is the
// transformed value, truncated; it is for logs/panel only and must
// never be reflected to the client.
type Match struct {
	RuleID   string
	Variable string
	Key      string
	Value    string
	Score    int
	Message  string
	Severity string
}

// Synthetic MatchedRules entries for score that did not come from
// a CRS rule. They keep every point of Result.Score attributable.
const (
	// BudgetExhaustedRuleID: the per-request CPU budget ran out
	// and some values were not examined.
	BudgetExhaustedRuleID = "budget_exhausted"
	// TruncationRuleID: extraction caps bit (args.Result.Score).
	TruncationRuleID = "truncation"
	// TransformTruncationRuleID: a transformation could not
	// process its whole input (transform.Signal.Score).
	TransformTruncationRuleID = "transform_truncation"
)

// Result is the outcome of evaluating all rules against one request.
type Result struct {
	// Score is the accumulated anomaly score (each rule counted
	// once, plus budgetExhaustedScore when BudgetExhausted).
	Score int
	// Matches holds up to maxMatches individual value matches
	// (at most maxMatchesPerRule from any one rule).
	Matches []Match
	// MatchedRules lists rule IDs that matched, in rule order,
	// plus BudgetExhaustedRuleID when the budget ran out.
	MatchedRules []string
	// BudgetExhausted reports that the CPU budget prevented some
	// values from being examined; those values were not cleared,
	// they were not looked at. SkippedChecks counts them.
	BudgetExhausted bool
	SkippedChecks   int
	// TruncationScore is the extraction-truncation component of
	// Score (args.Result.Score): caps that dropped or shortened
	// arguments/cookies, a body that arrived truncated, parse
	// damage. TruncationReasons names the caps that bit.
	TruncationScore   int
	TruncationReasons string
	// TransformScore is the transformation-truncation component
	// of Score (transform.Signal.Score, OR-combined over every
	// examined value and counted once per request; the dropped-
	// tail component requires a corroborating rule hit).
	TransformScore int
}

const (
	// DefaultBlockThreshold is the CRS default inbound anomaly
	// threshold: at or above it Inspect blocks.
	DefaultBlockThreshold = 5

	maxValuesPerRule  = 512
	maxMatches        = 64
	maxMatchesPerRule = 8
	maxValueBytes     = 8192
	matchValueBytes   = 256

	// CPU budget (see package doc). One value check costs
	// checkBaseCost + len(value) units; the request total is split
	// evenly across compiled rules. Recalibrated after the review
	// measured the 200-cookie flood at ~21 ms with the original
	// 1<<19 budget: at 1<<17 a rule's share over the embedded
	// 132-rule set is ~1k units — roughly eight 100-byte cookie
	// values, examined most-suspicious first — and the
	// required-literal prefilter keeps benign filler out of the
	// regex entirely, so the flood evaluates in a few ms while a
	// payload cookie (suspicion-sorted to the front, necessarily
	// containing the literal) is still examined and matches.
	// Ordinary requests (a dozen small values per rule, short
	// names decided by the minimum-length check) stay far below
	// the share; a request heavy enough to exhaust it is scored
	// (budgetExhaustedScore), never silently cleared.
	maxExaminedCostPerRequest = 1 << 17
	checkBaseCost             = 8
	// headerTruncationScore scores a header collection that hit
	// the entry cap: the dropped tail was not inspected. Same
	// weight as the args arg-count cap, which it parallels.
	headerTruncationScore = 3
	// budgetExhaustedScore is one critical rule's worth: padding a
	// request past the inspection budget is scored, not silently
	// waved through, but a merely heavy legitimate request is
	// logged/challenged rather than hard-blocked on shape alone.
	budgetExhaustedScore = 5

	maxTransformCacheEntries = 8192
)

// Option configures an Engine.
type Option func(*Engine)

// WithBlockThreshold sets the anomaly score at which Inspect returns
// ActionBlock. A non-positive value disables blocking in Inspect
// (score-only mode; the pipeline decides).
func WithBlockThreshold(n int) Option {
	return func(e *Engine) { e.blockThreshold = n }
}

// compiledVariable is a Variable plus its per-request segment cache
// key and examination priority.
type compiledVariable struct {
	spec     Variable
	cacheKey string
	priority int
}

type compiledRule struct {
	rule     Rule
	children []compiledRule
	vars     []compiledVariable // priority order, stable within a class
	op       string             // normalised operator type
	re       *regexp.Regexp
	pm       *pm.Matcher // pm/pmf phrases, prebuilt, case-insensitive
	num      float64     // numeric operator argument
	// minLen/maxLen bound the transformed value length that can
	// possibly match (maxLen 0 = unbounded). Values outside are
	// decided without running the operator; negation still applies.
	minLen int
	maxLen int
	// chainID indexes Engine.chains; -1 = identity (no transforms).
	chainID int
	// prefilter is a set of literals of which every rx match must
	// contain at least one (see prefilter.go); nil means no set
	// could be proven and the regex always runs. prefilterFold
	// searches case-insensitively.
	prefilter     []string
	prefilterFold bool
}

// Engine evaluates a fixed rule set. Safe for concurrent use.
type Engine struct {
	rules  []compiledRule
	chains [][]chainStep
	// chainExpands[i] reports whether chain i can lengthen a
	// value; chainBase64[i] whether it contains a base64 step
	// whose truncation signal must be observed. Both gate the
	// minimum-length pre-check in evalRule.
	chainExpands   []bool
	chainBase64    []bool
	ruleAllowance  int // per-rule share of the CPU budget
	blockThreshold int
}

// New compiles rules, validating variables, transformations and
// operators up front so a bad rule fails at load time, not per
// request. All problems are reported together.
func New(rules []Rule, opts ...Option) (*Engine, error) {
	e := &Engine{blockThreshold: DefaultBlockThreshold}
	for _, opt := range opts {
		opt(e)
	}
	registry := &chainRegistry{ids: map[string]int{}}
	var errs []string
	total := 0
	for i, r := range rules {
		cr, err := compileRule(r, registry)
		if err != nil {
			errs = append(errs, fmt.Sprintf("rule %d (%s): %v", i, r.ID, err))
			continue
		}
		e.rules = append(e.rules, cr)
		total += countCompiled(cr)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("crsengine: %s", strings.Join(errs, "; "))
	}
	e.chains = registry.chains
	e.chainExpands = registry.expands
	e.chainBase64 = registry.base64
	if total > 0 {
		e.ruleAllowance = maxExaminedCostPerRequest / total
		if e.ruleAllowance < 1 {
			e.ruleAllowance = 1
		}
	}
	return e, nil
}

func countCompiled(cr compiledRule) int {
	n := 1
	for _, c := range cr.children {
		n += countCompiled(c)
	}
	return n
}

// chainRegistry deduplicates effective transformation chains across
// the rule set so per-request caching keys on a small integer.
// chainStep is one resolved transformation. base64 steps run
// through transform.Base64DecodeWithSignal so cap truncation and
// dropped tails are scored instead of silent.
type chainStep struct {
	fn     func(string) string
	base64 bool
}

type chainRegistry struct {
	ids     map[string]int
	chains  [][]chainStep
	expands []bool
	base64  []bool
}

// expandingTransforms can lengthen a value (utf8ToUnicode turns a
// rune into %uXXXX; sha1/md5 replace short input with a fixed hex
// digest; case folding can grow some runes' UTF-8). A chain with
// any of them defeats the minimum-length pre-check, which assumes
// the transformed value is no longer than the raw one. Every other
// transform only deletes or decodes, so it never grows its input.
var expandingTransforms = map[string]bool{
	"utf8tounicode": true, "sha1": true, "md5": true,
	"lowercase": true, "uppercase": true,
}

// chainID resolves t:none resets once, at load. It returns -1 for
// the identity chain. Unknown names are rejected by compileRule
// before this is called.
func (r *chainRegistry) chainID(list []string) int {
	var active []string
	for _, t := range list {
		n := strings.ToLower(strings.TrimSpace(t))
		if n == "none" {
			active = nil
			continue
		}
		active = append(active, n)
	}
	if len(active) == 0 {
		return -1
	}
	key := strings.Join(active, "\x00")
	if id, ok := r.ids[key]; ok {
		return id
	}
	fns := make([]chainStep, len(active))
	for i, n := range active {
		if n == "base64decode" {
			fns[i] = chainStep{base64: true}
		} else {
			fn, _ := transform.Lookup(n)
			fns[i] = chainStep{fn: fn}
		}
	}
	id := len(r.chains)
	r.ids[key] = id
	r.chains = append(r.chains, fns)
	expands, hasBase64 := false, false
	for _, n := range active {
		expands = expands || expandingTransforms[n]
		hasBase64 = hasBase64 || n == "base64decode"
	}
	r.expands = append(r.expands, expands)
	r.base64 = append(r.base64, hasBase64)
	return id
}

// variablePriority orders examination within a rule: cheap structural
// values and argument values (the usual payload carrier) first,
// cookie values last, so flooding a low-priority collection cannot
// starve the rest under the budget or the per-rule value cap.
func variablePriority(v Variable) int {
	if v.Count {
		return 0
	}
	switch canonicalVariable(v.Name) {
	case "ARGS", "ARGS_GET", "ARGS_POST":
		return 2
	case "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		return 3
	case "REQUEST_BODY":
		return 4
	case "REQUEST_HEADERS":
		return 5
	case "REQUEST_HEADERS_NAMES":
		return 6
	case "REQUEST_COOKIES":
		return 7
	case "REQUEST_COOKIES_NAMES":
		return 8
	default: // scalars: method, URI, filename, host, ...
		return 1
	}
}

func variableCacheKey(v Variable) string {
	var b strings.Builder
	b.WriteString(canonicalVariable(v.Name))
	b.WriteByte(0)
	b.WriteString(strings.ToLower(v.Key))
	b.WriteByte(0)
	if v.Count {
		b.WriteByte('c')
	}
	for _, ex := range v.Exclude {
		b.WriteByte(0)
		b.WriteString(strings.ToLower(ex))
	}
	return b.String()
}

func compileRule(r Rule, registry *chainRegistry) (compiledRule, error) {
	cr := compiledRule{rule: r, op: strings.ToLower(strings.TrimSpace(r.Operator.Type)), chainID: -1}
	if len(r.Variables) == 0 {
		return cr, fmt.Errorf("no variables")
	}
	for _, v := range r.Variables {
		if !knownVariable(v.Name) {
			return cr, fmt.Errorf("unknown variable %q", v.Name)
		}
		cr.vars = append(cr.vars, compiledVariable{
			spec: v, cacheKey: variableCacheKey(v), priority: variablePriority(v)})
	}
	sort.SliceStable(cr.vars, func(i, j int) bool {
		return cr.vars[i].priority < cr.vars[j].priority
	})
	for _, t := range r.Transformations {
		if !knownTransform(t) {
			return cr, fmt.Errorf("unknown transformation %q", t)
		}
	}
	cr.chainID = registry.chainID(r.Transformations)
	switch cr.op {
	case "rx":
		re, err := regexp.Compile(r.Operator.Argument)
		if err != nil {
			return cr, fmt.Errorf("rx does not compile under RE2 (PCRE-only construct?): %w", err)
		}
		cr.re = re
		cr.minLen = regexMinRunes(r.Operator.Argument)
		if lits, fold, ok := requiredLiterals(r.Operator.Argument); ok {
			cr.prefilter, cr.prefilterFold = lits, fold
		}
	case "pm", "pmf", "pmfromfile":
		phrases := strings.Fields(r.Operator.Argument)
		if len(phrases) == 0 {
			return cr, fmt.Errorf("pm with no phrases")
		}
		m, err := pm.New(phrases, pm.WithCaseInsensitive(true))
		if err != nil {
			return cr, fmt.Errorf("pm phrases: %w", err)
		}
		cr.pm = m
		cr.minLen = utf8.RuneCountInString(phrases[0])
		for _, p := range phrases[1:] {
			if n := utf8.RuneCountInString(p); n < cr.minLen {
				cr.minLen = n
			}
		}
	case "contains", "beginswith", "endswith":
		cr.minLen = len(r.Operator.Argument)
	case "streq":
		cr.minLen = len(r.Operator.Argument)
		cr.maxLen = len(r.Operator.Argument)
	case "within":
		// ModSecurity @within: value is a substring of the argument;
		// the empty value is guarded out in match.
		cr.minLen = 1
		cr.maxLen = len(r.Operator.Argument)
	case "eq", "gt", "ge", "lt", "le":
		n, err := strconv.ParseFloat(strings.TrimSpace(r.Operator.Argument), 64)
		if err != nil {
			return cr, fmt.Errorf("numeric operator argument %q: %w", r.Operator.Argument, err)
		}
		cr.num = n
	default:
		return cr, fmt.Errorf("unknown operator %q", r.Operator.Type)
	}
	if r.Score < 0 {
		return cr, fmt.Errorf("negative score %d", r.Score)
	}
	for _, child := range r.Children {
		cc, err := compileRule(child, registry)
		if err != nil {
			return cr, fmt.Errorf("chain child: %w", err)
		}
		cr.children = append(cr.children, cc)
	}
	return cr, nil
}

// regexMinRunes returns a lower bound on the rune length of any
// string the pattern can match, or 0 when no useful bound exists.
// A value shorter (in bytes) than this cannot match, so the regex
// need not run; this keeps short cookie/argument names out of
// expensive patterns. Soundness matters more than tightness: every
// construct contributes the minimum it can match.
func regexMinRunes(pattern string) int {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0
	}
	return minRunes(re.Simplify())
}

func minRunes(re *syntax.Regexp) int {
	const capLen = 1 << 20
	add := func(a, b int) int {
		if a+b > capLen {
			return capLen
		}
		return a + b
	}
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture:
		return minRunes(re.Sub[0])
	case syntax.OpConcat:
		n := 0
		for _, sub := range re.Sub {
			n = add(n, minRunes(sub))
		}
		return n
	case syntax.OpAlternate:
		n := capLen
		for _, sub := range re.Sub {
			if m := minRunes(sub); m < n {
				n = m
			}
		}
		if len(re.Sub) == 0 {
			return 0
		}
		return n
	case syntax.OpPlus:
		return minRunes(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min <= 0 {
			return 0
		}
		n := minRunes(re.Sub[0]) * re.Min
		if n > capLen || n < 0 {
			return capLen
		}
		return n
	default:
		// Star, Quest, empty-match assertions, word boundaries...
		return 0
	}
}

// Rules returns the number of compiled rules.
func (e *Engine) Rules() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// evalState is the per-request working set: resolved variable
// segments and transformed values are cached across rules, and the
// budget accounting lives here.
type evalState struct {
	engine   *Engine
	req      *requestData
	segments map[string][]extractedValue
	// transformed caches chain output per distinct value.
	transformed map[transformKey]transformedValue
	// lowered caches lowercased transformed values for folded
	// prefilters, so a value examined by ninety rules is
	// lowercased once.
	lowered map[string]string
	skipped int
	// signal OR-combines transformation truncation over every
	// examined value; scored once per request.
	signal transform.Signal
}

type transformedValue struct {
	out    string
	signal transform.Signal
}

type transformKey struct {
	chain int
	value string
}

func (s *evalState) segment(v compiledVariable) []extractedValue {
	if seg, ok := s.segments[v.cacheKey]; ok {
		return seg
	}
	seg := s.req.resolve(v.spec)
	s.segments[v.cacheKey] = seg
	return seg
}

func (s *evalState) transform(chainID int, value string) string {
	if chainID < 0 {
		return value
	}
	key := transformKey{chain: chainID, value: value}
	if cached, ok := s.transformed[key]; ok {
		s.noteSignal(cached.signal)
		return cached.out
	}
	out := value
	var sig transform.Signal
	for _, step := range s.engine.chains[chainID] {
		if step.base64 {
			var stepSig transform.Signal
			out, stepSig = transform.Base64DecodeWithSignal(out)
			sig.CapTruncated = sig.CapTruncated || stepSig.CapTruncated
			sig.TailDropped = sig.TailDropped || stepSig.TailDropped
		} else {
			out = step.fn(out)
		}
	}
	s.noteSignal(sig)
	if len(s.transformed) < maxTransformCacheEntries {
		s.transformed[key] = transformedValue{out: out, signal: sig}
	}
	return out
}

func (s *evalState) noteSignal(sig transform.Signal) {
	s.signal.CapTruncated = s.signal.CapTruncated || sig.CapTruncated
	s.signal.TailDropped = s.signal.TailDropped || sig.TailDropped
}

// Evaluate runs every rule against rc and accumulates anomaly score.
func (e *Engine) Evaluate(rc *core.RequestContext) Result {
	return e.evaluate(rc, 0)
}

// evaluate is Evaluate with an optional early stop: when stopAt > 0
// and the accumulated score reaches it, remaining rules are not
// evaluated (the score is then a lower bound). Inspect uses this
// once the verdict and pipeline score can no longer change.
func (e *Engine) evaluate(rc *core.RequestContext, stopAt int) Result {
	var res Result
	if e == nil || rc == nil {
		return res
	}
	s := &evalState{
		engine:      e,
		req:         extractRequest(rc),
		segments:    map[string][]extractedValue{},
		transformed: map[transformKey]transformedValue{},
		lowered:     map[string]string{},
	}
	extractionScore := s.req.extraction.Score()
	if s.req.headerDropped > 0 {
		// The header collection hit its entry cap; the dropped
		// (least suspicious) tail was not inspected. Scored like
		// the args arg-count cap, never silent.
		extractionScore += headerTruncationScore
	}
	ruleScore := 0
	for _, cr := range e.rules {
		matched, matches := s.evalRule(cr, true)
		if matched && s.childrenMatch(cr) {
			if rc.RuleExcepted != nil && rc.RuleExcepted(e.Name(), cr.rule.ID) {
				continue
			}
			ruleScore += cr.rule.Score
			res.Score += cr.rule.Score
			res.MatchedRules = append(res.MatchedRules, cr.rule.ID)
			for _, m := range matches {
				if len(res.Matches) >= maxMatches {
					break
				}
				res.Matches = append(res.Matches, m)
			}
		}
		if stopAt > 0 && res.Score+extractionScore >= stopAt {
			break
		}
	}
	if extractionScore > 0 {
		res.TruncationScore = extractionScore
		res.TruncationReasons = s.req.extraction.Reasons.String()
		if s.req.headerDropped > 0 {
			if res.TruncationReasons == "none" {
				res.TruncationReasons = "header-count"
			} else {
				res.TruncationReasons += "|header-count"
			}
		}
		if n := s.req.extraction.ParseErrors; n > 0 {
			if res.TruncationReasons == "none" {
				res.TruncationReasons = fmt.Sprintf("parse-errors=%d", n)
			} else {
				res.TruncationReasons += fmt.Sprintf("|parse-errors=%d", n)
			}
		}
		res.Score += extractionScore
		res.MatchedRules = append(res.MatchedRules, TruncationRuleID)
	}
	// Cap truncation is a strong signal alone; a dropped tail
	// only corroborates a rule hit (see package doc).
	transformScore := 0
	if s.signal.CapTruncated {
		transformScore += 5
	}
	if s.signal.TailDropped && ruleScore > 0 {
		transformScore += 2
	}
	if ts := transformScore; ts > 0 {
		res.TransformScore = ts
		res.Score += ts
		res.MatchedRules = append(res.MatchedRules, TransformTruncationRuleID)
	}
	if s.skipped > 0 {
		res.BudgetExhausted = true
		res.SkippedChecks = s.skipped
		res.Score += budgetExhaustedScore
		res.MatchedRules = append(res.MatchedRules, BudgetExhaustedRuleID)
	}
	return res
}

// evalRule examines cr's values in priority order under cr's budget
// share. It reports whether any examined value matched, plus up to
// maxMatchesPerRule recorded matches when collect is set. Scanning
// continues past a match only to collect further matches; scoring
// is once per rule either way.
func (s *evalState) evalRule(cr compiledRule, collect bool) (bool, []Match) {
	allowance := s.engine.ruleAllowance
	spent := 0
	examined := 0
	matched := false
	var matches []Match
	for _, v := range cr.vars {
		for _, val := range s.segment(v) {
			if examined >= maxValuesPerRule {
				return matched, matches
			}
			cost := checkBaseCost + len(val.value)
			if spent > 0 && spent+cost > allowance {
				// Over this rule's share: skip the value (a later,
				// shorter value may still fit), count it, and let
				// the exhaustion signal speak for it. The first
				// value is always examined so no rule is starved
				// entirely by one oversized value.
				s.skipped++
				continue
			}
			examined++
			spent += cost
			if len(val.value) < cr.minLen && !s.chainCanExpand(cr.chainID) {
				// Too short to match even before transformation,
				// and this chain cannot lengthen it (nor carries
				// a base64 signal to observe): decided without
				// transforming. This keeps the many short
				// argument/cookie names out of the transform
				// cache and the regex; negation still applies,
				// exactly as match's own length check would.
				if !cr.rule.Operator.Negated {
					continue
				}
				matched = true
				if collect && len(matches) < maxMatchesPerRule {
					matches = append(matches, Match{
						RuleID:   cr.rule.ID,
						Variable: val.variable,
						Key:      val.key,
						Value:    truncate(val.value, matchValueBytes),
						Score:    cr.rule.Score,
						Message:  cr.rule.Message,
						Severity: cr.rule.Severity,
					})
				}
				if !collect || len(matches) >= maxMatchesPerRule {
					return matched, matches
				}
				continue
			}
			transformed := s.transform(cr.chainID, val.value)
			if extra := len(transformed) - len(val.value); extra > 0 {
				// Expanding transforms (utf8ToUnicode) charge the
				// growth against the share too.
				spent += extra
			}
			if !cr.match(s, transformed) {
				continue
			}
			matched = true
			if collect && len(matches) < maxMatchesPerRule {
				matches = append(matches, Match{
					RuleID:   cr.rule.ID,
					Variable: val.variable,
					Key:      val.key,
					Value:    truncate(transformed, matchValueBytes),
					Score:    cr.rule.Score,
					Message:  cr.rule.Message,
					Severity: cr.rule.Severity,
				})
			}
			if !collect || len(matches) >= maxMatchesPerRule {
				return matched, matches
			}
		}
	}
	return matched, matches
}

// childrenMatch reports whether every chain child (recursively)
// matches at least one examined value. Children draw on their own
// budget shares, so a chain cannot bypass the budget.
func (s *evalState) childrenMatch(cr compiledRule) bool {
	for _, child := range cr.children {
		matched, _ := s.evalRule(child, false)
		if !matched || !s.childrenMatch(child) {
			return false
		}
	}
	return true
}

// chainCanExpand reports whether the minimum-length pre-check
// must not shortcut this chain: it can lengthen values, or it
// contains a base64 step whose truncation signal skipping the
// transform would lose.
func (s *evalState) chainCanExpand(chainID int) bool {
	if chainID < 0 {
		return false
	}
	return s.engine.chainExpands[chainID] || s.engine.chainBase64[chainID]
}

// lower returns value lowercased, cached per request.
func (s *evalState) lower(value string) string {
	if out, ok := s.lowered[value]; ok {
		return out
	}
	out := strings.ToLower(value)
	if len(s.lowered) < maxTransformCacheEntries {
		s.lowered[value] = out
	}
	return out
}

// lowerIfFolded lowercases value only when a folded prefilter
// will actually consult it.
func (s *evalState) lowerIfFolded(fold bool, value string) string {
	if !fold {
		return ""
	}
	return s.lower(value)
}

func (cr compiledRule) match(s *evalState, value string) bool {
	var ok bool
	if len(value) < cr.minLen || (cr.maxLen > 0 && len(value) > cr.maxLen) {
		ok = false
	} else {
		switch cr.op {
		case "rx":
			// Required-literal prefilter: a value without the
			// literal provably cannot match, so benign filler
			// never pays the RE2 scan (see prefilter.go).
			if cr.prefilter == nil || prefilterPass(cr.prefilter, cr.prefilterFold,
				value, s.lowerIfFolded(cr.prefilterFold, value)) {
				ok = cr.re.MatchString(value)
			}
		case "contains":
			ok = strings.Contains(value, cr.rule.Operator.Argument)
		case "pm", "pmf", "pmfromfile":
			// ModSecurity @pm is case-insensitive; the automaton was
			// built folded, so uppercase payloads and uppercase
			// phrases (932160's ${HOME}) both match.
			ok = cr.pm.Match(value)
		case "streq":
			ok = value == cr.rule.Operator.Argument
		case "beginswith":
			ok = strings.HasPrefix(value, cr.rule.Operator.Argument)
		case "endswith":
			ok = strings.HasSuffix(value, cr.rule.Operator.Argument)
		case "within":
			// ModSecurity @within: value is a substring of the argument.
			ok = value != "" && strings.Contains(cr.rule.Operator.Argument, value)
		case "eq", "gt", "ge", "lt", "le":
			n, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil {
				ok = false
				break
			}
			switch cr.op {
			case "eq":
				ok = n == cr.num
			case "gt":
				ok = n > cr.num
			case "ge":
				ok = n >= cr.num
			case "lt":
				ok = n < cr.num
			case "le":
				ok = n <= cr.num
			}
		}
	}
	if cr.rule.Operator.Negated {
		return !ok
	}
	return ok
}

// Name implements core.Module.
func (e *Engine) Name() string { return "crs" }

// Inspect implements core.Module. The anomaly score is mapped onto
// the pipeline score scale (x10, capped at 100) so CRS contributions
// compose with other modules; at or above the block threshold the
// verdict is Block, otherwise Log when anything matched (score is
// recorded, pipeline decides) and Allow when clean. Evaluation
// stops early once the score reaches both the block threshold and
// the pipeline cap (10), where further rules cannot change the
// verdict or the mapped score; MatchedRules may then be partial.
func (e *Engine) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	if ctx != nil && ctx.Err() != nil {
		return core.Decision{Action: core.ActionBlock, Module: e.Name(),
			RuleID: "context_cancelled", Reason: "context cancelled before CRS evaluation"}
	}
	stopAt := 0
	if e != nil && e.blockThreshold > 0 {
		stopAt = e.blockThreshold
		if stopAt < 10 {
			stopAt = 10
		}
	}
	res := e.evaluate(rc, stopAt)
	score := res.Score * 10
	if score > 100 {
		score = 100
	}
	var notes []string
	if res.TruncationScore > 0 {
		notes = append(notes, fmt.Sprintf("extraction truncated (%s, +%d)", res.TruncationReasons, res.TruncationScore))
	}
	if res.TransformScore > 0 {
		notes = append(notes, fmt.Sprintf("transformation truncated (+%d)", res.TransformScore))
	}
	if res.BudgetExhausted {
		notes = append(notes, fmt.Sprintf("inspection budget exhausted, %d value checks skipped", res.SkippedChecks))
	}
	budgetNote := ""
	if len(notes) > 0 {
		budgetNote = "; " + strings.Join(notes, "; ")
	}
	if e != nil && e.blockThreshold > 0 && res.Score >= e.blockThreshold {
		return core.Decision{Action: core.ActionBlock, Module: e.Name(),
			RuleID: strings.Join(res.MatchedRules, ","),
			Reason: fmt.Sprintf("CRS anomaly score %d >= threshold %d%s", res.Score, e.blockThreshold, budgetNote),
			Score:  score}
	}
	if res.Score > 0 {
		return core.Decision{Action: core.ActionLog, Module: e.Name(),
			RuleID: strings.Join(res.MatchedRules, ","),
			Reason: fmt.Sprintf("CRS anomaly score %d below block threshold%s", res.Score, budgetNote),
			Score:  score}
	}
	return core.Decision{Action: core.ActionAllow, Module: e.Name(), Reason: "no CRS rule matched"}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
