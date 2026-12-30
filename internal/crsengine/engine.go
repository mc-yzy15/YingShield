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
//     far in the list (ModSecurity t:none behaviour).
//   - Operators: rx, contains, pm, streq, beginsWith, endsWith and
//     numeric eq/gt/ge/lt/le (mainly for count variables). Any
//     operator may be negated.
//   - A rule scores at most once per request no matter how many of
//     its variable values match (CRS anomaly-scoring behaviour), and
//     scores accumulate across rules into Result.Score.
//   - Everything is bounded: values, matches and extracted entries
//     are capped so attacker-controlled input cannot turn evaluation
//     into a memory/CPU amplifier. Regexes compile once in New; Go's
//     RE2 has no backtracking, so rx cannot ReDoS, but PCRE-only
//     constructs (lookahead, backreferences) fail to compile and are
//     reported by New instead of silently never matching.
//
// The engine is immutable after New and safe for concurrent use.
package crsengine

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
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
// eq, gt, ge, lt, le. Negated inverts the result (!@rx in SecRule).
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

// Result is the outcome of evaluating all rules against one request.
type Result struct {
	// Score is the accumulated anomaly score (each rule counted once).
	Score int
	// Matches holds up to maxMatches individual value matches.
	Matches []Match
	// MatchedRules lists rule IDs that matched, in rule order.
	MatchedRules []string
}

const (
	// DefaultBlockThreshold is the CRS default inbound anomaly
	// threshold: at or above it Inspect blocks.
	DefaultBlockThreshold = 5

	maxValuesPerRule = 512
	maxMatches       = 64
	maxValueBytes    = 8192
	matchValueBytes  = 256
)

// Option configures an Engine.
type Option func(*Engine)

// WithBlockThreshold sets the anomaly score at which Inspect returns
// ActionBlock. A non-positive value disables blocking in Inspect
// (score-only mode; the pipeline decides).
func WithBlockThreshold(n int) Option {
	return func(e *Engine) { e.blockThreshold = n }
}

type compiledRule struct {
	rule     Rule
	children []compiledRule
	re       *regexp.Regexp
	phrases  []string // pm phrases, pre-split
	num      float64  // numeric operator argument
}

// Engine evaluates a fixed rule set. Safe for concurrent use.
type Engine struct {
	rules          []compiledRule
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
	var errs []string
	for i, r := range rules {
		cr, err := compileRule(r)
		if err != nil {
			errs = append(errs, fmt.Sprintf("rule %d (%s): %v", i, r.ID, err))
			continue
		}
		e.rules = append(e.rules, cr)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("crsengine: %s", strings.Join(errs, "; "))
	}
	return e, nil
}

func compileRule(r Rule) (compiledRule, error) {
	cr := compiledRule{rule: r}
	if len(r.Variables) == 0 {
		return cr, fmt.Errorf("no variables")
	}
	for _, v := range r.Variables {
		if !knownVariable(v.Name) {
			return cr, fmt.Errorf("unknown variable %q", v.Name)
		}
	}
	for _, t := range r.Transformations {
		if !knownTransform(t) {
			return cr, fmt.Errorf("unknown transformation %q", t)
		}
	}
	switch strings.ToLower(r.Operator.Type) {
	case "rx":
		re, err := regexp.Compile(r.Operator.Argument)
		if err != nil {
			return cr, fmt.Errorf("rx does not compile under RE2 (PCRE-only construct?): %w", err)
		}
		cr.re = re
	case "pm":
		cr.phrases = strings.Fields(r.Operator.Argument)
		if len(cr.phrases) == 0 {
			return cr, fmt.Errorf("pm with no phrases")
		}
	case "contains", "streq", "beginswith", "endswith", "within":
		// Argument may legitimately be empty for contains/streq.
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
		cc, err := compileRule(child)
		if err != nil {
			return cr, fmt.Errorf("chain child: %w", err)
		}
		cr.children = append(cr.children, cc)
	}
	return cr, nil
}

// Rules returns the number of compiled rules.
func (e *Engine) Rules() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// Evaluate runs every rule against rc and accumulates anomaly score.
func (e *Engine) Evaluate(rc *core.RequestContext) Result {
	var res Result
	if e == nil || rc == nil {
		return res
	}
	req := extractRequest(rc)
	for _, cr := range e.rules {
		values := req.values(cr.rule.Variables)
		matched := false
		for _, v := range values {
			transformed := applyTransforms(cr.rule.Transformations, v.value)
			if !cr.match(transformed) {
				continue
			}
			matched = true
			if len(res.Matches) < maxMatches {
				res.Matches = append(res.Matches, Match{
					RuleID:   cr.rule.ID,
					Variable: v.variable,
					Key:      v.key,
					Value:    truncate(transformed, matchValueBytes),
					Score:    cr.rule.Score,
					Message:  cr.rule.Message,
					Severity: cr.rule.Severity,
				})
			}
			// Keep scanning values only while we still collect
			// matches; scoring is once per rule either way.
			if len(res.Matches) >= maxMatches {
				break
			}
		}
		if matched && !cr.childrenMatch(req) {
			matched = false
		}
		if matched {
			res.Score += cr.rule.Score
			res.MatchedRules = append(res.MatchedRules, cr.rule.ID)
		}
	}
	return res
}

func (cr compiledRule) match(value string) bool {
	var ok bool
	switch strings.ToLower(cr.rule.Operator.Type) {
	case "rx":
		ok = cr.re.MatchString(value)
	case "contains":
		ok = strings.Contains(value, cr.rule.Operator.Argument)
	case "pm":
		for _, p := range cr.phrases {
			if strings.Contains(value, p) {
				ok = true
				break
			}
		}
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
		switch strings.ToLower(cr.rule.Operator.Type) {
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
// recorded, pipeline decides) and Allow when clean.
func (e *Engine) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	if ctx != nil && ctx.Err() != nil {
		return core.Decision{Action: core.ActionBlock, Module: e.Name(),
			RuleID: "context_cancelled", Reason: "context cancelled before CRS evaluation"}
	}
	res := e.Evaluate(rc)
	score := res.Score * 10
	if score > 100 {
		score = 100
	}
	if e != nil && e.blockThreshold > 0 && res.Score >= e.blockThreshold {
		return core.Decision{Action: core.ActionBlock, Module: e.Name(),
			RuleID: strings.Join(res.MatchedRules, ","),
			Reason: fmt.Sprintf("CRS anomaly score %d >= threshold %d", res.Score, e.blockThreshold),
			Score:  score}
	}
	if res.Score > 0 {
		return core.Decision{Action: core.ActionLog, Module: e.Name(),
			RuleID: strings.Join(res.MatchedRules, ","),
			Reason: fmt.Sprintf("CRS anomaly score %d below block threshold", res.Score),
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

// childrenMatch reports whether every chain child (recursively)
// matches at least one value.
func (cr compiledRule) childrenMatch(req *requestData) bool {
	for _, child := range cr.children {
		matched := false
		for _, v := range req.values(child.rule.Variables) {
			if child.match(applyTransforms(child.rule.Transformations, v.value)) {
				matched = true
				break
			}
		}
		if !matched || !child.childrenMatch(req) {
			return false
		}
	}
	return true
}
