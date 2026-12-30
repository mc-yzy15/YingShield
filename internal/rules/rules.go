// Package rules is the YingShield Community Edition rule engine: a
// small, dependency-free matcher over the request line, query, user
// agent and headers, plus a built-in set of basic probe rules written
// for this project. It implements core.Module.
//
// Matching semantics: every non-empty condition field on a Rule must
// match (logical AND). Path, query, user-agent and header-value
// comparisons are case-insensitive; method comparison ignores case
// too. When several rules match, Inspect returns the decision with
// the highest severity action (block > rate_limit > challenge > log
// > allow), breaking ties by the higher score, then by rule order.
package rules

import (
	"context"
	"net/textproto"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Rule is one matching rule. Empty condition fields are ignored; a
// rule with no conditions at all matches every request, so callers
// should always set at least one.
type Rule struct {
	ID     string
	Name   string
	Action core.Action
	Score  int // risk score contribution reported in the Decision

	PathContains      string
	PathPrefix        string
	QueryContains     string
	UserAgentContains string
	Method            string

	// HeaderName selects a request header (canonicalised at load);
	// HeaderContains must appear in one of its values. Setting
	// HeaderContains without HeaderName never matches.
	HeaderName     string
	HeaderContains string
}

// Engine is a core.Module evaluating a fixed rule set. It is safe for
// concurrent use: rules are normalised once in New and never mutated.
type Engine struct {
	rules []Rule
}

// Compile-time check that Engine satisfies the pipeline contract.
var _ core.Module = (*Engine)(nil)

// New builds an Engine from rules, pre-normalising match strings so
// Inspect only lower-cases the request fields once.
func New(rules []Rule) *Engine {
	normalised := make([]Rule, len(rules))
	for i, r := range rules {
		r.PathContains = strings.ToLower(r.PathContains)
		r.PathPrefix = strings.ToLower(r.PathPrefix)
		r.QueryContains = strings.ToLower(r.QueryContains)
		r.UserAgentContains = strings.ToLower(r.UserAgentContains)
		r.Method = strings.ToUpper(r.Method)
		if r.HeaderName != "" {
			r.HeaderName = textproto.CanonicalMIMEHeaderKey(r.HeaderName)
		}
		r.HeaderContains = strings.ToLower(r.HeaderContains)
		normalised[i] = r
	}
	return &Engine{rules: normalised}
}

// Default returns an Engine loaded with DefaultRules.
func Default() *Engine {
	return New(DefaultRules())
}

// Name implements core.Module.
func (e *Engine) Name() string { return "rules" }

// Rules returns a copy of the engine's normalised rule set.
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	copy(out, e.rules)
	return out
}

// severity ranks actions for "highest severity wins". Block is the
// strongest verdict a rule can give; allow is no verdict at all.
func severity(a core.Action) int {
	switch a {
	case core.ActionBlock:
		return 4
	case core.ActionRateLimit:
		return 3
	case core.ActionChallenge:
		return 2
	case core.ActionLog:
		return 1
	default: // ActionAllow and anything unknown
		return 0
	}
}

// Inspect implements core.Module. It returns the highest-severity
// matching rule's decision, or an allow decision when nothing matches.
func (e *Engine) Inspect(_ context.Context, rc *core.RequestContext) core.Decision {
	allow := core.Decision{Action: core.ActionAllow, Module: e.Name()}
	if e == nil || rc == nil || len(e.rules) == 0 {
		return allow
	}

	path := strings.ToLower(rc.Path)
	query := strings.ToLower(rc.Query)
	ua := strings.ToLower(rc.UserAgent)
	method := strings.ToUpper(rc.Method)

	var best *Rule
	for i := range e.rules {
		r := &e.rules[i]
		if !r.matches(path, query, ua, method, rc) {
			continue
		}
		if best == nil ||
			severity(r.Action) > severity(best.Action) ||
			(severity(r.Action) == severity(best.Action) && r.Score > best.Score) {
			best = r
		}
	}
	if best == nil {
		return allow
	}

	reason := best.Name
	if reason == "" {
		reason = best.ID
	}
	return core.Decision{
		Action: best.Action,
		Module: e.Name(),
		RuleID: best.ID,
		Reason: reason,
		Score:  best.Score,
	}
}

// matches reports whether every non-empty condition on r holds.
// path, query and ua must already be lower-cased, method upper-cased.
func (r *Rule) matches(path, query, ua, method string, rc *core.RequestContext) bool {
	if r.PathContains != "" && !strings.Contains(path, r.PathContains) {
		return false
	}
	if r.PathPrefix != "" && !strings.HasPrefix(path, r.PathPrefix) {
		return false
	}
	if r.QueryContains != "" && !strings.Contains(query, r.QueryContains) {
		return false
	}
	if r.UserAgentContains != "" && !strings.Contains(ua, r.UserAgentContains) {
		return false
	}
	if r.Method != "" && method != r.Method {
		return false
	}
	if r.HeaderContains != "" {
		if r.HeaderName == "" || rc.Headers == nil {
			return false
		}
		found := false
		for _, v := range rc.Headers.Values(r.HeaderName) {
			if strings.Contains(strings.ToLower(v), r.HeaderContains) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	} else if r.HeaderName != "" {
		// Header named without a value condition: presence check.
		if rc.Headers == nil || len(rc.Headers.Values(r.HeaderName)) == 0 {
			return false
		}
	}
	return true
}

// DefaultRules returns the built-in basic rule set. These rules were
// written for YingShield from the general shapes of automated probing
// traffic (sensitive-file probes, traversal attempts, known scanner
// user agents, admin-path enumeration). They deliberately favour
// scoring and challenging over blocking where a legitimate user could
// plausibly match, and block only shapes with no legitimate use.
//
// A fresh slice is returned on every call; callers may mutate it.
func DefaultRules() []Rule {
	return []Rule{
		// --- Sensitive file / source disclosure probes: block. ---
		{ID: "YS-R-001", Name: "environment file probe", Action: core.ActionBlock, Score: 70, PathContains: "/.env"},
		{ID: "YS-R-002", Name: "git metadata probe", Action: core.ActionBlock, Score: 70, PathContains: "/.git/"},
		{ID: "YS-R-003", Name: "cloud credentials probe", Action: core.ActionBlock, Score: 80, PathContains: "/.aws/credentials"},
		{ID: "YS-R-004", Name: "ssh key material probe", Action: core.ActionBlock, Score: 80, PathContains: "/.ssh/"},
		{ID: "YS-R-005", Name: "web server config probe", Action: core.ActionBlock, Score: 60, PathContains: "/web.config"},
		{ID: "YS-R-006", Name: "backup file probe", Action: core.ActionChallenge, Score: 50, PathContains: ".bak"},
		{ID: "YS-R-007", Name: "database dump probe", Action: core.ActionChallenge, Score: 50, PathContains: ".sql"},

		// --- Path traversal and encoding tricks: block. ---
		{ID: "YS-R-010", Name: "path traversal in path", Action: core.ActionBlock, Score: 80, PathContains: "../"},
		{ID: "YS-R-011", Name: "windows path traversal in path", Action: core.ActionBlock, Score: 80, PathContains: `..\`},
		{ID: "YS-R-012", Name: "path traversal in query", Action: core.ActionBlock, Score: 80, QueryContains: "../"},
		{ID: "YS-R-013", Name: "encoded traversal in path", Action: core.ActionBlock, Score: 80, PathContains: "%2e%2e"},
		{ID: "YS-R-014", Name: "system password file probe", Action: core.ActionBlock, Score: 90, PathContains: "/etc/passwd"},
		{ID: "YS-R-015", Name: "system password file in query", Action: core.ActionBlock, Score: 90, QueryContains: "/etc/passwd"},
		{ID: "YS-R-016", Name: "null byte in query", Action: core.ActionBlock, Score: 70, QueryContains: "%00"},

		// --- Injection shapes in the query string: block. ---
		{ID: "YS-R-020", Name: "sql union select shape", Action: core.ActionBlock, Score: 80, QueryContains: "union select"},
		{ID: "YS-R-021", Name: "sql tautology shape", Action: core.ActionBlock, Score: 70, QueryContains: "or 1=1"},
		{ID: "YS-R-022", Name: "script tag in query", Action: core.ActionBlock, Score: 70, QueryContains: "<script"},
		{ID: "YS-R-023", Name: "script tag encoded in query", Action: core.ActionBlock, Score: 70, QueryContains: "%3cscript"},

		// --- Known scanner / attack-tool user agents: block. ---
		{ID: "YS-R-030", Name: "sqlmap user agent", Action: core.ActionBlock, Score: 90, UserAgentContains: "sqlmap"},
		{ID: "YS-R-031", Name: "nikto user agent", Action: core.ActionBlock, Score: 90, UserAgentContains: "nikto"},
		{ID: "YS-R-032", Name: "nmap scripting user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "nmap scripting engine"},
		{ID: "YS-R-033", Name: "masscan user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "masscan"},
		{ID: "YS-R-034", Name: "zgrab user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "zgrab"},
		{ID: "YS-R-035", Name: "hydra user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "hydra"},

		// --- Admin / management path probing: score, do not block.
		// Legitimate operators use these paths; the score feeds the
		// behaviour-chain detection that spots enumeration. ---
		{ID: "YS-R-040", Name: "admin path access", Action: core.ActionLog, Score: 25, PathContains: "/admin"},
		{ID: "YS-R-041", Name: "wordpress admin probe", Action: core.ActionLog, Score: 35, PathContains: "/wp-admin"},
		{ID: "YS-R-042", Name: "wordpress login probe", Action: core.ActionLog, Score: 35, PathContains: "/wp-login"},
		{ID: "YS-R-043", Name: "phpmyadmin probe", Action: core.ActionChallenge, Score: 50, PathContains: "/phpmyadmin"},
		{ID: "YS-R-044", Name: "phpinfo probe", Action: core.ActionChallenge, Score: 50, PathContains: "phpinfo"},
		{ID: "YS-R-045", Name: "actuator endpoint probe", Action: core.ActionLog, Score: 40, PathContains: "/actuator"},
		{ID: "YS-R-046", Name: "api docs enumeration", Action: core.ActionLog, Score: 20, PathContains: "/swagger"},
		{ID: "YS-R-047", Name: "debug endpoint probe", Action: core.ActionLog, Score: 40, PathPrefix: "/debug"},
	}
}
