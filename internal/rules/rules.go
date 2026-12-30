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
//
// Before matching, request fields and rule patterns are canonicalised
// the same way (see normalize.go): bounded repeated percent-decoding,
// %u and numeric HTML entity decoding, overlong UTF-8 and fullwidth /
// homoglyph separator folding, backslash-to-slash, semicolon path
// parameter stripping, duplicate-slash and "/./" collapsing, and SQL
// comment / whitespace folding in the query. This closes the classic
// encoding evasions (double encoding, /..;/, union%20select, ...)
// without each rule having to enumerate encodings. A literal NUL byte
// canonicalises to the text "%00" so rules can still match it.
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
	PathSuffix        string // canonicalised path must end with this
	QueryContains     string
	UserAgentContains string
	Method            string

	// BodyContains must appear in the canonicalised raw request
	// body (rc.Body, any content type incl. multipart raw).
	BodyContains string
	// ArgContains must appear in at least one extracted argument
	// value (CRS ARGS): query parameters, urlencoded/multipart form
	// fields, multipart file names, or JSON keys and values.
	// See args.go.
	ArgContains string

	// HeaderName selects a request header (canonicalised at load);
	// HeaderContains must appear in one of its values. Setting
	// HeaderContains without HeaderName never matches.
	HeaderName     string
	HeaderContains string

	// Shape names a structural payload-shape check (see
	// shapes.go) evaluated over the extracted arguments and the
	// canonicalised body. It composes with the substring
	// conditions above under the same logical AND.
	Shape ShapeKind
}

// Scores for bodies the engine cannot fully see. One blindness
// fact is scored by exactly one layer (review High1 — the three
// layers used to stack: proxy 40 + rules 15/20 + args via CRS
// x10, challenging legitimate large or compressed bodies):
//
//   - Encoding opacity and gzip partial inspection are owned by
//     the proxy, which decompresses single-gzip bodies and scores
//     what it cannot fully inspect (40), marking rc.Headers
//     X-YingShield-Body-Opaque. When that marker (or the proxy's
//     scored decision) is present, Inspect adds nothing for the
//     same truncation/encoding.
//   - A fully decompressed gzip body is marked
//     X-YingShield-Body-Inspected: rc.Body is complete plaintext,
//     so the Content-Encoding header alone must not score.
//   - Plain truncation past the inspection prefix is scored by
//     the proxy (opaque-body score at the challenge threshold:
//     what the WAF cannot see must at least pass a human
//     challenge, or be rejected outright under
//     strict_body_inspection); args report the reason but score
//     0 for it so the same blindness is never counted twice.
//
// ScoreOpaqueBodyEncoding therefore only fires when no proxy
// handled the body (standalone engine, body inspection disabled):
// a payload can hide inside an encoding no rule can see through.
// Both scores are log-level only, never a block/challenge on
// their own: large uploads and compressed bodies both have
// legitimate uses, and the score feeds behaviour-chain
// accumulation, not punishment.
const (
	// ScoreBodyTruncated is the standalone-engine score for a
	// truncated body prefix; behind the proxy the proxy's
	// opaque-body score (challenge threshold) applies instead.
	ScoreBodyTruncated = 10
	// ScoreOpaqueBodyEncoding is added when a non-identity
	// Content-Encoding (gzip, br, zstd, ...) makes the body
	// opaque to body/argument rules and the proxy has not
	// already scored (or fully decoded) it. It outranks
	// truncation: none of the body was inspectable, not just
	// the tail.
	ScoreOpaqueBodyEncoding = 20
)

// Rule IDs reported when opaque-body scoring is the only signal.
// They are not entries in DefaultRules: no pattern matches them,
// Inspect synthesises the decision from request metadata.
const (
	ruleIDBodyTruncated      = "YS-R-090"
	ruleIDOpaqueBodyEncoding = "YS-R-091"
)

// Engine is a core.Module evaluating a fixed rule set. It is safe for
// concurrent use: rules are normalised once in New and never mutated.
type Engine struct {
	rules    []Rule
	needBody bool // some rule inspects the raw body
	needArgs bool // some rule inspects extracted arguments
}

// Compile-time check that Engine satisfies the pipeline contract.
var _ core.Module = (*Engine)(nil)

// New builds an Engine from rules, pre-normalising match strings so
// Inspect only lower-cases the request fields once.
func New(rules []Rule) *Engine {
	normalised := make([]Rule, len(rules))
	for i, r := range rules {
		r.PathContains = normalizePathPattern(r.PathContains)
		r.PathPrefix = normalizePathPattern(r.PathPrefix)
		r.PathSuffix = normalizePathPattern(r.PathSuffix)
		r.QueryContains = normalizeQuery(r.QueryContains)
		r.UserAgentContains = normalizeText(r.UserAgentContains)
		r.Method = strings.ToUpper(r.Method)
		if r.HeaderName != "" {
			r.HeaderName = textproto.CanonicalMIMEHeaderKey(r.HeaderName)
		}
		r.HeaderContains = normalizeText(r.HeaderContains)
		r.BodyContains = normalizeQuery(r.BodyContains)
		r.ArgContains = normalizeQuery(r.ArgContains)
		normalised[i] = r
	}
	e := &Engine{rules: normalised}
	for _, r := range normalised {
		// Shape checks read arguments and (where safe) the raw
		// body, so they need both extracted.
		e.needBody = e.needBody || r.BodyContains != "" || r.Shape != ""
		e.needArgs = e.needArgs || r.ArgContains != "" || r.Shape != ""
	}
	return e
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

	path := normalizePath(rc.Path)
	query := normalizeQuery(rc.Query)
	ua := normalizeText(rc.UserAgent)
	method := strings.ToUpper(rc.Method)
	var body string
	var args, rawArgs []string
	if e.needBody && len(rc.Body) > 0 {
		body = normalizeBody(rc.Body)
	}
	if e.needArgs {
		args = requestArgs(rc)
		rawArgs = requestArgsRaw(rc)
	}

	var best *Rule
	for i := range e.rules {
		r := &e.rules[i]
		if !r.matches(path, query, ua, method, body, args, rawArgs, rc) {
			continue
		}
		if rc.RuleExcepted != nil && rc.RuleExcepted(e.Name(), r.ID) {
			continue
		}
		if best == nil ||
			severity(r.Action) > severity(best.Action) ||
			(severity(r.Action) == severity(best.Action) && r.Score > best.Score) {
			best = r
		}
	}

	// Opaque-body scoring (see ScoreBodyTruncated): only when some
	// rule actually inspects the body/arguments — an engine with no
	// body rules is not blinded by a body it never claimed to read —
	// and only for blindness no other layer has scored: if the
	// proxy already scored this body opaque, truncation and
	// encoding are its fact, not ours again.
	opaqueScore, opaqueID, opaqueReason := 0, "", ""
	if (e.needBody || e.needArgs) && !proxyScoredBodyOpaque(rc) {
		if rc.BodyTruncated {
			opaqueScore += ScoreBodyTruncated
			opaqueID = ruleIDBodyTruncated
			opaqueReason = "request body truncated at inspection limit"
		}
		if (len(rc.Body) > 0 || rc.BodyTruncated) && hasOpaqueContentEncoding(rc) &&
			!proxyFullyInspectedBody(rc) {
			opaqueScore += ScoreOpaqueBodyEncoding
			if opaqueID != "" {
				opaqueID += "+" + ruleIDOpaqueBodyEncoding
				opaqueReason += "; "
			} else {
				opaqueID = ruleIDOpaqueBodyEncoding
			}
			opaqueReason += "request body opaque under Content-Encoding"
		}
	}

	if best == nil {
		if opaqueScore == 0 {
			return allow
		}
		return core.Decision{
			Action: core.ActionLog,
			Module: e.Name(),
			RuleID: opaqueID,
			Reason: opaqueReason,
			Score:  opaqueScore,
		}
	}

	reason := best.Name
	if reason == "" {
		reason = best.ID
	}
	if opaqueScore > 0 {
		// The matched rule keeps the action and attribution; the
		// blindness adds to its score so accumulation downstream
		// sees the full picture.
		reason += " (" + opaqueReason + ")"
	}
	return core.Decision{
		Action: best.Action,
		Module: e.Name(),
		RuleID: best.ID,
		Reason: reason,
		Score:  best.Score + opaqueScore,
	}
}

// Proxy body-inspection markers (written only by the proxy, which
// strips client-supplied copies; see internal/proxy). They are the
// cross-layer contract that keeps one blindness fact scored once.
const (
	bodyOpaqueHeader    = "X-YingShield-Body-Opaque"
	bodyInspectedHeader = "X-YingShield-Body-Inspected"
)

// proxyScoredBodyOpaque reports whether the proxy already scored
// this body as not fully inspectable — via its marker header or
// the scored decision it seeds on rc before the pipeline runs.
func proxyScoredBodyOpaque(rc *core.RequestContext) bool {
	if rc.Headers != nil && rc.Headers.Get(bodyOpaqueHeader) != "" {
		return true
	}
	for _, d := range rc.Decisions {
		if d.Module == "proxy" && d.Score > 0 {
			return true
		}
	}
	return false
}

// proxyFullyInspectedBody reports whether the proxy fully
// decompressed the body, so rc.Body is complete plaintext and the
// Content-Encoding header describes the wire, not blindness.
func proxyFullyInspectedBody(rc *core.RequestContext) bool {
	return rc.Headers != nil && rc.Headers.Get(bodyInspectedHeader) != ""
}

// hasOpaqueContentEncoding reports whether the request declares a
// Content-Encoding other than identity. Encodings stack
// ("gzip, br") and parameters are not standard here, but a token
// comparison after trimming keeps "identity" (and an absent header)
// transparent and everything else — known codecs and unknown
// tokens alike — opaque: an encoding this engine cannot name is
// certainly one it cannot see through.
func hasOpaqueContentEncoding(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	for _, v := range rc.Headers.Values("Content-Encoding") {
		for _, token := range strings.Split(v, ",") {
			token = strings.TrimSpace(strings.ToLower(token))
			if i := strings.IndexByte(token, ';'); i >= 0 {
				token = strings.TrimSpace(token[:i])
			}
			if token != "" && token != "identity" {
				return true
			}
		}
	}
	return false
}

// matches reports whether every non-empty condition on r holds.
// path, query and ua must already be lower-cased, method upper-cased.
func (r *Rule) matches(path, query, ua, method, body string, args, rawArgs []string, rc *core.RequestContext) bool {
	if r.PathContains != "" && !strings.Contains(path, r.PathContains) {
		return false
	}
	if r.PathPrefix != "" && !strings.HasPrefix(path, r.PathPrefix) {
		return false
	}
	if r.PathSuffix != "" && !strings.HasSuffix(path, r.PathSuffix) {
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
	if r.BodyContains != "" && !strings.Contains(body, r.BodyContains) {
		return false
	}
	if r.ArgContains != "" {
		found := false
		for _, a := range args {
			if strings.Contains(a, r.ArgContains) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if r.Shape == ShapeEncodedTraversal || r.Shape == ShapeFormatString || r.Shape == ShapeUnixCommand {
		shapeArgs := rawArgs
		if r.Shape == ShapeFormatString {
			// Percent-unescaping destroys shapes that live in
			// the encoding itself (%99999999999s unescapes to
			// a 0x99 byte plus digits), so the format check
			// also reads the raw query text. Only this check:
			// the whole query would invent separators for the
			// unix-command scan ("&cat=books").
			shapeArgs = append(append([]string{}, rawArgs...), rc.Query)
		}
		if !matchShape(r.Shape, shapeArgs, body) {
			return false
		}
	} else if r.Shape != "" && !matchShape(r.Shape, args, body) {
		return false
	}
	if r.HeaderContains != "" {
		if r.HeaderName == "" || rc.Headers == nil {
			return false
		}
		found := false
		for _, v := range rc.Headers.Values(r.HeaderName) {
			if strings.Contains(normalizeText(v), r.HeaderContains) {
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
		// Patterns anchor on segment boundaries (suffix or "/x." /
		// "/x/") so look-alike legitimate paths such as /.env-guide,
		// /.environment or /.gitignore do not match.
		{ID: "YS-R-001", Name: "environment file probe", Action: core.ActionBlock, Score: 70, PathSuffix: "/.env"},
		{ID: "YS-R-002", Name: "environment file variant probe", Action: core.ActionBlock, Score: 70, PathContains: "/.env."},
		{ID: "YS-R-003", Name: "git metadata probe", Action: core.ActionBlock, Score: 70, PathContains: "/.git/"},
		{ID: "YS-R-004", Name: "git directory probe", Action: core.ActionBlock, Score: 70, PathSuffix: "/.git"},
		{ID: "YS-R-005", Name: "cloud credentials probe", Action: core.ActionBlock, Score: 80, PathContains: "/.aws/"},
		{ID: "YS-R-006", Name: "ssh key material probe", Action: core.ActionBlock, Score: 80, PathContains: "/.ssh/"},
		{ID: "YS-R-007", Name: "web server config probe", Action: core.ActionBlock, Score: 60, PathSuffix: "/web.config"},
		{ID: "YS-R-008", Name: "backup file probe", Action: core.ActionChallenge, Score: 50, PathSuffix: ".bak"},
		{ID: "YS-R-009", Name: "database dump probe", Action: core.ActionChallenge, Score: 50, PathSuffix: ".sql"},
		{ID: "YS-R-050", Name: "svn metadata probe", Action: core.ActionBlock, Score: 70, PathContains: "/.svn/"},
		{ID: "YS-R-051", Name: "mercurial metadata probe", Action: core.ActionBlock, Score: 70, PathContains: "/.hg/"},
		{ID: "YS-R-052", Name: "git credentials probe", Action: core.ActionBlock, Score: 80, PathContains: "/.git-credentials"},
		{ID: "YS-R-053", Name: "wordpress config probe", Action: core.ActionBlock, Score: 80, PathSuffix: "/wp-config.php"},
		{ID: "YS-R-054", Name: "npmrc credentials probe", Action: core.ActionBlock, Score: 70, PathSuffix: "/.npmrc"},
		{ID: "YS-R-055", Name: "private key file probe", Action: core.ActionBlock, Score: 80, PathSuffix: "/id_rsa"},
		{ID: "YS-R-056", Name: "ds store probe", Action: core.ActionBlock, Score: 50, PathSuffix: "/.ds_store"},
		{ID: "YS-R-057", Name: "envrc secrets probe", Action: core.ActionBlock, Score: 70, PathSuffix: "/.envrc"},
		{ID: "YS-R-058", Name: "compressed database dump probe", Action: core.ActionChallenge, Score: 50, PathSuffix: ".sql.gz"},

		// --- Path traversal: block. Encoded forms (%2e%2e, ..%5c,
		// ..;/, double encoding, overlong UTF-8) canonicalise to
		// "../" before matching, so one rule covers them all. ---
		{ID: "YS-R-010", Name: "path traversal in path", Action: core.ActionBlock, Score: 80, PathContains: "../"},
		{ID: "YS-R-011", Name: "trailing path traversal", Action: core.ActionBlock, Score: 80, PathSuffix: "/.."},
		{ID: "YS-R-012", Name: "path traversal in query", Action: core.ActionBlock, Score: 80, QueryContains: "../"},
		{ID: "YS-R-013", Name: "system password file probe", Action: core.ActionBlock, Score: 90, PathContains: "/etc/passwd"},
		{ID: "YS-R-014", Name: "system password file in query", Action: core.ActionBlock, Score: 90, QueryContains: "/etc/passwd"},
		{ID: "YS-R-015", Name: "null byte in path", Action: core.ActionBlock, Score: 70, PathContains: "%00"},
		{ID: "YS-R-016", Name: "null byte in query", Action: core.ActionBlock, Score: 70, QueryContains: "%00"},

		// --- Injection shapes in the query string: block. Query
		// canonicalisation folds %20/+/tabs/SQL comments, so encoded
		// spellings meet these same rules. ---
		{ID: "YS-R-020", Name: "sql union select shape", Action: core.ActionBlock, Score: 80, QueryContains: "union select"},
		{ID: "YS-R-021", Name: "sql tautology shape", Action: core.ActionBlock, Score: 70, QueryContains: "or 1=1"},
		{ID: "YS-R-022", Name: "script tag in query", Action: core.ActionBlock, Score: 70, QueryContains: "<script"},

		// --- Injection shapes in arguments / request body: block.
		// ArgContains covers query + form + JSON values (CRS ARGS);
		// BodyContains covers raw bodies incl. multipart. ---
		{ID: "YS-R-070", Name: "sql union select in argument", Action: core.ActionBlock, Score: 80, ArgContains: "union select"},
		{ID: "YS-R-071", Name: "sql tautology in argument", Action: core.ActionBlock, Score: 70, ArgContains: "or 1=1"},
		{ID: "YS-R-072", Name: "script tag in argument", Action: core.ActionBlock, Score: 70, ArgContains: "<script"},
		{ID: "YS-R-073", Name: "path traversal in argument", Action: core.ActionBlock, Score: 80, ArgContains: "../"},
		{ID: "YS-R-074", Name: "sql union select in body", Action: core.ActionBlock, Score: 80, BodyContains: "union select"},
		{ID: "YS-R-075", Name: "script tag in body", Action: core.ActionBlock, Score: 70, BodyContains: "<script"},
		{ID: "YS-R-106", Name: "null byte in argument", Action: core.ActionBlock, Score: 70, ArgContains: "%00"},

		// --- Structural payload shapes (shapes.go): sensitive
		// files carried in parameters without traversal
		// (/apache/logs/access.log, web.config, .bash_history),
		// SQL tautologies with arbitrary operands, LDAP
		// filter escapes and shell command shapes. Block only
		// shapes with no legitimate reading; shapes that occur
		// in prose, maths searches or C code score 60 (Log):
		// the pipeline threshold challenges them, but a later
		// module's Block still wins — a terminal Challenge here
		// would stop the pipeline before CRS could block. ---
		{ID: "YS-R-100", Name: "sensitive file in argument", Action: core.ActionBlock, Score: 80, Shape: ShapeSensitiveFileArg},
		{ID: "YS-R-101", Name: "sql tautology shape", Action: core.ActionBlock, Score: 70, Shape: ShapeSQLTautology},
		{ID: "YS-R-102", Name: "sql weak tautology shape", Action: core.ActionLog, Score: 60, Shape: ShapeSQLTautologyWeak},
		{ID: "YS-R-103", Name: "ldap filter escape shape", Action: core.ActionBlock, Score: 70, Shape: ShapeLDAPEscape},
		{ID: "YS-R-104", Name: "ldap wildcard shape", Action: core.ActionLog, Score: 60, Shape: ShapeLDAPWildcard},
		{ID: "YS-R-105", Name: "unix command shape", Action: core.ActionLog, Score: 60, Shape: ShapeUnixCommand},
		{ID: "YS-R-107", Name: "encoded traversal shape", Action: core.ActionBlock, Score: 80, Shape: ShapeEncodedTraversal},
		{ID: "YS-R-108", Name: "format string shape", Action: core.ActionLog, Score: 60, Shape: ShapeFormatString},
		{ID: "YS-R-109", Name: "sql execution shape", Action: core.ActionBlock, Score: 80, Shape: ShapeSQLExec},
		{ID: "YS-R-110", Name: "header injection shape", Action: core.ActionLog, Score: 60, Shape: ShapeHeaderInjection},
		{ID: "YS-R-111", Name: "javascript uri in argument", Action: core.ActionLog, Score: 60, ArgContains: "javascript:"},

		// --- Known scanner / attack-tool user agents: block. ---
		{ID: "YS-R-030", Name: "sqlmap user agent", Action: core.ActionBlock, Score: 90, UserAgentContains: "sqlmap"},
		{ID: "YS-R-031", Name: "nikto user agent", Action: core.ActionBlock, Score: 90, UserAgentContains: "nikto"},
		{ID: "YS-R-032", Name: "nmap scripting user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "nmap scripting engine"},
		{ID: "YS-R-033", Name: "masscan user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "masscan"},
		{ID: "YS-R-034", Name: "zgrab user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "zgrab"},
		{ID: "YS-R-035", Name: "thc hydra user agent", Action: core.ActionBlock, Score: 80, UserAgentContains: "thc-hydra"},

		// --- Admin / management path probing: score, do not block.
		// Legitimate operators use these paths; the score feeds the
		// behaviour-chain detection that spots enumeration. Segment
		// boundaries keep /administrator or /blog/phpinfo-tips out. ---
		{ID: "YS-R-040", Name: "admin path access", Action: core.ActionLog, Score: 25, PathContains: "/admin/"},
		{ID: "YS-R-041", Name: "admin root access", Action: core.ActionLog, Score: 25, PathSuffix: "/admin"},
		{ID: "YS-R-042", Name: "wordpress admin probe", Action: core.ActionLog, Score: 35, PathContains: "/wp-admin/"},
		{ID: "YS-R-043", Name: "wordpress login probe", Action: core.ActionLog, Score: 35, PathSuffix: "/wp-login.php"},
		{ID: "YS-R-044", Name: "phpmyadmin probe", Action: core.ActionChallenge, Score: 50, PathContains: "/phpmyadmin/"},
		{ID: "YS-R-045", Name: "phpmyadmin root probe", Action: core.ActionChallenge, Score: 50, PathSuffix: "/phpmyadmin"},
		{ID: "YS-R-046", Name: "phpinfo probe", Action: core.ActionChallenge, Score: 50, PathSuffix: "/phpinfo.php"},
		{ID: "YS-R-047", Name: "actuator endpoint probe", Action: core.ActionLog, Score: 40, PathContains: "/actuator/"},
		{ID: "YS-R-048", Name: "api docs enumeration", Action: core.ActionLog, Score: 20, PathContains: "/swagger/"},
		{ID: "YS-R-059", Name: "api docs root enumeration", Action: core.ActionLog, Score: 20, PathSuffix: "/swagger"},
		{ID: "YS-R-060", Name: "swagger ui enumeration", Action: core.ActionLog, Score: 20, PathContains: "/swagger-ui"},
		{ID: "YS-R-061", Name: "actuator root probe", Action: core.ActionLog, Score: 40, PathSuffix: "/actuator"},
		{ID: "YS-R-062", Name: "debug root probe", Action: core.ActionLog, Score: 40, PathSuffix: "/debug"},
		{ID: "YS-R-063", Name: "wordpress admin root probe", Action: core.ActionLog, Score: 35, PathSuffix: "/wp-admin"},
		{ID: "YS-R-049", Name: "debug endpoint probe", Action: core.ActionLog, Score: 40, PathContains: "/debug/"},
	}
}
