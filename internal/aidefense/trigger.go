package aidefense

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/classify"
	"github.com/mc-yzy15/YingShield/internal/core"
)

// AI inspection trigger surface.
//
// Before this, AI inspection ran only for unknown API endpoints or
// when classify scored the request >= 30. A page-shaped request
// (GET /search?q=<payload>) with classify score 0 never reached
// the AI stage, so payload fragments no deterministic rule covers
// passed unseen. The trigger now also fires on:
//
//   - prior pipeline score: earlier modules (own rules, detect,
//     CRS) scored the request but did not stop it. CRS scoring
//     without blocking is exactly the "suspicious, not proven"
//     band a second opinion exists for. Thresholds: CRS >= 20
//     (two CRS severity points at the x10 pipeline scale) or any
//     prior total >= 30. A lone admin-path log score (25) does
//     not trigger, so legitimate operators are not AI-checked on
//     every page.
//   - parameter shape: two or more weak shape signals across the
//     request's parameter values (quote+equals, quote+paren,
//     angle-bracket pair, path-like value, backslash path,
//     special-character density, long value with many specials,
//     heavy percent-encoding, SQL keyword, LDAP-ish parens,
//     separator+command word). One signal never triggers: an
//     apostrophe in O'Brien, a redirect path, a quoted phrase
//     are ordinary traffic. Ordinary search/API values produce
//     zero signals; the legit corpus regression test pins that.
//
// Static assets skip the shape trigger (a versioned asset URL is
// not a payload carrier worth model budget) but not the prior
// score trigger. Unknown API and classify score >= 30 keep their
// existing behaviour; this file only widens the surface.
//
// Triggering is not a verdict: the AI stage can only add risk
// (aicheck), the heuristic degradation is confidence-capped so it
// can never block alone, and the per-minute budget plus verdict
// cache in aicheck are unchanged. The cost of a false trigger is
// budget, so the signals are kept deliberately stingy.

const (
	// priorCRSTriggerScore: CRS points are scaled x10 into the
	// pipeline (crsdata.Engine(10)); 20 = two severity points.
	priorCRSTriggerScore = 20
	// priorTotalTriggerScore: any earlier-module total at this
	// level is the same band classify uses for its own trigger.
	priorTotalTriggerScore = 30
	// shapeSignalThreshold: weak shape signals needed to trigger.
	shapeSignalThreshold = 2
)

// triggerSignals returns the machine-readable reasons to run AI
// inspection for this request, or nil when it should not run.
// score is the aidefense-local classify/schema/unknown score;
// unknown and class come from classify.
func triggerSignals(rc *core.RequestContext, class classify.Class, score int, unknown bool) []string {
	var signals []string
	if unknown {
		signals = append(signals, "unknown_api")
	}
	if class == classify.ClassCandidateAPI {
		// Probation candidate: base score 30 already routes it
		// here via classify_score; name it so logs/panel can
		// tell cold-start inspection from unknown-API inspection.
		signals = append(signals, "candidate_api")
	}
	if score >= 30 {
		signals = append(signals, "classify_score")
	}
	// Prior pipeline score: decisions accumulated by earlier
	// modules (rules, detect, ratelimit, crs). Negative scores
	// are ignored, matching core.TotalScore.
	priorTotal, priorCRS := 0, 0
	for _, d := range rc.Decisions {
		if d.Score <= 0 {
			continue
		}
		priorTotal += d.Score
		if d.Module == "crs" {
			priorCRS += d.Score
		}
	}
	switch {
	case priorCRS >= priorCRSTriggerScore:
		signals = append(signals, "prior_crs_score")
	case priorTotal >= priorTotalTriggerScore:
		signals = append(signals, "prior_score")
	}
	if class != classify.ClassStatic {
		signals = append(signals, shapeSignals(rc)...)
	}
	if len(signals) == 0 {
		return nil
	}
	return signals
}

// shapeSignals collects the distinct weak shape signals present
// across the request's parameter values, returning them only when
// at least shapeSignalThreshold distinct kinds are present.
func shapeSignals(rc *core.RequestContext) []string {
	found := map[string]bool{}
	for _, v := range paramValues(rc) {
		for _, s := range valueShapeSignals(v) {
			found[s] = true
		}
		if len(found) >= 6 {
			break // enough; do not scan a hostile parameter flood
		}
	}
	if len(found) < shapeSignalThreshold {
		return nil
	}
	// Stable order for logs/tests: the declaration order below.
	order := []string{
		"quote_equals", "quote_paren", "angle_pair", "path_like",
		"backslash_path", "special_density", "long_special",
		"heavy_encoding", "sql_keyword", "ldap_parens",
		"separator_command", "dollar_paren", "sensitive_ext",
		"bare_token", "call_shape", "symbol_run", "event_handler",
		"script_scheme", "attr_shape",
	}
	out := make([]string, 0, len(found))
	for _, s := range order {
		if found[s] {
			out = append(out, "shape:"+s)
		}
	}
	return out
}

// Bounds for trigger-side value extraction: the trigger must stay
// far cheaper than the AI call it gates.
const (
	maxTriggerValues    = 64
	maxTriggerValueLen  = 4096
	maxTriggerBodyBytes = 32 << 10
)

// paramValues extracts parameter values for shape analysis: query
// pairs, urlencoded form fields, and JSON string values. Other
// bodies contribute the raw body as one value (XML/text payloads).
// Values are percent-decoded once where the encoding calls for
// it. Heavy percent-encoding is measured on the raw query/body
// and reported as a marked pseudo-value, since decoding erases
// the evidence.
func paramValues(rc *core.RequestContext) []string {
	var out []string
	add := func(v string) {
		if len(out) >= maxTriggerValues || v == "" {
			return
		}
		if len(v) > maxTriggerValueLen {
			v = v[:maxTriggerValueLen]
		}
		out = append(out, v)
	}
	addPairs := func(raw string) {
		for raw != "" && len(out) < maxTriggerValues {
			pair := raw
			if i := strings.IndexAny(raw, "&;"); i >= 0 {
				pair, raw = raw[:i], raw[i+1:]
			} else {
				raw = ""
			}
			if i := strings.IndexByte(pair, '='); i >= 0 {
				pair = pair[i+1:]
			}
			if v, err := url.QueryUnescape(pair); err == nil {
				add(v)
			} else {
				add(pair)
			}
		}
	}
	if rc.Query != "" {
		addPairs(rc.Query)
		if countEncodedBytes(rc.Query) >= 6 {
			add("\x00heavy-encoding\x00" + rc.Query)
		}
	}
	if len(rc.Body) == 0 {
		return out
	}
	body := rc.Body
	if len(body) > maxTriggerBodyBytes {
		body = body[:maxTriggerBodyBytes]
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(rc.ContentType, ";", 2)[0]))
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		addPairs(string(body))
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		addJSONValues(body, add)
	default:
		// XML, text, multipart raw: one haystack. Multipart
		// boundaries and headers add punctuation but stay well
		// under the density threshold for ordinary uploads.
		add(string(body))
	}
	if countEncodedBytes(string(body)) >= 6 {
		add("\x00heavy-encoding\x00")
	}
	return out
}

// addJSONValues streams JSON string values (not keys: keys are
// schema, values are payload) with a token cap.
func addJSONValues(body []byte, add func(string)) {
	dec := json.NewDecoder(bytes.NewReader(body))
	type frame struct {
		object    bool
		expectKey bool
	}
	var stack []frame
	for tokens := 0; tokens < 8192; tokens++ {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, frame{object: true, expectKey: true})
			case '[':
				stack = append(stack, frame{})
			case '}', ']':
				if len(stack) == 0 {
					return
				}
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].object {
					stack[n-1].expectKey = true
				}
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectKey {
				stack[n-1].expectKey = false
			} else {
				add(t)
				if n := len(stack); n > 0 && stack[n-1].object {
					stack[n-1].expectKey = true
				}
			}
		default:
			if n := len(stack); n > 0 && stack[n-1].object {
				stack[n-1].expectKey = true
			}
		}
	}
}

func countEncodedBytes(s string) int {
	n := 0
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
			n++
			i += 2
		}
	}
	return n
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// sqlKeywords are substrings that mark SQL-shaped parameter text.
// Deliberately phrases, not bare words: a search for "select"
// alone is ordinary; " select " with spaces or a function shape
// is one weak signal among the two required.
var sqlKeywords = []string{
	" select ", " union ", "sleep(", "benchmark(", "waitfor ",
	"information_schema", " xp_", "extractvalue(", "updatexml(",
	"pg_sleep(", "load_file(", "into outfile",
}

// separatorCommands are words that after ';' or '|' mark a
// command/SQL shape. One weak signal only.
var separatorCommands = []string{
	"cat ", "id;", "id ", "wget ", "curl ", "select ", "drop ",
	"delete ", "insert ", "update ", "exec ", "whoami", "uname",
	"chmod ", "nc ", "bash", "powershell", "echo ", "ls ", "pwd",
	"waitfor ", "execute ", "benchmark(", "sleep(", "pg_sleep(",
}

// sensitiveExts are file extensions whose bare-token presence as
// a parameter value is an LFI-probe shape (q=config.php,
// file=backup.sql). A mention inside prose ("config.php 怎么写")
// has spaces and does not fire: the value must be one token.
var sensitiveExts = []string{
	".ini", ".conf", ".config", ".log", ".asa", ".cnf",
	".bak", ".sql", ".env", ".htaccess", ".htpasswd",
	"config.php", "config.asp", "install.php",
}

// valueShapeSignals returns the weak shape signals in one decoded
// parameter value.
func valueShapeSignals(v string) []string {
	if strings.HasPrefix(v, "\x00heavy-encoding\x00") {
		return []string{"heavy_encoding"}
	}
	var out []string
	lower := strings.ToLower(v)
	hasQuote := strings.Contains(v, "'")
	if hasQuote && strings.Contains(v, "=") {
		out = append(out, "quote_equals")
	}
	if hasQuote && strings.Contains(v, "(") {
		out = append(out, "quote_paren")
	}
	if i := strings.IndexByte(v, '<'); i >= 0 && i+1 < len(v) &&
		(isASCIILetter(v[i+1]) || v[i+1] == '/') {
		// Tag-shaped opening; a closing '>' is not required
		// (fragments like "<iframe src=..." are the point).
		// Maths "a < b" has a space after '<' and stays quiet.
		out = append(out, "angle_pair")
	}
	if strings.Count(v, "/") >= 3 && (strings.Contains(v, "..") ||
		strings.Contains(v[strings.LastIndex(v, "/"):], ".")) {
		out = append(out, "path_like")
	}
	if strings.Contains(v, "\\") && (strings.Contains(v, ".") || strings.Contains(v, ":")) {
		out = append(out, "backslash_path")
	}
	punct, nonSpace := 0, 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		nonSpace++
		if c < 0x80 && !isASCIILetter(c) && !(c >= '0' && c <= '9') && c != '_' && c != '-' {
			punct++
		}
	}
	// Density over bytes; multibyte (CJK) bytes count as ordinary
	// content, so Chinese prose stays near zero.
	if len(v) >= 24 && nonSpace > 0 && float64(punct)/float64(nonSpace) >= 0.30 {
		out = append(out, "special_density")
	}
	if len(v) >= 200 && punct >= 10 {
		out = append(out, "long_special")
	}
	for _, kw := range sqlKeywords {
		if strings.Contains(lower, kw) {
			out = append(out, "sql_keyword")
			break
		}
	}
	if strings.Contains(v, ")(") || strings.Contains(v, "*(") {
		out = append(out, "ldap_parens")
	}
	if strings.Contains(v, "$(") {
		// Shell command substitution (also jQuery in code posts:
		// one weak signal, never enough alone).
		out = append(out, "dollar_paren")
	}
	if i := strings.IndexAny(v, ";|"); i >= 0 {
		rest := strings.TrimLeft(lower[i+1:], " ")
		for _, cmd := range separatorCommands {
			if strings.HasPrefix(rest, cmd) {
				out = append(out, "separator_command")
				break
			}
		}
	}
	// Bare sensitive filename token: q=config.php. Emits two
	// signals together because the shape is specific enough to
	// spend an AI call on its own, unlike a prose mention.
	if len(v) <= 128 && !strings.ContainsAny(v, " \t\n") {
		for _, ext := range sensitiveExts {
			if strings.HasSuffix(lower, ext) {
				out = append(out, "sensitive_ext", "bare_token")
				break
			}
		}
	}
	// Function-call shape with an argument list containing a
	// comma or digit: benchmark(10000000,md5(1)), alert(1).
	// Ordinary prose parentheses rarely qualify.
	if i := strings.IndexByte(v, '('); i > 0 && isASCIILetter(v[i-1]) {
		if j := strings.IndexByte(v[i:], ')'); j > 1 {
			inner := v[i+1 : i+j]
			if strings.ContainsAny(inner, ",0123456789") {
				out = append(out, "call_shape")
			}
		}
	}
	// Long run of punctuation: symbol-soup fuzz fragments.
	run := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x80 && !isASCIILetter(c) && !(c >= '0' && c <= '9') && c != ' ' {
			run++
			if run >= 6 {
				out = append(out, "symbol_run")
				break
			}
		} else {
			run = 0
		}
	}
	// HTML event-handler attribute shape: onerror=, onload=.
	for _, h := range []string{"onerror=", "onload=", "onmouseover=", "onfocus=", "onclick=", "onanimationstart=", "ontoggle="} {
		if strings.Contains(lower, h) {
			out = append(out, "event_handler")
			break
		}
	}
	if strings.Contains(lower, "javascript:") || strings.Contains(lower, "vbscript:") ||
		strings.Contains(lower, "data:text/html") {
		out = append(out, "script_scheme")
	}
	// HTML attribute shape inside a value: src=, href=.
	if strings.Contains(lower, " src=") || strings.Contains(lower, " href=") {
		out = append(out, "attr_shape")
	}
	return out
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
