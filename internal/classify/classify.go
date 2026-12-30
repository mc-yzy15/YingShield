// Package classify sorts one request into the coarse buckets the AI
// defence stage routes on: static assets pass cheaply, pages get normal
// inspection, inventory-listed APIs get schema validation, and
// API-shaped requests that are NOT in the inventory (shadow / unknown
// APIs, the classic AI-pentest target) are scored up for deeper
// inspection. Between listed and unknown sits the probation bucket
// (ClassCandidateAPI, via ClassifyState): an unlisted API shape the
// inventory has repeatedly seen served successfully to multiple
// sources — the cold-start window of a fresh site — which keeps the
// full inspection score but need not be challenged by default.
// Everything else is Other.
//
// The security-critical rule of this package: a static-looking suffix
// is never trusted on its own. Attackers dress sensitive targets in
// static clothing — /.env.css, /config.js.bak, /shell.php.png,
// /static/../.env, /%2e%2e%2fetc%2fpasswd.css — precisely because naive
// WAFs wave ".css" through. Classify therefore canonicalises the path
// (repeated percent-decoding including %uXXXX and overlong UTF-8,
// backslash and Unicode separator folding, semicolon path-parameter
// stripping, trailing dot/space trimming) and looks for traversal,
// sensitive-file stems, dangerous double extensions, backup suffixes,
// NUL bytes and absurd lengths BEFORE it ever considers the final
// extension. Any severe finding demotes the request to Other with a
// high RiskDelta, no matter how static it looks.
//
// RiskDelta is on the pipeline's 0..100 scale (see core.Decision.Score
// and the pipeline threshold): a clean static asset or page scores 0,
// an unknown API scores UnknownAPIRisk, and a disguised sensitive
// target scores at least 70. Reasons are for logs/panel only and must
// never be reflected to the client; they deliberately never embed the
// raw attacker-controlled path.
package classify

import (
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Class is the coarse request bucket.
type Class int

const (
	// ClassOther is the zero value on purpose: an uninitialised or
	// unclassifiable request must fail closed into the bucket that
	// gets full inspection, never into Static.
	ClassOther Class = iota
	// ClassStatic is a static asset (HTML/CSS/JS/image/font/media).
	ClassStatic
	// ClassPage is a navigational page or form endpoint.
	ClassPage
	// ClassKnownAPI hit the endpoint inventory.
	ClassKnownAPI
	// ClassUnknownAPI is API-shaped but not in the inventory.
	ClassUnknownAPI
	// ClassCandidateAPI is API-shaped, not in the inventory, but
	// the inventory reports probation evidence for it (repeated
	// multi-source demand with multi-source upstream success —
	// see InventoryCandidate). It is the cold-start tier: score
	// and inspect it, do not challenge it by default, and never
	// treat it as known (no schema trust).
	ClassCandidateAPI
)

// Short aliases matching the design vocabulary.
const (
	Other        = ClassOther
	Static       = ClassStatic
	Page         = ClassPage
	KnownAPI     = ClassKnownAPI
	UnknownAPI   = ClassUnknownAPI
	CandidateAPI = ClassCandidateAPI
)

func (c Class) String() string {
	switch c {
	case ClassStatic:
		return "static"
	case ClassPage:
		return "page"
	case ClassKnownAPI:
		return "known_api"
	case ClassUnknownAPI:
		return "unknown_api"
	case ClassCandidateAPI:
		return "candidate_api"
	case ClassOther:
		return "other"
	default:
		return "unknown"
	}
}

// Valid reports whether c is a defined class.
func (c Class) Valid() bool {
	return c >= ClassOther && c <= ClassCandidateAPI
}

// InventoryState is what the endpoint inventory vouches for one
// (method, canonicalPath), as reported to ClassifyState. The
// zero value is InventoryUnknown, so a lookup that knows nothing
// fails closed into the unknown-API treatment, never probation.
type InventoryState int

const (
	// InventoryUnknown: no inventory evidence for this route.
	InventoryUnknown InventoryState = iota
	// InventoryCandidate: not listed, but probation evidence
	// exists (endpoint.TrustWarming). ClassifyState maps an
	// API-shaped request to ClassCandidateAPI.
	InventoryCandidate
	// InventoryKnown: the route is a listed endpoint.
	InventoryKnown
)

// Base risk contributions, on the pipeline's 0..100 scale.
const (
	// UnknownAPIRisk is the base score for an API-shaped request that
	// is not in the endpoint inventory. It is deliberately well below
	// the challenge threshold on its own — one unknown API call is a
	// signal to inspect deeper, not proof of attack — but it stacks
	// with enumeration/behaviour scoring.
	UnknownAPIRisk = 30
	// CandidateAPIRisk is the base score for a probation
	// (ClassCandidateAPI) request. It deliberately equals
	// UnknownAPIRisk: probation removes the forced challenge and
	// the unknown-API score bonus downstream, not the inspection
	// signal — a candidate endpoint is still unlisted, so it
	// keeps the full base score that routes it to deeper (AI)
	// inspection, and only its demonstrated multi-source success
	// spares it the challenge.
	CandidateAPIRisk = 30
	// OtherRisk is the base score for an unclassifiable request.
	OtherRisk = 15
	// SevereFloor is the minimum RiskDelta for a severe finding
	// (traversal, NUL byte, sensitive-file disguise, ...).
	SevereFloor = 70
	// MaxRisk caps RiskDelta; classification alone never exceeds the
	// pipeline threshold by more than the threshold itself.
	MaxRisk = 100
)

// Path-shape bounds. Legitimate asset/page/API paths are far below
// these; exceeding them is an evasion or fuzzing signal.
const (
	longPathBytes   = 1024 // above: suspicious
	maxPathBytes    = 2048 // above: severe, never static
	maxSegmentBytes = 255  // filesystem component limit
	maxDepth        = 32
)

// Result is the classification verdict for one request.
type Result struct {
	Class Class
	// RiskDelta is the non-negative risk contribution, 0..MaxRisk.
	// A clean static asset or page is 0.
	RiskDelta int
	// Reasons explains the verdict for logs/panel. Never reflect to
	// the client, and never contains the raw request path.
	Reasons []string
	// Path is the canonicalised path classification was based on:
	// percent-decoded, separators folded to '/', dot segments and
	// duplicate slashes resolved, trailing slash removed (except
	// root). It is what the inventory predicate was asked about, so
	// inventory entries should be stored in this canonical form.
	Path string
}

// finding accumulates anomaly risk while canonicalising.
type finding struct {
	risk    int
	severe  bool
	reasons []string
}

func (f *finding) add(risk int, severe bool, reason string) {
	f.risk += risk
	if severe {
		f.severe = true
	}
	f.reasons = append(f.reasons, reason)
}

// Classify buckets rc. known, when non-nil, reports whether
// (method, canonicalPath) is in the endpoint inventory; method is
// upper-cased and the path canonicalised as documented on Result.Path.
// A nil known means an empty inventory: every API-shaped request is
// UnknownAPI. Classify never mutates rc and is safe for concurrent use
// (known must be too).
func Classify(rc *core.RequestContext, known func(method, path string) bool) Result {
	if known == nil {
		return ClassifyState(rc, nil)
	}
	return ClassifyState(rc, func(method, path string) InventoryState {
		if known(method, path) {
			return InventoryKnown
		}
		return InventoryUnknown
	})
}

// ClassifyState is Classify with a graduated inventory lookup:
// state reports InventoryKnown for a listed endpoint,
// InventoryCandidate for a probation candidate (endpoint
// TrustWarming) and InventoryUnknown otherwise. A nil state
// means an empty inventory. An API-shaped candidate request is
// ClassCandidateAPI at CandidateAPIRisk instead of
// ClassUnknownAPI, so downstream can score-and-inspect it
// rather than challenge it; every other verdict is identical to
// Classify. In particular probation never rescues a severe
// path (disguise/traversal demotes to Other first, exactly as
// for a listed endpoint) and never turns a non-API-shaped
// request into an API class.
//
// Order of evaluation is the security property: severe path anomalies
// (traversal, disguise, NUL, overlong) are decided first and demote to
// Other regardless of suffix or inventory hit — a traversal that
// happens to land on a listed API is still a traversal. Only then does
// the inventory win over shape heuristics, so a listed endpoint is
// KnownAPI even if it looks like a page or a static file.
func ClassifyState(rc *core.RequestContext, state func(method, path string) InventoryState) Result {
	if rc == nil {
		return Result{Class: ClassOther, RiskDelta: 80,
			Reasons: []string{"nil request context"}}
	}
	method := strings.ToUpper(strings.TrimSpace(rc.Method))
	raw := rc.Path

	var f finding
	if method == "" {
		f.add(20, false, "missing HTTP method")
	}
	if raw == "" {
		f.add(10, false, "empty path")
		raw = "/"
	}
	if raw == "*" { // OPTIONS * — server-wide, not a resource.
		f.add(10, false, "asterisk-form request target")
		return finish(ClassOther, OtherRisk, &f, raw)
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		// Query/fragment belong in rc.Query, never in Path. A '?'
		// smuggled into the path is how "/.env?.css" tries to look
		// static to a suffix check while the origin serves .env.
		f.add(30, true, "query or fragment embedded in path")
		raw = raw[:i]
		if raw == "" {
			raw = "/"
		}
	}
	if !strings.HasPrefix(raw, "/") {
		f.add(20, false, "path does not start with /")
		raw = "/" + raw
	}
	if len(raw) > maxPathBytes {
		f.add(60, true, "overlong path")
		// Severe already; bound the canonicalisation work below so a
		// megabyte path cannot force four full decode copies. The
		// truncated form is never inventory-matched (severe returns
		// first), it only feeds segment inspection.
		if len(raw) > 4*maxPathBytes {
			raw = raw[:4*maxPathBytes]
		}
	} else if len(raw) > longPathBytes {
		f.add(15, false, "unusually long path")
	}
	if hasControl(raw) {
		f.add(80, true, "NUL or control byte in path")
	}

	decoded := decodePath(raw, &f)
	if hasControl(decoded) {
		// Covers %00 and friends after decoding (raw check above
		// only sees literal bytes). The classic "file.php%00.css"
		// truncation trick lands here.
		f.add(80, true, "NUL or control byte after decoding")
	}
	if strings.Contains(decoded, "\\") {
		f.add(25, false, "backslash path separator")
		decoded = strings.ReplaceAll(decoded, "\\", "/")
	}
	decoded = foldUnicodeTricks(decoded, &f)

	segments := splitSegments(decoded, &f)
	canonical := canonicalPath(segments)
	base := ""
	if len(segments) > 0 {
		base = segments[len(segments)-1]
	}
	ext := finalExt(base)

	inspectSegments(segments, base, ext, &f)

	if f.severe {
		// Never Static, never KnownAPI: the disguise/traversal
		// verdict outranks every other signal.
		return finish(ClassOther, OtherRisk, &f, canonical)
	}

	inv := InventoryUnknown
	if state != nil {
		inv = state(method, canonical)
	}
	if inv == InventoryKnown {
		f.reasons = append(f.reasons, "endpoint in inventory")
		return finish(ClassKnownAPI, 0, &f, canonical)
	}

	apiShape, apiWhy := looksLikeAPI(rc, method, segments, ext)
	if apiShape {
		if inv == InventoryCandidate {
			f.reasons = append(f.reasons, apiWhy,
				"API-shaped probation candidate (multi-source success, not yet listed)")
			return finish(ClassCandidateAPI, CandidateAPIRisk, &f, canonical)
		}
		f.reasons = append(f.reasons, apiWhy, "API-shaped request not in inventory")
		return finish(ClassUnknownAPI, UnknownAPIRisk, &f, canonical)
	}

	switch {
	case isStaticExt(ext):
		if method != "GET" && method != "HEAD" {
			f.add(30, false, "non-GET/HEAD method on static asset")
			return finish(ClassOther, OtherRisk, &f, canonical)
		}
		f.reasons = append(f.reasons, "static asset extension ."+ext)
		return finish(ClassStatic, 0, &f, canonical)
	case ext == "":
		if method == "GET" || method == "HEAD" || isFormPost(rc, method) {
			f.reasons = append(f.reasons, "extensionless page route")
			return finish(ClassPage, 0, &f, canonical)
		}
		f.add(10, false, "unusual method on extensionless path")
		return finish(ClassOther, OtherRisk, &f, canonical)
	case isDynamicPageExt(ext):
		// Server-rendered page technology. Legitimate on PHP/ASP
		// sites, but an unlisted dynamic endpoint is exactly what
		// probing enumerates, so it carries a small score.
		f.add(10, false, "dynamic server page extension ."+ext+" not in inventory")
		return finish(ClassPage, 0, &f, canonical)
	default:
		f.add(15, false, "unrecognised extension ."+safeExt(ext))
		return finish(ClassOther, OtherRisk, &f, canonical)
	}
}

// finish applies the severe floor and the cap.
func finish(class Class, base int, f *finding, canonical string) Result {
	risk := base + f.risk
	if f.severe && risk < SevereFloor {
		risk = SevereFloor
	}
	if risk > MaxRisk {
		risk = MaxRisk
	}
	if risk < 0 {
		risk = 0
	}
	reasons := f.reasons
	if len(reasons) == 0 {
		reasons = []string{class.String()}
	}
	return Result{Class: class, RiskDelta: risk, Reasons: reasons, Path: canonical}
}

// --- canonicalisation -------------------------------------------------

// decodePath repeatedly percent-decodes (bounded rounds) so double and
// triple encoding cannot hide a separator or dot from later checks.
// It also handles the legacy %uXXXX form and overlong UTF-8 encodings
// (%c0%af for '/', %c0%ae for '.') that some origins decode leniently.
func decodePath(s string, f *finding) string {
	encodedSep, encodedDot := false, false
	for round := 0; round < 4; round++ {
		lower := strings.ToLower(s)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			encodedSep = true
		}
		if strings.Contains(lower, "%2e") {
			encodedDot = true
		}
		next, bad := decodeOnce(s)
		if bad {
			f.add(20, false, "invalid percent-encoding in path")
		}
		if next == s {
			break
		}
		if round == 1 {
			// A second round changing anything means the client
			// encoded an already-encoded path (%252e%252e%252f).
			f.add(30, false, "multiply-encoded path")
		}
		s = next
	}
	if encodedSep {
		f.add(25, false, "encoded path separator")
	}
	if encodedDot {
		f.add(15, false, "encoded dot in path")
	}
	return s
}

func decodeOnce(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return normalizeOverlong(s), false
	}
	var b strings.Builder
	b.Grow(len(s))
	bad := false
	for i := 0; i < len(s); {
		c := s[i]
		if c != '%' {
			b.WriteByte(c)
			i++
			continue
		}
		if i+1 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
			if i+6 <= len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 6
					continue
				}
			}
			bad = true
			b.WriteByte(c)
			i++
			continue
		}
		if i+3 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		bad = true
		b.WriteByte(c)
		i++
	}
	return normalizeOverlong(b.String()), bad
}

// normalizeOverlong folds overlong UTF-8 sequences back to the ASCII
// character they smuggle (C0 AF -> '/', E0 80 AF -> '/'), because some
// upstream stacks decode them that way. Valid UTF-8 passes through.
func normalizeOverlong(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r != utf8.RuneError || size != 1 {
			b.WriteString(s[i : i+size])
			i += size
			continue
		}
		// Try 2- and 3-byte overlong forms of an ASCII char.
		if v, n := overlongASCII(s[i:]); n > 0 {
			b.WriteByte(v)
			i += n
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func overlongASCII(s string) (byte, int) {
	if len(s) >= 2 && (s[0] == 0xC0 || s[0] == 0xC1) && s[1]&0xC0 == 0x80 {
		return byte((s[0]&0x1F)<<6 | (s[1] & 0x3F)), 2
	}
	if len(s) >= 3 && s[0] == 0xE0 && s[1]&0xC0 == 0x80 && s[2]&0xC0 == 0x80 {
		v := int(s[1]&0x3F)<<6 | int(s[2]&0x3F)
		if v < 0x80 {
			return byte(v), 3
		}
	}
	if len(s) >= 4 && s[0] == 0xF0 && s[1]&0xC0 == 0x80 &&
		s[2]&0xC0 == 0x80 && s[3]&0xC0 == 0x80 {
		v := int(s[1]&0x3F)<<12 | int(s[2]&0x3F)<<6 | int(s[3]&0x3F)
		if v < 0x80 {
			return byte(v), 4
		}
	}
	return 0, 0
}

// foldUnicodeTricks maps Unicode look-alikes of '/', '\' and '.'
// to ASCII so "‥／.env" style tricks are seen by segment checks,
// and strips invisible characters (zero-width space/joiner, BOM,
// soft hyphen) that can split a sensitive stem past a token check
// ("credentials<U+200B>.json") on origins that ignore them.
// Bidirectional controls are filename-spoofing material and are
// severe outright.
func foldUnicodeTricks(s string, f *finding) string {
	if !strings.ContainsAny(s, "／＼∕⁄∖．․。‥\u200b\u200c\u200d\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069") {
		return s
	}
	r := strings.NewReplacer(
		"／", "/", "∕", "/", "⁄", "/",
		"＼", "/", "∖", "/",
		"．", ".", "․", ".", "。", ".",
		"‥", "..",
	)
	s = r.Replace(s)
	var b strings.Builder
	b.Grow(len(s))
	invisible, bidi := false, false
	for _, c := range s {
		switch {
		case c == '\u200b' || c == '\u200c' || c == '\u200d' || c == '\ufeff' || c == '\u00ad':
			invisible = true // dropped
		case c >= '\u202a' && c <= '\u202e' || c >= '\u2066' && c <= '\u2069':
			bidi = true // dropped
		default:
			b.WriteRune(c)
		}
	}
	if invisible {
		f.add(25, false, "invisible unicode character in path")
	}
	if bidi {
		f.add(60, true, "bidirectional control character in path")
	}
	if !invisible && !bidi {
		f.add(25, false, "unicode separator look-alike in path")
	}
	return b.String()
}

// splitSegments splits the decoded path, applying per-segment
// normalisations origins are known to apply (semicolon path
// parameters, trailing dot/space on Windows) while recording that
// they were needed — needing them is itself the signal.
func splitSegments(decoded string, f *finding) []string {
	parts := strings.Split(decoded, "/")
	segments := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue // leading/trailing/duplicate slash; counted below
		}
		if i := strings.IndexByte(p, ';'); i >= 0 {
			// "/admin;.css" and "/..;/admin": servlet containers
			// strip ";..." before routing, suffix checkers do not.
			// A bare ";jsessionid=..." is legitimate Java; a
			// ";.css" tail is an explicit static costume.
			if tail := strings.ToLower(p[i+1:]); strings.HasPrefix(tail, ".") && isStaticExt(tail[1:]) {
				f.add(60, true, "semicolon static-extension costume")
			} else {
				f.add(30, false, "semicolon path parameter")
			}
			p = p[:i]
			if p == "" {
				continue
			}
		}
		if strings.Contains(p, ":") {
			// NTFS alternate data stream: "config.php:.css",
			// "file.css::$DATA".
			f.add(40, true, "colon in path segment (ADS-style)")
			p = p[:strings.Index(p, ":")]
			if p == "" {
				continue
			}
		}
		if trimmed := strings.TrimRight(p, ". "); trimmed != p && p != "." && p != ".." {
			// Windows strips trailing dots/spaces: ".env." and
			// "style.css " resolve to the un-suffixed file. A
			// legitimate URL never ends a segment this way.
			f.add(50, true, "trailing dot or space in path segment")
			p = trimmed
			if p == "" {
				continue
			}
		}
		segments = append(segments, p)
	}
	if strings.Contains(decoded, "//") {
		f.add(10, false, "duplicate slash in path")
	}
	if len(segments) > maxDepth {
		f.add(30, true, "excessive path depth")
	}
	for _, s := range segments {
		if len(s) > maxSegmentBytes {
			f.add(30, true, "overlong path segment")
			break
		}
	}
	return segments
}

func canonicalPath(segments []string) string {
	if len(segments) == 0 {
		return "/"
	}
	// path.Clean resolves "." and ".." for the canonical form. A ".."
	// that survives to here was already flagged severe; Clean is for
	// inventory matching of merely untidy paths ("/a/./b", "/a//b/").
	return path.Clean("/" + strings.Join(segments, "/"))
}

// --- segment / basename inspection ------------------------------------

// inspectSegments is where static disguises are caught. It runs on the
// decoded segments, so every encoding variant has already been folded.
func inspectSegments(segments []string, base, ext string, f *finding) {
	lowerSegs := make([]string, len(segments))
	for i, seg := range segments {
		lowerSegs[i] = strings.ToLower(seg)
		switch {
		case seg == "..":
			f.add(80, true, "path traversal segment")
		case seg == ".":
			f.add(10, false, "dot segment in path")
		case isSensitiveDir(lowerSegs[i]):
			f.add(70, true, "sensitive directory in path")
		case strings.HasPrefix(lowerSegs[i], ".env"):
			// .env, .env.local, .env.css — any suffix, any depth.
			f.add(70, true, "environment file in path")
		case strings.HasPrefix(lowerSegs[i], ".") && lowerSegs[i] != ".well-known":
			// Hidden directory or file at any depth (/.config/x.css).
			// .well-known is the one legitimate public dot-directory.
			f.add(50, true, "hidden path segment")
		}
	}
	if hasSensitiveSequence(lowerSegs) {
		// /etc/passwd, /proc/self/environ, /windows/system32/... —
		// operating-system credential/process paths are never a
		// page route, whatever client asks or suffix they wear.
		f.add(70, true, "operating-system sensitive path")
	}
	inspectIntermediateSegments(lowerSegs, ext, f)
	if base == "" {
		return
	}
	lowerBase := strings.ToLower(base)

	if strings.HasSuffix(lowerBase, "~") {
		f.add(60, true, "editor backup file")
	}
	if isHardSensitiveFile(lowerBase) {
		f.add(70, true, "sensitive file name")
	}

	tokens := strings.Split(lowerBase, ".")
	// tokens[0] is the stem ("" for dotfiles); tokens[1:] are the
	// extension chain. A dangerous link anywhere in the chain means
	// the final extension is a costume: shell.php.png, data.sql.css,
	// config.js.bak (bak is the final link there, also dangerous).
	// Tokens are space-trimmed before matching: "shell.php .css"
	// and "credentials .json" resolve to the unspaced file on
	// stacks that strip spaces around the dot.
	for i, tok := range tokens[1:] {
		tok = strings.TrimSpace(tok)
		isFinal := i == len(tokens)-2
		switch {
		case isDangerousExt(tok) && !isFinal:
			f.add(70, true, "dangerous inner extension ."+safeExt(tok)+" (double-extension disguise)")
		case isSensitiveFinalExt(tok) && isFinal:
			f.add(60, true, "sensitive or backup extension ."+safeExt(tok))
		case isSoftSensitiveStem(tok) && !isFinal:
			// passwd.css, credentials.js, secrets.png.
			f.add(60, true, "sensitive file stem disguised with static suffix")
		}
	}
	// Credential-material stem with ANY suffix is severe, not just a
	// static one: credentials.json / secrets.yml / passwd.txt are the
	// file itself, not a disguise of it, and must not score less than
	// credentials.css. A bare extensionless stem (/admin/credentials,
	// a plausible management page) is left to the API-shape rules.
	if len(tokens) >= 2 && isSoftSensitiveStem(strings.TrimSpace(tokens[0])) {
		f.add(60, true, "credential-material file name")
	}
	// Hidden file that is not .well-known: /.hidden.css, /.config/x.
	// A leading-dot basename is never a public asset.
	if strings.HasPrefix(lowerBase, ".") && len(segments) > 0 &&
		segments[0] != ".well-known" && !strings.HasPrefix(lowerBase, ".env") {
		// .env already scored above; don't double-count it, but do
		// catch every other dotfile wearing a static suffix.
		if isStaticExt(ext) || ext == "" {
			f.add(50, true, "hidden file requested")
		}
	}
	if ext == "map" {
		// Source maps hand attackers the original source tree.
		f.add(25, false, "source map requested")
	}
}

// hasSensitiveSequence matches operating-system paths that are
// credential or process material on any host: /etc/passwd,
// /etc/shadow, /proc/self/... (environ, cmdline, fd, maps),
// /proc/<pid>/..., and the Windows system32 tree. These used to
// score Page/0 for a browser-shaped request — exactly the shape a
// scanner spoofs.
func hasSensitiveSequence(lowerSegs []string) bool {
	for i := 0; i+1 < len(lowerSegs); i++ {
		a, b := lowerSegs[i], lowerSegs[i+1]
		switch {
		case a == "etc" && (b == "passwd" || b == "shadow" || b == "sudoers" || b == "gshadow"):
			return true
		case a == "proc" && (b == "self" || b == "thread-self" || isAllDigits(b)):
			return true
		case (a == "windows" || a == "winnt") && b == "system32":
			return true
		case a == "system32" && (b == "config" || b == "drivers"):
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// inspectIntermediateSegments closes the PATH_INFO disguise: a
// dangerous or sensitive file as a NON-final segment wearing a
// static final segment — /shell.php/foo.css, /wp-config.php/x.png,
// /credentials.json/foo.css, /db.sql/foo.css — used to classify
// Static/0 because only the basename's extension chain was
// inspected. With a static final extension the intermediate file
// is the target and the tail is the costume: severe. With an
// extensionless/dynamic tail it is PATH_INFO execution shape
// (/shell.php/foo), which legitimate PHP routing also produces
// (/index.php/about), so it is scored, not condemned — lightly
// for the conventional index/default entry points and for
// archive/binary segments (/archive.zip/extract), harder for
// everything else. A credential-material intermediate file is
// severe whatever the tail: it is never a route prefix.
func inspectIntermediateSegments(lowerSegs []string, ext string, f *finding) {
	if len(lowerSegs) < 2 {
		return
	}
	staticTail := isStaticExt(ext)
	for _, seg := range lowerSegs[:len(lowerSegs)-1] {
		if seg == "credentials" || seg == "secrets" {
			// /secrets/app.css is a costume; /credentials/list is
			// a plausible management page and stays clean.
			if staticTail {
				f.add(60, true, "credential directory with static tail")
			}
			continue
		}
		if isHardSensitiveFile(seg) {
			f.add(70, true, "sensitive file as path prefix")
			continue
		}
		if strings.HasSuffix(seg, "~") {
			if staticTail {
				f.add(60, true, "editor backup file as path prefix")
			} else {
				f.add(30, false, "editor backup file as path prefix")
			}
			continue
		}
		tokens := strings.Split(seg, ".")
		if len(tokens) < 2 {
			continue
		}
		stem := strings.TrimSpace(tokens[0])
		if isSoftSensitiveStem(stem) {
			f.add(60, true, "credential-material file as path prefix")
			continue
		}
		for _, tok := range tokens[1:] {
			tok = strings.TrimSpace(tok)
			if tok == "com" {
				// example.com as a redirect/proxy segment is a
				// hostname, not a DOS executable.
				continue
			}
			if isSoftSensitiveStem(tok) {
				f.add(60, true, "sensitive file stem as path prefix")
				break
			}
			if !isDangerousExt(tok) {
				continue
			}
			switch {
			case staticTail:
				f.add(70, true, "dangerous file as path prefix with static tail ."+safeExt(tok))
			case stem == "index" || stem == "default" || isArchiveOrBinaryExt(tok):
				f.add(10, false, "file-extension path prefix ."+safeExt(tok))
			default:
				f.add(30, false, "dangerous file as path prefix ."+safeExt(tok))
			}
			break // one finding per segment is enough
		}
	}
}

// isArchiveOrBinaryExt is the subset of dangerous extensions that
// legitimately appears as a path prefix in download/extraction
// routes, so the non-static-tail score stays light.
func isArchiveOrBinaryExt(ext string) bool {
	switch ext {
	case "zip", "tar", "gz", "tgz", "rar", "7z",
		"exe", "dll", "so", "jar", "war", "com", "bat", "cmd", "ps1":
		return true
	}
	return false
}

func isSensitiveDir(seg string) bool {
	switch seg {
	case ".git", ".svn", ".hg", ".aws", ".ssh", ".kube", ".docker",
		".gnupg", ".idea", ".vscode":
		return true
	}
	return false
}

// isHardSensitiveFile matches names that are sensitive in full,
// whatever extension chain follows them.
func isHardSensitiveFile(lowerBase string) bool {
	stem := lowerBase
	if i := strings.IndexByte(stem, '.'); i > 0 {
		stem = stem[:i]
	}
	stem = strings.TrimSpace(stem)
	tokens := strings.Split(lowerBase, ".")
	hasSuffix := len(tokens) >= 2
	switch stem {
	case ".htpasswd", ".htaccess", ".npmrc", ".dockercfg", ".my",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"authorized_keys", "known_hosts",
		"wp-config", "web", "appsettings", "phpinfo":
		// "web"/"appsettings" only count with a config token
		// anywhere in the chain — appsettings.Production.json is
		// the real ASP.NET leak, and the old prefix check
		// (appsettings.json*) missed every environment variant.
		// web.css / appsettings.js stay clean.
		if stem == "web" || stem == "appsettings" || stem == ".my" {
			for _, tok := range tokens[1:] {
				switch strings.TrimSpace(tok) {
				case "config", "json", "xml", "cnf":
					return true
				}
			}
			return false
		}
		return true
	case "apikey", "api_key", "api-key",
		"access_token", "access-token", "refresh_token", "refresh-token",
		"private_key", "private-key", "keystore":
		// Credential-material stems that used to score only as an
		// unknown JSON API (30). A suffix is required: a bare
		// extensionless route keeps the API-shape verdict.
		return hasSuffix
	case "auth", "wallet":
		// auth.json (Composer credentials) and wallet.json are
		// credential files; auth.js / wallet.js are ordinary
		// frontend modules and stay clean.
		if hasSuffix {
			switch strings.TrimSpace(tokens[1]) {
			case "json", "yml", "yaml", "toml", "txt":
				return true
			}
		}
		return false
	}
	if hasSuffix && (strings.Contains(stem, "service-account") ||
		strings.Contains(stem, "service_account")) {
		// GCP service-account key files: service-account.json,
		// service_account_key.json, my-service-account-prod.json.
		return true
	}
	return false
}

// isSoftSensitiveStem matches credential-material stems: sensitive
// with any suffix (credentials.json as much as credentials.css).
// "config" is deliberately absent: config.js is a legitimate frontend
// asset, and its dangerous form config.js.bak is caught by the backup
// extension instead. Compound stems count when a hyphen/underscore
// part is the plural form (aws-credentials, my_secrets) or the stem
// is client_secret; password-reset style page names stay clean
// because "password" only counts as the whole stem.
func isSoftSensitiveStem(tok string) bool {
	switch tok {
	case "passwd", "shadow", "credentials", "credential", "secrets",
		"secret", "password", "htpasswd", "client_secret", "client-secret":
		return true
	}
	for _, part := range strings.FieldsFunc(tok, func(r rune) bool {
		return r == '-' || r == '_'
	}) {
		if part == "credentials" || part == "secrets" ||
			part == "passwd" || part == "htpasswd" {
			return true
		}
	}
	return false
}

// isDangerousExt covers executable, backup, data-dump and credential
// extensions. As an INNER extension it proves a double-extension
// disguise (shell.php.png). As the final extension only the subset in
// isSensitiveFinalExt is severe: a bare /index.php is a dynamic page
// (scored lightly in Classify), not a disguise.
func isDangerousExt(ext string) bool {
	if isVersionedPHP(ext) {
		return true
	}
	switch ext {
	case // backup / editor artefacts
		"bak", "bkp", "old", "orig", "save", "swp", "swo", "tmp", "backup",
		// data / credential / config material
		"sql", "db", "sqlite", "sqlite3", "mdb", "rdb", "log", "ini", "conf",
		"env", "pem", "key", "p12", "pfx", "keystore",
		"yml", "yaml", "toml", "cfg", "cnf", "config", "properties",
		"tfstate", "tfvars", "kdbx", "ovpn", "ppk",
		// executable / server-side code, incl. the ASP.NET handler
		// family (asa/asax/ascx/ashx/asmx/axd) and JSP/CF variants
		"php", "phtml", "phar", "phps", "inc",
		"asp", "aspx", "asa", "asax", "ascx", "ashx", "asmx", "axd", "svc",
		"jsp", "jspx", "jsw", "jsv", "jspa", "jhtml",
		"cfm", "cfml", "cfc", "pl", "cgi", "py", "pyc", "pyo",
		"rb", "rhtml", "erb", "shtml", "stm",
		"sh", "bash", "zsh",
		"exe", "dll", "so", "jar", "war", "com", "bat", "cmd", "ps1",
		// archives of source / dumps
		"zip", "tar", "gz", "tgz", "rar", "7z":
		return true
	}
	return false
}

// isVersionedPHP matches php3/php4/php5/php7/php8... — Apache
// handlers that execute exactly like .php, so shell.php5.png is the
// same double-extension disguise as shell.php.png.
func isVersionedPHP(ext string) bool {
	if len(ext) < 4 || len(ext) > 5 || !strings.HasPrefix(ext, "php") {
		return false
	}
	for _, c := range ext[3:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isDynamicPageExt(ext string) bool {
	if isVersionedPHP(ext) {
		return true
	}
	switch ext {
	case "php", "phtml", "asp", "aspx", "asa", "asax", "ascx", "svc",
		"jsp", "jspx", "cfm", "cfml", "pl",
		"cgi", "py", "rb", "shtml":
		return true
	}
	return false
}

func isStaticExt(ext string) bool {
	switch ext {
	case "html", "htm", "css", "js", "mjs",
		"png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico",
		"bmp", "tif", "tiff",
		"woff", "woff2", "ttf", "otf", "eot",
		"mp4", "webm", "mp3", "wav", "ogg", "flac",
		"pdf", "txt", "xml", "wasm", "webmanifest", "rss", "atom":
		return true
	}
	return false
}

// --- API shape ----------------------------------------------------------

// looksLikeAPI applies positive shape heuristics. It only runs after
// the inventory missed, so a hit here means "API-shaped and unknown".
//
// The one shape that is NOT unknown-API is a plain browser
// navigation: browser UA plus an Accept that asks for text/html and
// no JSON signal. Everything extensionless that lacks that shape —
// curl/wget/python-requests, an empty UA, Accept: */*, a browser UA
// doing fetch() — is treated as a possible shadow API and scored.
// That is deliberately cheap in the false-positive direction
// (UnknownAPIRisk only escalates inspection), while the reverse
// error is the hole this package exists to close: GET /admin/users
// from curl and POST /admin/delete as a form used to score Page/0.
// A full browser-UA + HTML-Accept spoof still reads as a page; UA is
// a weak signal and the behaviour/inventory layers own that case.
func looksLikeAPI(rc *core.RequestContext, method string, segments []string, ext string) (bool, string) {
	ct := contentTypeOf(rc)
	accept := ""
	if rc.Headers != nil {
		accept = strings.ToLower(rc.Headers.Get("Accept"))
	}
	// API media types beyond JSON: gRPC/protobuf/msgpack/CBOR
	// bodies and SSE streams are never page navigations, and a
	// JSON Content-Type that only exists in the header (parsed
	// field unset) counts exactly like the parsed field.
	jsonish := isAPIMediaSignal(ct) || isAPIMediaSignal(accept)
	browserNav := isBrowserUA(userAgentOf(rc)) &&
		strings.Contains(accept, "text/html") && !jsonish &&
		!isFetchSignal(rc)

	lower := make([]string, len(segments))
	for i, s := range segments {
		lower[i] = strings.ToLower(s)
	}
	for i, seg := range lower {
		switch seg {
		case "api", "graphql", "trpc", "rpc", "rest", "ajax", "openapi":
			// Any position: /foo/bar/api/users is as much an API
			// as /api/users. The browser-navigation exception
			// keeps /docs/api/users read in a browser a page.
			if !browserNav {
				return true, "API path segment /" + seg
			}
		}
		if i < len(lower)-1 && isVersionSegment(seg) && !browserNav {
			return true, "versioned API path segment /" + seg
		}
	}
	if ext == "json" || ext == "jsonapi" || ext == "ndjson" ||
		ext == "jsonl" || ext == "graphql" || ext == "gql" {
		return true, "JSON/API endpoint extension"
	}
	if strings.HasPrefix(strings.ToLower(rc.Host), "api.") && ext == "" {
		return true, "api.* host with extensionless path"
	}
	if ext == "" && hasAPIClientHeaders(rc) {
		// XHR marker, API-key header or Bearer token: a page
		// navigation never sends these, whatever the UA claims.
		return true, "API client headers on extensionless path"
	}
	write := method != "GET" && method != "HEAD" && method != "OPTIONS"
	switch {
	case write:
		if jsonish {
			return true, "mutating method with API media type"
		}
		if isFormContentType(ct) && !isStaticExt(ext) {
			// A form submission to an unlisted endpoint is only a
			// page form when a browser plainly sent it. The same
			// POST from curl is an unknown (shadow) API call.
			if !browserNav {
				return true, "form submission to unlisted endpoint from non-browser client"
			}
			return false, ""
		}
		if ext == "" {
			return true, "mutating method on extensionless path"
		}
	case method == "GET" || method == "HEAD":
		if ext == "" && len(segments) > 0 && !browserNav {
			// Extensionless + non-browser UA / no HTML Accept.
			// Root ("/") is exempt: it is the homepage whoever
			// asks. Static/dynamic extensions never reach here
			// as API shape; they keep their own buckets.
			if jsonish {
				return true, "API media type on extensionless path"
			}
			return true, "extensionless path from non-browser client"
		}
	}
	return false, ""
}

// userAgentOf prefers the parsed field, falling back to the header.
func userAgentOf(rc *core.RequestContext) string {
	if rc.UserAgent != "" {
		return rc.UserAgent
	}
	if rc.Headers != nil {
		return rc.Headers.Get("User-Agent")
	}
	return ""
}

// isBrowserUA matches mainstream browser user agents and rejects
// programmatic clients even when they dress up with a Mozilla token
// (headless Chrome, bots, HTTP libraries). It is only ever combined
// with an HTML Accept; alone it proves nothing.
func isBrowserUA(ua string) bool {
	if !strings.Contains(ua, "Mozilla/") {
		return false
	}
	lower := strings.ToLower(ua)
	for _, marker := range []string{
		"headlesschrome", "curl/", "wget/", "python-requests",
		"python-httpx", "aiohttp", "go-http-client", "okhttp",
		"postmanruntime", "insomnia", "axios/", "node-fetch",
		"libwww-perl", "httpie", "scrapy", "bot", "spider",
		"crawler", "nuclei", "sqlmap", "nikto", "nmap", "zgrab",
		"masscan", "ffuf", "gobuster", "dirbuster", "wpscan",
		"hydra", "burp", "zap/",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	for _, marker := range []string{
		"Chrome/", "Chromium/", "Safari/", "Firefox/", "Edg/",
		"CriOS/", "FxiOS/", "OPR/", "SamsungBrowser/",
	} {
		if strings.Contains(ua, marker) {
			return true
		}
	}
	return false
}

// contentTypeOf prefers the parsed field, falling back to the
// header, lower-cased. A pipeline that only fills Headers must
// not lose the JSON/form signal.
func contentTypeOf(rc *core.RequestContext) string {
	ct := rc.ContentType
	if ct == "" && rc.Headers != nil {
		ct = rc.Headers.Get("Content-Type")
	}
	return strings.ToLower(ct)
}

// isAPIMediaSignal reports whether a Content-Type or Accept value
// names an API media type: JSON (incl. +json), GraphQL, NDJSON,
// gRPC/protobuf, MessagePack, CBOR or an SSE stream.
func isAPIMediaSignal(v string) bool {
	for _, marker := range []string{
		"json", "graphql", "ndjson", "grpc", "protobuf",
		"msgpack", "cbor", "event-stream",
	} {
		if strings.Contains(v, marker) {
			return true
		}
	}
	return false
}

// isFetchSignal reports fetch/XHR/WebSocket markers that a plain
// browser navigation never sends, however HTML-shaped the Accept
// claims to be: Sec-Fetch-Dest: empty (fetch/XHR), Sec-Fetch-Mode:
// cors, a WebSocket Upgrade, or a method-override header.
func isFetchSignal(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	if strings.EqualFold(rc.Headers.Get("Sec-Fetch-Dest"), "empty") {
		return true
	}
	if strings.EqualFold(rc.Headers.Get("Sec-Fetch-Mode"), "cors") {
		return true
	}
	if strings.Contains(strings.ToLower(rc.Headers.Get("Upgrade")), "websocket") {
		return true
	}
	return rc.Headers.Get("X-HTTP-Method-Override") != "" ||
		rc.Headers.Get("X-Method-Override") != ""
}

// hasAPIClientHeaders reports XHR / API-key / Bearer / fetch
// markers.
func hasAPIClientHeaders(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	if strings.EqualFold(rc.Headers.Get("X-Requested-With"), "XMLHttpRequest") {
		return true
	}
	if isFetchSignal(rc) {
		return true
	}
	for _, name := range []string{"X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token"} {
		if rc.Headers.Get(name) != "" {
			return true
		}
	}
	return strings.HasPrefix(strings.ToLower(rc.Headers.Get("Authorization")), "bearer ")
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || len(seg) > 4 || seg[0] != 'v' {
		return false
	}
	for _, c := range seg[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isFormPost(rc *core.RequestContext, method string) bool {
	if method != "POST" {
		return false
	}
	return isFormContentType(contentTypeOf(rc))
}

func isFormContentType(ct string) bool {
	return strings.Contains(ct, "application/x-www-form-urlencoded") ||
		strings.Contains(ct, "multipart/form-data")
}

// --- small helpers ------------------------------------------------------

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func finalExt(base string) string {
	i := strings.LastIndexByte(base, '.')
	if i <= 0 || i == len(base)-1 {
		// No dot, a leading dot only (".env" — the whole name is the
		// stem), or a trailing dot (already trimmed as anomaly).
		if i == 0 && len(base) > 1 {
			// ".env": treat env as extension for shape purposes;
			// sensitive checks have already scored it.
			return strings.ToLower(base[1:])
		}
		return ""
	}
	return strings.ToLower(base[i+1:])
}

// safeExt keeps an attacker-chosen extension out of logs unless it is
// short and plainly alphanumeric.
func safeExt(ext string) string {
	if len(ext) == 0 || len(ext) > 16 {
		return "(long)"
	}
	for _, c := range ext {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "(invalid)"
		}
	}
	return ext
}

// isSensitiveFinalExt is the subset of dangerous extensions that is
// severe even in final position: backups, dumps and credential
// material are never public resources. Executable page extensions
// (php/asp/jsp/...) and plain archives (a product download .zip) are
// excluded; they are scored, not condemned, in Classify.
func isSensitiveFinalExt(ext string) bool {
	switch ext {
	case "bak", "bkp", "old", "orig", "save", "swp", "swo", "tmp", "backup",
		"sql", "db", "sqlite", "sqlite3", "mdb", "rdb", "log", "ini", "conf",
		"env", "pem", "key", "p12", "pfx", "keystore",
		// config-file extensions: /config.yml, /settings.toml and
		// friends are server configuration, never public resources
		"yml", "yaml", "toml", "cfg", "cnf", "config", "properties",
		"tfstate", "tfvars", "kdbx", "ovpn", "ppk",
		"exe", "dll", "so", "jar", "war", "com", "bat", "cmd", "ps1",
		"sh", "bash", "zsh", "phar":
		return true
	}
	return false
}
