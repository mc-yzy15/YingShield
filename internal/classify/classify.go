// Package classify sorts one request into the coarse buckets the AI
// defence stage routes on: static assets pass cheaply, pages get normal
// inspection, inventory-listed APIs get schema validation, and
// API-shaped requests that are NOT in the inventory (shadow / unknown
// APIs, the classic AI-pentest target) are scored up for deeper
// inspection. Everything else is Other.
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
)

// Short aliases matching the design vocabulary.
const (
	Other      = ClassOther
	Static     = ClassStatic
	Page       = ClassPage
	KnownAPI   = ClassKnownAPI
	UnknownAPI = ClassUnknownAPI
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
	case ClassOther:
		return "other"
	default:
		return "unknown"
	}
}

// Valid reports whether c is a defined class.
func (c Class) Valid() bool {
	return c >= ClassOther && c <= ClassUnknownAPI
}

// Base risk contributions, on the pipeline's 0..100 scale.
const (
	// UnknownAPIRisk is the base score for an API-shaped request that
	// is not in the endpoint inventory. It is deliberately well below
	// the challenge threshold on its own — one unknown API call is a
	// signal to inspect deeper, not proof of attack — but it stacks
	// with enumeration/behaviour scoring.
	UnknownAPIRisk = 30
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
//
// Order of evaluation is the security property: severe path anomalies
// (traversal, disguise, NUL, overlong) are decided first and demote to
// Other regardless of suffix or inventory hit — a traversal that
// happens to land on a listed API is still a traversal. Only then does
// the inventory win over shape heuristics, so a listed endpoint is
// KnownAPI even if it looks like a page or a static file.
func Classify(rc *core.RequestContext, known func(method, path string) bool) Result {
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
	decoded = foldUnicodeSeparators(decoded, &f)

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

	if known != nil && known(method, canonical) {
		f.reasons = append(f.reasons, "endpoint in inventory")
		return finish(ClassKnownAPI, 0, &f, canonical)
	}

	apiShape, apiWhy := looksLikeAPI(rc, method, segments, ext)
	if apiShape {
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
	return 0, 0
}

// foldUnicodeSeparators maps Unicode look-alikes of '/', '\' and '.'
// to ASCII so "‥／.env" style tricks are seen by segment checks.
func foldUnicodeSeparators(s string, f *finding) string {
	if !strings.ContainsAny(s, "／＼∕⁄∖．․。‥") {
		return s
	}
	f.add(25, false, "unicode separator look-alike in path")
	r := strings.NewReplacer(
		"／", "/", "∕", "/", "⁄", "/",
		"＼", "/", "∖", "/",
		"．", ".", "․", ".", "。", ".",
		"‥", "..",
	)
	return r.Replace(s)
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
	for _, seg := range segments {
		lower := strings.ToLower(seg)
		switch {
		case seg == "..":
			f.add(80, true, "path traversal segment")
		case seg == ".":
			f.add(10, false, "dot segment in path")
		case isSensitiveDir(lower):
			f.add(70, true, "sensitive directory in path")
		case strings.HasPrefix(lower, ".env"):
			// .env, .env.local, .env.css — any suffix, any depth.
			f.add(70, true, "environment file in path")
		case strings.HasPrefix(lower, ".") && lower != ".well-known":
			// Hidden directory or file at any depth (/.config/x.css).
			// .well-known is the one legitimate public dot-directory.
			f.add(50, true, "hidden path segment")
		}
	}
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
	for i, tok := range tokens[1:] {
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
	if len(tokens) >= 2 && isSoftSensitiveStem(tokens[0]) {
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
	switch stem {
	case ".htpasswd", ".htaccess", ".npmrc", ".dockercfg", ".my",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"wp-config", "web", "appsettings", "phpinfo":
		// "web"/"appsettings" only count with a config-ish suffix;
		// handled below to avoid flagging web.css / appsettings.js.
		if stem == "web" || stem == "appsettings" || stem == ".my" {
			return strings.HasPrefix(lowerBase, stem+".config") ||
				strings.HasPrefix(lowerBase, stem+".json") ||
				strings.HasPrefix(lowerBase, stem+".xml") ||
				strings.HasPrefix(lowerBase, stem+".cnf")
		}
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
		if part == "credentials" || part == "secrets" {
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
		"bak", "old", "orig", "save", "swp", "swo", "tmp", "backup",
		// data / credential / config material
		"sql", "db", "sqlite", "sqlite3", "mdb", "log", "ini", "conf",
		"env", "pem", "key", "p12", "pfx", "keystore",
		"yml", "yaml", "toml", "cfg", "cnf", "config", "properties",
		"tfstate", "tfvars", "kdbx", "ovpn", "ppk",
		// executable / server-side code, incl. the ASP.NET handler
		// family (asa/asax/ascx/ashx/asmx/axd) and JSP/CF variants
		"php", "phtml", "phar", "phps", "inc",
		"asp", "aspx", "asa", "asax", "ascx", "ashx", "asmx", "axd",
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
	case "php", "phtml", "asp", "aspx", "asa", "asax", "ascx",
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
	ct := strings.ToLower(rc.ContentType)
	accept := ""
	if rc.Headers != nil {
		accept = strings.ToLower(rc.Headers.Get("Accept"))
	}
	jsonish := strings.Contains(ct, "json") || strings.Contains(accept, "application/json") ||
		strings.Contains(accept, "+json")
	browserNav := isBrowserUA(userAgentOf(rc)) &&
		strings.Contains(accept, "text/html") && !jsonish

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
	if ext == "json" || ext == "jsonapi" {
		return true, "JSON endpoint extension"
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
			return true, "mutating method with JSON content negotiation"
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
				return true, "JSON content negotiation on extensionless path"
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

// hasAPIClientHeaders reports XHR / API-key / Bearer markers.
func hasAPIClientHeaders(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	if strings.EqualFold(rc.Headers.Get("X-Requested-With"), "XMLHttpRequest") {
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
	return isFormContentType(strings.ToLower(rc.ContentType))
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
	case "bak", "old", "orig", "save", "swp", "swo", "tmp", "backup",
		"sql", "db", "sqlite", "sqlite3", "mdb", "log", "ini", "conf",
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
