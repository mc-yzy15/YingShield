package rules

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// ShapeKind names a structural payload-shape check that a plain
// substring condition cannot express: SQL tautologies with
// arbitrary operands (or 'a'='a, or 0=0), LDAP filter-escape
// sequences, sensitive-file names anchored on path boundaries, and
// shell command shapes after a separator. A Rule with Shape set
// matches when the named check fires over the request's extracted
// arguments (canonicalised, see args.go) and, for the checks where
// raw-body scanning cannot invent false positives from form field
// names, the canonicalised raw body.
//
// The checkers run on canonicalised text: quotes have already
// folded to spaces and spaces around '=' have disappeared, so
// ' or 'a'='a arrives as "or a=a" and ' or ”=' arrives as "or=".
// They are deliberately small hand-written scanners, not regexes:
// every input is length-bounded by argument extraction, each scan
// is linear, and there is no backtracking surface for a hostile
// payload to amplify.
type ShapeKind string

const (
	// ShapeSensitiveFileArg: a sensitive file name (web.config,
	// .bash_history, /apache/logs/access.log, /proc/self/environ,
	// ...) as a whole argument value or anchored behind a '/'
	// path separator with a path-like terminator. A search merely
	// mentioning the name ("access.log 分析", ".bashrc 怎么改")
	// does not match: the name must end the value or be followed
	// by '/', '.', '?', '#' or similar, never by prose.
	ShapeSensitiveFileArg ShapeKind = "sensitive-file-arg"
	// ShapeSQLTautology: or/and <operand>=<same operand>, the
	// classic always-true injection fragment with arbitrary
	// operands (or 'a'='a, and 2=2, or name=name).
	ShapeSQLTautology ShapeKind = "sql-tautology"
	// ShapeSQLTautologyWeak: always-true shapes with a plausible
	// legitimate reading — empty-string equality (' or ''='),
	// numeric inequality tautologies (or 1<2, which a maths
	// search can contain) and LIKE equality (or cats like cats
	// is prose). Challenge-level, never a hard block.
	ShapeSQLTautologyWeak ShapeKind = "sql-tautology-weak"
	// ShapeLDAPEscape: LDAP filter-escape sequences with no
	// legitimate reading in a parameter value: )(|, )(&, )(!,
	// *(|, *(&.
	ShapeLDAPEscape ShapeKind = "ldap-escape"
	// ShapeLDAPWildcard: weaker LDAP shapes — *)( and *() —
	// which also occur in C casts ((char*)(buf)), so they only
	// challenge.
	ShapeLDAPWildcard ShapeKind = "ldap-wildcard"
	// ShapeUnixCommand: a shell separator (; | & $( ) followed
	// by a sensitive command word, or a /bin/sh-style path, in an
	// argument value. Tutorial text can contain these, so the
	// default rule challenges rather than blocks. Arguments
	// only: scanning the raw body would flag form field names
	// ("&cat=books").
	ShapeUnixCommand ShapeKind = "unix-command"
	// ShapeEncodedTraversal: traversal hidden behind an encoding
	// layer the canonicaliser deliberately does not undo for
	// every value — base64 of a sensitive path (L2V0Yy9wYXNz
	// = /etc/pass...), the slash-stripped "..2f" spelling, or a
	// long hex literal decoding to SQL keywords. Decoding is
	// attempted only on whole argument values that are pure
	// base64/hex, so ordinary tokens (JWTs, hashes, IDs) whose
	// decoding is binary or innocuous never match.
	ShapeEncodedTraversal ShapeKind = "encoded-traversal"
	// ShapeFormatString: C format-string probe shapes — a run
	// of %s/%x/%n/%d conversions or an absurd field width
	// (%99999999999s). A single %s in prose/code is ordinary;
	// four conversions in one value is a fuzz shape.
	// Challenge-level.
	ShapeFormatString ShapeKind = "format-string"
	// ShapeSQLExec: database command-execution / delay shapes
	// with no legitimate reading in a parameter: xp_cmdshell,
	// exec xp_..., master..xp, utl_http.request, pg_sleep(,
	// waitfor delay, benchmark(...md5, execute immediate.
	ShapeSQLExec ShapeKind = "sql-exec"
	// ShapeHeaderInjection: CRLF-folded header shapes in an
	// argument (bcc:/cc: after a folded newline, x-injection-
	// header). Canonicalisation folds CR/LF to spaces, so the
	// shape is a header name at a word boundary carrying a
	// colon. Weak: mail-composition fields can contain these.
	ShapeHeaderInjection ShapeKind = "header-injection"
)

// shapeCheckers maps each ShapeKind to its check. args are the
// canonicalised extracted argument values; body is the
// canonicalised raw body ("" when no rule needs it or the request
// has none). Unknown kinds never match: a misspelled shape in a
// custom rule must fail visibly in tests, not match everything.
var shapeCheckers = map[ShapeKind]func(args []string, body string) bool{
	ShapeSensitiveFileArg: checkSensitiveFileArg,
	ShapeSQLTautology:     func(args []string, body string) bool { return checkTautology(args, body, false) },
	ShapeSQLTautologyWeak: func(args []string, body string) bool { return checkTautology(args, body, true) },
	ShapeLDAPEscape:       func(args []string, body string) bool { return checkSubstrings(args, body, ldapEscapeNeedles) },
	ShapeLDAPWildcard:     checkLDAPWildcard,
	ShapeUnixCommand:      func(args []string, _ string) bool { return checkUnixCommand(args) },
	ShapeEncodedTraversal: func(args []string, _ string) bool { return checkEncodedTraversal(args) },
	ShapeFormatString:     func(args []string, _ string) bool { return checkFormatString(args) },
	ShapeSQLExec:          checkSQLExec,
	ShapeHeaderInjection:  func(args []string, _ string) bool { return checkHeaderInjection(args) },
}

// matchShape runs the named checker. It is only called for rules
// with Shape set; the engine guarantees args/body were extracted.
func matchShape(kind ShapeKind, args []string, body string) bool {
	check, ok := shapeCheckers[kind]
	if !ok {
		return false
	}
	return check(args, body)
}

func checkSubstrings(args []string, body string, needles []string) bool {
	for _, a := range args {
		for _, n := range needles {
			if strings.Contains(a, n) {
				return true
			}
		}
	}
	if body != "" {
		for _, n := range needles {
			if strings.Contains(body, n) {
				return true
			}
		}
	}
	return false
}

// LDAP filter-escape needles, matched against canonicalised text
// (quotes folded to spaces, backslashes to slashes — neither
// affects these sequences).
var (
	ldapEscapeNeedles = []string{")(|", ")(&", ")(!", "*(|", "*(&"}
	// "*()" alone occurs in punctuation-heavy passwords; the
	// filter-escape form continues with a boolean operator.
	ldapWildcardNeedles = []string{"*)(", "*()|", "*()&"}
)

// --- Sensitive file names in arguments ---

// sensitiveWholeOrSlash names are distinctive enough that the bare
// name as a whole argument value is a probe shape (file=web.config,
// q=.bash_history), as is the slash-anchored form
// (file=/srv/web.config). A mention followed by prose never matches
// because the terminator after the name must be path-like.
var sensitiveWholeOrSlash = []string{
	".bash_profile", ".bash_history", ".bashrc", ".cshrc",
	".zsh_history", ".mysql_history", ".psql_history",
	".env", ".envrc", ".htaccess", ".htpasswd", ".npmrc",
	".git-credentials", ".ds_store", "web.config",
	"wp-config.php", "config.inc.php", "php.ini", "my.cnf",
	"boot.ini", "win.ini", "access.log", "error.log",
	"grub.conf", "global.asa", "metabase.xml",
	"id_rsa", "id_ed25519",
	".passwd", ".pass", "pass.dat", ".shosts", ".rhosts",
	"database.php", "database.asp", "db.php", "db.asp",
	"httpd.conf.php", "accesslog", "errorlog",
}

// sensitiveSlashOnly names need a '/' anchor (or a value starting
// with the name when the name itself contains '/'): the bare word
// is too ordinary to block (a redirect to /shadow, a search for
// access_log), but /apache/logs/access.log, c:/inetpub/wwwroot,
// /proc/self/environ and etc/shadow have no legitimate use as a
// parameter value.
var sensitiveSlashOnly = []string{
	"access_log", "error_log", "desktop.ini", "inetpub",
	"config.php", "config.asp", "install.php", "system32",
	"etc/passwd", "etc/shadow", "etc/hosts", "boot/grub",
	"proc/self/environ", "proc/self/cmdline",
	"apache/logs", "apache2/logs", "windows/system32",
	".git/config", ".git/head", ".svn/entries",
	".aws/credentials", ".ssh/authorized_keys",
	"appserv/mysql", "var/lock/samba", "run/httpd.pid",
	"log/miscdir", "master.passwd",
}

// sensitiveArgOnlySlash prefixes are system directory trees: as
// a bare parameter value (/etc/nginx/nginx.conf, file=/var/log/x)
// they are LFI shapes, but in prose they are ordinary tutorial
// mentions ("配置文件在 /etc/nginx/ 下"), so unlike the lists
// above they are never scanned against the raw body, and inside
// an argument they only match when the whole value is one token
// (no spaces) — a JSON text field quoting the path is prose,
// a file parameter carrying it is a probe.
var sensitiveArgOnlySlash = []string{
	"etc", "var/log", "var/www", "usr/local/apache", "proc/self",
}

// pathTerminator reports whether c can legitimately end a file
// name inside a path-shaped value. Space is deliberately absent:
// "access.log 分析" is a search, "access.log" / "access.log.1" /
// "/x/access.log?y" are probes. '"' and '<' terminate names inside
// JSON/XML bodies.
func pathTerminator(c byte) bool {
	switch c {
	case '/', '.', '?', '#', ';', '%', '"', '<', '>', ')', ']', '\'':
		return true
	}
	return false
}

// matchSensitiveName reports whether name occurs in s at a path
// boundary: at the start of the (trimmed) value when wholeOK, or
// immediately after a '/', and in both cases ending the value or
// followed by a path terminator.
func matchSensitiveName(s, name string, wholeOK bool) bool {
	for from := 0; from < len(s); {
		i := strings.Index(s[from:], name)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(name)
		anchored := (i == 0 && wholeOK) || (i > 0 && s[i-1] == '/')
		terminated := end == len(s) || pathTerminator(s[end])
		if anchored && terminated {
			return true
		}
		from = i + 1
	}
	return false
}

func checkSensitiveFileArg(args []string, body string) bool {
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a == "" || !strings.ContainsAny(a, "/.") {
			// Every listed name contains '.' or needs a '/'
			// anchor; skip plain words without scanning.
			continue
		}
		for _, name := range sensitiveWholeOrSlash {
			if matchSensitiveName(a, name, true) {
				return true
			}
		}
		for _, name := range sensitiveSlashOnly {
			// Names containing '/' may also start the value
			// (etc/passwd as the whole argument).
			if matchSensitiveName(a, name, strings.Contains(name, "/")) {
				return true
			}
		}
		if !strings.Contains(a, " ") {
			for _, name := range sensitiveArgOnlySlash {
				if matchSensitiveName(a, name, strings.Contains(name, "/")) {
					return true
				}
			}
		}
	}
	if body != "" {
		// Raw body: slash anchor only. A bare name in body text
		// is a mention (tutorial, log paste); /etc/shadow inside
		// JSON/XML is a payload, and JSON/form values are already
		// covered as arguments with the wider boundary rule.
		for _, name := range sensitiveWholeOrSlash {
			if matchSensitiveName(body, name, false) {
				return true
			}
		}
		for _, name := range sensitiveSlashOnly {
			if matchSensitiveName(body, name, false) {
				return true
			}
		}
	}
	return false
}

// --- SQL tautologies ---

// checkTautology scans arguments and body for or/and tautology
// shapes. weak selects the challenge-level family (empty-string
// equality, numeric inequality, LIKE equality); otherwise only
// operand equality matches.
func checkTautology(args []string, body string, weak bool) bool {
	for _, a := range args {
		if tautologyIn(a, weak) {
			return true
		}
	}
	return body != "" && tautologyIn(body, weak)
}

func isOperandByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '_' || c == '.' || c == '-'
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_'
}

// scanOperand reads an operand token at s[i:]: up to 32 operand
// bytes containing at least one alphanumeric. It returns the token
// (trailing '.'/'-' trimmed, they are sentence punctuation more
// often than operand) and the index just past it.
func scanOperand(s string, i int) (string, int) {
	start := i
	for i < len(s) && i-start < 32 && isOperandByte(s[i]) {
		i++
	}
	tok := strings.TrimRight(s[start:i], ".-")
	hasAlnum := false
	for j := 0; j < len(tok); j++ {
		if isWordByte(tok[j]) && tok[j] != '_' {
			hasAlnum = true
			break
		}
	}
	if !hasAlnum {
		return "", start
	}
	return tok, start + len(tok)
}

func skipSpaces(s string, i int) int {
	for i < len(s) && s[i] == ' ' {
		i++
	}
	return i
}

// tautologyIn reports whether canonicalised s contains an or/and
// tautology of the requested strength. Canonicalisation has folded
// quotes to spaces and removed spaces around '=', so the shapes
// are: "or a=a", "or ( a=a", "or(a=a)", "or=" (empty-string
// equality), "or 1<2", "or a like a".
func tautologyIn(s string, weak bool) bool {
	for i := 0; i < len(s); i++ {
		kw := 0
		switch {
		case strings.HasPrefix(s[i:], "or") && boundaryAfter(s, i+2):
			kw = 2
		case strings.HasPrefix(s[i:], "and") && boundaryAfter(s, i+3):
			kw = 3
		case strings.HasPrefix(s[i:], "having") && boundaryAfter(s, i+6):
			// "having 1=1" is the GROUP BY tautology form.
			kw = 6
		case strings.HasPrefix(s[i:], "||"), strings.HasPrefix(s[i:], "&&"):
			// Operator spellings: "|| 1==1", "&& 'a'='a".
			// Code can contain these, so the operand equality
			// below must still hold exactly.
			kw = 2
		default:
			continue
		}
		if kw != 2 || (s[i] != '|' && s[i] != '&') {
			if i > 0 && isWordByte(s[i-1]) {
				continue // "color", "vendor", "android": not a keyword
			}
		}
		j := skipSpaces(s, i+kw)
		if j < len(s) && s[j] == '(' {
			j = skipSpaces(s, j+1)
		}
		if weak && j < len(s) && s[j] == '=' {
			// Empty-string equality: ' or ''=' canonicalises to
			// "or=". Require a terminator after '=' so a form
			// field or parameter named "or" (or=2) and a value
			// assignment (or=x) do not match.
			if j+1 == len(s) || strings.IndexByte(" )#;-", s[j+1]) >= 0 {
				return true
			}
			continue
		}
		if !weak && (strings.HasPrefix(s[j:], "exists") || strings.HasPrefix(s[j:], "(exists")) {
			// "or exists(...)" / "or (exists)" probe shape.
			return true
		}
		left, afterLeft := scanOperand(s, j)
		if left == "" {
			continue
		}
		k := skipSpaces(s, afterLeft)
		if k >= len(s) {
			continue
		}
		if !weak && strings.HasPrefix(s[k:], "between ") {
			// "or 2 between 1 and 3": numeric range tautology.
			lo, afterLo := scanOperand(s, skipSpaces(s, k+8))
			m := skipSpaces(s, afterLo)
			if strings.HasPrefix(s[m:], "and ") {
				hi, _ := scanOperand(s, skipSpaces(s, m+4))
				lv, okL := parsePlainNumber(left)
				lov, okLo := parsePlainNumber(lo)
				hiv, okHi := parsePlainNumber(hi)
				if okL && okLo && okHi && lv >= lov && lv <= hiv {
					return true
				}
			}
			continue
		}
		if !weak && strings.HasPrefix(s[k:], "in (") || !weak && strings.HasPrefix(s[k:], "in(") {
			// "or 'whatever' in ('whatever')": IN-list equality.
			open := strings.IndexByte(s[k:], '(')
			right, _ := scanOperand(s, skipSpaces(s, k+open+1))
			if right == left && left != "" {
				return true
			}
			continue
		}
		// Equality: single '=' with the same operand on both
		// sides. '==' also counts when an operator keyword
		// (||/&&) introduced it ("|| 1==1" is the NoSQL/JS
		// form); after or/and, '==' is code discussion.
		if s[k] == '=' && (k+1 == len(s) || s[k+1] != '=') {
			right, _ := scanOperand(s, skipSpaces(s, k+1))
			if !weak && right == left {
				return true
			}
			continue
		}
		if !weak && strings.HasPrefix(s[k:], "==") && (s[i] == '|' || s[i] == '&') {
			right, _ := scanOperand(s, skipSpaces(s, k+2))
			if right == left {
				return true
			}
			continue
		}
		if !weak {
			continue
		}
		// LIKE equality: prose can contain it ("or cats like
		// cats"), hence weak.
		if strings.HasPrefix(s[k:], "like ") {
			right, _ := scanOperand(s, skipSpaces(s, k+5))
			if right == left {
				return true
			}
			continue
		}
		// Numeric inequality tautology: or 1<2, and 2>=2,
		// or 1<>2. A maths search can contain these, hence weak.
		op, opLen := "", 0
		for _, cand := range []string{"<=", ">=", "<>", "!=", "<", ">"} {
			if strings.HasPrefix(s[k:], cand) {
				op, opLen = cand, len(cand)
				break
			}
		}
		if op == "" {
			continue
		}
		right, _ := scanOperand(s, skipSpaces(s, k+opLen))
		if numericTautology(left, op, right) {
			return true
		}
	}
	return false
}

// boundaryAfter reports whether the keyword ending at i is
// followed by a separator that can start a tautology operand:
// space, '(' or '=' (the empty-string form "or="). A letter or
// digit means a longer word ("orange", "android").
func boundaryAfter(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	c := s[i]
	return c == ' ' || c == '(' || c == '='
}

// numericTautology evaluates left op right when both operands are
// plain non-negative numbers (digits with at most one dot).
func numericTautology(left, op, right string) bool {
	l, okL := parsePlainNumber(left)
	r, okR := parsePlainNumber(right)
	if !okL || !okR {
		return false
	}
	switch op {
	case "<":
		return l < r
	case ">":
		return l > r
	case "<=":
		return l <= r
	case ">=":
		return l >= r
	case "<>", "!=":
		return l != r
	}
	return false
}

func parsePlainNumber(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	var v, scale float64 = 0, 1
	seenDigit, seenDot := false, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= '0' && s[i] <= '9':
			seenDigit = true
			if seenDot {
				scale /= 10
				v += float64(s[i]-'0') * scale
			} else {
				v = v*10 + float64(s[i]-'0')
			}
		case s[i] == '.' && !seenDot:
			seenDot = true
		default:
			return 0, false
		}
	}
	return v, seenDigit
}

// --- Unix command shapes ---

// unixCommands are command words that, right after a shell
// separator inside a parameter value, mark a command-injection
// shape. The list is intentionally short: sensitive commands
// plus the commix-style probe verbs (echo/ls/pwd/env) that fuzz
// payloads chain after a separator. Everyday words (cp, mv,
// touch) are excluded because prose and code discussion put
// them after separators too often. Challenge-level only, so a
// shell tutorial quoting "; echo done" costs a challenge, not
// a block.
var unixCommands = map[string]bool{
	"cat": true, "id": true, "whoami": true, "uname": true,
	"wget": true, "curl": true, "nc": true, "ncat": true,
	"bash": true, "sh": true, "chmod": true, "chown": true,
	"ping": true, "nslookup": true, "powershell": true,
	"cmd": true, "netstat": true, "ifconfig": true,
	"base64": true, "python": true, "perl": true, "ruby": true,
	"php": true, "rm": true, "echo": true, "ls": true,
	"pwd": true, "env": true, "printenv": true, "history": true,
}

// unixShellPaths are shell/binary paths whose presence in an
// argument value is a command shape on its own.
var unixShellPaths = []string{"/bin/sh", "/bin/bash", "/bin/cat", "/usr/bin/id"}

func checkUnixCommand(args []string) bool {
	for _, a := range args {
		// Raw values (see rules.go): fold case and literal
		// backslash-n spellings so newline command shapes
		// ("a\nid", "\\nid;") meet the separator scan.
		a = strings.ToLower(a)
		a = strings.ReplaceAll(a, `\n`, "\n")
		a = strings.ReplaceAll(a, `\r`, "\r")
		for _, p := range unixShellPaths {
			if strings.Contains(a, p) {
				return true
			}
		}
		for i := 0; i < len(a); i++ {
			sep := 0
			switch a[i] {
			case ';', '|', '&', '\n', '\r':
				sep = 1
			case '$':
				if i+1 < len(a) && a[i+1] == '(' {
					sep = 2
				}
			}
			if sep == 0 {
				continue
			}
			j := skipSpaces(a, i+sep)
			// A second separator ("&&", "||") still counts once.
			if j < len(a) && (a[j] == '&' || a[j] == '|') {
				j = skipSpaces(a, j+1)
			}
			word, after := scanOperand(a, j)
			if word == "" || !unixCommands[word] {
				continue
			}
			// The command must end the value or be followed by
			// an argument/flag/separator, not glued into a
			// longer word (";identity", "&category"). '$' is
			// the commix $IFS form (";echo$IFS...").
			if after == len(a) || strings.IndexByte(" ;|&)-/$\n\r", a[after]) >= 0 {
				return true
			}
		}
	}
	return false
}

// --- Encoded traversal / SQL hex literals ---

// decodedNeedles are substrings that, inside a base64/hex-decoded
// whole argument value, mark the value as an encoded probe.
var decodedNeedles = []string{
	"etc/passwd", "etc/shadow", "master.passwd", "../",
	"/etc/", "web.config", ".bash_history", "select ",
	"waitfor delay", "xp_cmdshell", "union select",
}

func checkEncodedTraversal(args []string) bool {
	for _, a := range args {
		a = strings.TrimSpace(a)
		if len(a) < 8 {
			continue
		}
		// Slash-stripped traversal: "..2f..2fetc2fpasswd" is
		// "../" with the slash percent-decoded away by an
		// upstream that strips '%' — the remaining "2f"
		// glued to ".." has no legitimate reading.
		if strings.Contains(a, "..2f") || strings.Contains(a, "..5c") {
			return true
		}
		if decoded, ok := decodeWholeValue(a); ok {
			lower := strings.ToLower(decoded)
			// UTF-16LE hex literals (0x73006500...) decode
			// with NULs between letters; strip them.
			lower = strings.ReplaceAll(lower, "\x00", "")
			for _, n := range decodedNeedles {
				if strings.Contains(lower, n) {
					return true
				}
			}
		}
	}
	return false
}

// decodeWholeValue decodes a value that is entirely base64
// (standard or raw, padded or not) or entirely hex (optional
// 0x prefix). Anything with spaces or other characters is not
// a whole-value encoding and is left alone.
func decodeWholeValue(a string) (string, bool) {
	if strings.HasPrefix(a, "0x") && len(a) >= 18 {
		if raw, err := hex.DecodeString(a[2:]); err == nil {
			return string(raw), true
		}
		return "", false
	}
	if len(a)%4 == 1 {
		return "", false
	}
	for i := 0; i < len(a); i++ {
		c := a[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return "", false
		}
	}
	// Require mixed case or padding or a digit: a single-case
	// word is prose, not base64 ("password" must not decode).
	hasUpper, hasLower, hasDigit := false, false, false
	for i := 0; i < len(a); i++ {
		switch {
		case a[i] >= 'A' && a[i] <= 'Z':
			hasUpper = true
		case a[i] >= 'a' && a[i] <= 'z':
			hasLower = true
		case a[i] >= '0' && a[i] <= '9':
			hasDigit = true
		}
	}
	if !(hasUpper && hasLower || strings.HasSuffix(a, "=") || hasDigit && (hasUpper || hasLower)) {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
	} {
		if raw, err := enc.DecodeString(a); err == nil && len(raw) >= 4 {
			return string(raw), true
		}
	}
	return "", false
}

// --- Format-string probes ---

func checkFormatString(args []string) bool {
	for _, a := range args {
		conversions := 0
		for i := 0; i+1 < len(a); i++ {
			if a[i] != '%' {
				continue
			}
			j := i + 1
			width := 0
			for j < len(a) && a[j] >= '0' && a[j] <= '9' {
				if width <= 100000 {
					width = width*10 + int(a[j]-'0')
				}
				j++
			}
			if width > 100000 && j < len(a) &&
				strings.IndexByte("sxnduip", a[j]) >= 0 &&
				(j+1 == len(a) || !isWordByte(a[j+1])) {
				// Absurd field width (%99999999999s). The
				// terminator check keeps multiply-encoded
				// text (%2525252520select) out: there the
				// "conversion" is the s of a word.
				return true
			}
			if j < len(a) && strings.IndexByte("sxnduip", a[j]) >= 0 {
				conversions++
				if conversions >= 4 {
					return true
				}
				i = j
			}
		}
		// Pipe-separated stack dump: "|%8.8x|%8.8x|..." — the
		// '.' precision form is counted via the width scan
		// stopping at '.', so count those separately.
		if strings.Count(a, "%8.8x") >= 3 || strings.Count(a, ".%p") >= 2 {
			return true
		}
		if entityFragment(a) || repeatedPercentLetter(a) {
			return true
		}
	}
	return false
}

// --- SQL execution / delay shapes ---

var sqlExecNeedles = []string{
	"xp_cmdshell", "xp_regread", "master..xp", "utl_http.request",
	"pg_sleep(", "waitfor delay", "execute immediate",
	"exec xp_", "exec master", "exec sp_", "declare @",
	"benchmark(", "sleep(", "dbms_pipe.receive_message",
	"load_file(", "into outfile", "into dumpfile",
	"print @@", "is null;", "like char(", ";select", "; select",
	"$comment", "exec xp", "exec sp",
}

func checkSQLExec(args []string, body string) bool {
	// benchmark(/sleep( alone occur in code discussion; they
	// only count with a numeric first argument, which the
	// canonicalised form preserves ("sleep(5", "benchmark(100").
	for _, a := range args {
		if sqlExecIn(a) {
			return true
		}
	}
	return body != "" && sqlExecIn(body)
}

func sqlExecIn(s string) bool {
	for _, n := range sqlExecNeedles {
		i := strings.Index(s, n)
		if i < 0 {
			continue
		}
		if n == "sleep(" || n == "benchmark(" {
			rest := s[i+len(n):]
			if rest == "" || rest[0] < '0' || rest[0] > '9' {
				continue
			}
		}
		if n == "exec xp" || n == "exec sp" {
			// Bare stored-procedure prefix: must end the value
			// or continue with _/space, not a word ("exec
			// spelling" is prose).
			rest := s[i+len(n):]
			if rest != "" && rest[0] != '_' && rest[0] != ' ' && rest[0] != ';' {
				continue
			}
		}
		if n == "declare @" && !strings.Contains(s[i:], "nvarchar") &&
			!strings.Contains(s[i:], "varchar") {
			continue
		}
		return true
	}
	if i := strings.Index(s, "sleep "); i >= 0 {
		rest := s[i+6:]
		if rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
	}
	// Comment-joined keywords: "uni/**/on sel/**/ect"
	// canonicalises to "uni on sel ect".
	if strings.Contains(s, "uni on sel ect") ||
		strings.Contains(s, "uni on all sel ect") {
		return true
	}
	return false
}

// --- Header injection (CRLF-folded) ---

var headerNeedles = []string{
	" bcc:", " cc:", "x-injection-header:", "content-type: multipart",
	"mail from:", "rcpt to:",
}

func checkHeaderInjection(args []string) bool {
	for _, a := range args {
		// Protocol-relative redirect value ("//evil.example"):
		// the open-redirect shape when it lands in a next/url
		// parameter. Challenge-level: a pasted protocol-
		// relative URL in prose costs a challenge, not a block.
		if t := strings.TrimSpace(a); strings.HasPrefix(t, "//") &&
			len(t) > 3 && isWordByte(t[2]) && strings.Contains(t[2:], ".") {
			return true
		}
		padded := " " + a
		for _, n := range headerNeedles {
			if strings.Contains(padded, n) {
				return true
			}
		}
	}
	return false
}

func checkLDAPWildcard(args []string, body string) bool {
	if checkSubstrings(args, body, ldapWildcardNeedles) {
		return true
	}
	for _, a := range args {
		a = strings.TrimSpace(a)
		// "*|" filter fragment and trailing-wildcard probe
		// ("admin*"). A wildcard search can be legitimate in
		// an admin UI, hence challenge-level only.
		if strings.Contains(a, "*|") || strings.Contains(a, "*&") {
			return true
		}
		if len(a) >= 4 && strings.HasSuffix(a, "*") {
			word := a[:len(a)-1]
			ok := true
			for i := 0; i < len(word); i++ {
				if !isWordByte(word[i]) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

// entityFragment reports whether the whole value is one or more
// numeric HTML entities decoding to markup/control characters
// ("&#60;", "&#x3c;&#x3c;"). Discussing entities in prose adds
// words around them; a bare entity as a parameter value is a
// fuzz fragment. Challenge-level via the format-string rule.
func entityFragment(a string) bool {
	a = strings.TrimSpace(a)
	if !strings.HasPrefix(a, "&#") {
		return false
	}
	for len(a) > 0 {
		if !strings.HasPrefix(a, "&#") {
			return false
		}
		end := strings.IndexByte(a, ';')
		if end < 0 || end > 10 {
			// Semicolon-less form must be the whole remainder.
			end = len(a) - 1
			if end > 9 {
				return false
			}
		}
		a = a[end+1:]
	}
	return true
}

// repeatedPercentLetter catches "%A%A%A%A..." fuzz: the same
// percent-letter conversion repeated. Percent-encoded UTF-8
// text varies its bytes, so an identical run is a probe shape.
func repeatedPercentLetter(a string) bool {
	for i := 0; i+8 <= len(a); i++ {
		if a[i] != '%' {
			continue
		}
		c := a[i+1]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			continue
		}
		n := 0
		for j := i; j+1 < len(a) && a[j] == '%' && a[j+1] == c; j += 2 {
			n++
		}
		if n >= 4 {
			return true
		}
	}
	return false
}
