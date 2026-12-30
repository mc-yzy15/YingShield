package rules

import "strings"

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
	ShapeLDAPWildcard:     func(args []string, body string) bool { return checkSubstrings(args, body, ldapWildcardNeedles) },
	ShapeUnixCommand:      func(args []string, _ string) bool { return checkUnixCommand(args) },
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
		default:
			continue
		}
		if i > 0 && isWordByte(s[i-1]) {
			continue // "color", "vendor", "android": not a keyword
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
		left, afterLeft := scanOperand(s, j)
		if left == "" {
			continue
		}
		k := skipSpaces(s, afterLeft)
		if k >= len(s) {
			continue
		}
		// Equality: single '=' (not '==', which is code) with the
		// same operand on both sides.
		if s[k] == '=' && (k+1 == len(s) || s[k+1] != '=') {
			right, _ := scanOperand(s, skipSpaces(s, k+1))
			if !weak && right == left {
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
		for _, p := range unixShellPaths {
			if strings.Contains(a, p) {
				return true
			}
		}
		for i := 0; i < len(a); i++ {
			sep := 0
			switch a[i] {
			case ';', '|', '&':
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
			if after == len(a) || strings.IndexByte(" ;|&)-/$", a[after]) >= 0 {
				return true
			}
		}
	}
	return false
}
