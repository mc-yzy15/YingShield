package rules

import (
	"strconv"
	"strings"
	"unicode"
)

// Canonicalisation bounds: enough rounds to undo double/triple
// encoding, small enough that a pathological input stays cheap.
const maxDecodeRounds = 4

// decodeLayers repeatedly undoes percent-encoding (including the
// legacy %uXXXX form) and numeric HTML entities until the string is
// stable or maxDecodeRounds is hit. Invalid sequences are left as-is.
// A decoded NUL byte becomes the literal text "%00" so it stays
// matchable and cannot truncate later processing.
func decodeLayers(s string) string {
	for round := 0; round < maxDecodeRounds; round++ {
		next := decodeOnce(s)
		if next == s {
			break
		}
		s = next
	}
	return s
}

func decodeOnce(s string) string {
	if !strings.ContainsAny(s, "%&") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '%' && i+1 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && i+5 < len(s):
			if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
				writeDecoded(&b, rune(v))
				i += 6
				continue
			}
			b.WriteByte(c)
			i++
		case c == '%' && i+2 < len(s):
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				writeDecoded(&b, rune(v))
				i += 3
				continue
			}
			b.WriteByte(c)
			i++
		case c == '&' && i+2 < len(s) && s[i+1] != '#':
			// Named HTML entities that payloads use to hide
			// quotes/brackets (&apos; OR, javascript&colon;,
			// alert&lpar;...&rpar;). Only the small set with
			// injection meaning is decoded; &amp; decodes last
			// in effect because decodeLayers repeats, so
			// &amp;apos; still reaches ' in a later round.
			if r, n, ok := namedEntity(s[i:]); ok {
				writeDecoded(&b, r)
				i += n
				continue
			}
			b.WriteByte(c)
			i++
		case c == '&' && i+2 < len(s) && s[i+1] == '#':
			// Numeric HTML entity: &#46; or &#x2e; (semicolon optional
			// in the wild, so accept both).
			j := i + 2
			base := 10
			if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
				base = 16
				j++
			}
			start := j
			for j < len(s) && j-start < 8 && isDigitForBase(s[j], base) {
				j++
			}
			if j > start {
				if v, err := strconv.ParseUint(s[start:j], base, 32); err == nil && v <= 0x10FFFF {
					if j < len(s) && s[j] == ';' {
						j++
					}
					writeDecoded(&b, rune(v))
					i = j
					continue
				}
			}
			b.WriteByte(c)
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// namedEntities maps the HTML named entities with injection
// meaning to their rune. Semicolon is required: without it
// "&apos" in prose ("AT&T apos...") would fold, and payload
// spellings in the wild carry the semicolon.
// &lt;/&gt; are deliberately absent: escaped markup in a body
// (&lt;script&gt; in a tutorial) is discussion, not a payload,
// and decoding it would block exactly the escaped form.
var namedEntities = map[string]rune{
	"&apos;": '\'', "&quot;": '"',
	"&amp;": '&', "&colon;": ':', "&lpar;": '(', "&rpar;": ')',
	"&sol;": '/', "&bsol;": '\\', "&equals;": '=', "&semi;": ';',
	"&comma;": ',', "&period;": '.', "&quest;": '?', "&num;": '#',
	"&percnt;": '%', "&plus;": '+', "&ast;": '*', "&vert;": '|',
	"&grave;": '`', "&hat;": '^', "&tilde;": '~', "&dollar;": '$',
	"&commat;": '@', "&excl;": '!', "&lsqb;": '[', "&rsqb;": ']',
	"&lcub;": '{', "&rcub;": '}', "&Tab;": '\t', "&NewLine;": '\n',
}

func namedEntity(s string) (rune, int, bool) {
	end := strings.IndexByte(s, ';')
	if end < 0 || end > 10 {
		return 0, 0, false
	}
	r, ok := namedEntities[s[:end+1]]
	return r, end + 1, ok
}

func isDigitForBase(c byte, base int) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	return base == 16 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
}

func writeDecoded(b *strings.Builder, r rune) {
	if r == 0 {
		b.WriteString("%00")
		return
	}
	b.WriteRune(r)
}

// foldRunes lower-cases and folds look-alike characters that some
// upstream stacks normalise but a naive matcher would miss:
// fullwidth ASCII, unicode slashes/backslashes/dots, the two-dot
// leader, and overlong UTF-8 encodings of ASCII (e.g. %c0%ae for '.'
// after one percent-decode round leaves raw bytes C0 AE).
func foldRunes(s string) string {
	s = foldOverlong(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E: // fullwidth ASCII
			r = r - 0xFF01 + '!'
		case r == 0x3000: // ideographic space
			r = ' '
		}
		switch r {
		case '／', '∕', '╱', '⁄', '⧶': // slash look-alikes
			r = '/'
		case '＼', '⧵':
			r = '\\'
		case '．', '․', '。', '｡': // dot look-alikes
			r = '.'
		case '‥': // two-dot leader
			b.WriteString("..")
			continue
		case 0:
			b.WriteString("%00")
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// foldOverlong decodes overlong two-byte UTF-8 sequences (lead bytes
// C0/C1) that encode ASCII, a classic IIS-era traversal trick
// (%c0%af for '/', %c0%9c for '\'). Other invalid bytes pass through.
func foldOverlong(s string) string {
	if !strings.ContainsAny(s, "\xc0\xc1") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if (c == 0xC0 || c == 0xC1) && i+1 < len(s) && s[i+1]&0xC0 == 0x80 {
			v := (rune(c&0x1F) << 6) | rune(s[i+1]&0x3F)
			if v < 0x80 {
				writeDecoded(&b, v)
				i += 2
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// stripSemicolonParams removes ";param" suffixes from path segments
// (/..;/x -> /../x, /.env;.js -> /.env), a Tomcat-style evasion.
// Matching-only: legitimate ;jsessionid=... URLs still proxy fine,
// they just canonicalise for rule evaluation.
func stripSemicolonParams(s string) string {
	if !strings.Contains(s, ";") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	skip := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ';':
			skip = true
		case '/':
			skip = false
			b.WriteByte('/')
		default:
			if !skip {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}

// collapsePathSegments collapses duplicate slashes and removes "/./"
// segments. ".." segments are preserved verbatim: resolving them away
// would hide the traversal the rules exist to catch. A trailing slash
// is preserved so "/admin/" stays distinguishable from "/admin".
func collapsePathSegments(s string) string {
	if s == "" {
		return s
	}
	trailing := strings.HasSuffix(s, "/")
	parts := strings.Split(s, "/")
	kept := parts[:0]
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		// Windows stacks strip trailing dots/spaces from segments
		// (/.env. and /.env%20 both open .env there). Pure-dot
		// segments ("..") are traversal markers, never trimmed.
		if strings.Trim(p, ".") != "" {
			p = strings.TrimRight(p, ". ")
		}
		if p == "" {
			continue
		}
		kept = append(kept, p)
	}
	out := "/" + strings.Join(kept, "/")
	if trailing && out != "/" {
		out += "/"
	}
	if !strings.HasPrefix(s, "/") && out != "/" {
		// Relative input (patterns like "phpinfo.php"): keep it
		// relative so suffix/contains semantics stay as authored.
		out = strings.TrimPrefix(out, "/")
	}
	return out
}

// normalizePath canonicalises a request path for matching.
func normalizePath(s string) string {
	s = decodeLayers(s)
	s = foldRunes(s)
	s = strings.ReplaceAll(s, "\\", "/")
	s = stripSemicolonParams(s)
	// Browsers and some proxies strip tab/CR/LF inside URLs.
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	return collapsePathSegments(s)
}

// normalizePathPattern canonicalises a rule's path pattern. It is
// deliberately lighter than normalizePath: segment collapsing a
// pattern like "/admin/" would silently broaden it to "/admin".
func normalizePathPattern(s string) string {
	if s == "" {
		return s
	}
	s = decodeLayers(s)
	s = foldRunes(s)
	s = strings.ReplaceAll(s, "\\", "/")
	s = stripSemicolonParams(s)
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	s = strings.ReplaceAll(s, "/./", "/")
	return s
}

// normalizeQuery canonicalises a raw query string: '+' is a space,
// SQL comments and any whitespace/control run fold to one space, and
// spaces around '=' disappear so "or 1 = 1" and "or/**/1=1" meet the
// same rule as "or 1=1".
func normalizeQuery(s string) string {
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "+", " ")
	s = decodeLayers(s)
	s = foldRunes(s)
	s = strings.ReplaceAll(s, "\\", "/")
	s = stripSQLComments(s)
	// Quotes become spaces so 'or'1'='1 meets the "or 1=1" rule;
	// rule patterns canonicalise identically.
	s = strings.NewReplacer("'", " ", `"`, " ", "`", " ").Replace(s)
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if !lastSpace {
				b.WriteByte(' ')
			}
			lastSpace = true
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	s = b.String()
	s = strings.ReplaceAll(s, " = ", "=")
	s = strings.ReplaceAll(s, " =", "=")
	s = strings.ReplaceAll(s, "= ", "=")
	return s
}

// stripSQLComments replaces /* ... */ with a single space. An
// unterminated comment swallows the rest, mirroring SQL lexing.
//
// MySQL/MariaDB conditional comments are the exception: /*!50000
// select */ (MariaDB spells it /*M!100100 ... */) is EXECUTED by
// the server, version digits and all, so stripping it wholesale
// would hide exactly the payload ("union/*!50000select*/"). The
// markers and version digits are dropped but the inner SQL is kept,
// space-padded so it tokenises like the plain spelling. An
// unterminated conditional comment keeps the rest as content: a
// server would reject it, but for matching, retaining can only
// expose shapes, never hide them.
func stripSQLComments(s string) string {
	if !strings.Contains(s, "/*") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for {
		start := strings.Index(s, "/*")
		if start < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:start])
		rest := s[start+2:]
		conditional := false
		switch {
		case strings.HasPrefix(rest, "!"):
			conditional, rest = true, rest[1:]
		case len(rest) >= 2 && (rest[0] == 'm' || rest[0] == 'M') && rest[1] == '!':
			conditional, rest = true, rest[2:]
		}
		if conditional {
			// Optional version number (/*!50000...) is syntax,
			// not SQL: drop the leading digits.
			i := 0
			for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
				i++
			}
			rest = rest[i:]
		}
		b.WriteByte(' ')
		end := strings.Index(rest, "*/")
		if end < 0 {
			if conditional {
				b.WriteString(rest)
				b.WriteByte(' ')
			}
			break
		}
		if conditional {
			b.WriteString(rest[:end])
			b.WriteByte(' ')
		}
		s = rest[end+2:]
	}
	return b.String()
}

// normalizeText canonicalises user agents and header values.
func normalizeText(s string) string {
	if s == "" {
		return s
	}
	return foldRunes(decodeLayers(s))
}
