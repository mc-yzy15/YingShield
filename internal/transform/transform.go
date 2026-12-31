// Package transform implements ModSecurity transformation functions
// (the t: actions of SecLang) as pure Go functions, so OWASP CRS
// rules can be evaluated against values transformed the same way
// ModSecurity/Coraza would transform them.
//
// Semantics follow the ModSecurity reference manual. Where the
// manual leaves byte-level detail open, behaviour is chosen to fail
// safe for a WAF: invalid escape sequences are left untouched rather
// than dropped (dropping could glue two halves of a keyword
// together invisibly, or hide a payload from later matching), and
// decoders are single-pass — apply a transformation twice if double
// decoding is wanted, exactly as in SecLang.
//
// All functions are pure and safe for concurrent use.
package transform

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxBase64Decoded bounds Base64Decode output. A transformation runs
// on attacker-controlled values; unbounded decoding is a memory
// amplification vector. Inputs decoding past the cap are truncated —
// and that truncation is perceivable via Base64DecodeWithSignal /
// ApplyWithSignal, never silent (CRS review H2): a payload parked
// past the cap, or after padding/an invalid character, must score
// even when it cannot be inspected.
const MaxBase64Decoded = 1 << 20

// Signal reports input a transformation could not fully process.
// The zero Signal means the whole input was transformed. Callers
// on an inspection path are expected to score a non-zero Signal
// (see Score) instead of treating the output as the whole value.
type Signal struct {
	// CapTruncated: output hit a size cap; the tail of the input
	// was not transformed at all.
	CapTruncated bool
	// TailDropped: decodable-looking data remained after the
	// point where decoding stopped (padding or an invalid
	// character), or a partial final quantum was discarded. The
	// dropped tail could contain a second payload a more lenient
	// downstream decoder would see.
	TailDropped bool
}

// Truncated reports whether any input was left unprocessed.
func (s Signal) Truncated() bool { return s.CapTruncated || s.TailDropped }

// Score returns an anomaly-score signal on a CRS-like scale
// (critical rule hit = 5): cap truncation, which hides an
// unbounded tail, scores like a critical hit; a dropped tail
// scores lower because plain-text values fed to t:base64decode
// also produce one. Combine with rule hits; do not block on it
// alone.
func (s Signal) Score() int {
	score := 0
	if s.CapTruncated {
		score += 5
	}
	if s.TailDropped {
		score += 2
	}
	return score
}

// Func is a single transformation.
type Func func(string) string

// registry maps lowercased SecLang names to implementations.
var registry = map[string]Func{
	"urldecode":          URLDecode,
	"urldecodeuni":       URLDecodeUni,
	"lowercase":          Lowercase,
	"uppercase":          Uppercase,
	"removenulls":        RemoveNulls,
	"compresswhitespace": CompressWhitespace,
	"removewhitespace":   RemoveWhitespace,
	"htmlentitydecode":   HTMLEntityDecode,
	"jsdecode":           JSDecode,
	"cssdecode":          CSSDecode,
	"replacecomments":    ReplaceComments,
	"removecomments":     RemoveComments,
	"trim":               Trim,
	"length":             Length,
	"sha1":               SHA1Hex,
	"md5":                MD5Hex,
	"base64decode":       Base64Decode,
	"utf8tounicode":      UTF8ToUnicode,
	"cmdline":            CmdLine,
	"normalizepathwin":   NormalizePathWin,
	"normalisepathwin":   NormalizePathWin,
	"removecommentschar": RemoveCommentsChar,
	"escapeseqdecode":    EscapeSeqDecode,
	"trimleft":           TrimLeft,
	"trimright":          TrimRight,
	"normalizepath":      NormalizePath,
	"removetag":          RemoveTag,
	"removetags":         RemoveTag,
}

// Lookup returns the transformation for a SecLang name, with or
// without the "t:" prefix, case-insensitively.
func Lookup(name string) (Func, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimPrefix(name, "t:")
	fn, ok := registry[name]
	return fn, ok
}

// Apply runs one named transformation.
func Apply(name, value string) (string, error) {
	fn, ok := Lookup(name)
	if !ok {
		return "", fmt.Errorf("transform: unknown transformation %q", name)
	}
	return fn(value), nil
}

// ApplyAll runs a chain in order, as SecLang applies t: actions.
func ApplyAll(names []string, value string) (string, error) {
	for _, name := range names {
		var err error
		value, err = Apply(name, value)
		if err != nil {
			return "", err
		}
	}
	return value, nil
}

// ApplyWithSignal is Apply plus the truncation Signal of the
// transformation. Only base64decode can truncate today; every
// other transformation processes its whole input and returns the
// zero Signal. (Semantic shortening — t:removeComments ending a
// value at "--", say — is the transformation's defined behaviour,
// not truncation, and is not signalled.)
func ApplyWithSignal(name, value string) (string, Signal, error) {
	normalised := strings.TrimPrefix(
		strings.ToLower(strings.TrimSpace(name)), "t:")
	if normalised == "base64decode" {
		out, sig := Base64DecodeWithSignal(value)
		return out, sig, nil
	}
	out, err := Apply(name, value)
	return out, Signal{}, err
}

// ApplyAllWithSignal is ApplyAll plus the OR of every step's
// Signal: if any step truncated, the chain's output does not
// represent the whole input.
func ApplyAllWithSignal(names []string, value string) (string, Signal, error) {
	var combined Signal
	for _, name := range names {
		var sig Signal
		var err error
		value, sig, err = ApplyWithSignal(name, value)
		if err != nil {
			return "", combined, err
		}
		combined.CapTruncated = combined.CapTruncated || sig.CapTruncated
		combined.TailDropped = combined.TailDropped || sig.TailDropped
	}
	return value, combined, nil
}

// Names returns the supported SecLang transformation names, sorted
// for deterministic output in diagnostics.
func Names() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	// Insertion sort: tiny fixed set, avoids a sort import cycle of
	// concerns none; simple and deterministic.
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}

func isAlpha(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// URLDecode decodes %XX percent-encoding once and converts '+' to a
// space, matching ModSecurity. Invalid or truncated encodings are
// left as-is.
func URLDecode(s string) string { return urlDecode(s, false) }

// URLDecodeUni is URLDecode plus legacy %uXXXX decoding. Full-width
// ASCII forms (U+FF01–U+FF5E) fold to the ASCII character they stand
// for — a classic evasion spelling — other code points are written
// as UTF-8 so later matching sees the real character.
func URLDecodeUni(s string) string { return urlDecode(s, true) }

func urlDecode(s string, uni bool) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '+':
			b.WriteByte(' ')
			i++
		case uni && c == '%' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') &&
			isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]):
			v, _ := strconv.ParseUint(s[i+2:i+6], 16, 32)
			r := rune(v)
			if r >= 0xFF01 && r <= 0xFF5E {
				r -= 0xFEE0 // full-width -> ASCII
			}
			b.WriteRune(r)
			i += 6
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(hexVal(s[i+1])<<4 | hexVal(s[i+2]))
			i += 3
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// Lowercase converts to lower case (Unicode-aware).
func Lowercase(s string) string { return strings.ToLower(s) }

// Uppercase converts to upper case (Unicode-aware).
func Uppercase(s string) string { return strings.ToUpper(s) }

// RemoveNulls removes NUL bytes, which attackers use to split
// keywords (un\x00ion) past naive matchers.
func RemoveNulls(s string) string {
	if !strings.ContainsRune(s, 0) {
		return s
	}
	return strings.ReplaceAll(s, "\x00", "")
}

// CompressWhitespace replaces each run of whitespace with a single
// space. Leading/trailing runs become one space, not trimmed —
// matching ModSecurity; chain t:trim if trimming is wanted.
func CompressWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inRun := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inRun {
				b.WriteByte(' ')
				inRun = true
			}
			continue
		}
		inRun = false
		b.WriteRune(r)
	}
	return b.String()
}

// RemoveWhitespace removes all whitespace characters.
func RemoveWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HTMLEntityDecode decodes HTML entities: numeric (&#46; &#x2e;,
// semicolon optional in the wild) and named (&lt; &amp; ...).
// ModSecurity decodes numeric and a small named set; this is a
// superset via the standard library, which only exposes more of the
// payload to matching.
func HTMLEntityDecode(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	// html.UnescapeString requires the semicolon for numeric
	// entities in some forms attackers omit; normalise &#46 and
	// &#x2e without ';' first.
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '&' && i+2 < len(s) && s[i+1] == '#' {
			j := i + 2
			base := 10
			if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
				base = 16
				j++
			}
			start := j
			for j < len(s) && j-start < 8 &&
				((base == 10 && '0' <= s[j] && s[j] <= '9') || (base == 16 && isHex(s[j]))) {
				j++
			}
			if j > start {
				if v, err := strconv.ParseUint(s[start:j], base, 32); err == nil && v <= 0x10FFFF {
					b.WriteRune(rune(v))
					if j < len(s) && s[j] == ';' {
						j++
					}
					i = j
					continue
				}
				// Numeric but out of range: leave literal, do not
				// let the named-entity path turn it into U+FFFD.
				end := j
				if end < len(s) && s[end] == ';' {
					end++
				}
				b.WriteString(s[i:end])
				i = end
				continue
			}
		}
		// Named entity: hand the &-run to the stdlib decoder.
		if s[i] == '&' {
			if semi := strings.IndexByte(s[i:], ';'); semi > 0 && semi <= 12 {
				decoded := html.UnescapeString(s[i : i+semi+1])
				if decoded != s[i:i+semi+1] {
					b.WriteString(decoded)
					i += semi + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// JSDecode decodes JavaScript escape sequences: \xHH, \uHHHH,
// \u{H...}, octal \ooo, the single-letter escapes (\n \t \r \b \f
// \v \0), and \<any other char> as that char. Invalid escapes are
// left as-is.
func JSDecode(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		c := s[i+1]
		switch {
		case c == 'x' && !(i+3 < len(s) && isHex(s[i+2]) && isHex(s[i+3])):
			b.WriteString(s[i : i+2]) // invalid escape left as-is
			i += 2
		case c == 'u' && !(i+5 < len(s) && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5])) &&
			!(i+2 < len(s) && s[i+2] == '{'):
			b.WriteString(s[i : i+2])
			i += 2
		case c == 'x' && i+3 < len(s) && isHex(s[i+2]) && isHex(s[i+3]):
			b.WriteByte(hexVal(s[i+2])<<4 | hexVal(s[i+3]))
			i += 4
		case c == 'u' && i+2 < len(s) && s[i+2] == '{':
			end := strings.IndexByte(s[i:], '}')
			if end > 3 && end <= 10 {
				if v, err := strconv.ParseUint(s[i+3:i+end], 16, 32); err == nil && v <= 0x10FFFF {
					b.WriteRune(rune(v))
					i += end + 1
					continue
				}
			}
			b.WriteByte(s[i])
			i++
		case c == 'u' && i+5 < len(s) && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]):
			v, _ := strconv.ParseUint(s[i+2:i+6], 16, 32)
			b.WriteRune(rune(v))
			i += 6
		case '0' <= c && c <= '7':
			// Up to 3 octal digits.
			j := i + 1
			v := 0
			for j < len(s) && j < i+4 && '0' <= s[j] && s[j] <= '7' {
				v = v*8 + int(s[j]-'0')
				j++
			}
			b.WriteByte(byte(v))
			i = j
		default:
			switch c {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'v':
				b.WriteByte('\v')
			default:
				b.WriteByte(c)
			}
			i += 2
		}
	}
	return b.String()
}

// CSSDecode decodes CSS escapes: \HHHHHH (1–6 hex digits, one
// optional whitespace terminator consumed) and \<char> as that char.
// A backslash-newline is a line continuation and disappears.
func CSSDecode(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		c := s[i+1]
		switch {
		case isHex(c):
			j := i + 1
			for j < len(s) && j < i+7 && isHex(s[j]) {
				j++
			}
			v, _ := strconv.ParseUint(s[i+1:j], 16, 32)
			// One whitespace terminator is part of the escape.
			if j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r' || s[j] == '\f') {
				if s[j] == '\r' && j+1 < len(s) && s[j+1] == '\n' {
					j++
				}
				j++
			}
			if v == 0 || v > 0x10FFFF {
				b.WriteRune(unicode.ReplacementChar)
			} else {
				b.WriteRune(rune(v))
			}
			i = j
		case c == '\n' || c == '\f':
			i += 2 // line continuation
		case c == '\r':
			i += 2
			if i < len(s) && s[i] == '\n' {
				i++
			}
		default:
			// Escaped char (possibly multi-byte): copy the rune.
			_, size := utf8.DecodeRuneInString(s[i+1:])
			b.WriteString(s[i+1 : i+1+size])
			i += 1 + size
		}
	}
	return b.String()
}

// ReplaceComments replaces each C-style comment (/* ... */) with a
// single space, defeating union/**/select. Unterminated comments
// are replaced too; a standalone */ is left alone.
func ReplaceComments(s string) string {
	if !strings.Contains(s, "/*") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			b.WriteByte(' ')
			if end < 0 {
				return b.String() // unterminated: rest is comment
			}
			i += 2 + end + 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// RemoveComments removes /* ... */ and <!-- ... --> comments; a
// "--" or "#" outside a comment ends the value (SQL line comment),
// matching ModSecurity. Note the manual itself flags this
// transformation as unreliable; CRS uses it sparingly.
func RemoveComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		switch {
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return b.String()
			}
			i += 2 + end + 2
		case strings.HasPrefix(s[i:], "<!--"):
			end := strings.Index(s[i+4:], "-->")
			if end < 0 {
				return b.String()
			}
			i += 4 + end + 3
		case s[i] == '#' || (s[i] == '-' && i+1 < len(s) && s[i+1] == '-'):
			return b.String()
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

// Trim removes leading and trailing whitespace.
func Trim(s string) string { return strings.TrimSpace(s) }

// Length returns the byte length of the value as a decimal string,
// as t:length does for @gt/@lt comparisons.
func Length(s string) string { return strconv.Itoa(len(s)) }

// SHA1Hex returns the lowercase hex SHA-1 of the value.
func SHA1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// MD5Hex returns the lowercase hex MD5 of the value.
func MD5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Base64Decode decodes base64, stopping at the first padding,
// whitespace-free invalid character, or the MaxBase64Decoded cap.
// CR/LF are skipped (MIME wrapping). A partial final quantum is
// decoded as far as it goes. Undecodable input yields "" rather
// than the raw value, so a rule matching decoded content cannot be
// fed the encoded form by accident.
//
// Stopping early discards input; use Base64DecodeWithSignal on an
// inspection path so the discard is scored, not silent.
func Base64Decode(s string) string {
	out, _ := Base64DecodeWithSignal(s)
	return out
}

// Base64DecodeWithSignal is Base64Decode plus a Signal describing
// any input that was not decoded: CapTruncated when the output cap
// cut the value (filler in front, payload behind it), TailDropped
// when decodable-looking data followed the padding or invalid
// character where decoding stopped.
func Base64DecodeWithSignal(s string) (string, Signal) {
	var sig Signal
	// Collect the longest decodable prefix.
	var clean strings.Builder
	clean.Grow(len(s))
	i := 0
	for ; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\r' || c == '\n':
			continue
		case c == '=':
			// Padding: include up to two, then stop. Anything
			// decodable after the padding is a dropped tail.
			clean.WriteByte(c)
			i++
			if i < len(s) && s[i] == '=' {
				clean.WriteByte('=')
				i++
			}
			if hasDecodableTail(s[i:]) {
				sig.TailDropped = true
			}
			goto decode
		case ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') ||
			('0' <= c && c <= '9') || c == '+' || c == '/':
			clean.WriteByte(c)
			if clean.Len() > (MaxBase64Decoded/3+1)*4 {
				// More decodable input than the cap can hold.
				// Whether the remainder is filler or payload, it
				// will not be inspected: signal it.
				sig.CapTruncated = true
				goto decode
			}
		default:
			if hasDecodableTail(s[i:]) {
				sig.TailDropped = true
			}
			goto decode
		}
	}
decode:
	enc := clean.String()
	// Trim to a multiple-of-4 quantum, re-padding a partial tail.
	if rem := len(enc) % 4; rem == 1 {
		// A lone trailing character cannot decode; it is dropped
		// input and must not vanish silently.
		sig.TailDropped = true
		enc = enc[:len(enc)-1]
	} else if rem > 0 && !strings.Contains(enc, "=") {
		enc += strings.Repeat("=", 4-rem)
	}
	decoded, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		// Corrupt padding placement: retry with raw (unpadded)
		// decoding of the alphabet-only prefix.
		raw := strings.TrimRight(enc, "=")
		if rem := len(raw) % 4; rem == 1 {
			sig.TailDropped = true
			raw = raw[:len(raw)-1]
		}
		decoded, err = base64.RawStdEncoding.DecodeString(raw)
		if err != nil {
			return "", sig
		}
	}
	if len(decoded) > MaxBase64Decoded {
		decoded = decoded[:MaxBase64Decoded]
		sig.CapTruncated = true
	}
	return string(decoded), sig
}

// hasDecodableTail reports whether s contains anything a lenient
// base64 decoder could still turn into bytes: alphabet characters
// or padding. Pure garbage ("!!!") is not a hidden payload.
func hasDecodableTail(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') ||
			('0' <= c && c <= '9') || c == '+' || c == '/' || c == '=' {
			// Excess padding alone carries no payload.
			if c != '=' {
				return true
			}
		}
	}
	return false
}

// UTF8ToUnicode converts non-ASCII UTF-8 characters to %uXXXX form
// (surrogate pairs above U+FFFF), as t:utf8toUnicode does, so rules
// written against %u spellings match. ASCII is left unchanged;
// invalid bytes are left as-is.
func UTF8ToUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(s[i])
			i++
			continue
		}
		if r < 0x80 {
			b.WriteByte(byte(r))
		} else if r <= 0xFFFF {
			fmt.Fprintf(&b, "%%u%04X", r)
		} else {
			r -= 0x10000
			fmt.Fprintf(&b, "%%u%04X%%u%04X", 0xD800+(r>>10), 0xDC00+(r&0x3FF))
		}
		i += size
	}
	return b.String()
}

// CmdLine approximates ModSecurity t:cmdLine: strips quotes, carets
// and backslash escapes, collapses separators, lowercases. It is a
// normalization for matching, not a shell parser.
func CmdLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"', '\'', '^', '`':
			// drop shell quoting characters
		case '\\', '/':
			b.WriteByte('/')
		default:
			b.WriteRune(r)
		}
	}
	return CompressWhitespace(strings.ToLower(b.String()))
}

// NormalizePathWin is t:normalizePathWin: backslashes become
// slashes first, then the path is normalised like t:normalizePath
// (duplicate slashes and "." segments collapse, "segment/.." pairs
// resolve), except that leading "../" segments stay visible —
// resolving them away would hide the traversal from the rule that
// asked for this transformation. Windows-specific spellings are
// folded too, following Coraza: an NTFS alternate-data-stream
// suffix (":$DATA", ":stream") and trailing dots/spaces on a
// segment (which Win32 strips, so "web.config." opens web.config)
// are removed. A ".." segment itself is never trimmed away.
func NormalizePathWin(s string) string {
	s = strings.ReplaceAll(s, "\\", "/")
	parts := strings.Split(s, "/")
	out := parts[:0]
	for _, p := range parts {
		if p != ".." {
			// NTFS stream suffix and Win32 trailing dot/space
			// stripping apply per segment. A drive-letter colon
			// ("c:") is not a stream suffix and stays.
			if i := strings.IndexByte(p, ':'); i > 1 || (i == 1 && !isAlpha(p[0])) {
				p = p[:i]
			}
			p = strings.TrimRight(p, ". ")
		}
		switch p {
		case "", ".":
			// collapse; leading slash restored below
		case "..":
			if len(out) > 0 && out[len(out)-1] != ".." {
				out = out[:len(out)-1]
			} else {
				out = append(out, p)
			}
		default:
			out = append(out, p)
		}
	}
	res := strings.Join(out, "/")
	if strings.HasPrefix(s, "/") {
		res = "/" + res
	}
	// Keep a trailing slash (Coraza does): phrase lists carry
	// entries like ".access/" that must still match.
	if strings.HasSuffix(s, "/") && !strings.HasSuffix(res, "/") {
		res += "/"
	}
	if res == "" {
		res = "/"
	}
	return res
}

// RemoveCommentsChar is t:removeCommentsChar: it removes only the
// comment markers — "/*", "*/", "<!--", "-->", "--" and "#" —
// and keeps the text between them, unlike t:removeComments which
// drops the commented text. CRS uses it so a payload hidden inside
// a comment spelling (union/**/select, ' or 1=1-- ) is exposed to
// matching instead of deleted. Markers are removed in a single
// left-to-right pass; overlapping spellings are not rescanned.
func RemoveCommentsChar(s string) string {
	if !strings.ContainsAny(s, "/*-#<>") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "<!--"):
			i += 4
		case strings.HasPrefix(s[i:], "-->"):
			i += 3
		case strings.HasPrefix(s[i:], "/*"), strings.HasPrefix(s[i:], "*/"),
			strings.HasPrefix(s[i:], "--"):
			i += 2
		case s[i] == '#':
			i++
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

// EscapeSeqDecode is t:escapeSeqDecode: it decodes ANSI C escape
// sequences — \a \b \f \n \r \t \v \\ \? \' \", \xHH (exactly two
// hex digits, \XHH also accepted) and \OOO (one to three octal
// digits, one byte). A backslash before a byte that starts no
// recognised sequence is dropped and the byte kept (\8 -> 8,
// \xag -> xag); only a lone trailing backslash survives. This
// matches ModSecurity v2/v3 and Coraza.
func EscapeSeqDecode(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		c := s[i+1]
		switch {
		case (c == 'x' || c == 'X') && i+3 < len(s) && isHex(s[i+2]) && isHex(s[i+3]):
			b.WriteByte(hexVal(s[i+2])<<4 | hexVal(s[i+3]))
			i += 3
		case '0' <= c && c <= '7':
			j := i + 1
			v := 0
			for j < len(s) && j < i+4 && '0' <= s[j] && s[j] <= '7' {
				v = v*8 + int(s[j]-'0')
				j++
			}
			b.WriteByte(byte(v))
			i = j - 1
		default:
			switch c {
			case 'a':
				b.WriteByte('\a')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'v':
				b.WriteByte('\v')
			default:
				// \\ \? \' \" and every unrecognised escape:
				// the backslash drops, the byte stays.
				b.WriteByte(c)
			}
			i++
		}
	}
	return b.String()
}
