package crsengine

import (
	"html"

	"github.com/mc-yzy15/YingShield/internal/transform"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Transformations follow ModSecurity naming. "none" is special: in a
// transformation list it discards everything accumulated before it
// (t:none,t:lowercase means lowercase only), which CRS uses to reset
// inherited defaults.
var transforms = map[string]func(string) string{
	"lowercase":          strings.ToLower,
	"uppercase":          strings.ToUpper,
	"urldecode":          urlDecode,
	"urldecodeuni":       urlDecodeUni,
	"removenulls":        removeNulls,
	"compresswhitespace": compressWhitespace,
	"removewhitespace":   removeWhitespace,
	"htmlentitydecode":   htmlEntityDecode,
	"jsdecode":           jsDecode,
	"cssdecode":          cssDecode,
	"trim":               strings.TrimSpace,
	"trimleft":           func(s string) string { return strings.TrimLeftFunc(s, unicode.IsSpace) },
	"trimright":          func(s string) string { return strings.TrimRightFunc(s, unicode.IsSpace) },
	"normalizepath":      normalizePath,
	"removetag":          removeTag,
	"length":             func(s string) string { return strconv.Itoa(len(s)) },
	"utf8tounicode":      transform.UTF8ToUnicode,
	"replacecomments":    transform.ReplaceComments,
	"removecomments":     transform.RemoveComments,
	"base64decode":       transform.Base64Decode,
	"cmdline":            transform.CmdLine,
	"sha1":               transform.SHA1Hex,
	"md5":                transform.MD5Hex,
	"normalizepathwin":   transform.NormalizePathWin,
	"normalisepathwin":   transform.NormalizePathWin,
	"removecommentschar": transform.RemoveCommentsChar,
	"escapeseqdecode":    transform.EscapeSeqDecode,
}

func knownTransform(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "none" {
		return true
	}
	_, ok := transforms[n]
	return ok
}

// applyTransforms runs the list in order. Unknown names are ignored
// here because New already rejected them; evaluation never fails.
func applyTransforms(list []string, value string) string {
	var active []string
	for _, t := range list {
		n := strings.ToLower(strings.TrimSpace(t))
		if n == "none" {
			active = nil
			continue
		}
		active = append(active, n)
	}
	for _, n := range active {
		if fn, ok := transforms[n]; ok {
			value = fn(value)
		}
	}
	return value
}

// urlDecode decodes %XX and + (form encoding), tolerating malformed
// sequences by leaving them in place for rules to see.
func urlDecode(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	// Partial decode: handle valid %XX, keep the rest verbatim.
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(hexVal(s[i+1])<<4 | hexVal(s[i+2]))
			i += 2
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// urlDecodeUni additionally folds %uXXXX (legacy IIS unicode form).
func urlDecodeUni(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') &&
			isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]) {
			n := 0
			for j := 2; j <= 5; j++ {
				n = n<<4 | int(hexVal(s[i+j]))
			}
			b.WriteRune(rune(n))
			i += 5
			continue
		}
		b.WriteByte(s[i])
	}
	return urlDecode(b.String())
}

func removeNulls(s string) string {
	return strings.ReplaceAll(s, "\x00", "")
}

func compressWhitespace(s string) string {
	var b strings.Builder
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
			}
			inSpace = true
			continue
		}
		inSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func removeWhitespace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// htmlEntityDecode decodes named and numeric HTML entities, including
// the semicolon-less numeric forms browsers tolerate (&#106avascript).
func htmlEntityDecode(s string) string {
	s = html.UnescapeString(s)
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '&' && i+2 < len(s) && s[i+1] == '#' {
			j := i + 2
			base := 10
			if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
				base = 16
				j++
			}
			start := j
			for j < len(s) && ((base == 10 && s[j] >= '0' && s[j] <= '9') ||
				(base == 16 && isHex(s[j]))) {
				j++
			}
			if j > start {
				if n, err := strconv.ParseInt(s[start:j], base, 32); err == nil && n > 0 {
					b.WriteRune(rune(n))
					if j < len(s) && s[j] == ';' {
						j++
					}
					i = j
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// jsDecode decodes JavaScript string escapes: \uXXXX, \xXX, octal
// \NNN and simple escapes (\n, \', \\, ...).
func jsDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		c := s[i+1]
		switch {
		case c == 'u' && i+5 < len(s) && allHex(s[i+2:i+6]):
			n, _ := strconv.ParseInt(s[i+2:i+6], 16, 32)
			b.WriteRune(rune(n))
			i += 5
		case c == 'x' && i+3 < len(s) && allHex(s[i+2:i+4]):
			n, _ := strconv.ParseInt(s[i+2:i+4], 16, 32)
			b.WriteRune(rune(n))
			i += 3
		case c >= '0' && c <= '7':
			j := i + 1
			for j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			n, _ := strconv.ParseInt(s[i+1:j], 8, 32)
			b.WriteRune(rune(n))
			i = j - 1
		default:
			switch c {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'v':
				b.WriteByte('\v')
			default:
				b.WriteByte(c)
			}
			i++
		}
	}
	return b.String()
}

// cssDecode decodes CSS escapes: \XXXXXX (1-6 hex digits, optional
// trailing whitespace) and escaped literal characters.
func cssDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		j := i + 1
		start := j
		for j < len(s) && j < start+6 && isHex(s[j]) {
			j++
		}
		if j > start {
			n, _ := strconv.ParseInt(s[start:j], 16, 32)
			if n == 0 || n > utf8.MaxRune {
				b.WriteRune(unicode.ReplacementChar)
			} else {
				b.WriteRune(rune(n))
			}
			// One whitespace terminator is part of the escape.
			if j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			i = j - 1
			continue
		}
		// Escaped literal (e.g. \. or \'); a backslash-newline is a
		// line continuation and disappears.
		if s[i+1] != '\n' && s[i+1] != '\r' {
			b.WriteByte(s[i+1])
		}
		i++
	}
	return b.String()
}

// normalizePath folds backslashes, duplicate slashes and dot segments
// the way ModSecurity t:normalizePath does, keeping leading ../
// segments visible instead of resolving them away.
func normalizePath(s string) string {
	s = strings.ReplaceAll(s, "\\", "/")
	parts := strings.Split(s, "/")
	out := parts[:0]
	for _, p := range parts {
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
	if res == "" {
		res = "/"
	}
	return res
}

// removeTag strips HTML tags, leaving text content.
func removeTag(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return len(s) > 0
}
