package transform

import (
	"strings"
	"unicode"
)

// TrimLeft removes leading Unicode whitespace.
func TrimLeft(s string) string { return strings.TrimLeftFunc(s, unicode.IsSpace) }

// TrimRight removes trailing Unicode whitespace.
func TrimRight(s string) string { return strings.TrimRightFunc(s, unicode.IsSpace) }

// NormalizePath folds backslashes, duplicate slashes and dot segments
// the way ModSecurity t:normalizePath does, keeping leading ../
// segments visible instead of resolving them away.
func NormalizePath(s string) string {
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

// RemoveTag strips HTML tags, leaving text content.
func RemoveTag(s string) string {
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
