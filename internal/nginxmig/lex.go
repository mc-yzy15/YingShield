package nginxmig

import (
	"fmt"
	"strings"
)

// Token kinds produced by the lexer.
const (
	tokWord  = iota // a directive name or argument (quotes resolved)
	tokSemi         // ;
	tokOpen         // { starting a block
	tokClose        // } ending a block
)

type token struct {
	kind int
	val  string
	line int
}

// lex tokenizes one nginx configuration file.
//
// Lexical rules, mirroring nginx where it matters for migration:
//   - '#' at a token boundary starts a comment to end of line; a '#'
//     glued inside a word (e.g. a URL fragment) stays literal.
//   - Single- and double-quoted segments may contain whitespace, ';',
//     '{', '}', '#'; quotes are stripped and adjacent segments
//     concatenate into one word (a"b c"d). Inside quotes, \" \' and
//     \\ are escapes; other backslashes stay literal.
//   - ';' always terminates a word, even glued (listen 80;).
//   - '{' / '}' are block delimiters only at a token boundary, so
//     regex quantifiers glued into a word (location ~ ^/a{2,3}$) and
//     ${var} survive intact. Like nginx, a block brace needs
//     preceding whitespace: "server{" is one (unknown) word.
//   - $var and ${var} are ordinary word characters; variables are
//     preserved verbatim for the semantic layer to classify.
func lex(data []byte, file string) ([]token, error) {
	var toks []token
	line := 1
	i, n := 0, len(data)
	for i < n {
		c := data[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < n && data[i] != '\n' {
				i++
			}
		case c == ';':
			toks = append(toks, token{tokSemi, ";", line})
			i++
		case c == '{':
			toks = append(toks, token{tokOpen, "{", line})
			i++
		case c == '}':
			toks = append(toks, token{tokClose, "}", line})
			i++
		default:
			startLine := line
			var sb strings.Builder
			for i < n {
				c = data[i]
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' {
					break
				}
				if c == '\'' || c == '"' {
					seg, adv, nl, err := lexQuoted(data[i:], c)
					if err != nil {
						return nil, fmt.Errorf("nginxmig: %s:%d: %w", file, startLine, err)
					}
					sb.WriteString(seg)
					i += adv
					line += nl
					continue
				}
				sb.WriteByte(c)
				i++
				if sb.Len() > maxTokenBytes {
					return nil, fmt.Errorf("nginxmig: %s:%d: token exceeds %d bytes", file, startLine, maxTokenBytes)
				}
			}
			toks = append(toks, token{tokWord, sb.String(), startLine})
		}
		if len(toks) > maxStatements*4 {
			return nil, fmt.Errorf("nginxmig: %s: too many tokens (limit %d)", file, maxStatements*4)
		}
	}
	return toks, nil
}

// lexQuoted consumes one quoted segment starting at data[0] (the quote
// character). It returns the unquoted content, bytes consumed, and
// newlines seen inside.
func lexQuoted(data []byte, quote byte) (string, int, int, error) {
	var sb strings.Builder
	newlines := 0
	i := 1
	for i < len(data) {
		c := data[i]
		switch {
		case c == quote:
			return sb.String(), i + 1, newlines, nil
		case c == '\\' && i+1 < len(data) && (data[i+1] == quote || data[i+1] == '\\'):
			sb.WriteByte(data[i+1])
			i += 2
		case c == '\n':
			newlines++
			sb.WriteByte(c)
			i++
		default:
			sb.WriteByte(c)
			i++
		}
		if sb.Len() > maxTokenBytes {
			return "", 0, 0, fmt.Errorf("quoted string exceeds %d bytes", maxTokenBytes)
		}
	}
	return "", 0, 0, fmt.Errorf("unterminated quoted string")
}
