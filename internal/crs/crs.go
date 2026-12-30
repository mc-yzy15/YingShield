// Package crs parses a subset of the ModSecurity SecRule language as
// used by the OWASP Core Rule Set (CRS).
//
// The parser is deliberately honest about its coverage: anything it
// does not understand — an unknown directive, variable, operator,
// action or transformation — is reported in Result.Unsupported with
// its source line instead of being silently dropped. Callers can
// therefore measure exactly how much of a ruleset they can honour
// before enabling it.
//
// This package only parses. Evaluation against a request lives
// elsewhere; the structs here are the contract between the two.
package crs

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Variable is one entry of a SecRule variable list, e.g. ARGS,
// ARGS_GET:q, REQUEST_HEADERS:User-Agent, TX:anomaly_score,
// !ARGS:password (exclusion) or &ARGS (count).
type Variable struct {
	// Name is the canonical upper-case collection name.
	Name string
	// Key selects one member of the collection; empty means all.
	// A key wrapped in slashes is a regular expression, as in CRS.
	Key string
	// Negated marks an exclusion (!ARGS:foo).
	Negated bool
	// Count marks the & prefix: the operator sees the number of
	// values rather than the values themselves.
	Count bool
}

// Operator is a SecRule operator, e.g. @rx, @contains, !@streq.
// A bare pattern with no @name is ModSecurity shorthand for @rx.
type Operator struct {
	// Name without the @, lower-cased as written in CRS (@pmFromFile
	// keeps its camel case; matching is case-insensitive).
	Name string
	// Argument is everything after the operator name, verbatim.
	Argument string
	// Negated marks a leading ! before the operator.
	Negated bool
}

// Action is one raw action from the action list, name and value split
// on the first colon. Value has surrounding single quotes removed.
type Action struct {
	Name  string
	Value string
}

// SetVar is a parsed setvar action: setvar:'tx.score=+%{tx.x}'.
type SetVar struct {
	// Name is the variable being set, e.g. "tx.anomaly_score_pl1".
	Name string
	// Op is "=", "+=" or "-=" as written (CRS writes =+ for add).
	Op string
	// Value is the right-hand side, macro expansions verbatim.
	Value string
}

// Rule is one parsed SecRule. Chain children are attached to their
// parent in Children; only top-level rules appear in Result.Rules.
type Rule struct {
	Variables []Variable
	Operator  Operator
	// Actions is the full raw action list, in order, including any
	// unsupported actions (also reported in Result.Unsupported).
	Actions []Action

	// Convenience fields extracted from Actions.
	ID              int
	Phase           int
	Disruptive      string // "block", "pass", "deny" or ""
	Msg             string
	Severity        string
	Tags            []string
	Transformations []string // t: values in order, e.g. "none", "lowercase"
	Chain           bool
	SkipAfter       string
	SetVars         []SetVar
	// Log is nil when neither log nor nolog was given.
	Log *bool

	Children []*Rule

	// Line is the 1-based source line where the rule starts.
	Line int
	// Raw is the logical line (continuations joined) as written.
	Raw string
}

// Unsupported records one construct the parser does not support.
// Nothing is silently dropped: every skipped directive and every
// unrecognised variable/operator/action/transformation lands here.
type Unsupported struct {
	Line    int
	Feature string // e.g. "directive SecAction", "operator @validateByteRange"
	Reason  string
	Raw     string
}

// Result is the outcome of parsing a ruleset file.
type Result struct {
	Rules       []*Rule
	Unsupported []Unsupported
}

// Coverage summarises parse coverage for reporting.
type Coverage struct {
	Rules       int // top-level rules
	Chained     int // chain child rules
	Unsupported int
}

func (r *Result) Coverage() Coverage {
	c := Coverage{Rules: len(r.Rules), Unsupported: len(r.Unsupported)}
	var walk func(rules []*Rule)
	walk = func(rules []*Rule) {
		for _, rule := range rules {
			c.Chained += len(rule.Children)
			walk(rule.Children)
		}
	}
	walk(r.Rules)
	return c
}

var supportedVariables = map[string]bool{
	"ARGS": true, "ARGS_GET": true, "ARGS_POST": true,
	"ARGS_NAMES": true, "ARGS_GET_NAMES": true, "ARGS_POST_NAMES": true,
	"REQUEST_URI": true, "REQUEST_FILENAME": true,
	"REQUEST_HEADERS": true, "REQUEST_HEADERS_NAMES": true,
	"REQUEST_BODY": true, "REQUEST_METHOD": true,
	"REQUEST_LINE": true, "REQUEST_PROTOCOL": true,
	"QUERY_STRING": true, "TX": true,
	"FILES": true, "FILES_NAMES": true, "MULTIPART_FILENAME": true,
	"REQUEST_COOKIES": true, "REQUEST_COOKIES_NAMES": true,
	"REMOTE_ADDR": true, "REQUEST_BASENAME": true,
}

var supportedOperators = map[string]bool{
	"rx": true, "contains": true, "streq": true, "pm": true,
	"pmfromfile": true, "eq": true, "gt": true, "lt": true,
	"ge": true, "le": true, "beginswith": true, "endswith": true,
	"within": true, "unconditionalmatch": true, "nomatch": true,
}

var supportedActions = map[string]bool{
	"id": true, "phase": true, "block": true, "pass": true,
	"deny": true, "msg": true, "severity": true, "tag": true,
	"log": true, "nolog": true, "chain": true, "skipafter": true,
	"setvar": true, "t": true, "capture": true, "status": true,
	"skip": true, "multiMatch": true, "multimatch": true,
}

var supportedTransformations = map[string]bool{
	"none": true, "lowercase": true, "uppercase": true,
	"urldecode": true, "urldecodeuni": true, "htmlentitydecode": true,
	"removewhitespace": true, "compresswhitespace": true,
	"removenulls": true, "replacecomments": true, "removetags": true,
	"normalizepath": true, "normalizepathwin": true,
	"utf8tounicode": true, "jsdecode": true, "cssdecode": true,
	"trim": true, "trimleft": true, "trimright": true,
	"length": true, "sha1": true, "md5": true, "hexencode": true,
	"hexdecode": true, "base64decode": true, "base64encode": true,
	"replaceNulls": true, "replacenulls": true, "cmdline": true,
	"escapeshellcmd": true, "sqlhexdecode": true, "parityeven7bit": true,
}

// ParseString parses SecRule text.
func ParseString(text string) (*Result, error) {
	return Parse(strings.NewReader(text))
}

// Parse reads a ModSecurity ruleset. Malformed SecRule syntax is an
// error; unsupported constructs are collected, not fatal.
func Parse(r io.Reader) (*Result, error) {
	lines, err := logicalLines(r)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	var chainParent *Rule // rule awaiting chain children
	for _, ll := range lines {
		text := strings.TrimSpace(ll.text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		directive, rest := splitDirective(text)
		if !strings.EqualFold(directive, "SecRule") {
			res.Unsupported = append(res.Unsupported, Unsupported{
				Line: ll.line, Feature: "directive " + directive,
				Reason: "only SecRule is supported", Raw: ll.text,
			})
			if chainParent != nil {
				return nil, fmt.Errorf("crs: line %d: chain from line %d interrupted by %s", ll.line, chainParent.Line, directive)
			}
			continue
		}
		rule, err := parseSecRule(rest, ll, res)
		if err != nil {
			return nil, err
		}
		if chainParent != nil {
			chainParent.Children = append(chainParent.Children, rule)
		} else {
			res.Rules = append(res.Rules, rule)
		}
		if rule.Chain {
			chainParent = rule
		} else {
			chainParent = nil
		}
	}
	if chainParent != nil {
		return nil, fmt.Errorf("crs: line %d: chain has no following rule", chainParent.Line)
	}
	return res, nil
}

type logicalLine struct {
	text string
	line int
}

// logicalLines joins backslash continuations. A trailing backslash
// (optionally before \r) continues the line; leading whitespace on
// the continuation is preserved minus nothing — CRS indents actions.
func logicalLines(r io.Reader) ([]logicalLine, error) {
	var out []logicalLine
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var cur strings.Builder
	start := 0
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimSuffix(sc.Text(), "\r")
		if cur.Len() == 0 {
			start = lineNo
		}
		if strings.HasSuffix(raw, "\\") && !strings.HasSuffix(raw, "\\\\") {
			cur.WriteString(strings.TrimSuffix(raw, "\\"))
			continue
		}
		cur.WriteString(raw)
		out = append(out, logicalLine{text: cur.String(), line: start})
		cur.Reset()
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("crs: read: %w", err)
	}
	if cur.Len() > 0 {
		return nil, fmt.Errorf("crs: line %d: unterminated line continuation", start)
	}
	return out, nil
}

func splitDirective(text string) (directive, rest string) {
	i := strings.IndexAny(text, " \t")
	if i < 0 {
		return text, ""
	}
	return text[:i], strings.TrimSpace(text[i+1:])
}

// tokenize splits a SecRule remainder into fields, honouring double
// quotes and backslash escapes inside them. Quotes are removed and
// \" \\ become " \ ; other escapes are kept verbatim (regexes).
func tokenize(s string, line int) ([]string, error) {
	var fields []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				c := s[i]
				if c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if c == '"' {
					closed = true
					i++
					break
				}
				b.WriteByte(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("crs: line %d: unterminated quoted string", line)
			}
			fields = append(fields, b.String())
		} else {
			start := i
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			fields = append(fields, s[start:i])
		}
	}
	return fields, nil
}

func parseSecRule(rest string, ll logicalLine, res *Result) (*Rule, error) {
	fields, err := tokenize(rest, ll.line)
	if err != nil {
		return nil, err
	}
	if len(fields) != 3 {
		return nil, fmt.Errorf("crs: line %d: SecRule wants VARIABLES \"OPERATOR\" \"ACTIONS\", got %d fields", ll.line, len(fields))
	}
	rule := &Rule{Line: ll.line, Raw: ll.text}
	rule.Variables = parseVariables(fields[0], ll, res)
	rule.Operator = parseOperator(fields[1], ll, res)
	if err := parseActions(fields[2], rule, ll, res); err != nil {
		return nil, err
	}
	return rule, nil
}

func parseVariables(s string, ll logicalLine, res *Result) []Variable {
	var vars []Variable
	for _, part := range strings.Split(s, "|") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var v Variable
		for len(part) > 0 && (part[0] == '!' || part[0] == '&') {
			if part[0] == '!' {
				v.Negated = true
			} else {
				v.Count = true
			}
			part = part[1:]
		}
		name, key, _ := strings.Cut(part, ":")
		v.Name = strings.ToUpper(strings.TrimSpace(name))
		v.Key = key
		if !supportedVariables[v.Name] {
			res.Unsupported = append(res.Unsupported, Unsupported{
				Line: ll.line, Feature: "variable " + v.Name,
				Reason: "variable not in supported subset", Raw: ll.text,
			})
		}
		vars = append(vars, v)
	}
	return vars
}

func parseOperator(s string, ll logicalLine, res *Result) Operator {
	s = strings.TrimSpace(s)
	var op Operator
	if strings.HasPrefix(s, "!") {
		op.Negated = true
		s = strings.TrimSpace(s[1:])
	}
	if strings.HasPrefix(s, "@") {
		name, arg, _ := strings.Cut(s[1:], " ")
		op.Name = name
		op.Argument = strings.TrimSpace(arg)
	} else {
		op.Name = "rx"
		op.Argument = s
	}
	if !supportedOperators[strings.ToLower(op.Name)] {
		res.Unsupported = append(res.Unsupported, Unsupported{
			Line: ll.line, Feature: "operator @" + op.Name,
			Reason: "operator not in supported subset", Raw: ll.text,
		})
	}
	return op
}

// splitActions splits on commas outside single quotes.
func splitActions(s string) []string {
	var parts []string
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			inQuote = !inQuote
			b.WriteByte(c)
			continue
		}
		if c == ',' && !inQuote {
			parts = append(parts, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	if strings.TrimSpace(b.String()) != "" {
		parts = append(parts, b.String())
	}
	return parts
}

func parseActions(s string, rule *Rule, ll logicalLine, res *Result) error {
	for _, part := range splitActions(s) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, ":")
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		value = strings.Trim(value, "'")
		rule.Actions = append(rule.Actions, Action{Name: name, Value: value})
		if !supportedActions[name] && !supportedActions[strings.ToLower(name)] {
			res.Unsupported = append(res.Unsupported, Unsupported{
				Line: ll.line, Feature: "action " + name,
				Reason: "action not in supported subset", Raw: ll.text,
			})
			continue
		}
		switch strings.ToLower(name) {
		case "id":
			id, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("crs: line %d: bad id %q", ll.line, value)
			}
			rule.ID = id
		case "phase":
			phase, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("crs: line %d: bad phase %q", ll.line, value)
			}
			rule.Phase = phase
		case "block", "pass", "deny":
			rule.Disruptive = strings.ToLower(name)
		case "msg":
			rule.Msg = value
		case "severity":
			rule.Severity = value
		case "tag":
			rule.Tags = append(rule.Tags, value)
		case "log":
			t := true
			rule.Log = &t
		case "nolog":
			f := false
			rule.Log = &f
		case "chain":
			rule.Chain = true
		case "skipafter":
			rule.SkipAfter = value
		case "setvar":
			rule.SetVars = append(rule.SetVars, parseSetVar(value))
		case "t":
			rule.Transformations = append(rule.Transformations, value)
			if !supportedTransformations[value] && !supportedTransformations[strings.ToLower(value)] {
				res.Unsupported = append(res.Unsupported, Unsupported{
					Line: ll.line, Feature: "transformation t:" + value,
					Reason: "transformation not in supported subset", Raw: ll.text,
				})
			}
		}
	}
	return nil
}

func parseSetVar(value string) SetVar {
	// Forms: tx.x=1, tx.x=+1, tx.x=-1, tx.x=+%{tx.y}, !tx.x (delete).
	if strings.HasPrefix(value, "!") {
		return SetVar{Name: value[1:], Op: "!"}
	}
	name, rhs, ok := strings.Cut(value, "=")
	if !ok {
		return SetVar{Name: value, Op: "="}
	}
	op := "="
	if strings.HasPrefix(rhs, "+") {
		op, rhs = "+=", rhs[1:]
	} else if strings.HasPrefix(rhs, "-") && len(rhs) > 1 && !isDigit(rhs[1]) {
		op, rhs = "-=", rhs[1:]
	}
	return SetVar{Name: strings.TrimSpace(name), Op: op, Value: rhs}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
