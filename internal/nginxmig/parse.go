package nginxmig

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// stmt is one parsed directive: name, arguments, and an optional
// block of child statements. Include directives are expanded during
// parsing, so no stmt named "include" survives into conversion (the
// include itself is recorded as a note).
type stmt struct {
	name     string
	args     []string
	block    []stmt
	hasBlock bool
	file     string
	line     int
}

// parser holds the cross-file state for one configuration tree:
// resource bounds, the include stack for cycle detection, and the
// report being accumulated.
type parser struct {
	baseDir     string // entry directory; relative-include fallback
	sourceFiles []string
	seenFiles   map[string]bool
	totalBytes  int
	statements  int

	supported   []DirectiveNote
	unsupported []DirectiveNote
	warnings    []string
	occurrences map[string]int
}

func newParser(baseDir string) *parser {
	return &parser{
		baseDir:     baseDir,
		seenFiles:   map[string]bool{},
		occurrences: map[string]int{},
	}
}

func (p *parser) warnf(format string, args ...any) {
	p.warnings = append(p.warnings, fmt.Sprintf(format, args...))
}

// note records one directive occurrence. Mapped/equivalent classes go
// to Supported; workaround/unsupported to Unsupported, so nothing is
// silently dropped either way.
func (p *parser) note(s stmt, context string, class Class, note string) {
	p.occurrences[s.name]++
	n := DirectiveNote{
		Directive: s.name,
		Context:   context,
		File:      s.file,
		Line:      s.line,
		Class:     class,
		Note:      note,
	}
	if class == ClassMapped || class == ClassEquivalent {
		p.supported = append(p.supported, n)
	} else {
		p.unsupported = append(p.unsupported, n)
	}
}

// canonical identifies a file for cycle detection, resolving symlinks
// when possible so a symlinked loop is still a loop.
func canonical(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// loadFile reads and parses one file at the given include depth.
func (p *parser) loadFile(path string, depth int) ([]stmt, error) {
	return p.loadFileStack(path, depth, nil)
}

func (p *parser) loadFileStack(path string, depth int, stack []string) ([]stmt, error) {
	if depth > maxIncludeDepth {
		return nil, fmt.Errorf("nginxmig: include depth exceeds %d at %s", maxIncludeDepth, path)
	}
	if len(p.sourceFiles) >= maxFiles && !p.seenFiles[path] {
		return nil, fmt.Errorf("nginxmig: more than %d files in configuration tree", maxFiles)
	}
	data, err := readBounded(path, maxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("nginxmig: %w", err)
	}
	p.totalBytes += len(data)
	if p.totalBytes > maxTotalBytes {
		return nil, fmt.Errorf("nginxmig: configuration tree exceeds %d bytes", maxTotalBytes)
	}
	if !p.seenFiles[path] {
		p.seenFiles[path] = true
		p.sourceFiles = append(p.sourceFiles, path)
	}
	return p.parseText(data, path, filepath.Dir(path), depth, append(stack, canonical(path)))
}

// parseText parses one file's text. dir is the directory relative
// includes resolve against first; stack holds canonical paths of the
// including chain for cycle detection.
func (p *parser) parseText(data []byte, file, dir string, depth int, stack []string) ([]stmt, error) {
	toks, err := lex(data, file)
	if err != nil {
		return nil, err
	}
	pos := 0
	stmts, err := p.parseBlock(toks, &pos, file, dir, depth, stack, 0, true, "main")
	if err != nil {
		return nil, err
	}
	if pos < len(toks) {
		return nil, fmt.Errorf("nginxmig: %s:%d: unexpected %q", file, toks[pos].line, toks[pos].val)
	}
	return stmts, nil
}

// parseBlock parses statements until the matching '}' (or EOF at the
// top level). Include statements splice their files' statements in
// place, exactly as nginx does.
func (p *parser) parseBlock(toks []token, pos *int, file, dir string, depth int, stack []string, blockDepth int, top bool, ctx string) ([]stmt, error) {
	if blockDepth > maxBlockDepth {
		return nil, fmt.Errorf("nginxmig: %s: block nesting exceeds %d", file, maxBlockDepth)
	}
	var out []stmt
	for *pos < len(toks) {
		t := toks[*pos]
		if t.kind == tokClose {
			if top {
				return nil, fmt.Errorf("nginxmig: %s:%d: unexpected }", file, t.line)
			}
			*pos++
			return out, nil
		}
		if t.kind != tokWord {
			return nil, fmt.Errorf("nginxmig: %s:%d: unexpected %q, expected a directive", file, t.line, t.val)
		}
		s := stmt{name: t.val, file: file, line: t.line}
		*pos++
		// Arguments until ';' or '{'.
		for {
			if *pos >= len(toks) {
				return nil, fmt.Errorf("nginxmig: %s:%d: directive %q is not terminated by ; or {", file, s.line, s.name)
			}
			a := toks[*pos]
			if a.kind == tokSemi {
				*pos++
				break
			}
			if a.kind == tokOpen {
				*pos++
				s.hasBlock = true
				if isRawBlock(s.name) {
					// Lua code blocks are not nginx syntax (no
					// semicolons); consume the brace-balanced raw
					// body so the rest of the config still parses.
					if err := consumeRawBlock(toks, pos, file, s); err != nil {
						return nil, err
					}
					break
				}
				children, err := p.parseBlock(toks, pos, file, dir, depth, stack, blockDepth+1, false, childCtx(ctx, s))
				if err != nil {
					return nil, err
				}
				s.block = children
				break
			}
			if a.kind == tokClose {
				return nil, fmt.Errorf("nginxmig: %s:%d: directive %q missing ; before }", file, a.line, s.name)
			}
			s.args = append(s.args, a.val)
			*pos++
		}
		p.statements++
		if p.statements > maxStatements {
			return nil, fmt.Errorf("nginxmig: more than %d directives in configuration tree", maxStatements)
		}
		if s.name == "include" && !s.hasBlock {
			expanded, err := p.expandInclude(s, dir, depth, stack, ctx)
			if err != nil {
				return nil, err
			}
			out = append(out, expanded...)
			continue
		}
		out = append(out, s)
	}
	if !top {
		return nil, fmt.Errorf("nginxmig: %s: unexpected end of file, missing }", file)
	}
	return out, nil
}

// expandInclude resolves one include directive: glob or plain path,
// relative to the including file's directory, then the entry
// directory. A glob matching nothing is fine (nginx agrees); a plain
// missing file is a warning, not a hard failure, because a migration
// report that names the hole beats no report. Cycles are detected on
// the include stack and skipped with a warning.
func (p *parser) expandInclude(s stmt, dir string, depth int, stack []string, ctx string) ([]stmt, error) {
	if len(s.args) != 1 {
		p.note(s, ctx, ClassUnsupported, "include with other than one argument cannot be followed")
		p.warnf("%s:%d: include expects exactly one path, got %d arguments; skipped", s.file, s.line, len(s.args))
		return nil, nil
	}
	pattern := s.args[0]
	matches := resolveInclude(pattern, dir, p.baseDir)
	if len(matches) == 0 {
		if strings.ContainsAny(pattern, "*?[") {
			p.note(s, ctx, ClassMapped, "glob matched no files (same as nginx)")
		} else {
			p.note(s, ctx, ClassWorkaround, "included file not found; its directives are missing from this report")
			p.warnf("%s:%d: include %q not found relative to %s or %s; skipped", s.file, s.line, pattern, dir, p.baseDir)
		}
		return nil, nil
	}
	p.note(s, ctx, ClassMapped, fmt.Sprintf("followed %d file(s): %s", len(matches), strings.Join(matches, ", ")))
	var out []stmt
	for _, m := range matches {
		canon := canonical(m)
		cycle := false
		for _, inStack := range stack {
			if inStack == canon {
				cycle = true
				break
			}
		}
		if cycle {
			p.warnf("%s:%d: include cycle through %s; skipped", s.file, s.line, m)
			continue
		}
		if depth+1 > maxIncludeDepth {
			p.warnf("%s:%d: include depth limit %d reached at %s; skipped", s.file, s.line, maxIncludeDepth, m)
			continue
		}
		stmts, err := p.loadFileStack(m, depth+1, stack)
		if err != nil {
			// A single unreadable included file (permissions, size)
			// degrades the report, it does not void it. The entry
			// file itself is loaded before any include, so its
			// errors still fail ParseFile.
			p.warnf("%s:%d: cannot read included file %s: %v; skipped", s.file, s.line, m, err)
			continue
		}
		out = append(out, stmts...)
	}
	return out, nil
}

// resolveInclude returns the sorted files an include pattern names.
// Relative patterns try dir first, then baseDir.
func resolveInclude(pattern, dir, baseDir string) []string {
	candidates := []string{pattern}
	if !filepath.IsAbs(pattern) {
		candidates = []string{filepath.Join(dir, pattern)}
		if baseDir != dir {
			candidates = append(candidates, filepath.Join(baseDir, pattern))
		}
	}
	for _, cand := range candidates {
		if strings.ContainsAny(cand, "*?[") {
			matches, err := filepath.Glob(cand)
			if err != nil || len(matches) == 0 {
				continue
			}
			sort.Strings(matches)
			// Directories matched by a glob are not configs.
			files := matches[:0]
			for _, m := range matches {
				if info, err := os.Stat(m); err == nil && info.Mode().IsRegular() {
					files = append(files, m)
				}
			}
			if len(files) > 0 {
				return files
			}
			continue
		}
		if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() {
			return []string{cand}
		}
	}
	return nil
}

// childCtx extends a context path for notes inside a block.
func childCtx(ctx string, s stmt) string {
	if ctx == "main" {
		return s.name
	}
	return ctx + ">" + s.name
}

// isRawBlock reports whether a block body is embedded code rather
// than nginx directives (the lua *_by_lua_block family).
func isRawBlock(name string) bool {
	return strings.HasSuffix(name, "_by_lua_block")
}

// consumeRawBlock skips tokens until the brace matching the block
// that was just opened.
func consumeRawBlock(toks []token, pos *int, file string, s stmt) error {
	depth := 1
	for *pos < len(toks) {
		switch toks[*pos].kind {
		case tokOpen:
			depth++
		case tokClose:
			depth--
			if depth == 0 {
				*pos++
				return nil
			}
		}
		*pos++
	}
	return fmt.Errorf("nginxmig: %s:%d: unterminated %s block", file, s.line, s.name)
}
