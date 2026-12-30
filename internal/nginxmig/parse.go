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
	baseDir string // entry directory; relative-include fallback
	// root is the canonical (symlink-resolved) import root that
	// confinement and cross-root annotation are measured against;
	// rootAbs is the same root before symlink resolution, kept so
	// a lexically-inside path through a symlinked root prefix is
	// not mistaken for an escape.
	root        string
	rootAbs     string
	opts        ParseOptions
	openRoot    *os.Root // confined reads; nil when unconfined or root absent
	sourceFiles []string
	seenFiles   map[string]bool
	totalBytes  int
	statements  int

	supported   []DirectiveNote
	unsupported []DirectiveNote
	warnings    []string
	occurrences map[string]int
}

func newParser(baseDir, root string, opts ParseOptions) (*parser, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("nginxmig: %w", err)
	}
	p := &parser{
		baseDir:     baseDir,
		root:        canonical(rootAbs),
		rootAbs:     rootAbs,
		opts:        opts,
		seenFiles:   map[string]bool{},
		occurrences: map[string]int{},
	}
	if opts.ConfineToRoot {
		// os.Root makes the confinement hold at open time, not
		// just at check time: a symlink swapped in afterwards
		// still cannot escape. If the root does not exist yet
		// there is nothing inside it to read, and the canonical
		// checks in withinRoot still refuse everything outside.
		if r, err := os.OpenRoot(p.root); err == nil {
			p.openRoot = r
		}
	}
	return p, nil
}

func (p *parser) close() {
	if p.openRoot != nil {
		_ = p.openRoot.Close()
		p.openRoot = nil
	}
}

// withinRoot reports whether path, with symlinks resolved, lies
// inside the import root.
func (p *parser) withinRoot(path string) bool {
	rel, err := filepath.Rel(p.root, canonical(path))
	return err == nil && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// lexicallyOutside reports whether an absolute path (or the static
// prefix of a glob) is outside the root on its face, before any
// filesystem access. In confined mode such candidates are refused
// without stat/glob, so a hostile config cannot enumerate
// directories outside the root through the report. A path that is
// lexically inside but symlinks out is caught later by withinRoot.
func (p *parser) lexicallyOutside(path string) bool {
	for _, root := range []string{p.root, p.rootAbs} {
		rel, err := filepath.Rel(root, filepath.Clean(path))
		if err == nil && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}
	}
	return true
}

// readFile reads one configuration or certificate file, honouring
// confinement. In confined mode a path resolving outside the root
// is refused unread, and the open itself goes through os.Root.
func (p *parser) readFile(path string, limit int64) ([]byte, error) {
	if !p.opts.ConfineToRoot {
		return readBounded(path, limit)
	}
	if !p.withinRoot(path) {
		return nil, fmt.Errorf("%s is outside import root %s; refused in confined mode", path, p.root)
	}
	if p.openRoot == nil {
		return readBounded(path, limit)
	}
	rel, err := filepath.Rel(p.root, canonical(path))
	if err != nil {
		return nil, err
	}
	f, err := p.openRoot.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedFile(f, path, limit)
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
	data, err := p.readFile(path, maxFileBytes)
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
//
// Confinement: with ConfineToRoot, matches resolving outside the
// import root (absolute path, "..", or symlink escape) are refused
// unread and reported. Without it (trusted local CLI mode) they are
// followed but annotated as cross-root in the note and warnings.
func (p *parser) expandInclude(s stmt, dir string, depth int, stack []string, ctx string) ([]stmt, error) {
	if len(s.args) != 1 {
		p.note(s, ctx, ClassUnsupported, "include with other than one argument cannot be followed")
		p.warnf("%s:%d: include expects exactly one path, got %d arguments; skipped", s.file, s.line, len(s.args))
		return nil, nil
	}
	pattern := s.args[0]
	matches, refused := p.resolveInclude(pattern, dir)
	var allowed, crossRoot []string
	for _, m := range matches {
		switch {
		case p.withinRoot(m):
			allowed = append(allowed, m)
		case p.opts.ConfineToRoot:
			refused = append(refused, m)
		default:
			allowed = append(allowed, m)
			crossRoot = append(crossRoot, m)
		}
	}
	if len(matches) == 0 && len(refused) == 0 {
		if strings.ContainsAny(pattern, "*?[") {
			p.note(s, ctx, ClassMapped, "glob matched no files (same as nginx)")
		} else {
			p.note(s, ctx, ClassWorkaround, "included file not found; its directives are missing from this report")
			p.warnf("%s:%d: include %q not found relative to %s or %s; skipped", s.file, s.line, pattern, dir, p.baseDir)
		}
		return nil, nil
	}
	switch {
	case len(refused) > 0:
		note := fmt.Sprintf("refused %d include target(s) outside import root %s (ConfineToRoot): %s",
			len(refused), p.root, strings.Join(refused, ", "))
		if len(allowed) > 0 {
			note += fmt.Sprintf("; followed %d file(s) inside the root: %s",
				len(allowed), strings.Join(allowed, ", "))
		}
		p.note(s, ctx, ClassWorkaround, note)
		p.warnf("%s:%d: include %q refused outside import root %s: %s; not read (trusted local migration may re-run with ConfineToRoot false)",
			s.file, s.line, pattern, p.root, strings.Join(refused, ", "))
	case len(crossRoot) > 0:
		p.note(s, ctx, ClassMapped, fmt.Sprintf("followed %d file(s): %s; cross-root include(s) outside import root %s: %s",
			len(allowed), strings.Join(allowed, ", "), p.root, strings.Join(crossRoot, ", ")))
		p.warnf("%s:%d: cross-root include %q: %s outside import root %s; followed because ConfineToRoot is off (trusted local mode)",
			s.file, s.line, pattern, strings.Join(crossRoot, ", "), p.root)
	default:
		p.note(s, ctx, ClassMapped, fmt.Sprintf("followed %d file(s): %s", len(allowed), strings.Join(allowed, ", ")))
	}
	var out []stmt
	for _, m := range allowed {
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

// resolveInclude returns the sorted files an include pattern names,
// plus any candidates refused on their face in confined mode.
// Relative patterns try dir first, then the entry directory. In
// confined mode a candidate whose static (non-glob) prefix lies
// outside the root is refused without touching the filesystem, so
// the report cannot be used to enumerate outside directories;
// symlink escapes from inside the root are filtered by the caller
// via withinRoot.
func (p *parser) resolveInclude(pattern, dir string) (matches, refused []string) {
	candidates := []string{pattern}
	if !filepath.IsAbs(pattern) {
		candidates = []string{filepath.Join(dir, pattern)}
		if p.baseDir != dir {
			candidates = append(candidates, filepath.Join(p.baseDir, pattern))
		}
	}
	for _, cand := range candidates {
		if p.opts.ConfineToRoot && p.lexicallyOutside(staticPrefix(cand)) {
			refused = append(refused, cand)
			continue
		}
		if strings.ContainsAny(cand, "*?[") {
			found, err := filepath.Glob(cand)
			if err != nil || len(found) == 0 {
				continue
			}
			sort.Strings(found)
			// Directories matched by a glob are not configs.
			files := found[:0]
			for _, m := range found {
				if info, err := os.Stat(m); err == nil && info.Mode().IsRegular() {
					files = append(files, m)
				}
			}
			if len(files) > 0 {
				return files, nil
			}
			continue
		}
		if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() {
			return []string{cand}, nil
		}
	}
	return nil, refused
}

// staticPrefix returns the directory a glob pattern is anchored in:
// everything up to the first meta character, cut back to a directory
// boundary. For a plain path it is the path itself.
func staticPrefix(pattern string) string {
	i := strings.IndexAny(pattern, "*?[")
	if i < 0 {
		return pattern
	}
	return filepath.Dir(pattern[:i])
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
