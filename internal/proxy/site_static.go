package proxy

// Static file serving: root, index, autoindex, try_files, etag,
// types/default_type. All file access goes through os.Root, so
// ".." segments and symlinks cannot escape the configured root.

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// openRootFile opens uriPath (a cleaned absolute URI path) inside
// root. It returns the file and its stat, or an error. Directory
// traversal and symlink escapes are rejected by os.Root.
func openRootFile(root, uriPath string) (*os.File, os.FileInfo, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	name := strings.TrimPrefix(path.Clean("/"+uriPath), "/")
	if name == "" {
		name = "."
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

func staticPath(uriPath string) string {
	clean := path.Clean("/" + uriPath)
	if strings.HasSuffix(uriPath, "/") {
		return ensureTrailingSlash(clean)
	}
	return clean
}

func (h *siteHandler) checkStaticAccess(w http.ResponseWriter, r *http.Request, vars *varContext, out *requestOutcome, eff *compiledOptions, uriPath string) bool {
	target := h.eff
	if loc := h.matchLocation(staticPath(uriPath)); loc != nil {
		target = loc.eff
	}
	if target == eff {
		return true
	}
	return h.checkAccess(w, r, vars, out, target)
}

func rootStat(root, uriPath string) (os.FileInfo, error) {
	f, st, err := openRootFile(root, uriPath)
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	return st, nil
}

// serveStatic serves uriPath from eff root: files directly,
// directories via index/autoindex, with a trailing-slash redirect
// for directories (absolute_redirect honoured).
func (h *siteHandler) serveStatic(w http.ResponseWriter, r *http.Request, vars *varContext, out *requestOutcome, eff *compiledOptions, uriPath string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		reject(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.checkStaticAccess(w, r, vars, out, eff, uriPath) {
		return
	}
	f, st, err := openRootFile(eff.opts.Root, uriPath)
	if err != nil {
		reject(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	if st.IsDir() {
		if !strings.HasSuffix(uriPath, "/") {
			target := uriPath + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			h.writeRedirect(w, r, vars, out, eff, http.StatusMovedPermanently,
				h.absoluteRedirect(r, vars, eff, target))
			return
		}
		h.serveDirectory(w, r, vars, out, eff, uriPath)
		return
	}
	if strings.HasSuffix(uriPath, "/") && !h.checkStaticAccess(w, r, vars, out, eff, strings.TrimRight(uriPath, "/")) {
		return
	}
	h.serveFile(w, r, vars, out, eff, f, st, uriPath)
}

// serveDirectory tries index files in order, then autoindex,
// then 403 (nginx never lists by default).
func (h *siteHandler) serveDirectory(w http.ResponseWriter, r *http.Request, vars *varContext, out *requestOutcome, eff *compiledOptions, uriPath string) {
	index := eff.opts.Index
	if index == "" {
		index = "index.html"
	}
	for _, idx := range strings.Fields(index) {
		if strings.HasPrefix(idx, "/") {
			// Absolute index URI: internal redirect.
			out.uri = idx
			r.URL.Path = idx
			pageEff, _ := h.selectLocation(out)
			h.dispatch(w, r, vars.rc, vars, out, pageEff, true)
			return
		}
		candidate := path.Join(uriPath, idx)
		f, st, err := openRootFile(eff.opts.Root, candidate)
		if err != nil {
			continue
		}
		if st.IsDir() {
			_ = f.Close()
			continue
		}
		defer f.Close()
		if h.checkStaticAccess(w, r, vars, out, eff, candidate) {
			h.serveFile(w, r, vars, out, eff, f, st, candidate)
		}
		return
	}
	if boolVal(eff.opts.AutoIndex, false) {
		h.serveAutoIndex(w, r, vars, eff, uriPath)
		return
	}
	reject(w, "forbidden", http.StatusForbidden)
}

// serveFile writes one regular file with etag/conditional and
// range support (http.ServeContent) and the configured mime types.
func (h *siteHandler) serveFile(w http.ResponseWriter, r *http.Request, vars *varContext, out *requestOutcome, eff *compiledOptions, f *os.File, st os.FileInfo, uriPath string) {
	if boolVal(eff.opts.ETag, true) {
		etag := fmt.Sprintf("\"%x-%x\"", st.ModTime().Unix(), st.Size())
		w.Header().Set("ETag", etag)
		if match := r.Header.Get("If-None-Match"); match != "" &&
			(match == "*" || strings.Contains(match, etag)) {
			out.status = http.StatusNotModified
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if ct := contentTypeFor(eff, uriPath); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	// ServeContent handles If-Modified-Since, Range and HEAD.
	http.ServeContent(w, r, path.Base(uriPath), st.ModTime(), f)
}

func contentTypeFor(eff *compiledOptions, uriPath string) string {
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(uriPath), "."))
	if eff.opts.Types != nil {
		if ct, ok := eff.opts.Types[ext]; ok {
			return ct
		}
	}
	if ct := mime.TypeByExtension("." + ext); ct != "" {
		return ct
	}
	if eff.opts.DefaultType != "" {
		return eff.opts.DefaultType
	}
	return "application/octet-stream"
}

// serveTryFiles implements try_files: each entry is tested in
// order; the last is the fallback (=code, a URI served from root,
// or @upstream).
func (h *siteHandler) serveTryFiles(w http.ResponseWriter, r *http.Request, rc *core.RequestContext, vars *varContext, out *requestOutcome, eff *compiledOptions) {
	entries := eff.opts.TryFiles
	for i, entry := range entries {
		last := i == len(entries)-1
		switch {
		case entry == "@upstream":
			if eff.pool != nil {
				h.serveProxy(w, r, rc, vars, out, eff, h.cache)
			} else {
				reject(w, "not found", http.StatusNotFound)
			}
			return
		case strings.HasPrefix(entry, "="):
			code, err := strconv.Atoi(entry[1:])
			if err != nil {
				code = http.StatusNotFound
			}
			out.status = code
			reject(w, strings.ToLower(http.StatusText(code)), code)
			return
		case strings.HasPrefix(entry, "$uri"):
			candidate := out.uri + strings.TrimPrefix(entry, "$uri")
			if strings.HasSuffix(entry, "/") {
				// $uri/ : directory test, then index/autoindex.
				if st, err := rootStat(eff.opts.Root, candidate); err == nil && st.IsDir() {
					if !strings.HasSuffix(out.uri, "/") {
						target := out.uri + "/"
						if r.URL.RawQuery != "" {
							target += "?" + r.URL.RawQuery
						}
						h.writeRedirect(w, r, vars, out, eff, http.StatusMovedPermanently,
							h.absoluteRedirect(r, vars, eff, target))
						return
					}
					h.serveStatic(w, r, vars, out, eff, ensureTrailingSlash(candidate))
					return
				}
				continue
			}
			if st, err := rootStat(eff.opts.Root, candidate); err == nil && !st.IsDir() {
				h.serveStatic(w, r, vars, out, eff, candidate)
				return
			}
			if last {
				reject(w, "not found", http.StatusNotFound)
				return
			}
		case strings.HasPrefix(entry, "/"):
			if !last {
				if st, err := rootStat(eff.opts.Root, entry); err == nil && !st.IsDir() {
					h.serveStatic(w, r, vars, out, eff, entry)
					return
				}
				continue
			}
			// Last URI entry: internal redirect semantics —
			// serve it from root if present, else re-dispatch
			// through location matching (SPA fallback to a
			// proxied location works this way).
			if st, err := rootStat(eff.opts.Root, entry); err == nil && !st.IsDir() {
				h.serveStatic(w, r, vars, out, eff, entry)
				return
			}
			out.uri = entry
			r.URL.Path = entry
			pageEff, _ := h.selectLocation(out)
			if pageEff == eff {
				reject(w, "not found", http.StatusNotFound)
				return
			}
			h.dispatch(w, r, rc, vars, out, pageEff, true)
			return
		}
	}
	reject(w, "not found", http.StatusNotFound)
}

func ensureTrailingSlash(p string) string {
	if strings.HasSuffix(p, "/") {
		return p
	}
	return p + "/"
}

// serveAutoIndex renders a directory listing in html (default),
// json or xml form.
func (h *siteHandler) serveAutoIndex(w http.ResponseWriter, r *http.Request, vars *varContext, eff *compiledOptions, uriPath string) {
	root, err := os.OpenRoot(eff.opts.Root)
	if err != nil {
		reject(w, "not found", http.StatusNotFound)
		return
	}
	defer root.Close()
	name := strings.TrimPrefix(path.Clean("/"+uriPath), "/")
	if name == "" {
		name = "."
	}
	dir, err := root.Open(name)
	if err != nil {
		reject(w, "not found", http.StatusNotFound)
		return
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		reject(w, "forbidden", http.StatusForbidden)
		return
	}
	type item struct {
		Name string
		Dir  bool
		Size int64
		Mod  time.Time
	}
	items := make([]item, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, item{Name: e.Name(), Dir: e.IsDir(), Size: info.Size(), Mod: info.ModTime()})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Dir != items[j].Dir {
			return items[i].Dir
		}
		return items[i].Name < items[j].Name
	})
	local := boolVal(eff.opts.AutoIndexLocalTime, false)
	formatTime := func(t time.Time) string {
		if local {
			return t.Format("02-Jan-2006 15:04")
		}
		return t.UTC().Format("02-Jan-2006 15:04")
	}
	switch eff.opts.AutoIndexFormat {
	case "json":
		type jsonItem struct {
			Name  string `json:"name"`
			Type  string `json:"type"`
			Size  int64  `json:"size,omitempty"`
			MTime string `json:"mtime"`
		}
		out := make([]jsonItem, 0, len(items))
		for _, it := range items {
			typ := "file"
			if it.Dir {
				typ = "directory"
			}
			out = append(out, jsonItem{Name: it.Name, Type: typ, Size: it.Size,
				MTime: it.Mod.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	case "xml":
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = io.WriteString(w, "<?xml version=\"1.0\"?>\n<list>\n")
		for _, it := range items {
			typ := "file"
			if it.Dir {
				typ = "directory"
			}
			fmt.Fprintf(w, "<%s mtime=\"%s\" size=\"%d\">%s</%s>\n",
				typ, it.Mod.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"),
				it.Size, html.EscapeString(it.Name), typ)
		}
		_, _ = io.WriteString(w, "</list>\n")
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<html>\r\n<head><title>Index of %s</title></head>\r\n<body>\r\n<h1>Index of %s</h1><hr><pre>\n",
			html.EscapeString(uriPath), html.EscapeString(uriPath))
		if uriPath != "/" {
			_, _ = io.WriteString(w, "<a href=\"../\">../</a>\n")
		}
		for _, it := range items {
			href := "./" + url.PathEscape(it.Name)
			display := it.Name
			if it.Dir {
				href += "/"
				display += "/"
			}
			size := "-"
			if !it.Dir {
				size = strconv.FormatInt(it.Size, 10)
			}
			fmt.Fprintf(w, "<a href=\"%s\">%s</a> %s %s\n",
				html.EscapeString(href), html.EscapeString(display),
				formatTime(it.Mod), size)
		}
		_, _ = io.WriteString(w, "</pre><hr></body>\r\n</html>\r\n")
	}
}
