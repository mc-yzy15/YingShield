// Package args extracts inspectable request arguments from a
// core.RequestContext: query string, form bodies (urlencoded and
// multipart), JSON and XML bodies, and cookies.
//
// Extraction is best-effort and bounded. It is written for a WAF
// inspection path, so malformed input must never panic or hang the
// request: parsers return whatever they could recover, caps limit
// count/size/depth, and Result.Truncated reports when a cap bit.
// Values are returned decoded (percent-decoding, JSON string
// unescaping, XML entities) because rules should see what the
// upstream application will see.
package args

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Source identifies where an argument came from.
type Source string

const (
	SourceQuery     Source = "query"
	SourceForm      Source = "form"      // application/x-www-form-urlencoded body
	SourceJSON      Source = "json"      // flattened JSON body, Name is a path
	SourceMultipart Source = "multipart" // multipart/form-data field or file
	SourceXML       Source = "xml"       // XML element text or attribute, Name is a path
	SourceCookie    Source = "cookie"
)

// Arg is one extracted name/value pair. For JSON and XML, Name is a
// dotted path (user.tags[0], order.item@id). For multipart file
// parts, Value and Filename both hold the client-supplied filename;
// file contents are not returned.
type Arg struct {
	Name     string
	Value    string
	Source   Source
	Filename string // multipart file parts only
}

// Limits bound extraction work and memory. Zero fields take defaults.
type Limits struct {
	MaxArgs       int // total arguments returned
	MaxNameBytes  int // per-name cap (truncated, not dropped)
	MaxValueBytes int // per-value cap (truncated, not dropped)
	MaxTotalBytes int // sum of name+value bytes returned
	MaxDepth      int // JSON/XML nesting depth
}

// DefaultLimits returns the production caps: generous enough for
// real forms and API payloads, small enough that a hostile body
// cannot turn argument extraction into a memory amplifier.
func DefaultLimits() Limits {
	return Limits{
		MaxArgs:       512,
		MaxNameBytes:  256,
		MaxValueBytes: 8192,
		MaxTotalBytes: 256 << 10,
		MaxDepth:      32,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxArgs <= 0 {
		l.MaxArgs = d.MaxArgs
	}
	if l.MaxNameBytes <= 0 {
		l.MaxNameBytes = d.MaxNameBytes
	}
	if l.MaxValueBytes <= 0 {
		l.MaxValueBytes = d.MaxValueBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	return l
}

// Result is the outcome of one extraction.
type Result struct {
	Args []Arg
	// Truncated is true when any cap (count, size, depth, total)
	// dropped or shortened data. Inspection must not assume it saw
	// the whole request when this is set.
	Truncated bool
	// ParseErrors counts body/query parse failures that were
	// recovered from (partial extraction). Zero on clean input.
	ParseErrors int
}

// Values returns every value extracted under name, across sources,
// in extraction order.
func (r Result) Values(name string) []string {
	var out []string
	for _, a := range r.Args {
		if a.Name == name {
			out = append(out, a.Value)
		}
	}
	return out
}

// Get returns the first value for name, or "" if absent.
func (r Result) Get(name string) string {
	for _, a := range r.Args {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

type extractor struct {
	limits Limits
	res    Result
	total  int
}

// add records one argument, applying caps. It reports whether
// extraction may continue (false once count/total caps are hit).
func (e *extractor) add(a Arg) bool {
	if len(e.res.Args) >= e.limits.MaxArgs {
		e.res.Truncated = true
		return false
	}
	if len(a.Name) > e.limits.MaxNameBytes {
		a.Name = a.Name[:e.limits.MaxNameBytes]
		e.res.Truncated = true
	}
	if len(a.Value) > e.limits.MaxValueBytes {
		a.Value = a.Value[:e.limits.MaxValueBytes]
		e.res.Truncated = true
	}
	if len(a.Filename) > e.limits.MaxValueBytes {
		a.Filename = a.Filename[:e.limits.MaxValueBytes]
		e.res.Truncated = true
	}
	size := len(a.Name) + len(a.Value) + len(a.Filename)
	if e.total+size > e.limits.MaxTotalBytes {
		e.res.Truncated = true
		return false
	}
	e.total += size
	e.res.Args = append(e.res.Args, a)
	return true
}

// Extract pulls arguments from rc with DefaultLimits. A nil rc
// yields an empty result.
func Extract(rc *core.RequestContext) Result {
	return ExtractWithLimits(rc, Limits{})
}

// ExtractWithLimits is Extract with caller-supplied caps.
func ExtractWithLimits(rc *core.RequestContext, limits Limits) (res Result) {
	e := &extractor{limits: limits.withDefaults()}
	// Last-resort guard: a parser bug on hostile input must degrade
	// to partial extraction, never crash the request path.
	defer func() {
		if recover() != nil {
			e.res.ParseErrors++
			e.res.Truncated = true
		}
		res = e.res
	}()
	if rc == nil {
		return e.res
	}
	if rc.BodyTruncated {
		e.res.Truncated = true
	}
	e.extractQuery(rc.Query)
	e.extractBody(rc)
	e.extractCookies(rc.Headers)
	return e.res
}

// parsePairs parses a query-string-shaped payload. Semicolons are
// treated as separators (some frameworks accept them, and Go's
// ParseQuery would silently drop such pairs — exactly what an
// attacker wants). Partial results survive bad escapes.
func (e *extractor) parsePairs(raw string, source Source) {
	if raw == "" {
		return
	}
	vals, err := url.ParseQuery(strings.ReplaceAll(raw, ";", "&"))
	if err != nil {
		e.res.ParseErrors++
	}
	names := make([]string, 0, len(vals))
	for name := range vals {
		names = append(names, name)
	}
	sort.Strings(names) // deterministic output; value order preserved
	for _, name := range names {
		for _, v := range vals[name] {
			if !e.add(Arg{Name: name, Value: v, Source: source}) {
				return
			}
		}
	}
}

func (e *extractor) extractQuery(query string) {
	e.parsePairs(strings.TrimPrefix(query, "?"), SourceQuery)
}

func (e *extractor) extractBody(rc *core.RequestContext) {
	body := rc.Body
	if len(body) == 0 {
		return
	}
	mediaType, params := mediaTypeOf(rc)
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		e.parsePairs(string(body), SourceForm)
	case mediaType == "multipart/form-data":
		e.extractMultipart(body, params["boundary"])
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		e.extractJSON(body)
	case mediaType == "application/xml" || mediaType == "text/xml" ||
		strings.HasSuffix(mediaType, "+xml"):
		e.extractXML(body)
	default:
		// Unknown or missing Content-Type: sniff the shape so a
		// mislabelled body does not slip past inspection. This is
		// over-approximation, which is safe for a WAF.
		trimmed := bytes.TrimSpace(body)
		switch {
		case len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['):
			e.extractJSON(body)
		case len(trimmed) > 0 && trimmed[0] == '<':
			e.extractXML(body)
		case bytes.Contains(body, []byte("=")):
			e.parsePairs(string(body), SourceForm)
		}
	}
}

func mediaTypeOf(rc *core.RequestContext) (string, map[string]string) {
	ct := rc.ContentType
	if ct == "" && rc.Headers != nil {
		ct = rc.Headers.Get("Content-Type")
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		// Salvage the type before the first ';' even if params are junk.
		mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
		return mediaType, nil
	}
	return mediaType, params
}

// extractJSON flattens a JSON document into path/value leaves using
// the token stream, so duplicate keys and document order survive.
// String, number and bool leaves are emitted; nulls are skipped.
func (e *extractor) extractJSON(body []byte) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if !e.jsonValue(dec, "", 0) {
		e.res.ParseErrors++
	}
}

// jsonValue consumes one JSON value. It returns false on malformed
// input (whatever was extracted before stands).
func (e *extractor) jsonValue(dec *json.Decoder, path string, depth int) bool {
	if depth > e.limits.MaxDepth {
		e.res.Truncated = true
		return e.jsonSkip(dec, depth)
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return false
				}
				key, _ := keyTok.(string)
				child := key
				if path != "" {
					child = path + "." + key
				}
				if !e.jsonValue(dec, child, depth+1) {
					return false
				}
			}
			_, err := dec.Token() // closing }
			return err == nil
		case '[':
			for i := 0; dec.More(); i++ {
				child := path + "[" + strconv.Itoa(i) + "]"
				if !e.jsonValue(dec, child, depth+1) {
					return false
				}
			}
			_, err := dec.Token() // closing ]
			return err == nil
		default:
			return false
		}
	case string:
		e.add(Arg{Name: path, Value: t, Source: SourceJSON})
	case json.Number:
		e.add(Arg{Name: path, Value: t.String(), Source: SourceJSON})
	case bool:
		e.add(Arg{Name: path, Value: strconv.FormatBool(t), Source: SourceJSON})
	case nil:
		// null leaf: nothing inspectable.
	default:
		e.add(Arg{Name: path, Value: "", Source: SourceJSON})
	}
	return true
}

// jsonSkip consumes one value without emitting, for depth-capped
// subtrees. Depth here is the real nesting, bounded by input size;
// the recursion is capped by also refusing absurd depth.
func (e *extractor) jsonSkip(dec *json.Decoder, depth int) bool {
	if depth > 10000 {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if delim, ok := tok.(json.Delim); ok && (delim == '{' || delim == '[') {
		for dec.More() {
			if delim == '{' {
				if _, err := dec.Token(); err != nil { // key
					return false
				}
			}
			if !e.jsonSkip(dec, depth+1) {
				return false
			}
		}
		_, err := dec.Token()
		return err == nil
	}
	return true
}

func (e *extractor) extractMultipart(body []byte, boundary string) {
	if boundary == "" {
		e.res.ParseErrors++
		return
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			return
		}
		if err != nil {
			e.res.ParseErrors++
			return
		}
		name := part.FormName()
		// part.FileName() strips directory components; inspection
		// wants the raw client-supplied name (../../evil.php is
		// itself a signal), so parse Content-Disposition directly.
		filename := ""
		if _, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition")); err == nil {
			filename = params["filename"]
		}
		if filename == "" {
			filename = part.FileName()
		}
		if filename != "" {
			// File part: surface the filename, discard contents
			// (bounded read so a huge part cannot stall us — the
			// body is already in memory, this just advances).
			_, _ = io.Copy(io.Discard, io.LimitReader(part, int64(e.limits.MaxValueBytes)+1))
			if !e.add(Arg{Name: name, Value: filename, Source: SourceMultipart, Filename: filename}) {
				part.Close()
				return
			}
		} else {
			value, _ := io.ReadAll(io.LimitReader(part, int64(e.limits.MaxValueBytes)+1))
			if !e.add(Arg{Name: name, Value: string(value), Source: SourceMultipart}) {
				part.Close()
				return
			}
		}
		part.Close()
	}
}

// extractXML walks the token stream best-effort: element text becomes
// an arg named by its dotted path, attributes become path@attr.
// Malformed XML yields whatever was complete before the error.
func (e *extractor) extractXML(body []byte) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	var stack []string
	var text strings.Builder
	flush := func() {
		if len(stack) == 0 {
			return
		}
		value := strings.TrimSpace(text.String())
		text.Reset()
		if value != "" {
			e.add(Arg{Name: strings.Join(stack, "."), Value: value, Source: SourceXML})
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			flush()
			return
		}
		if err != nil {
			e.res.ParseErrors++
			flush()
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			flush()
			if len(stack) >= e.limits.MaxDepth {
				e.res.Truncated = true
				// Still track the element so end tags balance, but
				// do not grow the path without bound.
				stack = append(stack, "")
			} else {
				stack = append(stack, t.Name.Local)
			}
			path := strings.Join(stack, ".")
			for _, attr := range t.Attr {
				e.add(Arg{Name: path + "@" + attr.Name.Local, Value: attr.Value, Source: SourceXML})
			}
		case xml.CharData:
			if text.Len() < e.limits.MaxValueBytes {
				text.WriteString(string(t))
			} else {
				e.res.Truncated = true
			}
		case xml.EndElement:
			flush()
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func (e *extractor) extractCookies(headers http.Header) {
	if headers == nil {
		return
	}
	for _, header := range headers["Cookie"] {
		for _, pair := range strings.Split(header, ";") {
			name, value, found := strings.Cut(strings.TrimSpace(pair), "=")
			name = strings.TrimSpace(name)
			if !found || name == "" {
				continue
			}
			value = strings.TrimSpace(value)
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
			if decoded, err := url.PathUnescape(value); err == nil {
				value = decoded
			}
			if !e.add(Arg{Name: name, Value: value, Source: SourceCookie}) {
				return
			}
		}
	}
}
