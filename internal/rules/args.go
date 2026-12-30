package rules

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Bounds for argument extraction: enough for real forms/JSON, small
// enough that a hostile body cannot make Inspect expensive. rc.Body
// is already capped by the proxy; these bound the parsing work.
const (
	maxArgs        = 256
	maxArgValueLen = 8192
	maxJSONDepth   = 16
	maxBodyInspect = 1 << 20
	// maxJSONTokens caps the streaming JSON walk. The body is
	// already byte-capped, but a body of nothing but "[1," mints
	// a token every two bytes; the walk stops collecting (and
	// walking) past this many tokens. Raw-body rules still see
	// the whole inspected prefix.
	maxJSONTokens = 262144
)

// requestArgs extracts CRS-style ARGS values from the request: query
// string parameters, urlencoded form fields, multipart form fields
// and file names, and JSON keys and string/number/bool values
// (best-effort, recursive, duplicate keys retained). Values are
// returned canonicalised with normalizeQuery so encoded injection
// shapes meet the same patterns as query rules.
func requestArgs(rc *core.RequestContext) []string {
	return requestArgsMode(rc, false)
}

// requestArgsRaw extracts the same values without canonicalisation
// (percent-unescaping only). Case-sensitive encodings — base64
// above all — are destroyed by lower-casing, so the encoded-
// traversal shape reads raw values.
func requestArgsRaw(rc *core.RequestContext) []string {
	return requestArgsMode(rc, true)
}

func requestArgsMode(rc *core.RequestContext, raw bool) []string {
	var out []string
	add := func(v string) {
		if len(out) >= maxArgs || v == "" {
			return
		}
		if len(v) > maxArgValueLen {
			v = v[:maxArgValueLen]
		}
		if raw {
			out = append(out, v)
		} else {
			out = append(out, normalizeQuery(v))
		}
	}

	if rc.Query != "" {
		addPairs(rc.Query, add)
	}
	if len(rc.Body) == 0 {
		return out
	}
	body := rc.Body
	if len(body) > maxBodyInspect {
		body = body[:maxBodyInspect]
	}
	mediaType, params, _ := mime.ParseMediaType(rc.ContentType)
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		addPairs(string(body), add)
	case mediaType == "multipart/form-data":
		addMultipartArgs(body, params["boundary"], add)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		addJSONArgs(body, add)
	}
	return out
}

// addPairs extracts values from a query-string-shaped payload
// (query string or urlencoded form body), one pair at a time and
// fault-tolerantly. url.ParseQuery is all-or-nothing in effect for
// a WAF: a single pair with a semicolon or a bad escape makes it
// return an error, and discarding the whole set on error lets one
// junk pair blind extraction for every valid pair beside it —
// exactly the smuggling shape ("q=x+or+1=1&note=a;b").
//
// So: pairs split on '&' AND ';' (several backend frameworks accept
// ';' as a separator, and the ones that do not still see the value
// up to it), each pair is unescaped independently, and a pair whose
// escape is malformed contributes its raw text instead of vanishing
// (normalizeQuery's decode layers still get their shot at it). A
// pair without '=' contributes itself as a value: some stacks treat
// it as a flag name, others as a bare value, and either way its
// text reaching a backend is what ARGS exists to inspect.
func addPairs(raw string, add func(string)) {
	// First pass on '&' only: the whole value, semicolons intact.
	// Splitting on ';' alone (below) loses the separator that
	// command/SQL shapes key on — q=a;id arrives as values "a"
	// and "id" and no shape sees ";id". Backends that do not
	// treat ';' as a separator receive the whole value, so
	// ARGS must contain it too.
	for rest := raw; rest != ""; {
		pair := rest
		if i := strings.IndexByte(rest, '&'); i >= 0 {
			pair, rest = rest[:i], rest[i+1:]
		} else {
			rest = ""
		}
		if !strings.Contains(pair, ";") {
			continue // second pass adds it
		}
		if i := strings.IndexByte(pair, '='); i >= 0 {
			pair = pair[i+1:]
		}
		if v, err := url.QueryUnescape(pair); err == nil {
			add(v)
		} else {
			add(pair)
		}
	}
	for raw != "" {
		pair := raw
		if i := strings.IndexAny(raw, "&;"); i >= 0 {
			pair, raw = raw[:i], raw[i+1:]
		} else {
			raw = ""
		}
		if pair == "" {
			continue
		}
		if i := strings.IndexByte(pair, '='); i >= 0 {
			pair = pair[i+1:]
		}
		if v, err := url.QueryUnescape(pair); err == nil {
			add(v)
		} else {
			add(pair)
		}
	}
}

func addMultipartArgs(body []byte, boundary string, add func(string)) {
	if boundary == "" {
		return
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := mr.NextPart()
		if err != nil {
			return
		}
		// File names are ARGS: "../../secret.txt" as an upload
		// name is a traversal payload aimed at whatever stores
		// the file, and it must meet the same rules as a form
		// field carrying it. File CONTENT stays out of ARGS
		// (arbitrary bytes; BodyContains raw matching covers
		// the shapes it has rules for).
		names := partFileNames(part)
		if len(names) == 0 {
			data, _ := io.ReadAll(io.LimitReader(part, maxArgValueLen))
			add(string(data))
		} else {
			for _, name := range names {
				add(name)
			}
		}
		part.Close()
	}
}

// partFileNames returns the raw file name(s) declared by a multipart
// part, or nil for a plain field. part.FileName() is deliberately
// not used: it returns filepath.Base(name), which strips the very
// "../../" a traversal rule needs to see. mime.ParseMediaType
// decodes the RFC 5987 filename*= form into params["filename"]
// (percent-decoded, charset applied), but when both filename= and
// filename*= are present it keeps only one — and backends disagree
// on which wins, so the plain quoted form is also pulled from the
// raw header and both are inspected.
func partFileNames(part *multipart.Part) []string {
	disposition := part.Header.Get("Content-Disposition")
	_, params, err := mime.ParseMediaType(disposition)
	var names []string
	if err == nil && params["filename"] != "" {
		names = append(names, params["filename"])
	}
	if raw := rawQuotedParam(disposition, "filename"); raw != "" &&
		(len(names) == 0 || names[0] != raw) {
		names = append(names, raw)
	}
	return names
}

// rawQuotedParam extracts a quoted-string parameter value from a
// header like `form-data; name="f"; filename="../../x"`, honouring
// backslash escapes. It matches the parameter name exactly, so
// "filename*=" (the RFC 5987 form) is not mistaken for "filename=".
func rawQuotedParam(header, name string) string {
	lower := strings.ToLower(header)
	needle := name + "=\""
	for i := 0; ; {
		j := strings.Index(lower[i:], needle)
		if j < 0 {
			return ""
		}
		j += i
		// The name must start a parameter: preceded by ';' or
		// whitespace (or be at the start), not glued to a longer
		// name like "xfilename=".
		if j == 0 || lower[j-1] == ';' || lower[j-1] == ' ' || lower[j-1] == '\t' {
			var b strings.Builder
			for k := j + len(needle); k < len(header); k++ {
				switch header[k] {
				case '\\':
					if k+1 < len(header) {
						k++
						b.WriteByte(header[k])
					}
				case '"':
					return b.String()
				default:
					b.WriteByte(header[k])
				}
			}
			return b.String() // unterminated quote: take what there is
		}
		i = j + 1
	}
}

// addJSONArgs streams the JSON body token by token, collecting
// object KEYS as well as scalar values, and retaining duplicate
// keys. Decoding into map[string]any (the obvious approach) loses
// both: keys never become ARGS, so {"../../secret.txt":"x"} sails
// past, and a duplicate key keeps only its last value, so
// {"q":"x or 1=1","q":"safe"} hides the payload from any backend
// that reads the first occurrence. The token stream sees every key
// and every value exactly as sent.
//
// The walk is iterative with an explicit container stack, so
// hostile nesting cannot grow the goroutine stack; collection
// stops past maxJSONDepth (the walk itself continues, bounded by
// maxJSONTokens, so structure tracking stays correct) and a
// malformed tail simply ends the walk with whatever prefix was
// already collected.
func addJSONArgs(body []byte, add func(string)) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	// One frame per open container. expectKey is meaningful only
	// for objects: true when the next string token is a key.
	type frame struct {
		object    bool
		expectKey bool
	}
	var stack []frame
	collect := func(v string) {
		if len(stack) <= maxJSONDepth {
			add(v)
		}
	}
	// valueDone records that a complete value (scalar or closed
	// container) just landed in the enclosing container.
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	for tokens := 0; tokens < maxJSONTokens; tokens++ {
		tok, err := dec.Token()
		if err != nil {
			return // EOF or malformed: keep the collected prefix
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, frame{object: true, expectKey: true})
			case '[':
				stack = append(stack, frame{})
			case '}', ']':
				if len(stack) == 0 {
					return // unbalanced; decoder errors next anyway
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectKey {
				collect(t) // object key
				stack[n-1].expectKey = false
			} else {
				collect(t)
				valueDone()
			}
		case json.Number:
			collect(t.String())
			valueDone()
		case bool:
			collect(strconv.FormatBool(t))
			valueDone()
		default: // nil
			valueDone()
		}
	}
}

// normalizeBody canonicalises the raw body for BodyContains matching
// with the same folding as the query (decoding, SQL comments,
// whitespace), so POSTed injection shapes match query patterns.
func normalizeBody(body []byte) string {
	if len(body) > maxBodyInspect {
		body = body[:maxBodyInspect]
	}
	return normalizeQuery(string(body))
}
