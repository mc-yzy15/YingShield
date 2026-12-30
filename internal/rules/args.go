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
)

// requestArgs extracts CRS-style ARGS values from the request: query
// string parameters, urlencoded form fields, multipart form fields,
// and JSON string/number values (best-effort, recursive). Values are
// returned canonicalised with normalizeQuery so encoded injection
// shapes meet the same patterns as query rules.
func requestArgs(rc *core.RequestContext) []string {
	var out []string
	add := func(v string) {
		if len(out) >= maxArgs || v == "" {
			return
		}
		if len(v) > maxArgValueLen {
			v = v[:maxArgValueLen]
		}
		out = append(out, normalizeQuery(v))
	}
	addValues := func(vals url.Values) {
		for _, vs := range vals {
			for _, v := range vs {
				add(v)
			}
		}
	}

	if rc.Query != "" {
		if vals, err := url.ParseQuery(rc.Query); err == nil {
			addValues(vals)
		}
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
		if vals, err := url.ParseQuery(string(body)); err == nil {
			addValues(vals)
		}
	case mediaType == "multipart/form-data":
		addMultipartArgs(body, params["boundary"], add)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		var v any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&v); err == nil {
			collectJSONArgs(v, 0, add)
		}
	}
	return out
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
		// Only plain fields become ARGS; file parts are covered by
		// BodyContains raw matching.
		if part.FileName() == "" {
			data, _ := io.ReadAll(io.LimitReader(part, maxArgValueLen))
			add(string(data))
		}
		part.Close()
	}
}

func collectJSONArgs(v any, depth int, add func(string)) {
	if depth > maxJSONDepth {
		return
	}
	switch t := v.(type) {
	case string:
		add(t)
	case json.Number:
		add(t.String())
	case bool:
		add(strconv.FormatBool(t))
	case []any:
		for _, e := range t {
			collectJSONArgs(e, depth+1, add)
		}
	case map[string]any:
		for _, e := range t {
			collectJSONArgs(e, depth+1, add)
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
