package crsengine

import (
	"encoding/json"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// extractedValue is one candidate string for a rule to test.
type extractedValue struct {
	variable string // canonical variable name
	key      string // collection key, "" for scalars
	value    string
}

// requestData is the per-request variable source, extracted once and
// shared by all rules.
type requestData struct {
	scalars map[string]string
	// collections: canonical name -> ordered entries
	collections map[string][]extractedValue
}

var scalarVariables = map[string]bool{
	"REQUEST_METHOD": true, "REQUEST_URI": true, "REQUEST_URI_RAW": true,
	"REQUEST_FILENAME": true, "QUERY_STRING": true, "REQUEST_BODY": true,
	"REQUEST_PROTOCOL": true, "REMOTE_ADDR": true, "REQUEST_LINE": true,
	"HTTP_USER_AGENT": true, "HTTP_HOST": true, "HTTP_REFERER": true,
	"CONTENT_TYPE": true,
}

var collectionVariables = map[string]bool{
	"ARGS": true, "ARGS_GET": true, "ARGS_POST": true,
	"ARGS_NAMES": true, "ARGS_GET_NAMES": true, "ARGS_POST_NAMES": true,
	"REQUEST_HEADERS": true, "REQUEST_HEADERS_NAMES": true,
	"REQUEST_COOKIES": true, "REQUEST_COOKIES_NAMES": true,
}

func canonicalVariable(name string) string {
	return strings.ToUpper(strings.TrimSpace(name))
}

func knownVariable(name string) bool {
	n := canonicalVariable(name)
	return scalarVariables[n] || collectionVariables[n]
}

const maxEntries = 1024

func extractRequest(rc *core.RequestContext) *requestData {
	rd := &requestData{
		scalars:     map[string]string{},
		collections: map[string][]extractedValue{},
	}
	uri := rc.Path
	if rc.Query != "" {
		uri += "?" + rc.Query
	}
	rd.scalars["REQUEST_METHOD"] = rc.Method
	rd.scalars["REQUEST_URI"] = uri
	rd.scalars["REQUEST_URI_RAW"] = uri
	rd.scalars["REQUEST_FILENAME"] = rc.Path
	rd.scalars["QUERY_STRING"] = rc.Query
	rd.scalars["REMOTE_ADDR"] = rc.ClientIP
	rd.scalars["HTTP_USER_AGENT"] = rc.UserAgent
	rd.scalars["HTTP_HOST"] = rc.Host
	rd.scalars["CONTENT_TYPE"] = rc.ContentType
	// core.RequestContext carries no protocol version; the proxy only
	// accepts HTTP/1.x and HTTP/2, both valid request lines for CRS
	// protocol rules. Without the version, 920100 fires on everything.
	rd.scalars["REQUEST_LINE"] = strings.TrimSpace(rc.Method + " " + uri + " HTTP/1.1")
	rd.scalars["REQUEST_PROTOCOL"] = "HTTP/1.1"
	if rc.Headers != nil {
		rd.scalars["HTTP_REFERER"] = rc.Headers.Get("Referer")
	}
	body := string(rc.Body)
	rd.scalars["REQUEST_BODY"] = truncate(body, maxValueBytes)

	getArgs := parseArgs(rc.Query)
	postArgs := parseBodyArgs(rc)
	rd.collections["ARGS_GET"] = entries("ARGS_GET", getArgs)
	rd.collections["ARGS_POST"] = entries("ARGS_POST", postArgs)
	all := append(append([]extractedValue{}, rd.collections["ARGS_GET"]...),
		rd.collections["ARGS_POST"]...)
	for i := range all {
		all[i].variable = "ARGS"
	}
	rd.collections["ARGS"] = all
	rd.collections["ARGS_GET_NAMES"] = nameEntries("ARGS_GET_NAMES", getArgs)
	rd.collections["ARGS_POST_NAMES"] = nameEntries("ARGS_POST_NAMES", postArgs)
	rd.collections["ARGS_NAMES"] = append(
		append([]extractedValue{}, rd.collections["ARGS_GET_NAMES"]...),
		rd.collections["ARGS_POST_NAMES"]...)
	for i := range rd.collections["ARGS_NAMES"] {
		rd.collections["ARGS_NAMES"][i].variable = "ARGS_NAMES"
	}

	{
		// Go's http server strips Host out of Header; CRS rules
		// expect REQUEST_HEADERS:Host (920280). Re-inject it.
		headersMap := rc.Headers
		if headersMap == nil {
			headersMap = http.Header{}
		}
		if rc.Host != "" && headersMap.Get("Host") == "" {
			clone := headersMap.Clone()
			clone.Set("Host", rc.Host)
			headersMap = clone
		}
		var headers, headerNames []extractedValue
		keys := make([]string, 0, len(headersMap))
		for k := range headersMap {
			keys = append(keys, k)
		}
		sort.Strings(keys) // deterministic evaluation order
		for _, k := range keys {
			headerNames = append(headerNames, extractedValue{
				variable: "REQUEST_HEADERS_NAMES", key: k, value: k})
			for _, v := range headersMap[k] {
				headers = append(headers, extractedValue{
					variable: "REQUEST_HEADERS", key: k, value: truncate(v, maxValueBytes)})
			}
		}
		rd.collections["REQUEST_HEADERS"] = capEntries(headers)
		rd.collections["REQUEST_HEADERS_NAMES"] = capEntries(headerNames)

		cookies := (&http.Request{Header: headersMap}).Cookies()
		var cookieEntries, cookieNames []extractedValue
		for _, c := range cookies {
			cookieEntries = append(cookieEntries, extractedValue{
				variable: "REQUEST_COOKIES", key: c.Name, value: truncate(c.Value, maxValueBytes)})
			cookieNames = append(cookieNames, extractedValue{
				variable: "REQUEST_COOKIES_NAMES", key: c.Name, value: c.Name})
		}
		rd.collections["REQUEST_COOKIES"] = capEntries(cookieEntries)
		rd.collections["REQUEST_COOKIES_NAMES"] = capEntries(cookieNames)
	}
	return rd
}

// values resolves a rule's variable list to candidate values,
// honouring key selection, exclusions and count mode.
func (rd *requestData) values(vars []Variable) []extractedValue {
	var out []extractedValue
	for _, v := range vars {
		name := canonicalVariable(v.Name)
		if scalar, ok := rd.scalars[name]; ok {
			if v.Count {
				n := 0
				if scalar != "" {
					n = 1
				}
				out = append(out, extractedValue{variable: name, value: strconv.Itoa(n)})
			} else {
				out = append(out, extractedValue{variable: name, value: truncate(scalar, maxValueBytes)})
			}
			continue
		}
		entries := rd.collections[name]
		excluded := map[string]bool{}
		for _, ex := range v.Exclude {
			excluded[strings.ToLower(ex)] = true
		}
		var selected []extractedValue
		for _, e := range entries {
			if v.Key != "" && !strings.EqualFold(e.key, v.Key) {
				continue
			}
			if excluded[strings.ToLower(e.key)] {
				continue
			}
			selected = append(selected, e)
		}
		if v.Count {
			out = append(out, extractedValue{variable: name, key: v.Key,
				value: strconv.Itoa(len(selected))})
			continue
		}
		out = append(out, selected...)
		if len(out) >= maxValuesPerRule {
			return out[:maxValuesPerRule]
		}
	}
	if len(out) > maxValuesPerRule {
		out = out[:maxValuesPerRule]
	}
	return out
}

func capEntries(in []extractedValue) []extractedValue {
	if len(in) > maxEntries {
		return in[:maxEntries]
	}
	return in
}

func entries(variable string, pairs []argPair) []extractedValue {
	out := make([]extractedValue, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, extractedValue{variable: variable, key: p.key,
			value: truncate(p.value, maxValueBytes)})
		if len(out) >= maxEntries {
			break
		}
	}
	return out
}

func nameEntries(variable string, pairs []argPair) []extractedValue {
	seen := map[string]bool{}
	var out []extractedValue
	for _, p := range pairs {
		if seen[p.key] {
			continue
		}
		seen[p.key] = true
		out = append(out, extractedValue{variable: variable, key: p.key, value: p.key})
		if len(out) >= maxEntries {
			break
		}
	}
	return out
}

type argPair struct{ key, value string }

// parseArgs parses a query/form string tolerantly: malformed pairs
// are kept raw rather than dropped, because CRS rules exist to catch
// exactly the malformed input a strict parser would discard.
func parseArgs(s string) []argPair {
	if s == "" {
		return nil
	}
	var out []argPair
	for _, pair := range strings.FieldsFunc(s, func(r rune) bool { return r == '&' || r == ';' }) {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		out = append(out, argPair{key: tolerantUnescape(k), value: tolerantUnescape(v)})
		if len(out) >= maxEntries {
			break
		}
	}
	return out
}

func tolerantUnescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

// parseBodyArgs extracts ARGS_POST from the body by content type:
// form-urlencoded, JSON (scalar leaves, dotted keys), multipart
// form fields. Unknown types yield no args; REQUEST_BODY still
// carries the raw body for rules that inspect it directly.
func parseBodyArgs(rc *core.RequestContext) []argPair {
	if len(rc.Body) == 0 {
		return nil
	}
	ct := rc.ContentType
	if ct == "" && rc.Headers != nil {
		ct = rc.Headers.Get("Content-Type")
	}
	media, params, _ := mime.ParseMediaType(ct)
	switch media {
	case "application/x-www-form-urlencoded":
		return parseArgs(string(rc.Body))
	case "application/json":
		var doc any
		if err := json.Unmarshal(rc.Body, &doc); err != nil {
			return nil
		}
		var out []argPair
		flattenJSON("", doc, &out, 0)
		return out
	case "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" {
			return nil
		}
		mr := multipart.NewReader(strings.NewReader(string(rc.Body)), boundary)
		var out []argPair
		for len(out) < maxEntries {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			name := part.FormName()
			if name == "" {
				continue
			}
			buf := make([]byte, maxValueBytes)
			n, _ := part.Read(buf)
			out = append(out, argPair{key: name, value: string(buf[:n])})
		}
		return out
	default:
		// No/unknown content type: if it looks like a form, parse it;
		// attackers omit content types to dodge body rules.
		if strings.Contains(string(rc.Body), "=") {
			return parseArgs(string(rc.Body))
		}
		return nil
	}
}

func flattenJSON(prefix string, v any, out *[]argPair, depth int) {
	if len(*out) >= maxEntries || depth > 16 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flattenJSON(key, t[k], out, depth+1)
		}
	case []any:
		for i, item := range t {
			flattenJSON(fmt.Sprintf("%s[%d]", prefix, i), item, out, depth+1)
		}
	case string:
		*out = append(*out, argPair{key: prefix, value: t})
	case float64:
		*out = append(*out, argPair{key: prefix, value: strconv.FormatFloat(t, 'g', -1, 64)})
	case bool:
		*out = append(*out, argPair{key: prefix, value: strconv.FormatBool(t)})
	}
}
