package crsengine

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/args"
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
	// extraction is the internal/args result the argument and
	// cookie collections were built from; its truncation score is
	// consumed by Evaluate (see Result.TruncationScore).
	extraction args.Result
	// headerDropped counts header entries/names dropped by the
	// entry cap; Evaluate scores it (headerTruncationScore) so a
	// header flood cannot push a payload header past the cap
	// silently.
	headerDropped int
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

	// Argument and cookie collections come from internal/args, the
	// shared padding-resistant extractor: retention caps keep the
	// most suspicious candidates instead of the first ones, oversized
	// values are window-truncated (head+tail) instead of prefix-cut,
	// and every cap that bites is reported in extraction for scoring.
	// SourceQuery maps to ARGS_GET, body sources (form/JSON/XML/
	// multipart) to ARGS_POST, cookies to REQUEST_COOKIES. Counts
	// therefore reflect the retained set; what was dropped is
	// scored via Result.TruncationScore, not silently forgotten.
	rd.extraction = args.Extract(rc)
	var getArgs, postArgs, cookieEntries []extractedValue
	for _, a := range rd.extraction.Args {
		switch a.Source {
		case args.SourceQuery:
			getArgs = append(getArgs, extractedValue{variable: "ARGS_GET", key: a.Name, value: a.Value})
		case args.SourceCookie:
			cookieEntries = append(cookieEntries, extractedValue{variable: "REQUEST_COOKIES", key: a.Name, value: a.Value})
		default:
			postArgs = append(postArgs, extractedValue{variable: "ARGS_POST", key: a.Name, value: a.Value})
		}
	}
	// Within a collection, suspicious values are examined first:
	// retention kept the payload, but it must not sit behind
	// hundreds of benign fillers when the CPU budget runs out.
	// Stable, so equal-suspicion values keep extraction order.
	sortBySuspicion(getArgs)
	sortBySuspicion(postArgs)
	sortBySuspicion(cookieEntries)
	rd.collections["ARGS_GET"] = getArgs
	rd.collections["ARGS_POST"] = postArgs
	all := append(append([]extractedValue{}, getArgs...), postArgs...)
	for i := range all {
		all[i].variable = "ARGS"
	}
	sortBySuspicion(all)
	rd.collections["ARGS"] = all
	rd.collections["ARGS_GET_NAMES"] = nameEntries("ARGS_GET_NAMES", getArgs)
	rd.collections["ARGS_POST_NAMES"] = nameEntries("ARGS_POST_NAMES", postArgs)
	rd.collections["ARGS_NAMES"] = append(
		append([]extractedValue{}, rd.collections["ARGS_GET_NAMES"]...),
		rd.collections["ARGS_POST_NAMES"]...)
	for i := range rd.collections["ARGS_NAMES"] {
		rd.collections["ARGS_NAMES"][i].variable = "ARGS_NAMES"
	}
	rd.collections["REQUEST_COOKIES"] = cookieEntries
	rd.collections["REQUEST_COOKIES_NAMES"] = nameEntries("REQUEST_COOKIES_NAMES", cookieEntries)
	for _, name := range []string{"ARGS_GET_NAMES", "ARGS_POST_NAMES", "ARGS_NAMES", "REQUEST_COOKIES_NAMES"} {
		sortBySuspicion(rd.collections[name])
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
					variable: "REQUEST_HEADERS", key: k, value: windowValue(v, maxValueBytes)})
			}
		}
		// Suspicion order BEFORE the entry cap: capping first (in
		// alphabetical key order) let a flood of benign A-headers
		// push a payload header past the cap unexamined and
		// unscored. Now the cap drops the least suspicious tail,
		// and the drop itself is scored via headerDropped.
		sortBySuspicion(headers)
		sortBySuspicion(headerNames)
		rd.headerDropped = droppedByCap(headers) + droppedByCap(headerNames)
		headers = capEntries(headers)
		headerNames = capEntries(headerNames)
		rd.collections["REQUEST_HEADERS"] = headers
		rd.collections["REQUEST_HEADERS_NAMES"] = headerNames

	}
	return rd
}

// resolve returns the candidate values for one variable spec,
// honouring key selection, exclusions and count mode. The engine
// caches the result per request: most rules select the same
// collections, and re-filtering them per rule was a large share of
// the old evaluation cost. The returned slice is shared and must
// not be mutated.
func (rd *requestData) resolve(v Variable) []extractedValue {
	name := canonicalVariable(v.Name)
	if scalar, ok := rd.scalars[name]; ok {
		if v.Count {
			n := 0
			if scalar != "" {
				n = 1
			}
			return []extractedValue{{variable: name, value: strconv.Itoa(n)}}
		}
		return []extractedValue{{variable: name, value: truncate(scalar, maxValueBytes)}}
	}
	entries := rd.collections[name]
	if v.Key == "" && len(v.Exclude) == 0 && !v.Count {
		return entries
	}
	var excluded map[string]bool
	if len(v.Exclude) > 0 {
		excluded = make(map[string]bool, len(v.Exclude))
		for _, ex := range v.Exclude {
			excluded[strings.ToLower(ex)] = true
		}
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
		return []extractedValue{{variable: name, key: v.Key,
			value: strconv.Itoa(len(selected))}}
	}
	return selected
}

// values resolves a rule's variable list to candidate values in
// listing order, capped at maxValuesPerRule. The engine itself
// iterates priority-ordered cached segments instead; this remains
// for tests and simple callers.
func (rd *requestData) values(vars []Variable) []extractedValue {
	var out []extractedValue
	for _, v := range vars {
		out = append(out, rd.resolve(v)...)
		if len(out) >= maxValuesPerRule {
			return out[:maxValuesPerRule]
		}
	}
	return out
}

// droppedByCap reports how many entries capEntries would drop.
func droppedByCap(in []extractedValue) int {
	if len(in) > maxEntries {
		return len(in) - maxEntries
	}
	return 0
}

// windowValue bounds a header value to n bytes keeping head and
// tail, so filler at the front of an oversized header cannot hide
// a payload at its end from header rules (a plain prefix cut
// could). The marker keeps the join from looking like contiguous
// input.
func windowValue(v string, n int) string {
	if len(v) <= n {
		return v
	}
	half := n / 2
	return v[:half] + "\n...[truncated]...\n" + v[len(v)-(n-half):]
}

func capEntries(in []extractedValue) []extractedValue {
	if len(in) > maxEntries {
		return in[:maxEntries]
	}
	return in
}

// sortBySuspicion orders entries most-suspicious first using the
// extractor's own retention priority, so the CPU budget is spent
// on the values most likely to matter. Computed once per request
// over at most a few hundred retained entries.
func sortBySuspicion(entries []extractedValue) {
	if len(entries) < 2 {
		return
	}
	type scored struct {
		entry extractedValue
		score int
	}
	pairs := make([]scored, len(entries))
	for i, e := range entries {
		pairs[i] = scored{e, args.SuspicionScore(e.key, e.value)}
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].score > pairs[j].score
	})
	for i := range pairs {
		entries[i] = pairs[i].entry
	}
}

// nameEntries derives a *_NAMES collection: one entry per distinct
// key, in first-seen order.
func nameEntries(variable string, entries []extractedValue) []extractedValue {
	seen := map[string]bool{}
	var out []extractedValue
	for _, e := range entries {
		if seen[e.key] {
			continue
		}
		seen[e.key] = true
		out = append(out, extractedValue{variable: variable, key: e.key, value: e.key})
		if len(out) >= maxEntries {
			break
		}
	}
	return out
}
