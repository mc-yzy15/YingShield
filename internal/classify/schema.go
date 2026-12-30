package classify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// This file is the positive-security (allowlist) half of the package:
// for an inventory-listed API endpoint, ValidateParams checks the
// request against the declared parameter schema instead of looking
// for attack signatures. Anything the schema does not declare is, by
// definition, not part of the endpoint's contract.
//
// Scoring policy, deliberately asymmetric:
//   - Missing required parameter, or a value of the wrong type / over
//     the length cap: a contract violation. Validation.OK is false
//     and the score is high; the pipeline may block or challenge.
//   - Undeclared parameter: scored, never a hard failure on its own.
//     Real clients send cache-busters, tracking tags and version
//     markers the schema author forgot; mass-assignment probes also
//     look exactly like that. So it accumulates risk (and stacks with
//     behaviour scoring across requests) without breaking clients.
//
// Parameter values are never copied into Reasons — only declared
// names, and undeclared names only when they are short and plainly
// safe to log.

// ParamType is the declared type of one parameter. Two vocabularies
// are accepted and normalised to the canonical forms below: this
// package's own (int/bool/float) and the OpenAPI / endpoint.Schema
// vocabulary (integer/boolean/number/object/array), so a schema
// imported from OpenAPI or learned by internal/endpoint can be fed
// to ValidateParams without a translation layer. An empty type means
// "unknown" (endpoint.Schema's convention) and checks presence only.
type ParamType string

const (
	ParamString ParamType = "string"
	ParamInt    ParamType = "int"
	ParamBool   ParamType = "bool"
	ParamFloat  ParamType = "float"
	// ParamObject / ParamArray check the container kind only; the
	// schema subset does not validate nested structure.
	ParamObject ParamType = "object"
	ParamArray  ParamType = "array"
	// ParamAnyType is the empty/unknown type: presence (and MaxLen)
	// only, no type check.
	ParamAnyType ParamType = ""
)

// normalize maps an accepted type name to its canonical form.
// ok=false for a name in neither vocabulary (a broken spec).
func (t ParamType) normalize() (canon ParamType, ok bool) {
	switch strings.ToLower(strings.TrimSpace(string(t))) {
	case "":
		return ParamAnyType, true
	case "string":
		return ParamString, true
	case "int", "integer":
		return ParamInt, true
	case "bool", "boolean":
		return ParamBool, true
	case "float", "number", "double":
		return ParamFloat, true
	case "object":
		return ParamObject, true
	case "array":
		return ParamArray, true
	}
	return "", false
}

func (t ParamType) valid() bool {
	_, ok := t.normalize()
	return ok
}

// ParamLocation says where a parameter may appear. The zero value
// (ParamAny) accepts query string or body; a parameter declared for
// one location but sent in the other counts as undeclared there (and
// missing, if required) — location confusion is a classic smuggling
// shape, so the schema is honoured strictly.
type ParamLocation string

const (
	ParamAny   ParamLocation = ""
	ParamQuery ParamLocation = "query"
	ParamBody  ParamLocation = "body"
	// ParamPath / ParamHeader / ParamCookie mirror the
	// endpoint.Schema locations. This subset collects only query and
	// body, so such parameters are declared (a same-named query/body
	// parameter still counts as location confusion) but their
	// presence/type is not checked here — a required path parameter
	// is already guaranteed by the inventory template match. Any
	// other location value is a broken spec and fails closed.
	ParamPath   ParamLocation = "path"
	ParamHeader ParamLocation = "header"
	ParamCookie ParamLocation = "cookie"
)

func (l ParamLocation) valid() bool {
	switch l {
	case ParamAny, ParamQuery, ParamBody, ParamPath, ParamHeader, ParamCookie:
		return true
	}
	return false
}

// collected reports whether ValidateParams gathers this location.
func (l ParamLocation) collected() bool {
	return l == ParamAny || l == ParamQuery || l == ParamBody
}

// ParamSpec declares one parameter of an endpoint.
type ParamSpec struct {
	Name string
	Type ParamType
	// Required parameters must be present and non-empty.
	Required bool
	// MaxLen caps the value length in bytes (for non-string types,
	// the textual/JSON representation). 0 means no explicit cap;
	// schema authors should set one for every string parameter.
	MaxLen int
	// Location restricts where the parameter may appear; ParamAny
	// (the zero value) accepts query or body.
	Location ParamLocation
}

// EndpointSpec is the parameter schema of one inventory-listed
// endpoint. The zero value declares no parameters: every parameter
// sent is undeclared (scored, not blocked).
type EndpointSpec struct {
	Params []ParamSpec
	// AllowUndeclared disables undeclared-parameter scoring for
	// endpoints that genuinely accept open-ended parameters.
	AllowUndeclared bool
}

// Validation is the outcome of ValidateParams.
type Validation struct {
	// RiskDelta is the non-negative risk contribution, 0..MaxRisk.
	RiskDelta int
	// Reasons explains the verdict for logs/panel; never reflect to
	// the client and never contains parameter values.
	Reasons []string
	// Missing lists required parameters that were absent or empty.
	Missing []string
	// Invalid lists parameters present but violating type/length,
	// sent duplicated, or otherwise malformed.
	Invalid []string
	// Undeclared lists parameters the schema does not declare.
	// Scored only; see the package scoring policy.
	Undeclared []string
}

// OK reports whether the request satisfies the contract. Undeclared
// parameters do not affect OK — they only add risk.
func (v Validation) OK() bool {
	return len(v.Missing) == 0 && len(v.Invalid) == 0
}

// Schema scoring weights, on the same 0..100 scale as Classify.
const (
	missingParamRisk    = 25
	invalidParamRisk    = 20
	undeclaredParamRisk = 5
	maxUndeclaredRisk   = 25 // cap: 5+ undeclared params is one signal
	maxParams           = 128
)

// paramValue is one observed parameter occurrence.
type paramValue struct {
	text     string // textual form (query/form value, or JSON scalar)
	kind     string // "string", "number", "bool", "null", "object", "array"
	fromJSON bool
}

// ValidateParams checks rc's query and body parameters against spec.
// Body parameters are read from a JSON object body or an
// application/x-www-form-urlencoded body, per ContentType; multipart
// bodies are not inspected by this subset and score a small
// "uninspectable" contribution when the schema declares body
// parameters. ValidateParams never mutates rc.
func ValidateParams(rc *core.RequestContext, spec EndpointSpec) Validation {
	var v Validation
	if rc == nil {
		v.RiskDelta = 80
		v.Reasons = []string{"nil request context"}
		v.Invalid = []string{"(context)"}
		return v
	}

	// Normalise type names once (integer→int, boolean→bool,
	// number→float) so every later check sees canonical forms.
	params := make([]ParamSpec, len(spec.Params))
	copy(params, spec.Params)
	spec.Params = params

	declared := make(map[string]ParamSpec, len(spec.Params))
	for i, p := range spec.Params {
		canon, typeOK := p.Type.normalize()
		if p.Name == "" || !typeOK || !p.Location.valid() || p.MaxLen < 0 {
			// A broken schema must fail closed, not wave traffic
			// through unvalidated.
			v.RiskDelta = 50
			v.Reasons = append(v.Reasons, "invalid parameter spec")
			v.Invalid = append(v.Invalid, "(spec)")
			return v
		}
		if _, dup := declared[p.Name]; dup {
			v.RiskDelta = 50
			v.Reasons = append(v.Reasons, "duplicate parameter in spec: "+safeName(p.Name))
			v.Invalid = append(v.Invalid, "(spec)")
			return v
		}
		p.Type = canon
		spec.Params[i] = p
		declared[p.Name] = p
	}

	query, body, collectRisk, collectReasons := collectParams(rc, spec)
	v.RiskDelta += collectRisk
	v.Reasons = append(v.Reasons, collectReasons...)

	// Declared parameters: presence, duplication, type, length.
	for _, p := range spec.Params {
		if !p.Location.collected() {
			// path/header/cookie: declared, but not collected by
			// this subset (see ParamPath). Never "missing" here.
			continue
		}
		var occurrences []paramValue
		if p.Location == ParamAny || p.Location == ParamQuery {
			occurrences = append(occurrences, query[p.Name]...)
		}
		if p.Location == ParamAny || p.Location == ParamBody {
			occurrences = append(occurrences, body[p.Name]...)
		}
		if len(occurrences) == 0 {
			if p.Required {
				v.Missing = append(v.Missing, p.Name)
				v.RiskDelta += missingParamRisk
				v.Reasons = append(v.Reasons, "missing required parameter: "+safeName(p.Name))
			}
			continue
		}
		if len(occurrences) > 1 && p.Type != ParamArray {
			// A scalar parameter sent twice is parameter pollution:
			// different layers pick different copies. An array
			// parameter is the exception: ?tag=a&tag=b IS the array.
			v.Invalid = append(v.Invalid, p.Name)
			v.RiskDelta += invalidParamRisk
			v.Reasons = append(v.Reasons, "duplicate parameter: "+safeName(p.Name))
			continue
		}
		for _, val := range occurrences {
			if p.Required && val.kind == "string" && val.text == "" && len(occurrences) == 1 {
				v.Missing = append(v.Missing, p.Name)
				v.RiskDelta += missingParamRisk
				v.Reasons = append(v.Reasons, "empty required parameter: "+safeName(p.Name))
				break
			}
			if why := checkValue(p, val); why != "" {
				v.Invalid = append(v.Invalid, p.Name)
				v.RiskDelta += invalidParamRisk
				v.Reasons = append(v.Reasons, fmt.Sprintf("parameter %s: %s", safeName(p.Name), why))
				break
			}
		}
	}

	// Undeclared parameters: positive model — score, don't hard-fail.
	if !spec.AllowUndeclared {
		seen := map[string]bool{}
		var names []string
		sources := []struct {
			loc    ParamLocation
			params map[string][]paramValue
		}{{ParamQuery, query}, {ParamBody, body}}
		for _, src := range sources {
			for name := range src.params {
				if seen[name] {
					continue
				}
				p, ok := declared[name]
				if ok && (p.Location == ParamAny || p.Location == src.loc) {
					continue
				}
				// Undeclared outright, or declared for the other
				// location and smuggled into this one.
				seen[name] = true
				names = append(names, name)
			}
		}
		sort.Strings(names)
		// Cap the recorded list: an attacker flooding distinct
		// parameter names must not grow Undeclared/Reasons without
		// bound. The risk contribution is already capped below.
		const maxRecordedUndeclared = 32
		undeclaredRisk := 0
		for i, name := range names {
			undeclaredRisk += undeclaredParamRisk
			if i < maxRecordedUndeclared {
				v.Undeclared = append(v.Undeclared, name)
				v.Reasons = append(v.Reasons, "undeclared parameter: "+safeName(name))
			}
		}
		if len(names) > maxRecordedUndeclared {
			v.Reasons = append(v.Reasons,
				fmt.Sprintf("and %d more undeclared parameters", len(names)-maxRecordedUndeclared))
		}
		if undeclaredRisk > maxUndeclaredRisk {
			undeclaredRisk = maxUndeclaredRisk
		}
		v.RiskDelta += undeclaredRisk
	}

	sort.Strings(v.Missing)
	sort.Strings(v.Invalid)
	sort.Strings(v.Undeclared)
	if v.RiskDelta > MaxRisk {
		v.RiskDelta = MaxRisk
	}
	if len(v.Reasons) == 0 {
		v.Reasons = []string{"parameters conform to schema"}
	}
	return v
}

// collectParams parses query and body into occurrence maps.
func collectParams(rc *core.RequestContext, spec EndpointSpec) (query, body map[string][]paramValue, risk int, reasons []string) {
	query = map[string][]paramValue{}
	body = map[string][]paramValue{}

	if rc.Query != "" {
		values, err := url.ParseQuery(rc.Query)
		if err != nil {
			// ParseQuery still returns the pairs it could read;
			// the malformed remainder is itself a signal.
			risk += 20
			reasons = append(reasons, "malformed query string")
		}
		for name, vs := range values {
			for _, s := range vs {
				query[name] = append(query[name], paramValue{text: s, kind: "string"})
			}
		}
	}

	needsBody := false
	for _, p := range spec.Params {
		if p.Location == ParamAny || p.Location == ParamBody {
			needsBody = true
			break
		}
	}
	ct := strings.ToLower(rc.ContentType)
	switch {
	case len(rc.Body) == 0:
		// Nothing to parse; required body params will read missing.
	case strings.Contains(ct, "application/json") || strings.Contains(ct, "+json"):
		parsed, err := parseJSONObject(rc.Body)
		if err != nil {
			risk += 25
			reasons = append(reasons, "malformed JSON body")
		} else {
			// Duplicate JSON keys are kept as multiple occurrences
			// so the scalar duplicate check fires: parsers disagree
			// on which copy wins, which is the pollution risk.
			body = parsed
		}
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		values, err := url.ParseQuery(string(rc.Body))
		if err != nil {
			risk += 20
			reasons = append(reasons, "malformed form body")
		}
		for name, vs := range values {
			for _, s := range vs {
				body[name] = append(body[name], paramValue{text: s, kind: "string"})
			}
		}
	case strings.Contains(ct, "multipart/form-data"):
		if needsBody {
			risk += 10
			reasons = append(reasons, "multipart body not inspected by schema subset")
		}
	default:
		if needsBody {
			risk += 15
			reasons = append(reasons, "body present with unrecognised content type")
		}
	}
	if rc.BodyTruncated && needsBody {
		risk += 15
		reasons = append(reasons, "body truncated at inspection limit; schema check partial")
	}

	total := 0
	for _, src := range []map[string][]paramValue{query, body} {
		for _, vs := range src {
			total += len(vs)
		}
	}
	if total > maxParams {
		risk += 20
		reasons = append(reasons, "excessive parameter count")
	}
	return query, body, risk, reasons
}

// parseJSONObject decodes a top-level JSON object, preserving
// duplicate keys as multiple occurrences.
func parseJSONObject(data []byte) (map[string][]paramValue, error) {
	out := map[string][]paramValue{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("top-level JSON value is not an object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("non-string object key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out[key] = append(out[key], jsonParamValue(raw))
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after JSON object")
	}
	return out, nil
}

func jsonParamValue(raw json.RawMessage) paramValue {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "null":
		return paramValue{kind: "null", fromJSON: true}
	case s == "true" || s == "false":
		return paramValue{text: s, kind: "bool", fromJSON: true}
	case strings.HasPrefix(s, "\""):
		var str string
		if err := json.Unmarshal(raw, &str); err == nil {
			return paramValue{text: str, kind: "string", fromJSON: true}
		}
		return paramValue{text: s, kind: "string", fromJSON: true}
	case strings.HasPrefix(s, "{"):
		return paramValue{text: s, kind: "object", fromJSON: true}
	case strings.HasPrefix(s, "["):
		return paramValue{text: s, kind: "array", fromJSON: true}
	default:
		return paramValue{text: s, kind: "number", fromJSON: true}
	}
}

// checkValue returns "" when val conforms to p, else a short reason.
// JSON types are honoured strictly: a JSON string "42" is not an int,
// and a JSON number is not a string. Query/form values are inherently
// textual, so they are parsed.
func checkValue(p ParamSpec, val paramValue) string {
	if p.MaxLen > 0 && len(val.text) > p.MaxLen {
		return fmt.Sprintf("value exceeds %d byte limit", p.MaxLen)
	}
	// ValidateParams already normalised; do it again so a direct
	// caller with an OpenAPI type name gets the same verdict.
	typ, _ := p.Type.normalize()
	switch typ {
	case ParamAnyType:
		// Unknown type: presence (and MaxLen above) only.
	case ParamObject, ParamArray:
		// Container kind only, no nested-structure validation. A
		// JSON scalar where an object/array was declared is a type
		// violation; a query/form value cannot carry a container,
		// so presence is all that can be checked there (repeated
		// occurrences form the array, handled by the caller).
		if val.fromJSON && val.kind != string(typ) {
			return "expected " + string(typ) + ", got JSON " + val.kind
		}
	case ParamString:
		if val.fromJSON && val.kind != "string" {
			return "expected string, got JSON " + val.kind
		}
	case ParamInt:
		if val.fromJSON && val.kind != "number" {
			return "expected int, got JSON " + val.kind
		}
		if isIntText(val.text) {
			if _, err := strconv.ParseInt(val.text, 10, 64); err != nil {
				return "int out of range"
			}
		} else if val.fromJSON {
			// JSON numbers may use exponent form (1e3); accept only
			// if exactly integral. Query text gets no such leniency.
			f, ferr := strconv.ParseFloat(val.text, 64)
			if ferr != nil || f != math.Trunc(f) || math.IsInf(f, 0) {
				return "expected int"
			}
		} else {
			return "expected int"
		}
	case ParamBool:
		if val.fromJSON {
			if val.kind != "bool" {
				return "expected bool, got JSON " + val.kind
			}
		} else if val.text != "true" && val.text != "false" &&
			val.text != "1" && val.text != "0" {
			return "expected bool"
		}
	case ParamFloat:
		if val.fromJSON && val.kind != "number" {
			return "expected float, got JSON " + val.kind
		}
		f, err := strconv.ParseFloat(val.text, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return "expected float"
		}
	}
	return ""
}

// isIntText accepts an optional minus and digits only — no leading
// '+', spaces, hex or underscores, which different parsers treat
// differently.
func isIntText(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// safeName keeps an attacker-chosen parameter name out of logs unless
// it is short and plainly safe.
func safeName(name string) string {
	if len(name) == 0 || len(name) > 64 {
		return "(invalid name)"
	}
	for _, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '[' || c == ']'
		if !ok {
			return "(invalid name)"
		}
	}
	return name
}
