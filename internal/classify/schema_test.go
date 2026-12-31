package classify

import (
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

var userSpec = EndpointSpec{Params: []ParamSpec{
	{Name: "id", Type: ParamInt, Required: true, Location: ParamQuery},
	{Name: "verbose", Type: ParamBool, Location: ParamQuery},
	{Name: "name", Type: ParamString, Required: true, MaxLen: 32, Location: ParamBody},
	{Name: "score", Type: ParamFloat, Location: ParamBody},
}}

func jsonRC(query, body string) *core.RequestContext {
	return &core.RequestContext{
		Method: "POST", Path: "/api/users", Query: query,
		ContentType: "application/json", Body: []byte(body),
	}
}

func TestValidateRejectsJSONTrailingData(t *testing.T) {
	spec := EndpointSpec{Params: []ParamSpec{{Name: "id", Type: ParamInt, Required: true, Location: ParamBody}}}
	for _, suffix := range []string{`{"id":2}`, " garbage"} {
		t.Run(suffix, func(t *testing.T) {
			v := ValidateParams(jsonRC("", `{"id":1}`+suffix), spec)
			if v.RiskDelta != 25+missingParamRisk || len(v.Missing) != 1 || v.Missing[0] != "id" ||
				!strings.Contains(strings.Join(v.Reasons, "; "), "malformed JSON body") {
				t.Fatalf("trailing data should score 25 and leave id untrusted: %+v", v)
			}
		})
	}
}

func TestValidateScoresMalformedXML(t *testing.T) {
	spec := EndpointSpec{Params: []ParamSpec{{Name: "root.id", Type: ParamInt, Location: ParamBody}}}
	rc := jsonRC("", `<root><id>42</id><broken`)
	rc.ContentType = "application/xml"
	if v := ValidateParams(rc, spec); v.RiskDelta != 15 ||
		!strings.Contains(strings.Join(v.Reasons, "; "), "malformed XML body") {
		t.Fatalf("malformed XML should score 15: %+v", v)
	}
}

func TestValidateSniffedJSONUsesStrictKinds(t *testing.T) {
	spec := EndpointSpec{Params: []ParamSpec{{Name: "id", Type: ParamInt, Required: true, Location: ParamBody}}}
	for _, contentType := range []string{"application/json", "text/plain", ""} {
		t.Run("content-type="+contentType, func(t *testing.T) {
			for _, tc := range []struct {
				body string
				risk int
			}{
				{`{"id":"42"}`, invalidParamRisk},
				{`{"id":42}`, 0},
			} {
				rc := jsonRC("", tc.body)
				rc.ContentType = contentType
				v := ValidateParams(rc, spec)
				if v.RiskDelta != tc.risk || v.OK() != (tc.risk == 0) {
					t.Errorf("body %s: validation = %+v, want risk %d", tc.body, v, tc.risk)
				}
			}
		})
	}
}

func TestValidateConforming(t *testing.T) {
	v := ValidateParams(jsonRC("id=42&verbose=true", `{"name":"ada","score":1.5}`), userSpec)
	if !v.OK() || v.RiskDelta != 0 {
		t.Errorf("conforming: OK=%v risk=%d reasons=%v", v.OK(), v.RiskDelta, v.Reasons)
	}
	// Optional params absent is fine.
	v = ValidateParams(jsonRC("id=-7", `{"name":"ada"}`), userSpec)
	if !v.OK() || v.RiskDelta != 0 {
		t.Errorf("optional absent: OK=%v risk=%d %v", v.OK(), v.RiskDelta, v.Reasons)
	}
	// Form body works too.
	form := &core.RequestContext{Method: "POST", Path: "/api/users", Query: "id=1",
		ContentType: "application/x-www-form-urlencoded", Body: []byte("name=ada&score=2")}
	if v = ValidateParams(form, userSpec); !v.OK() || v.RiskDelta != 0 {
		t.Errorf("form: OK=%v risk=%d %v", v.OK(), v.RiskDelta, v.Reasons)
	}
}

func TestValidateMissingRequired(t *testing.T) {
	v := ValidateParams(jsonRC("", `{"score":1}`), userSpec)
	if v.OK() {
		t.Error("missing required reported OK")
	}
	if len(v.Missing) != 2 { // id and name
		t.Errorf("missing = %v, want id+name", v.Missing)
	}
	if v.RiskDelta < 2*missingParamRisk {
		t.Errorf("risk %d too low", v.RiskDelta)
	}
	// Empty string does not satisfy a required parameter.
	v = ValidateParams(jsonRC("id=1", `{"name":""}`), userSpec)
	if v.OK() || len(v.Missing) != 1 {
		t.Errorf("empty required: OK=%v missing=%v", v.OK(), v.Missing)
	}
	// JSON null does not satisfy it either.
	v = ValidateParams(jsonRC("id=1", `{"name":null}`), userSpec)
	if v.OK() {
		t.Error("null required reported OK")
	}
}

func TestValidateTypeMismatch(t *testing.T) {
	cases := []struct {
		name, query, body string
	}{
		{"int as text", "id=abc", `{"name":"ada"}`},
		{"int as float text", "id=1.5", `{"name":"ada"}`},
		{"int with plus", "id=%2B42", `{"name":"ada"}`},
		{"int overflow", "id=99999999999999999999", `{"name":"ada"}`},
		{"bool as yes", "id=1&verbose=yes", `{"name":"ada"}`},
		{"string as JSON number", "id=1", `{"name":42}`},
		{"string as JSON object", "id=1", `{"name":{"x":1}}`},
		{"float as JSON string", "id=1", `{"name":"ada","score":"high"}`},
		{"string over length cap", "id=1", `{"name":"` + strings.Repeat("a", 33) + `"}`},
	}
	for _, tc := range cases {
		v := ValidateParams(jsonRC(tc.query, tc.body), userSpec)
		if v.OK() || len(v.Invalid) == 0 {
			t.Errorf("%s: OK=%v invalid=%v reasons=%v", tc.name, v.OK(), v.Invalid, v.Reasons)
		}
		if v.RiskDelta < invalidParamRisk {
			t.Errorf("%s: risk %d too low", tc.name, v.RiskDelta)
		}
	}
	// JSON int in exponent form is integral and accepted in body.
	spec := EndpointSpec{Params: []ParamSpec{{Name: "n", Type: ParamInt, Required: true, Location: ParamBody}}}
	if v := ValidateParams(jsonRC("", `{"n":1e3}`), spec); !v.OK() {
		t.Errorf("JSON 1e3 int: %v", v.Reasons)
	}
	// But a JSON string "42" is not an int (strict positive model).
	if v := ValidateParams(jsonRC("", `{"n":"42"}`), spec); v.OK() {
		t.Error("JSON string accepted as int")
	}
}

func TestValidateUndeclaredScoredNotBlocked(t *testing.T) {
	v := ValidateParams(jsonRC("id=1&admin=true&debug=1", `{"name":"ada","role":"root"}`), userSpec)
	if !v.OK() {
		t.Errorf("undeclared params hard-failed validation: %v", v.Reasons)
	}
	if len(v.Undeclared) != 3 {
		t.Errorf("undeclared = %v, want admin/debug/role", v.Undeclared)
	}
	if v.RiskDelta != 3*undeclaredParamRisk {
		t.Errorf("risk = %d, want %d", v.RiskDelta, 3*undeclaredParamRisk)
	}
	// Cap: a flood of undeclared params is one signal, not 100 points.
	var q strings.Builder
	q.WriteString("id=1")
	for i := 0; i < 40; i++ {
		q.WriteString("&x")
		q.WriteByte(byte('a' + i%26))
		q.WriteByte(byte('0' + i/26))
		q.WriteString("=1")
	}
	v = ValidateParams(jsonRC(q.String(), `{"name":"ada"}`), userSpec)
	if v.RiskDelta > maxUndeclaredRisk {
		t.Errorf("undeclared flood risk %d exceeds cap %d", v.RiskDelta, maxUndeclaredRisk)
	}
	// AllowUndeclared turns scoring off.
	open := userSpec
	open.AllowUndeclared = true
	if v = ValidateParams(jsonRC("id=1&admin=true", `{"name":"ada"}`), open); v.RiskDelta != 0 || len(v.Undeclared) != 0 {
		t.Errorf("AllowUndeclared: risk=%d undeclared=%v", v.RiskDelta, v.Undeclared)
	}
}

func TestValidateLocationConfusion(t *testing.T) {
	// id is declared for query; sending it in the body instead is
	// both missing (required, query) and undeclared (body).
	v := ValidateParams(jsonRC("", `{"name":"ada","id":1}`), userSpec)
	if v.OK() || len(v.Missing) == 0 {
		t.Errorf("body-smuggled query param: OK=%v missing=%v", v.OK(), v.Missing)
	}
	found := false
	for _, u := range v.Undeclared {
		if u == "id" {
			found = true
		}
	}
	if !found {
		t.Errorf("id not counted undeclared in body: %v", v.Undeclared)
	}
}

func TestValidateDuplicatesAndMalformed(t *testing.T) {
	// Duplicate query parameter (pollution).
	v := ValidateParams(jsonRC("id=1&id=2", `{"name":"ada"}`), userSpec)
	if v.OK() {
		t.Error("duplicate query param accepted")
	}
	// Duplicate JSON key.
	v = ValidateParams(jsonRC("id=1", `{"name":"ada","name":"eve"}`), userSpec)
	if v.OK() {
		t.Error("duplicate JSON key accepted")
	}
	// Malformed JSON body.
	v = ValidateParams(jsonRC("id=1", `{"name":`), userSpec)
	if v.OK() || v.RiskDelta == 0 {
		t.Errorf("malformed JSON: OK=%v risk=%d", v.OK(), v.RiskDelta)
	}
	// Non-object JSON body.
	v = ValidateParams(jsonRC("id=1", `[1,2,3]`), userSpec)
	if v.OK() {
		t.Error("array JSON body accepted")
	}
	// Malformed query encoding.
	v = ValidateParams(jsonRC("id=1&x=%zz", `{"name":"ada"}`), userSpec)
	if v.RiskDelta == 0 {
		t.Error("malformed query scored 0")
	}
}

func TestValidateBrokenSpecFailsClosed(t *testing.T) {
	bad := EndpointSpec{Params: []ParamSpec{{Name: "x", Type: ParamType("date")}}}
	if v := ValidateParams(jsonRC("x=1", `{}`), bad); v.OK() || v.RiskDelta == 0 {
		t.Errorf("bad spec type: OK=%v risk=%d", v.OK(), v.RiskDelta)
	}
	dup := EndpointSpec{Params: []ParamSpec{
		{Name: "x", Type: ParamInt}, {Name: "x", Type: ParamString},
	}}
	if v := ValidateParams(jsonRC("x=1", `{}`), dup); v.OK() {
		t.Error("duplicate spec param accepted")
	}
	if v := ValidateParams(nil, userSpec); v.OK() || v.RiskDelta < SevereFloor {
		t.Errorf("nil rc: OK=%v risk=%d", v.OK(), v.RiskDelta)
	}
	// Zero spec: everything undeclared, scored but not blocked.
	v := ValidateParams(jsonRC("a=1", `{"b":2}`), EndpointSpec{})
	if !v.OK() || len(v.Undeclared) != 2 || v.RiskDelta == 0 {
		t.Errorf("zero spec: OK=%v undeclared=%v risk=%d", v.OK(), v.Undeclared, v.RiskDelta)
	}
}

// OpenAPI / endpoint.Schema vocabulary must validate identically to
// the native int/bool/float names, and object/array check presence
// plus container kind without nested validation.
func TestValidateOpenAPITypeNames(t *testing.T) {
	spec := EndpointSpec{Params: []ParamSpec{
		{Name: "id", Type: ParamType("integer"), Required: true, Location: ParamQuery},
		{Name: "verbose", Type: ParamType("boolean"), Location: ParamQuery},
		{Name: "ratio", Type: ParamType("number"), Location: ParamBody},
		{Name: "filter", Type: ParamType("object"), Required: true, Location: ParamBody},
		{Name: "tags", Type: ParamType("array"), Required: true, Location: ParamBody},
		{Name: "note", Type: ParamType(""), Location: ParamBody}, // unknown: presence only
	}}
	v := ValidateParams(jsonRC("id=42&verbose=true",
		`{"ratio":1.5,"filter":{"a":1},"tags":["x"],"note":123}`), spec)
	if !v.OK() || v.RiskDelta != 0 {
		t.Errorf("openapi vocab conforming: OK=%v risk=%d reasons=%v", v.OK(), v.RiskDelta, v.Reasons)
	}
	// Wrong types under OpenAPI names still fail.
	for name, tc := range map[string]struct{ query, body string }{
		"integer as text":  {"id=abc", `{"filter":{},"tags":[]}`},
		"boolean as yes":   {"id=1&verbose=yes", `{"filter":{},"tags":[]}`},
		"number as string": {"id=1", `{"ratio":"x","filter":{},"tags":[]}`},
		"object as string": {"id=1", `{"filter":"x","tags":[]}`},
		"array as object":  {"id=1", `{"filter":{},"tags":{}}`},
		"object missing":   {"id=1", `{"tags":[]}`},
		"array missing":    {"id=1", `{"filter":{}}`},
	} {
		if v := ValidateParams(jsonRC(tc.query, tc.body), spec); v.OK() {
			t.Errorf("%s: reported OK (%v)", name, v.Reasons)
		}
	}
	// Repeated query occurrences form an array parameter.
	arrSpec := EndpointSpec{Params: []ParamSpec{
		{Name: "tag", Type: ParamArray, Required: true, Location: ParamQuery},
	}}
	if v := ValidateParams(jsonRC("tag=a&tag=b", `{}`), arrSpec); !v.OK() || v.RiskDelta != 0 {
		t.Errorf("repeated array query param: OK=%v risk=%d %v", v.OK(), v.RiskDelta, v.Reasons)
	}
	// endpoint.Schema locations path/header/cookie are declared but
	// not collected: required ones are never "missing" here, while a
	// garbage location is a broken spec.
	locSpec := EndpointSpec{Params: []ParamSpec{
		{Name: "id", Type: ParamType("integer"), Required: true, Location: ParamPath},
		{Name: "x-token", Type: ParamString, Required: true, Location: ParamHeader},
	}}
	if v := ValidateParams(jsonRC("", `{}`), locSpec); !v.OK() || v.RiskDelta != 0 {
		t.Errorf("path/header params: OK=%v risk=%d %v", v.OK(), v.RiskDelta, v.Reasons)
	}
	badLoc := EndpointSpec{Params: []ParamSpec{
		{Name: "x", Type: ParamString, Location: ParamLocation("hedaer")},
	}}
	if v := ValidateParams(jsonRC("x=1", `{}`), badLoc); v.OK() || v.RiskDelta == 0 {
		t.Errorf("garbage location accepted: OK=%v risk=%d", v.OK(), v.RiskDelta)
	}
	// Undeclared flood: recorded list and reasons stay bounded.
	var q strings.Builder
	q.WriteString("id=1")
	for i := 0; i < 200; i++ {
		q.WriteString("&u")
		q.WriteString(strings.Repeat("x", i%7+1))
		q.WriteByte(byte('a' + i%26))
		q.WriteByte(byte('0' + (i/26)%10))
		q.WriteString("=1")
	}
	v = ValidateParams(jsonRC(q.String(), `{"name":"ada"}`), userSpec)
	if len(v.Undeclared) > 32 || len(v.Reasons) > 40 {
		t.Errorf("undeclared flood unbounded: %d names, %d reasons", len(v.Undeclared), len(v.Reasons))
	}
}
