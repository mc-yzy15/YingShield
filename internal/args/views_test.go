package args

import (
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestViewsAndSchemaFields(t *testing.T) {
	rc := &core.RequestContext{
		Method:      "POST",
		Query:       "Q=42&q=43",
		ContentType: "application/json",
		Body:        []byte(`{"id":1,"id":2,"name":"ada","obj":{"x":1},"tags":[1],"flag":true,"nil":null}`),
		Headers:     http.Header{"Cookie": {"session=abc"}},
	}
	res := Extract(rc)
	if got := res.BySource(SourceQuery); len(got) != 2 || got[0].Name != "Q" {
		t.Fatalf("BySource(query) = %+v", got)
	}
	if got := res.ParamNameMap()["q"]; len(got) != 2 || got[0] != "42" || got[1] != "43" {
		t.Fatalf("ParamNameMap q = %v", got)
	}
	for _, a := range res.ParameterArgs() {
		if a.Source == SourceCookie {
			t.Fatalf("ParameterArgs leaked cookie %+v", a)
		}
	}
	if len(res.ParameterValues()) == 0 {
		t.Fatal("ParameterValues empty")
	}
	kinds := map[string]string{}
	for _, f := range res.JSONFields {
		kinds[f.Name] = f.Kind
	}
	want := map[string]string{"id": "number", "name": "string", "obj": "object", "tags": "array", "flag": "bool", "nil": "null"}
	for name, kind := range want {
		if kinds[name] != kind {
			t.Errorf("JSONFields[%s].Kind = %q, want %q", name, kinds[name], kind)
		}
	}
	bad := Extract(&core.RequestContext{Query: "x=%zz"})
	if bad.ParseErrorsBySource[SourceQuery] == 0 {
		t.Error("malformed query not attributed to query source")
	}
}

func TestJSONFieldsKeepTopLevelPathPunctuation(t *testing.T) {
	res := Extract(&core.RequestContext{
		ContentType: "application/json",
		Body:        []byte(`{"a.b":"flat","a[0]":"literal","nested":{"child":1},"items":[{"deep":2}]}`),
	})
	want := map[string]string{
		"a.b":    "string",
		"a[0]":   "string",
		"nested": "object",
		"items":  "array",
	}
	if len(res.JSONFields) != len(want) {
		t.Fatalf("JSONFields = %+v, want %d top-level fields", res.JSONFields, len(want))
	}
	for _, field := range res.JSONFields {
		if kind, ok := want[field.Name]; !ok || kind != field.Kind {
			t.Errorf("unexpected JSON field %+v", field)
		}
		delete(want, field.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing top-level fields: %v", want)
	}
}
