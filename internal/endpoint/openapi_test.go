package endpoint

import (
	"errors"
	"strings"
	"testing"
)

const sampleDoc = `{
  "openapi": "3.0.3",
  "info": {"title": "Acme", "version": "1.0", "x-unknown": true},
  "paths": {
    "/api/users/{id}": {
      "parameters": [
        {"name": "id", "in": "path", "required": true,
         "schema": {"type": "integer", "format": "int64"}},
        {"name": "verbose", "in": "query", "schema": {"type": "boolean"}}
      ],
      "get": {
        "summary": "fetch one user",
        "parameters": [
          {"name": "verbose", "in": "query", "required": true,
           "schema": {"type": "string"}}
        ],
        "responses": {"200": {"description": "ok"}}
      },
      "delete": {"responses": {"204": {"description": "gone"}}}
    },
    "/api/users": {
      "post": {
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {"$ref": "#/components/schemas/CreateUser"}
            }
          }
        },
        "responses": {"201": {"description": "created"}}
      }
    },
    "/api/search": {
      "get": {
        "parameters": [
          {"$ref": "#/components/parameters/PageSize"},
          {"name": "q", "in": "query", "required": true,
           "schema": {"type": ["string", "null"]}}
        ],
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/api/legacy/{thingId}/sub": {
      "get": {"responses": {"200": {"description": "ok"}}}
    }
  },
  "components": {
    "parameters": {
      "PageSize": {"name": "page_size", "in": "query",
                   "schema": {"type": "integer", "default": 20}}
    },
    "schemas": {
      "CreateUser": {
        "type": "object",
        "required": ["name", "email"],
        "properties": {
          "name":  {"type": "string"},
          "email": {"type": "string", "format": "email"},
          "age":   {"type": "integer"}
        }
      }
    }
  },
  "x-vendor-extension": {"anything": [1, 2, 3]}
}`

func paramByName(ep *Endpoint, in ParamLocation, name string) (Param, bool) {
	for _, p := range ep.Schema.Params {
		if p.In == in && p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

func TestImportOpenAPI(t *testing.T) {
	r := NewRegistry(Config{})
	n, err := r.ImportOpenAPI(strings.NewReader(sampleDoc))
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 || r.Len() != 5 {
		t.Fatalf("imported %d, Len %d, want 5/5", n, r.Len())
	}

	ep := r.Match("GET", "/api/users/42")
	if ep == nil || ep.Source != SourceOpenAPI || ep.Path != "/api/users/{id}" {
		t.Fatalf("GET user endpoint = %+v", ep)
	}
	if p, ok := paramByName(ep, ParamPath, "id"); !ok || p.Type != "integer" || p.Format != "int64" || !p.Required {
		t.Errorf("id param = %+v ok=%v", p, ok)
	}
	// Operation-level parameter overrides path-level (name, in).
	if p, ok := paramByName(ep, ParamQuery, "verbose"); !ok || p.Type != "string" || !p.Required {
		t.Errorf("verbose param = %+v ok=%v, want operation-level override", p, ok)
	}
	// DELETE inherits path-level parameters.
	del := r.Match("DELETE", "/api/users/42")
	if del == nil {
		t.Fatal("DELETE endpoint missing")
	}
	if p, ok := paramByName(del, ParamQuery, "verbose"); !ok || p.Type != "boolean" || p.Required {
		t.Errorf("DELETE verbose param = %+v ok=%v, want inherited", p, ok)
	}

	create := r.Match("POST", "/api/users")
	if create == nil {
		t.Fatal("POST /api/users missing")
	}
	for name, want := range map[string]struct {
		typ      string
		required bool
	}{
		"name":  {"string", true},
		"email": {"string", true},
		"age":   {"integer", false},
	} {
		p, ok := paramByName(create, ParamBody, name)
		if !ok || p.Type != want.typ || p.Required != want.required {
			t.Errorf("body param %s = %+v ok=%v", name, p, ok)
		}
	}
	if len(create.Schema.ContentTypes) != 1 || create.Schema.ContentTypes[0] != "application/json" {
		t.Errorf("ContentTypes = %v", create.Schema.ContentTypes)
	}

	search := r.Match("GET", "/api/search")
	if p, ok := paramByName(search, ParamQuery, "page_size"); !ok || p.Type != "integer" {
		t.Errorf("page_size ($ref param) = %+v ok=%v", p, ok)
	}
	if p, ok := paramByName(search, ParamQuery, "q"); !ok || p.Type != "string" || !p.Required {
		t.Errorf("q (3.1 type array) = %+v ok=%v", p, ok)
	}

	// Undeclared template placeholder still gets a param entry.
	legacy := r.Match("GET", "/api/legacy/abc/sub")
	if p, ok := paramByName(legacy, ParamPath, "thingId"); !ok || !p.Required {
		t.Errorf("thingId param = %+v ok=%v", p, ok)
	}

	// Re-import replaces, does not duplicate.
	if n, err := r.ImportOpenAPIJSON([]byte(sampleDoc)); err != nil || n != 5 || r.Len() != 5 {
		t.Fatalf("re-import n=%d err=%v Len=%d", n, err, r.Len())
	}
}

func TestImportOpenAPIAllOfAndArrayBody(t *testing.T) {
	doc := `{
	  "openapi": "3.1.0",
	  "paths": {
	    "/api/items": {"post": {"requestBody": {"content": {
	      "application/json": {"schema": {"allOf": [
	        {"$ref": "#/components/schemas/Base"},
	        {"type": "object", "required": ["extra"],
	         "properties": {"extra": {"type": "boolean"}}}
	      ]}}
	    }}, "responses": {}}},
	    "/api/bulk": {"post": {"requestBody": {"required": true, "content": {
	      "application/json": {"schema": {"type": "array",
	        "items": {"type": "object"}}}
	    }}, "responses": {}}}
	  },
	  "components": {"schemas": {"Base": {
	    "type": "object", "required": ["id"],
	    "properties": {"id": {"type": "string"}}
	  }}}
	}`
	r := NewRegistry(Config{})
	if _, err := r.ImportOpenAPIJSON([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	items := r.Match("POST", "/api/items")
	if p, ok := paramByName(items, ParamBody, "id"); !ok || !p.Required {
		t.Errorf("allOf base id = %+v ok=%v", p, ok)
	}
	if p, ok := paramByName(items, ParamBody, "extra"); !ok || p.Type != "boolean" || !p.Required {
		t.Errorf("allOf extra = %+v ok=%v", p, ok)
	}
	bulk := r.Match("POST", "/api/bulk")
	if p, ok := paramByName(bulk, ParamBody, "body"); !ok || p.Type != "array" || !p.Required {
		t.Errorf("array body param = %+v ok=%v", p, ok)
	}
}

func TestImportOpenAPIErrors(t *testing.T) {
	r := NewRegistry(Config{})
	for name, doc := range map[string]string{
		"not json":        `{`,
		"missing version": `{"paths": {}}`,
		"swagger 2":       `{"swagger": "2.0", "paths": {}}`,
		"version 4":       `{"openapi": "4.0", "paths": {}}`,
		"bad template":    `{"openapi": "3.0.0", "paths": {"no-slash": {"get": {"responses": {}}}}}`,
	} {
		if _, err := r.ImportOpenAPIJSON([]byte(doc)); err == nil {
			t.Errorf("%s: import succeeded, want error", name)
		}
	}
	if r.Len() != 0 {
		t.Fatalf("failed imports left %d endpoints", r.Len())
	}
	// Empty paths is a valid, empty import.
	if n, err := r.ImportOpenAPIJSON([]byte(`{"openapi":"3.0.0","paths":{}}`)); err != nil || n != 0 {
		t.Fatalf("empty import n=%d err=%v", n, err)
	}
	// Cyclic $ref must not hang or crash.
	cyclic := `{"openapi":"3.0.0","paths":{"/api/x":{"post":{
	  "requestBody":{"content":{"application/json":
	    {"schema":{"$ref":"#/components/schemas/Loop"}}}},
	  "responses":{}}}},
	  "components":{"schemas":{"Loop":{"$ref":"#/components/schemas/Loop"}}}}`
	if _, err := r.ImportOpenAPIJSON([]byte(cyclic)); err != nil {
		t.Fatalf("cyclic ref import: %v", err)
	}
}

func TestImportOpenAPICapacityAtomic(t *testing.T) {
	r := NewRegistry(Config{MaxEndpoints: 2})
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/manual"}); err != nil {
		t.Fatal(err)
	}
	// sampleDoc has 5 operations; only 1 slot free and nothing
	// evictable, so the whole import is refused.
	if _, err := r.ImportOpenAPIJSON([]byte(sampleDoc)); !errors.Is(err, ErrRegistryFull) {
		t.Fatalf("import err = %v, want ErrRegistryFull", err)
	}
	if r.Len() != 1 || r.Match("GET", "/api/users/1") != nil {
		t.Fatal("refused import partially applied")
	}
}
