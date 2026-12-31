package endpoint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/classify"
)

// maxOpenAPIBytes caps an imported document; endpoint inventories
// are not tens of megabytes, and the cap keeps a hostile or broken
// document from exhausting memory during decode.
const MaxOpenAPIBytes = 16 << 20
const maxOpenAPIBytes = MaxOpenAPIBytes

var openAPIVersion = regexp.MustCompile(`^3\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)*$`)

// ImportOpenAPI reads an OpenAPI 3.x JSON document and registers
// every operation under paths as a SourceOpenAPI endpoint,
// returning how many operations were imported. Only the subset the
// inventory needs is interpreted:
//
//   - servers[0].url as the base path prepended to every path
//     ("/api/v1" + "/users"; for an absolute URL only its path
//     component is used, and {variable} placeholders take their
//     declared defaults). Later servers entries are ignored.
//   - paths → path items → operations (get/put/post/delete/patch/
//     head/options/trace); path-level parameters are inherited and
//     operation-level ones override on (name, in)
//   - parameters: name, in, required, schema type/format
//   - requestBody content schemas: top-level properties become
//     body parameters with required taken from the schema; a
//     non-object body becomes a single "body" parameter
//   - local $ref into #/components/{schemas,parameters,
//     requestBodies}, resolved with a depth cap and cycle guard;
//     allOf property merging; OpenAPI 3.1 type arrays
//     (["string","null"] → "string")
//
// Unknown fields anywhere are tolerated. YAML is not supported
// (JSON only, per the standard library). A document whose openapi
// field is present but not 3.x, or absent entirely, is rejected.
// The import is atomic with respect to capacity: if the new
// endpoints cannot fit even after evicting every learned endpoint,
// nothing is imported and ErrRegistryFull is returned. Re-importing
// an existing (method, template) replaces its definition.
func (r *Registry) ImportOpenAPI(rd io.Reader) (int, error) {
	data, err := io.ReadAll(io.LimitReader(rd, maxOpenAPIBytes+1))
	if err != nil {
		return 0, fmt.Errorf("endpoint: reading OpenAPI document: %w", err)
	}
	if len(data) > maxOpenAPIBytes {
		return 0, fmt.Errorf("endpoint: OpenAPI document exceeds %d bytes", maxOpenAPIBytes)
	}
	return r.ImportOpenAPIJSON(data)
}

// ImportOpenAPIJSON is ImportOpenAPI for an in-memory document.
func (r *Registry) ImportOpenAPIJSON(data []byte) (int, error) {
	eps, err := parseOpenAPI(data)
	if err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Capacity pre-check so a too-large import changes nothing:
	// count genuinely new keys, and learned endpoints we may evict.
	newKeys, replacedLearned := 0, 0
	for _, ep := range eps {
		if old := r.endpoints[keyOf(ep.Method, ep.Path)]; old == nil {
			newKeys++
		} else if old.ep.Source == SourceLearned {
			replacedLearned++
		}
	}
	if room := r.cfg.MaxEndpoints - len(r.endpoints); newKeys > room {
		if evictable := r.learnedLRU.Len() - replacedLearned; newKeys-room > evictable {
			return 0, ErrRegistryFull
		}
	}
	if len(eps) != 0 && r.stateDir != "" {
		if err := r.saveImportsLocked(eps); err != nil {
			return 0, err
		}
	}
	for _, ep := range eps {
		if old := r.endpoints[keyOf(ep.Method, ep.Path)]; old != nil {
			r.replaceLocked(old, ep)
		}
	}
	for _, ep := range eps {
		if r.endpoints[keyOf(ep.Method, ep.Path)] == nil {
			if err := r.addLocked(ep); err != nil {
				return 0, err
			}
		}
	}
	r.dirty = r.dirty || len(eps) != 0
	return len(eps), nil
}

// --- OpenAPI document subset -------------------------------------------

type oaDocument struct {
	OpenAPI    string                     `json:"openapi"`
	Servers    []oaServer                 `json:"servers"`
	Paths      map[string]json.RawMessage `json:"paths"`
	Components oaComponents               `json:"components"`
}

type oaServer struct {
	URL       string                      `json:"url"`
	Variables map[string]oaServerVariable `json:"variables"`
}

type oaServerVariable struct {
	Default string `json:"default"`
}

// basePath extracts the path prefix declared by servers[0].url:
// "" when there is no server or it declares the root. An absolute
// URL contributes only its path; a relative one is taken as-is
// (a leading slash is added when missing). {variable}
// placeholders are replaced by their declared defaults (empty
// when undeclared), and any query/fragment is dropped.
func (doc *oaDocument) basePath() string {
	if len(doc.Servers) == 0 {
		return ""
	}
	srv := doc.Servers[0]
	u := strings.TrimSpace(srv.URL)
	for name, v := range srv.Variables {
		u = strings.ReplaceAll(u, "{"+name+"}", v.Default)
	}
	// Drop undeclared variables rather than importing a literal
	// placeholder segment that can never match real traffic.
	for {
		open := strings.IndexByte(u, '{')
		if open < 0 {
			break
		}
		end := strings.IndexByte(u[open:], '}')
		if end < 0 {
			break
		}
		u = u[:open] + u[open+end+1:]
	}
	if parsed, err := url.Parse(u); err == nil && parsed.Host != "" {
		u = parsed.Path
	} else if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if u == "" || u == "/" {
		return ""
	}
	if u[0] != '/' {
		u = "/" + u
	}
	return path.Clean(u)
}

type oaComponents struct {
	Schemas       map[string]*oaSchema    `json:"schemas"`
	Parameters    map[string]*oaParameter `json:"parameters"`
	RequestBodies map[string]*oaReqBody   `json:"requestBodies"`
}

type oaPathItem struct {
	Ref        string       `json:"$ref"` // external path items: unsupported, skipped
	Parameters []oaParamRef `json:"parameters"`
	Get        *oaOperation `json:"get"`
	Put        *oaOperation `json:"put"`
	Post       *oaOperation `json:"post"`
	Delete     *oaOperation `json:"delete"`
	Patch      *oaOperation `json:"patch"`
	Head       *oaOperation `json:"head"`
	Options    *oaOperation `json:"options"`
	Trace      *oaOperation `json:"trace"`
}

func (p *oaPathItem) operations() []struct {
	method string
	op     *oaOperation
} {
	all := []struct {
		method string
		op     *oaOperation
	}{
		{"GET", p.Get}, {"PUT", p.Put}, {"POST", p.Post},
		{"DELETE", p.Delete}, {"PATCH", p.Patch}, {"HEAD", p.Head},
		{"OPTIONS", p.Options}, {"TRACE", p.Trace},
	}
	out := all[:0]
	for _, o := range all {
		if o.op != nil {
			out = append(out, o)
		}
	}
	return out
}

type oaOperation struct {
	Parameters  []oaParamRef `json:"parameters"`
	RequestBody *oaReqBody   `json:"requestBody"`
}

// oaParamRef is a parameter object or a $ref to one.
type oaParamRef struct {
	Ref string `json:"$ref"`
	oaParameter
}

type oaParameter struct {
	Ref      string    `json:"$ref"` // set when a component parameter chains to another
	Name     string    `json:"name"`
	In       string    `json:"in"`
	Required bool      `json:"required"`
	Schema   *oaSchema `json:"schema"`
}

type oaReqBody struct {
	Ref      string                 `json:"$ref"`
	Required bool                   `json:"required"`
	Content  map[string]oaMediaType `json:"content"`
}

type oaMediaType struct {
	Schema *oaSchema `json:"schema"`
}

type oaSchema struct {
	Ref        string               `json:"$ref"`
	Type       oaType               `json:"type"`
	Format     string               `json:"format"`
	Properties map[string]*oaSchema `json:"properties"`
	Required   []string             `json:"required"`
	Items      *oaSchema            `json:"items"`
	AllOf      []*oaSchema          `json:"allOf"`
}

// oaType accepts both "string" (3.0) and ["string","null"] (3.1),
// keeping the first non-null type.
type oaType string

func (t *oaType) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*t = oaType(single)
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	for _, s := range many {
		if s != "null" && s != "" {
			*t = oaType(s)
			return nil
		}
	}
	*t = ""
	return nil
}

// parseOpenAPI turns a document into normalized endpoints, sorted
// by path then method so imports (and any evictions they trigger)
// are deterministic.
func parseOpenAPI(data []byte) ([]Endpoint, error) {
	if len(data) > MaxOpenAPIBytes {
		return nil, fmt.Errorf("endpoint: OpenAPI document exceeds %d bytes", MaxOpenAPIBytes)
	}
	var doc oaDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("endpoint: parsing OpenAPI document: %w", err)
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return nil, fmt.Errorf("endpoint: parsing OpenAPI document: trailing data after document")
	}
	if doc.OpenAPI == "" {
		return nil, fmt.Errorf("endpoint: not an OpenAPI document (missing \"openapi\" field)")
	}
	if !openAPIVersion.MatchString(doc.OpenAPI) {
		return nil, fmt.Errorf("endpoint: unsupported OpenAPI version %q (want 3.x)", doc.OpenAPI)
	}
	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	base := doc.basePath()
	var eps []Endpoint
	seen := make(map[string]bool)
	params := 0
	for _, p := range paths {
		if strings.HasPrefix(p, "x-") {
			continue
		}
		if _, err := normalizeTemplate(p); err != nil {
			return nil, err
		}
		var item oaPathItem
		if bytes.Equal(doc.Paths[p], []byte("null")) {
			return nil, fmt.Errorf("endpoint: null path item for %q", p)
		}
		if err := json.Unmarshal(doc.Paths[p], &item); err != nil {
			return nil, fmt.Errorf("endpoint: invalid path item %q: %w", p, err)
		}
		if item.Ref != "" {
			continue // external path-item refs are not resolved
		}
		full := p
		if base != "" {
			// servers[0].url is the prefix every declared path
			// lives under; without it the imported templates
			// would silently never match real traffic.
			full = base + "/" + strings.TrimPrefix(p, "/")
		}
		for _, mo := range item.operations() {
			ep, err := doc.operationEndpoint(full, mo.method, &item, mo.op)
			if err != nil {
				return nil, err
			}
			key := keyOf(ep.Method, ep.Path)
			if seen[key] {
				return nil, fmt.Errorf("endpoint: duplicate normalized operation %s %s", ep.Method, ep.Path)
			}
			seen[key] = true
			params += len(ep.Schema.Params)
			if len(eps) >= maxConfigEndpoints || params > 65536 {
				return nil, fmt.Errorf("endpoint: OpenAPI inventory exceeds operation or parameter limits")
			}
			eps = append(eps, ep)
		}
	}
	return eps, nil
}

func (doc *oaDocument) operationEndpoint(p, method string, item *oaPathItem, op *oaOperation) (Endpoint, error) {
	ep := Endpoint{Method: method, Path: p, Source: SourceOpenAPI}

	// Merge parameters: path-level first, operation-level wins on
	// (name, in); declaration order preserved for readability.
	merged := make(map[string]int) // name\x00in -> index into params
	var params []Param
	addParam := func(prm Param) {
		k := prm.Name + "\x00" + string(prm.In)
		if i, ok := merged[k]; ok {
			params[i] = prm
			return
		}
		merged[k] = len(params)
		params = append(params, prm)
	}
	for _, list := range [][]oaParamRef{item.Parameters, op.Parameters} {
		for _, ref := range list {
			resolved := doc.resolveParameter(ref, 0)
			if resolved == nil || resolved.Name == "" {
				continue
			}
			prm := Param{
				Name:     resolved.Name,
				In:       ParamLocation(resolved.In),
				Required: resolved.Required,
			}
			if s := doc.resolveSchema(resolved.Schema, 0); s != nil {
				prm.Type = string(s.Type)
				prm.Format = s.Format
			}
			if prm.In == ParamPath {
				prm.Required = true // path params are always required
			}
			addParam(prm)
		}
	}
	// Template placeholders without a declaration still get a
	// parameter entry, so the summary is complete.
	for _, name := range templateParamNames(p) {
		if _, ok := merged[name+"\x00"+string(ParamPath)]; !ok {
			addParam(Param{Name: name, In: ParamPath, Type: "string", Required: true})
		}
	}

	if op.RequestBody != nil {
		bodyParams, ctypes := doc.requestBodyParams(op.RequestBody)
		for _, prm := range bodyParams {
			addParam(prm)
		}
		ep.Schema.ContentTypes = ctypes
	}
	ep.Schema.Params = params
	return normalizeEndpoint(ep)
}

// requestBodyParams summarizes a requestBody: media types offered,
// and parameters from the preferred (JSON if present, else first
// sorted) media type's schema.
func (doc *oaDocument) requestBodyParams(rb *oaReqBody) ([]Param, []string) {
	rb = doc.resolveReqBody(rb, 0)
	if rb == nil || len(rb.Content) == 0 {
		return nil, nil
	}
	ctypes := make([]string, 0, len(rb.Content))
	for ct := range rb.Content {
		ctypes = append(ctypes, ct)
	}
	sort.Strings(ctypes)
	preferred := ctypes[0]
	for _, ct := range ctypes {
		if classify.IsJSONMediaType(strings.ToLower(ct)) {
			preferred = ct
			break
		}
	}
	schema := doc.resolveSchema(rb.Content[preferred].Schema, 0)
	if schema == nil {
		return nil, ctypes
	}
	props, required := doc.schemaProperties(schema, 0)
	if len(props) == 0 {
		typ := string(schema.Type)
		if typ == "" {
			typ = "object"
		}
		return []Param{{Name: "body", In: ParamBody, Type: typ, Required: rb.Required}}, ctypes
	}
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	params := make([]Param, 0, len(names))
	for _, name := range names {
		prop := doc.resolveSchema(props[name], 0)
		prm := Param{Name: name, In: ParamBody, Required: required[name]}
		if prop != nil {
			prm.Type = string(prop.Type)
			prm.Format = prop.Format
		}
		params = append(params, prm)
	}
	return params, ctypes
}

// schemaProperties collects object properties through $ref and
// allOf, returning them with the required-name set.
func (doc *oaDocument) schemaProperties(s *oaSchema, depth int) (map[string]*oaSchema, map[string]bool) {
	props := make(map[string]*oaSchema)
	required := make(map[string]bool)
	var walk func(s *oaSchema, depth int)
	walk = func(s *oaSchema, depth int) {
		s = doc.resolveSchema(s, depth)
		if s == nil || depth > 16 {
			return
		}
		for name, prop := range s.Properties {
			props[name] = prop
		}
		for _, name := range s.Required {
			required[name] = true
		}
		for _, sub := range s.AllOf {
			walk(sub, depth+1)
		}
	}
	walk(s, depth)
	return props, required
}

const maxRefDepth = 16

// resolveSchema follows local #/components/schemas/ refs. Cycles
// and external refs resolve to nil rather than looping or fetching.
func (doc *oaDocument) resolveSchema(s *oaSchema, depth int) *oaSchema {
	seen := make(map[string]bool)
	for s != nil && s.Ref != "" {
		if depth > maxRefDepth || seen[s.Ref] {
			return nil
		}
		seen[s.Ref] = true
		depth++
		name, ok := strings.CutPrefix(s.Ref, "#/components/schemas/")
		if !ok {
			return nil
		}
		s = doc.Components.Schemas[unescapeRefName(name)]
	}
	return s
}

// resolveParameter follows local #/components/parameters/ refs,
// including chains (a component parameter that is itself a $ref
// to another), with the same depth/cycle guards as schemas. The
// component map stores oaParameter values, so a chained ref
// arrives as a parameter whose embedded Ref field is set — see
// oaParameter.Ref.
func (doc *oaDocument) resolveParameter(ref oaParamRef, depth int) *oaParameter {
	seen := make(map[string]bool)
	for ref.Ref != "" {
		if depth > maxRefDepth || seen[ref.Ref] {
			return nil
		}
		seen[ref.Ref] = true
		depth++
		name, ok := strings.CutPrefix(ref.Ref, "#/components/parameters/")
		if !ok {
			return nil
		}
		target := doc.Components.Parameters[unescapeRefName(name)]
		if target == nil {
			return nil
		}
		ref = oaParamRef{Ref: target.Ref, oaParameter: *target}
	}
	p := ref.oaParameter
	return &p
}

func (doc *oaDocument) resolveReqBody(rb *oaReqBody, depth int) *oaReqBody {
	seen := make(map[string]bool)
	for rb != nil && rb.Ref != "" {
		if depth > maxRefDepth || seen[rb.Ref] {
			return nil
		}
		seen[rb.Ref] = true
		depth++
		name, ok := strings.CutPrefix(rb.Ref, "#/components/requestBodies/")
		if !ok {
			return nil
		}
		rb = doc.Components.RequestBodies[unescapeRefName(name)]
	}
	return rb
}

// unescapeRefName undoes JSON Pointer escaping (~1 → /, ~0 → ~).
func unescapeRefName(name string) string {
	name = strings.ReplaceAll(name, "~1", "/")
	return strings.ReplaceAll(name, "~0", "~")
}

// templateParamNames lists placeholder names in a path template.
func templateParamNames(p string) []string {
	var names []string
	for {
		open := strings.IndexByte(p, '{')
		if open < 0 {
			return names
		}
		close := strings.IndexByte(p[open:], '}')
		if close < 0 {
			return names
		}
		names = append(names, p[open+1:open+close])
		p = p[open+close+1:]
	}
}
