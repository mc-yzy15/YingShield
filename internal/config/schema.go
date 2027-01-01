package config

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// fieldMeta is the per-field contract declared in the "config" struct
// tag. One declaration per Config field is the single source for
// strict-JSON key spelling, normalization, enum/range validation,
// panel patch/view projection and secret storage handling.
type fieldMeta struct {
	defaultVal     string
	hasDefault     bool
	normalizeTrim  bool
	normalizeLower bool
	oneOf          []string
	hint           string
	min, max       *int64
	panel          string
	secret         bool
	clamp          bool
	fill           bool
}

func (m fieldMeta) isZero() bool {
	return !m.hasDefault && !m.normalizeTrim && !m.normalizeLower &&
		len(m.oneOf) == 0 && m.hint == "" && m.min == nil && m.max == nil &&
		m.panel == "" && !m.secret && !m.clamp && !m.fill
}

type schemaField struct {
	jsonName  string
	goName    string
	index     []int // relative to the parent struct type (includes embedded hops)
	typ       reflect.Type
	node      *schemaNode
	meta      fieldMeta
	fullIndex []int // relative to Config, filled for the root traversal
	path      string
}

type schemaNode struct {
	typ     reflect.Type
	kind    reflect.Kind
	fields  map[string]*schemaField
	folded  map[string]*schemaField
	list    []*schemaField
	elem    *schemaNode
	isMap   bool
	hasMeta bool
}

func parseFieldMeta(tag string) fieldMeta {
	var m fieldMeta
	if tag == "" {
		return m
	}
	for _, part := range strings.Split(tag, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, hasValue := strings.Cut(part, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "default":
			if hasValue {
				m.defaultVal, m.hasDefault = value, true
			}
		case "normalize":
			for _, op := range strings.Split(value, ",") {
				switch strings.TrimSpace(op) {
				case "trim":
					m.normalizeTrim = true
				case "lower":
					m.normalizeLower = true
				}
			}
		case "oneof":
			for _, choice := range strings.Split(value, ",") {
				if choice = strings.TrimSpace(choice); choice != "" {
					m.oneOf = append(m.oneOf, choice)
				}
			}
		case "hint":
			m.hint = value
		case "min":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				panic(fmt.Sprintf("config: invalid schema tag %q", tag))
			}
			m.min = &n
		case "max":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				panic(fmt.Sprintf("config: invalid schema tag %q", tag))
			}
			m.max = &n
		case "panel":
			m.panel = value
		case "secret":
			m.secret = true
		case "clamp":
			m.clamp = true
		case "fill":
			m.fill = true
		default:
			panic(fmt.Sprintf("config: unknown schema tag key %q in %q", key, tag))
		}
	}
	return m
}

var (
	schemaCache   = map[reflect.Type]*schemaNode{}
	configSchema  = buildSchemaNode(reflect.TypeOf(Config{}))
	schemaPanels  = map[string]*schemaField{}
	schemaSecrets []*schemaField
)

func init() {
	collectSchemaFields(configSchema, nil, "")
}

func buildSchemaNode(t reflect.Type) *schemaNode {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if n, ok := schemaCache[t]; ok {
		return n
	}
	n := &schemaNode{typ: t, kind: t.Kind()}
	schemaCache[t] = n
	switch t.Kind() {
	case reflect.Struct:
		n.fields = map[string]*schemaField{}
		n.folded = map[string]*schemaField{}
		addSchemaFields(n, t, nil)
		for _, f := range n.list {
			if !f.meta.isZero() || (f.node != nil && f.node.hasMeta) {
				n.hasMeta = true
				break
			}
		}
	case reflect.Slice, reflect.Array:
		n.elem = buildSchemaNode(t.Elem())
		n.hasMeta = n.elem.hasMeta
	case reflect.Map:
		n.isMap = true
		n.elem = buildSchemaNode(t.Elem())
		n.hasMeta = n.elem.hasMeta
	}
	return n
}

func addSchemaFields(n *schemaNode, t reflect.Type, prefix []int) {
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.PkgPath != "" { // unexported
			continue
		}
		jsonTag := sf.Tag.Get("json")
		if jsonTag == "-" {
			continue
		}
		name, _, _ := strings.Cut(jsonTag, ",")
		if sf.Anonymous && name == "" {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				addSchemaFields(n, ft, append(append([]int{}, prefix...), i))
				continue
			}
		}
		if name == "" {
			name = sf.Name
		}
		idx := append(append([]int{}, prefix...), i)
		f := &schemaField{
			jsonName: name,
			goName:   sf.Name,
			index:    idx,
			typ:      sf.Type,
			node:     buildSchemaNode(sf.Type),
			meta:     parseFieldMeta(sf.Tag.Get("config")),
		}
		if prev, dup := n.fields[name]; dup {
			// encoding/json resolves duplicate names by depth/order;
			// the config types do not rely on that, so surface a
			// tag mistake at startup instead of silently dropping one.
			panic(fmt.Sprintf("config: duplicate JSON field %q (%s and %s)", name, prev.goName, f.goName))
		}
		n.fields[name] = f
		n.folded[strings.ToLower(name)] = f
		n.list = append(n.list, f)
	}
}

func collectSchemaFields(node *schemaNode, prefix []int, pathPrefix string) {
	if node == nil || node.kind != reflect.Struct {
		return
	}
	for _, f := range node.list {
		f.fullIndex = append(append([]int{}, prefix...), f.index...)
		if pathPrefix == "" {
			f.path = f.jsonName
		} else {
			f.path = pathPrefix + "." + f.jsonName
		}
		if f.meta.panel != "" {
			schemaPanels[f.meta.panel] = f
		}
		if f.meta.secret {
			schemaSecrets = append(schemaSecrets, f)
		}
		if f.node != nil && f.node.kind == reflect.Struct {
			collectSchemaFields(f.node, f.fullIndex, f.path)
		}
	}
}

func schemaNodeForType(t reflect.Type) *schemaNode {
	return buildSchemaNode(t)
}

func fieldByIndex(v reflect.Value, index []int, alloc bool) reflect.Value {
	for _, i := range index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				if !alloc || !v.CanSet() {
					return reflect.Value{}
				}
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct || i >= v.NumField() {
			return reflect.Value{}
		}
		v = v.Field(i)
	}
	return v
}

func schemaValue(v reflect.Value) reflect.Value {
	for v.IsValid() && v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return reflect.Value{}
		}
		v = v.Elem()
	}
	return v
}

// schemaNormalizeFields walks the tagged part of v and applies the
// normalization/default rules from the schema. Bool defaults are only
// applied when includeBoolDefaults is set (defaults construction);
// during normal validation an explicit false must stay false.
func schemaNormalizeFields(v reflect.Value, node *schemaNode, includeBoolDefaults bool) {
	if !v.IsValid() || node == nil || !node.hasMeta {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		schemaNormalizeFields(v.Elem(), node, includeBoolDefaults)
	case reflect.Struct:
		for _, f := range node.list {
			fv := fieldByIndex(v, f.index, false)
			if !fv.IsValid() {
				continue
			}
			if !f.meta.isZero() {
				normalizeScalar(fv, f.meta, includeBoolDefaults)
			}
			if f.node != nil && f.node.hasMeta {
				schemaNormalizeFields(fv, f.node, includeBoolDefaults)
			}
		}
	case reflect.Slice, reflect.Array:
		if node.elem != nil && node.elem.hasMeta {
			for i := 0; i < v.Len(); i++ {
				schemaNormalizeFields(v.Index(i), node.elem, includeBoolDefaults)
			}
		}
	case reflect.Map:
		if node.elem != nil && node.elem.hasMeta {
			iter := v.MapRange()
			for iter.Next() {
				val := iter.Value()
				if val.Kind() == reflect.Pointer && !val.IsNil() {
					schemaNormalizeFields(val.Elem(), node.elem, includeBoolDefaults)
				}
			}
		}
	}
}

func normalizeScalar(v reflect.Value, meta fieldMeta, includeBoolDefaults bool) {
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		if meta.normalizeTrim {
			s = strings.TrimSpace(s)
		}
		if meta.normalizeLower {
			s = strings.ToLower(s)
		}
		if s == "" && meta.hasDefault && (includeBoolDefaults || meta.fill) {
			s = meta.defaultVal
		}
		v.SetString(s)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v.Int() == 0 && meta.hasDefault && (includeBoolDefaults || meta.fill) {
			if n, err := strconv.ParseInt(meta.defaultVal, 10, 64); err == nil {
				v.SetInt(n)
			}
		}
	case reflect.Bool:
		if includeBoolDefaults && !v.Bool() && meta.hasDefault {
			if b, err := strconv.ParseBool(meta.defaultVal); err == nil {
				v.SetBool(b)
			}
		}
	}
}

// normalizePatchScalar applies only the normalization operations
// (trim/lower) to a patch value; defaults are not applied to patches
// because an explicit empty value must fail validation, not silently
// turn into the default preset.
func normalizePatchScalar(v reflect.Value, meta fieldMeta) {
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		if meta.normalizeTrim {
			s = strings.TrimSpace(s)
		}
		if meta.normalizeLower {
			s = strings.ToLower(s)
		}
		v.SetString(s)
	}
}

// schemaDefaults fills the default-tagged fields on a newly built
// zero value (including boolean presets).
func schemaDefaults(v reflect.Value, node *schemaNode) {
	schemaNormalizeFields(v, node, true)
}

// schemaNormalizeAndValidate normalizes and validates a standalone
// config struct (AIDefenseConfig, GeoConfig, ACMEConfig) using the
// same schema node the root Config uses.
func schemaNormalizeAndValidate(v reflect.Value, node *schemaNode, prefix string) error {
	schemaNormalizeFields(v, node, false)
	return schemaValidateFields(v, node, prefix)
}

// schemaValidateFields checks every oneof/range rule in the tagged
// part of v. prefix is the JSON path of v itself ("" for Config,
// "ai_defense" for a standalone AIDefenseConfig, ...).
func schemaValidateFields(v reflect.Value, node *schemaNode, prefix string) error {
	if !v.IsValid() || node == nil || !node.hasMeta {
		return nil
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		return schemaValidateFields(v.Elem(), node, prefix)
	}
	switch v.Kind() {
	case reflect.Struct:
		for _, f := range node.list {
			fv := fieldByIndex(v, f.index, false)
			if !fv.IsValid() {
				continue
			}
			path := f.jsonName
			if prefix != "" {
				path = prefix + "." + f.jsonName
			}
			if !f.meta.isZero() {
				if err := validateSchemaScalar(path, fv, f.meta); err != nil {
					return err
				}
			}
			if f.node != nil && f.node.hasMeta {
				if err := schemaValidateFields(fv, f.node, path); err != nil {
					return err
				}
			}
		}
	case reflect.Slice, reflect.Array:
		if node.elem != nil && node.elem.hasMeta {
			for i := 0; i < v.Len(); i++ {
				if err := schemaValidateFields(v.Index(i), node.elem, fmt.Sprintf("%s[%d]", prefix, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateSchemaScalar(path string, v reflect.Value, meta fieldMeta) error {
	v = schemaValue(v)
	if !v.IsValid() {
		return nil
	}
	if len(meta.oneOf) > 0 && v.Kind() == reflect.String {
		value := v.String()
		for _, allowed := range meta.oneOf {
			if value == allowed {
				return nil
			}
		}
		return fmt.Errorf("config: invalid %s %q (want %s%s)", path, value, joinChoices(meta.oneOf), hintSuffix(meta.hint))
	}
	if v.Kind() >= reflect.Int && v.Kind() <= reflect.Int64 {
		n := v.Int()
		if (meta.min != nil && n < *meta.min) || (meta.max != nil && n > *meta.max) {
			return fmt.Errorf("config: %s %d out of range (%s%s)", path, n, rangeDescription(meta), hintSuffix(meta.hint))
		}
	}
	return nil
}

func joinChoices(choices []string) string {
	switch len(choices) {
	case 0:
		return ""
	case 1:
		return choices[0]
	case 2:
		return choices[0] + " or " + choices[1]
	default:
		return strings.Join(choices[:len(choices)-1], ", ") + " or " + choices[len(choices)-1]
	}
}

func hintSuffix(hint string) string {
	if hint == "" {
		return ""
	}
	return "; " + hint
}

func rangeDescription(meta fieldMeta) string {
	switch {
	case meta.min != nil && meta.max != nil:
		return fmt.Sprintf("want %d-%d", *meta.min, *meta.max)
	case meta.min != nil:
		return fmt.Sprintf("want at least %d", *meta.min)
	case meta.max != nil:
		return fmt.Sprintf("want at most %d", *meta.max)
	default:
		return "invalid value"
	}
}

func schemaAllows(path, value string) bool {
	for _, f := range allSchemaFields(configSchema) {
		if f.path == path {
			for _, allowed := range f.meta.oneOf {
				if value == allowed {
					return true
				}
			}
			return false
		}
	}
	return false
}

func allSchemaFields(node *schemaNode) []*schemaField {
	var out []*schemaField
	var walk func(n *schemaNode)
	walk = func(n *schemaNode) {
		if n == nil || n.kind != reflect.Struct {
			return
		}
		for _, f := range n.list {
			out = append(out, f)
			if f.node != nil && f.node.kind == reflect.Struct {
				walk(f.node)
			}
		}
	}
	walk(node)
	return out
}

// secretFieldTargets returns every secret-tagged field of c as a
// path -> pointer map, derived from the schema instead of a hand-kept
// table. Paths match the config JSON keys (challenge_secret,
// ai_defense.cloud_api_key, acme.dns.webhook_token, ...).
func (c *Config) secretFieldTargets() map[string]*string {
	out := make(map[string]*string, len(schemaSecrets))
	root := reflect.ValueOf(c).Elem()
	for _, f := range schemaSecrets {
		fv := fieldByIndex(root, f.fullIndex, false)
		if fv.IsValid() && fv.Kind() == reflect.String && fv.CanAddr() {
			out[f.path] = fv.Addr().Interface().(*string)
		}
	}
	return out
}
