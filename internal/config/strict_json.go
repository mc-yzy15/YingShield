package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// maxJSONDepth bounds nesting in the config file. A legitimate
// Community config nests about five levels (zones -> sites); anything
// remotely near this limit is a generator bug or abuse, and rejecting
// it keeps the recursive scan below from being a stack-exhaustion
// vector on a 1 MiB file of opening brackets.
const maxJSONDepth = 100

// checkedConfigJSON walks the raw config once at token level and rejects
// the shapes the standard decoder would otherwise silently absorb:
//
//   - a top-level value that is not an object (a file containing just
//     "null" used to start on defaults with zero zones: silent
//     no-protection instead of a startup failure);
//   - duplicate keys in any object, including case variants and
//     unicode-escaped spellings of the same key (the decoder keeps the
//     last value, so a duplicated "panel_token" could silently clear
//     panel authentication);
//   - keys that match a known field only case-insensitively;
//   - explicit null anywhere: no config field is nullable, and the
//     decoder treats null as "leave the default", so a generator
//     writing null for a variable it failed to fill produced a
//     silently unprotected process instead of an error.
//
// It substitutes neutral values for unused data before typed decoding.
// The decoder still enforces unknown-field rejection and field types.
func checkedConfigJSON(data []byte, presets bool) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	scan := configJSONScan{Decoder: dec, data: data, presets: presets}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("top-level value must be a JSON object, got %s", describeToken(tok))
	}
	if err := scan.scanObjectBody("$", 1, configSchema); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing data after JSON value")
		}
		return nil, err
	}
	if scan.projected != nil {
		return append(scan.projected, data[scan.last:]...), nil
	}
	return data, nil
}

type configJSONScan struct {
	*json.Decoder
	data, projected []byte
	last            int
	presets         bool
}

func describeToken(tok json.Token) string {
	switch tok.(type) {
	case nil:
		return "null"
	case json.Delim:
		return fmt.Sprintf("%q", string(tok.(json.Delim)))
	case string:
		return "a string"
	case json.Number:
		return "a number"
	case bool:
		return "a boolean"
	default:
		return fmt.Sprintf("%T", tok)
	}
}

// scanObjectBody consumes the members of an object whose opening
// brace has already been read, including the closing brace. node is
// the schema node describing the expected value: a struct enforces
// exact field spellings, a map allows arbitrary keys, and nil (an
// unknown key or a type mismatch the decoder will reject later)
// only enforces the duplicate/null rules.
func (dec *configJSONScan) scanObjectBody(path string, depth int, node *schemaNode) error {
	seen := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("object key at %s is not a string", path)
		}
		folded := strings.ToLower(key)
		if dec.presets && ignoreDecoyField(node, folded) {
			if err := dec.discardValue(depth + 1); err != nil {
				return err
			}
			continue
		}
		if first, dup := seen[folded]; dup {
			if first == key {
				return fmt.Errorf("duplicate key %q at %s (the later value would silently overwrite the earlier one)", key, path)
			}
			return fmt.Errorf("duplicate key %q at %s (already given as %q; keys are matched case-insensitively, so the later value would silently overwrite the earlier one)", key, path, first)
		}
		seen[folded] = key
		var child *schemaNode
		if node != nil && node.kind == reflect.Struct {
			if f, ok := node.fields[key]; ok {
				child = f.node
			} else if f, ok := node.folded[folded]; ok && key != f.jsonName {
				return fmt.Errorf("key %q at %s must be spelled exactly %q (config keys are case-sensitive)", key, path, f.jsonName)
			}
			// Genuinely unknown keys fall through to the decoder's
			// DisallowUnknownFields check.
		} else if node != nil && node.isMap {
			child = node.elem
		}
		if err := dec.scanValue(path+"."+key, depth+1, child); err != nil {
			return err
		}
	}
	_, err := dec.Token() // closing brace
	return err
}

func (dec *configJSONScan) discardValue(depth int) error {
	start := int(dec.InputOffset())
	for start < len(dec.data) && strings.ContainsRune(" :\t\r\n", rune(dec.data[start])) {
		start++
	}
	for nesting := 0; ; {
		if depth+nesting > maxJSONDepth {
			return fmt.Errorf("JSON nesting deeper than %d levels", maxJSONDepth)
		}
		token, err := dec.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			nesting++
		case json.Delim('}'), json.Delim(']'):
			nesting--
		}
		if nesting == 0 {
			break
		}
	}
	dec.projected = append(dec.projected, dec.data[dec.last:start]...)
	dec.projected = append(dec.projected, "null"...)
	dec.last = int(dec.InputOffset())
	return nil
}

// scanValue consumes one JSON value, rejecting nulls and recursing
// into objects and arrays.
func (dec *configJSONScan) scanValue(path string, depth int, node *schemaNode) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting deeper than %d levels at %s", maxJSONDepth, path)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case nil:
		return fmt.Errorf("null value at %s: config fields must not be null (omit the field to use its default, or give it a real value)", path)
	case json.Delim:
		switch v {
		case '{':
			return dec.scanObjectBody(path, depth, node)
		case '[':
			var elem *schemaNode
			if node != nil && (node.kind == reflect.Slice || node.kind == reflect.Array) {
				elem = node.elem
			}
			for i := 0; dec.More(); i++ {
				if err := dec.scanValue(fmt.Sprintf("%s[%d]", path, i), depth+1, elem); err != nil {
					return err
				}
			}
			_, err := dec.Token() // closing bracket
			return err
		default:
			return fmt.Errorf("unexpected %q at %s", string(v), path)
		}
	default:
		return nil // string, number, bool
	}
}
