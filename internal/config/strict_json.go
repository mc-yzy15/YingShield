package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// maxJSONDepth bounds nesting in the config file. A legitimate
// Community config nests about five levels (zones -> sites); anything
// remotely near this limit is a generator bug or abuse, and rejecting
// it keeps the recursive scan below from being a stack-exhaustion
// vector on a 1 MiB file of opening brackets.
const maxJSONDepth = 100

// knownJSONKeys is every field name in the config format, across the
// top-level object and the nested zone/site/ai_defense objects. The
// standard decoder matches keys case-insensitively, so without this
// check a misspelled-case key such as "Panel_Token" silently takes
// effect instead of failing loudly like an unknown field does — and
// "panel_token" plus "Panel_Token" in one object would silently
// overwrite each other. Keys that match a known field only
// case-insensitively are rejected; genuinely unknown keys still fall
// through to DisallowUnknownFields.
var knownJSONKeys = map[string]bool{
	// Config
	"listen": true, "panel_listen": true, "level": true,
	"ruleset": true, "body_inspect_limit_kb": true, "zones": true,
	"challenge_secret": true, "trust_proxy": true,
	"trusted_proxy_hops": true, "panel_token": true,
	"ai_defense": true,
	// core.ZoneConfig / core.Site
	"zone": true, "sites": true, "host": true, "upstream": true,
	// AIDefenseConfig
	"enabled": true, "mode": true, "model_tier": true,
	"endpoint_discovery": true, "unknown_api_policy": true,
	"cloud_api_key": true,
}

// scanStrictJSON walks the raw config once at token level and rejects
// the shapes the standard decoder would otherwise silently absorb:
//
//   - a top-level value that is not an object (a file containing just
//     "null" used to start on defaults with zero zones: silent
//     no-protection instead of a startup failure);
//   - duplicate keys in any object, including case variants and
//     \u-escaped spellings of the same key (the decoder keeps the
//     last value, so a duplicated "panel_token" could silently clear
//     panel authentication);
//   - keys that match a known field only case-insensitively;
//   - explicit null anywhere: no config field is nullable, and the
//     decoder treats null as "leave the default", so a generator
//     writing null for a variable it failed to fill produced a
//     silently unprotected process instead of an error.
//
// It runs before the real decode, which still enforces unknown-field
// rejection and field types.
func scanStrictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("top-level value must be a JSON object, got %s", describeToken(tok))
	}
	if err := scanObjectBody(dec, "$", 1); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing data after JSON value")
		}
		return err
	}
	return nil
}

func describeToken(tok json.Token) string {
	switch tok.(type) {
	case nil:
		return "null"
	case json.Delim:
		return fmt.Sprintf("%q", string(tok.(json.Delim)))
	case string:
		return "a string"
	case float64:
		return "a number"
	case bool:
		return "a boolean"
	default:
		return fmt.Sprintf("%T", tok)
	}
}

// scanObjectBody consumes the members of an object whose opening
// brace has already been read, including the closing brace.
func scanObjectBody(dec *json.Decoder, path string, depth int) error {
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
		if first, dup := seen[folded]; dup {
			if first == key {
				return fmt.Errorf("duplicate key %q at %s (the later value would silently overwrite the earlier one)", key, path)
			}
			return fmt.Errorf("duplicate key %q at %s (already given as %q; keys are matched case-insensitively, so the later value would silently overwrite the earlier one)", key, path, first)
		}
		seen[folded] = key
		if knownJSONKeys[folded] && key != folded {
			return fmt.Errorf("key %q at %s must be spelled exactly %q (config keys are case-sensitive)", key, path, folded)
		}
		if err := scanValue(dec, path+"."+key, depth+1); err != nil {
			return err
		}
	}
	_, err := dec.Token() // closing brace
	return err
}

// scanValue consumes one JSON value, rejecting nulls and recursing
// into objects and arrays.
func scanValue(dec *json.Decoder, path string, depth int) error {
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
			return scanObjectBody(dec, path, depth)
		case '[':
			for i := 0; dec.More(); i++ {
				if err := scanValue(dec, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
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
