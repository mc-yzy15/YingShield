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
	"challenge_browser_signals": true, "psl_file": true,
	"rule_updates": true, "public_key": true, "channel": true, "canary_percent": true,
	"trusted_proxy_hops": true, "panel_token": true,
	"ai_defense": true,
	// core.ZoneConfig / core.Site
	"zone": true, "sites": true, "host": true, "upstream": true,
	// core.Site / core.Location nginx-semantics extension
	"upstreams": true, "locations": true, "path": true,
	"health_check": true, "interval_seconds": true,
	"failure_threshold": true, "success_threshold": true,
	"modifier": true, "url": true, "weight": true, "backup": true,
	"max_fails": true, "fail_timeout_seconds": true,
	"slow_start_seconds": true, "max_conns": true,
	"root": true, "index": true, "autoindex": true,
	"autoindex_format": true, "autoindex_localtime": true,
	"try_files": true, "return": true, "rewrites": true,
	"add_headers": true, "add_trailers": true,
	"proxy_set_headers": true, "client_max_body_bytes": true,
	"proxy_timeouts": true, "proxy": true,
	"upstream_lb": true, "upstream_hash_key": true,
	"gzip": true, "expires": true, "etag": true, "charset": true,
	"charset_types": true, "types": true, "default_type": true,
	"access_rules": true, "auth_basic": true, "satisfy": true,
	"error_pages": true, "limit_req": true, "limit_conn": true,
	"log_format": true, "access_log": true, "error_log": true,
	"server_tokens": true, "underscores_in_headers": true,
	"real_ip_header": true, "set_real_ip_from": true,
	"real_ip_recursive":             true,
	"client_header_timeout_seconds": true,
	"client_body_timeout_seconds":   true,
	"client_header_buffer_bytes":    true,
	"client_body_buffer_bytes":      true,
	"keepalive_timeout_seconds":     true, "keepalive_requests": true,
	"ssl_protocols": true, "ssl_ciphers": true, "http2": true,
	"sendfile": true, "tcp_nopush": true, "tcp_nodelay": true,
	"open_file_cache": true, "absolute_redirect": true,
	"port_in_redirect": true, "merge_slashes": true,
	// nested option objects
	"name": true, "value": true, "code": true, "text": true,
	"pattern": true, "replacement": true, "flag": true,
	"connect_seconds": true, "read_seconds": true,
	"send_seconds": true, "action": true, "cidr": true,
	"realm": true, "htpasswd_file": true, "users": true,
	"username": true, "password_hash": true, "codes": true,
	"uri": true, "response_code": true,
	"rate_per_second": true, "burst": true, "nodelay": true,
	"dry_run": true, "status_code": true, "key": true, "max": true,
	"min_length": true, "comp_level": true,
	"vary": true, "proxied": true, "disable": true,
	"http_version": true, "from": true, "to": true, "flags": true,
	"buffering": true, "request_buffering": true,
	"buffer_bytes": true, "busy_buffers_bytes": true,
	"cache": true, "cache_valid_seconds": true, "cache_key": true,
	"cache_bypass": true, "cache_no_cache": true,
	"cache_use_stale": true, "cache_min_uses": true,
	"cache_headers": true, "ignore_headers": true,
	"cache_path": true, "cache_lock": true,
	"cache_revalidate": true, "cache_background_update": true,
	"cache_convert_head": true, "cache_purge_method": true,
	"cache_max_entries": true, "cache_max_entry_bytes": true,
	"hide_headers": true, "pass_headers": true,
	"pass_request_headers": true, "pass_request_body": true,
	"set_body": true, "method": true, "ignore_client_abort": true,
	"next_upstream": true, "next_upstream_tries": true,
	"next_upstream_timeout_seconds": true, "redirects": true,
	"cookie_path": true, "cookie_domain": true,
	"cookie_flags": true, "ssl_verify": true,
	"ssl_trusted_certificate": true, "ssl_name": true,
	"ssl_server_name": true, "ssl_session_reuse": true,
	"intercept_errors": true, "bind": true, "protocol": true,
	"socket_keepalive": true, "keepalive": true,
	// AIDefenseConfig
	"enabled": true, "mode": true, "model_tier": true,
	"endpoint_discovery": true, "unknown_api_policy": true,
	"cloud_api_key": true,
	"tls_files":     true, "panel_tls": true, "cert_file": true, "key_file": true, "hostname": true,
	"alerts": true, "threshold": true, "window_seconds": true, "webhook_url": true, "webhook_token": true,
	"dns": true, "provider": true, "timeout_seconds": true,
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
