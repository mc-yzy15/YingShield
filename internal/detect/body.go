package detect

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Body/argument behavior signals. Scoring only, FP-safe by design:
// a single weak shape never scores much, strong shapes are required,
// and repetition/distinctness across the window does the heavy
// lifting. Secrets are never stored: usernames and API keys are
// FNV-hashed for distinct counting only.

const maxBodyScan = 64 << 10

// argValues extracts argument values from query + POST body
// (form-encoded or JSON). Bounded work: body scan capped, value
// count capped.
func argValues(rc *core.RequestContext) map[string][]string {
	out := make(map[string][]string)
	add := func(k, v string) {
		if len(out) > 128 {
			return
		}
		k = strings.ToLower(k)
		if len(out[k]) < 8 {
			out[k] = append(out[k], truncate(v, 2048))
		}
	}
	if q, err := url.ParseQuery(rc.Query); err == nil {
		for k, vs := range q {
			for _, v := range vs {
				add(k, v)
			}
		}
	}
	body := rc.Body
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	if len(body) == 0 {
		return out
	}
	ct := strings.ToLower(rc.ContentType)
	switch {
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		if q, err := url.ParseQuery(string(body)); err == nil {
			for k, vs := range q {
				for _, v := range vs {
					add(k, v)
				}
			}
		}
	case strings.Contains(ct, "json"):
		var v any
		if json.Unmarshal(body, &v) == nil {
			flattenJSON("", v, add, 0)
		}
	default:
		// Unknown type: still try form shape, it is cheap and the
		// injection scan below also sees the raw text.
		if q, err := url.ParseQuery(string(body)); err == nil {
			for k, vs := range q {
				for _, v := range vs {
					add(k, v)
				}
			}
		}
	}
	return out
}

func flattenJSON(key string, v any, add func(string, string), depth int) {
	if depth > 6 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			flattenJSON(k, val, add, depth+1)
		}
	case []any:
		for _, val := range t {
			flattenJSON(key, val, add, depth+1)
		}
	case string:
		if key != "" {
			add(key, t)
		}
	}
}

// normalizeArg folds common evasion spellings before shape matching.
func normalizeArg(s string) string {
	for i := 0; i < 2; i++ {
		u, err := url.QueryUnescape(s)
		if err != nil || u == s {
			break
		}
		s = u
	}
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "/**/", " ")
	s = strings.ReplaceAll(s, "+", " ")
	// Collapse whitespace runs.
	return strings.Join(strings.Fields(s), " ")
}

var injectionShapes = []struct {
	cat      string
	patterns []string
}{
	{"sqli", []string{
		"union select", "union all select", "' or '", "\" or \"",
		"or 1=1", "or 1 = 1", "' or 1", "sleep(", "benchmark(",
		"waitfor delay", "xp_cmdshell", "information_schema",
		"extractvalue(", "updatexml(", "'; drop", "'; delete",
	}},
	{"xss", []string{
		"<script", "javascript:", "onerror=", "onload=",
		"<svg", "<iframe", "document.cookie",
	}},
	{"traversal", []string{
		"../", "..\\", "/etc/passwd", "/etc/shadow",
	}},
	{"command", []string{
		";cat ", "|cat ", "$(cat", "`cat", ";id;", "|id|",
		";whoami", "|whoami", "&&whoami", "&& id",
	}},
}

// bodySignals scores injection shapes in POST arguments. GET query
// alone is rules' territory; here body args are required so normal
// search traffic does not accumulate detect score. One category is
// weak (20: could be a security blog comment), two or more distinct
// categories in one request is an attack shape (35).
func bodySignals(rc *core.RequestContext, args map[string][]string) []signal {
	if !strings.EqualFold(rc.Method, "POST") || len(rc.Body) == 0 {
		return nil
	}
	cats := make(map[string]struct{})
	scan := func(text string) {
		n := normalizeArg(text)
		for _, shape := range injectionShapes {
			for _, p := range shape.patterns {
				if strings.Contains(n, p) {
					cats[shape.cat] = struct{}{}
					break
				}
			}
		}
	}
	for _, vs := range args {
		for _, v := range vs {
			scan(v)
		}
	}
	if len(cats) == 0 && len(rc.Body) > 0 {
		// Args unparseable (multipart/XML): scan raw text once.
		scan(string(rc.Body[:min(len(rc.Body), maxBodyScan)]))
	}
	switch {
	case len(cats) >= 2:
		return []signal{{"body-injection-shapes", 35,
			fmt.Sprintf("injection shapes in POST args across %d categories", len(cats))}}
	case len(cats) == 1:
		for c := range cats {
			return []signal{{"body-injection-shape", 20,
				fmt.Sprintf("%s injection shape in POST args", c)}}
		}
	}
	return nil
}

var usernameFields = []string{"username", "user_name", "user", "email", "login", "account", "phone", "mobile", "name"}
var passwordFields = []string{"password", "passwd", "pwd", "pass"}
var apiKeyFields = []string{"api_key", "apikey", "api-key", "access_key", "x-api-key"}

// credentialHash returns a hash of the username-ish arg, 0 if none.
func credentialHash(args map[string][]string) uint64 {
	for _, f := range usernameFields {
		if vs := args[f]; len(vs) > 0 && vs[0] != "" {
			return hashStr("cred:" + strings.ToLower(strings.TrimSpace(vs[0])))
		}
	}
	return 0
}

func hasPasswordField(args map[string][]string) bool {
	for _, f := range passwordFields {
		if _, ok := args[f]; ok {
			return true
		}
	}
	return false
}

// apiKeyHash hashes the presented API key (header or arg), 0 if none.
// A legitimate client presents one key; probing rotates many.
func apiKeyHash(rc *core.RequestContext, args map[string][]string) uint64 {
	for _, h := range []string{"X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token"} {
		if v := strings.TrimSpace(rc.Headers.Get(h)); v != "" {
			return hashStr("key:" + v)
		}
	}
	if auth := strings.TrimSpace(rc.Headers.Get("Authorization")); auth != "" {
		// Only bearer-style tokens count as API keys; Basic auth is
		// credential traffic, handled by login signals.
		if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
			return hashStr("key:" + strings.TrimSpace(auth[7:]))
		}
	}
	for _, f := range apiKeyFields {
		if vs := args[f]; len(vs) > 0 && vs[0] != "" {
			return hashStr("key:" + vs[0])
		}
	}
	return 0
}

// isLoginPost: POST to an auth-ish path or carrying password field.
func isLoginPost(rc *core.RequestContext, ev event, args map[string][]string) bool {
	if !strings.EqualFold(rc.Method, "POST") {
		return false
	}
	return ev.cat == catAuth || hasPasswordField(args)
}
