package detect

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/args"
	"github.com/mc-yzy15/YingShield/internal/core"
)

// Body/argument behavior signals. Scoring only, FP-safe by design:
// a single weak shape never scores much, strong shapes are required,
// and repetition/distinctness across the window does the heavy
// lifting. Secrets are never stored: usernames and API keys are
// FNV-hashed for distinct counting only.

const maxBodyScan = 64 << 10

// argValues is detect's view over internal/args: query and body
// parameters (form, JSON, multipart, XML) grouped by lower-cased
// name. Extraction, decoding and caps live in args; detect only
// applies its own retention shape (128 names, 8 values each, 2048
// byte values) so the behaviour scan stays bounded.
func argValues(rc *core.RequestContext, credentialAliases bool) map[string][]string {
	out := make(map[string][]string)
	boundedRC := *rc
	if len(boundedRC.Body) > maxBodyScan {
		boundedRC.Body = boundedRC.Body[:maxBodyScan]
	}
	res := args.ExtractWithLimits(&boundedRC, args.Limits{MaxArgs: 256, MaxValueBytes: 2048})
	params := res.ParameterArgs()
	for _, a := range params {
		if len(out) >= 128 {
			break
		}
		name := strings.ToLower(a.Name)
		if len(out[name]) < 8 {
			out[name] = append(out[name], truncate(a.Value, 2048))
		}
	}
	if !credentialAliases {
		return out
	}
	for _, a := range params {
		if len(out) >= 128 {
			break
		}
		if a.Source != args.SourceJSON {
			continue
		}
		name := strings.ToLower(a.Name)
		pos := strings.LastIndexByte(name, '.')
		if pos < 0 {
			continue
		}
		leaf := name[pos+1:]
		if values := out[name]; len(values) > 0 && len(out[leaf]) == 0 &&
			(slices.Contains(usernameFields, leaf) || slices.Contains(passwordFields, leaf)) {
			out[leaf] = values[:1]
		}
	}
	return out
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
