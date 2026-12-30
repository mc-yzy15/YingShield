package endpoint

import (
	"bytes"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// IsAPIShaped reports whether a request looks like an API call, as
// opposed to a page navigation or a static asset fetch. It is a
// heuristic classifier, deliberately biased so that the two error
// directions are cheap: a false positive only means deeper
// inspection / a shadow candidate that needs repeated sightings to
// matter, while a false negative would let an unknown API slip past
// escalation. A static extension is a negative only when nothing
// else about the request is API-like or sensitive — it is never a
// hard negative, because appending ".css" to a probe is free.
//
// Decision order:
//
//  1. Sensitive filename shape (.env/.git/credentials/config/...
//     as a name token, whatever the final extension — /.env.css
//     included) is always API-shaped-suspicious: probing for
//     secret files is exactly the traffic that must escalate,
//     and dressing it in a static extension must not hide it.
//  2. Strong signals — any one is decisive, even from a browser UA
//     (SPAs call APIs from browsers), and even when the path ends
//     in a static extension (GET /api/users.css with a JSON Accept
//     is an API call in a costume, not a stylesheet):
//     - JSON request media type (application/json or any +json),
//     or a JSON-looking body on a write method
//     - Accept asking for JSON (application/json or any +json)
//     - an "api", "graphql", "rpc" or "rest" path segment, or a
//     version segment ("v1", "v2", ...) followed by more path
//     - X-Requested-With: XMLHttpRequest (XHR/fetch marker)
//     - an API-key header (X-Api-Key, Api-Key, X-Auth-Token) or a
//     Bearer Authorization token
//     Exception: a GET that is plainly a browser navigation
//     (Accept: text/html, browser UA, no JSON signal) is not
//     API-shaped even under /api/ — that is the API-docs page, not
//     an API call. (Sensitive filenames, step 1, get no such
//     exception.)
//  3. Static asset extension (.html/.css/.js/.png/.woff2/... ) on a
//     GET/HEAD with no strong signal and no sensitive name is not
//     API-shaped. It is a negative only after steps 1–2: a static
//     suffix never overrides a strong signal.
//  4. Weak signals, scored, threshold 3:
//     - XML media type or Accept (+2): SOAP/XML APIs exist
//     - form media type on a write method (+1)
//     - known non-browser client UA — curl, python-requests,
//     Go-http-client, Postman, okhttp, ... — or empty UA (+1)
//     - Accept missing, */* or application/*, i.e. not asking for
//     HTML (+1)
//     - Accept: text/html (-3), browser UA (-2)
//
// So "curl /users" (non-browser UA + */* Accept = 2) is not
// API-shaped on its own, "curl -H 'Accept: application/xml'
// /users" is, and any browser fetch to /api/... or with a JSON
// Accept is, while page navigations and asset fetches are not.
func IsAPIShaped(rc *core.RequestContext) bool {
	if rc == nil || rc.Path == "" {
		return false
	}
	method := strings.ToUpper(strings.TrimSpace(rc.Method))
	if method == "" {
		method = "GET"
	}
	segs := splitPath(cleanConcretePath(rc.Path))
	media := mediaTypeOf(rc)
	accept := headerOf(rc, "Accept")
	ua := rc.UserAgent
	if ua == "" {
		ua = headerOf(rc, "User-Agent")
	}
	browser := isBrowserUA(ua)
	acceptHTML := strings.Contains(accept, "text/html")
	acceptJSON := acceptWantsJSON(accept)
	jsonCT := isJSONMediaType(media)
	write := method != "GET" && method != "HEAD" && method != "OPTIONS"

	// 1. Sensitive filename shape, any extension.
	if hasSensitiveFilename(segs) {
		return true
	}

	// 2. Strong signals. These outrank a static extension.
	strong := jsonCT || acceptJSON || hasAPISegment(segs) ||
		strings.EqualFold(headerOf(rc, "X-Requested-With"), "XMLHttpRequest") ||
		hasAPIKeyHeader(rc) ||
		strings.HasPrefix(strings.ToLower(headerOf(rc, "Authorization")), "bearer ") ||
		(write && looksLikeJSONBody(rc.Body))
	if strong {
		// Browser navigation to e.g. /api/docs is a page view.
		if method == "GET" && acceptHTML && browser && !jsonCT && !acceptJSON {
			return false
		}
		return true
	}

	// 3. Static assets with nothing API-like about them.
	if (method == "GET" || method == "HEAD") && hasStaticExtension(segs) {
		return false
	}

	// 4. Weak signals.
	score := 0
	if media == "application/xml" || media == "text/xml" ||
		strings.Contains(accept, "application/xml") || strings.Contains(accept, "text/xml") {
		score += 2
	}
	if write && (media == "application/x-www-form-urlencoded" ||
		strings.HasPrefix(media, "multipart/form-data")) {
		score++
	}
	if ua == "" || isNonBrowserUA(ua) {
		score++
	}
	if accept == "" || strings.Contains(accept, "*/*") ||
		strings.Contains(accept, "application/*") {
		score++
	}
	if acceptHTML {
		score -= 3
	}
	if browser {
		score -= 2
	}
	return score >= 3
}

func headerOf(rc *core.RequestContext, name string) string {
	if rc.Headers == nil {
		return ""
	}
	return rc.Headers.Get(name)
}

func isJSONMediaType(media string) bool {
	return media == "application/json" || strings.HasSuffix(media, "+json") ||
		media == "application/graphql" || media == "application/x-ndjson"
}

func acceptWantsJSON(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		mt := strings.TrimSpace(part)
		if i := strings.IndexByte(mt, ';'); i >= 0 {
			mt = strings.TrimSpace(mt[:i])
		}
		if isJSONMediaType(strings.ToLower(mt)) {
			return true
		}
	}
	return false
}

// hasAPISegment reports whether the path carries an API marker
// segment: api/graphql/rpc/rest anywhere, or a version segment
// (v + digits) that is not the final segment.
func hasAPISegment(segs []string) bool {
	for i, s := range segs {
		switch strings.ToLower(s) {
		case "api", "graphql", "rpc", "rest":
			return true
		}
		if i < len(segs)-1 && isVersionSegment(s) {
			return true
		}
	}
	return false
}

func isVersionSegment(s string) bool {
	if len(s) < 2 || len(s) > 4 || (s[0] != 'v' && s[0] != 'V') {
		return false
	}
	return isAllDigits(s[1:])
}

func hasAPIKeyHeader(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	for _, name := range []string{"X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token"} {
		if rc.Headers.Get(name) != "" {
			return true
		}
	}
	return false
}

func looksLikeJSONBody(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 1 &&
		(trimmed[0] == '{' || trimmed[0] == '[')
}

// staticExtensions are file extensions served as static assets.
// ".json" is intentionally absent: a JSON document fetch is
// API-adjacent and cheap to inspect; ".xml" likewise (sitemaps are
// rare and small, XML APIs are real).
var staticExtensions = map[string]bool{
	".html": true, ".htm": true, ".css": true, ".js": true,
	".mjs": true, ".map": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
	".webp": true, ".avif": true, ".bmp": true, ".tif": true,
	".tiff": true, ".woff": true, ".woff2": true, ".ttf": true,
	".otf": true, ".eot": true, ".mp3": true, ".mp4": true,
	".webm": true, ".ogg": true, ".wav": true, ".pdf": true,
	".zip": true, ".gz": true, ".tar": true, ".txt": true,
	".md": true, ".wasm": true,
}

// sensitiveNameTokens are filename tokens that mark a secret or
// configuration file. Matching is per token (the final segment
// split on '.', '_' and '-'), so "secretary.css" and
// "configuration.css" do not match, while ".env.css",
// "wp-config.php.css", "credentials.json" and "id_rsa.txt" do.
var sensitiveNameTokens = map[string]bool{
	"env": true, "git": true, "aws": true, "ssh": true,
	"credentials": true, "credential": true,
	"secrets": true, "secret": true,
	"passwd": true, "password": true, "htpasswd": true,
	"config": true, "npmrc": true, "dockercfg": true,
	"rsa": true, "pem": true, "key": true,
}

// hasSensitiveFilename reports whether any segment is shaped like
// a sensitive file (see sensitiveNameTokens). Any segment counts,
// not just the last: /.git/config and /.env.bak are both probes.
// A lone "key"/"rsa"/"pem" token only counts in the final
// segment, where it is a filename rather than a route word
// (/api/keys/list stays an ordinary API path, judged by the
// other signals).
func hasSensitiveFilename(segs []string) bool {
	for i, seg := range segs {
		last := i == len(segs)-1
		for _, tok := range strings.FieldsFunc(strings.ToLower(seg), func(r rune) bool {
			return r == '.' || r == '_' || r == '-'
		}) {
			if !sensitiveNameTokens[tok] {
				continue
			}
			if !last && (tok == "key" || tok == "rsa" || tok == "pem") {
				continue
			}
			return true
		}
	}
	return false
}

func hasStaticExtension(segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	last := strings.ToLower(segs[len(segs)-1])
	i := strings.LastIndexByte(last, '.')
	if i <= 0 {
		return false
	}
	return staticExtensions[last[i:]]
}

// isBrowserUA matches mainstream browser user agents. It is only a
// weak negative signal: browsers call APIs too, so it never vetoes
// a strong signal.
func isBrowserUA(ua string) bool {
	if !strings.Contains(ua, "Mozilla/") {
		return false
	}
	for _, marker := range []string{
		"Chrome/", "Chromium/", "Safari/", "Firefox/", "Edg/",
		"CriOS/", "FxiOS/", "OPR/", "SamsungBrowser/",
	} {
		if strings.Contains(ua, marker) {
			return true
		}
	}
	return false
}

// nonBrowserUAMarkers are substrings identifying programmatic HTTP
// clients. Presence is a weak positive signal only.
var nonBrowserUAMarkers = []string{
	"curl/", "wget/", "python-requests", "python-httpx", "aiohttp",
	"go-http-client", "okhttp", "postmanruntime", "insomnia",
	"axios/", "node-fetch", "undici", "java/", "libwww-perl",
	"httpie", "powershell", "dart/", "alamofire", "cfnetwork",
	"apache-httpclient", "restsharp", "guzzlehttp", "reqwest",
	"httpx", "urllib", "scrapy", "bot", "spider", "crawler",
}

func isNonBrowserUA(ua string) bool {
	lower := strings.ToLower(ua)
	for _, marker := range nonBrowserUAMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
