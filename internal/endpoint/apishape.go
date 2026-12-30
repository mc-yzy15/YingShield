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
//  1. Sensitive filename / disguise shape (.env/.git/credentials/
//     config/... as a name token, a dangerous inner extension, a
//     backup/config final extension, a hidden segment, an OS
//     credential path — whatever the final extension, /.env.css,
//     /shell.php.png and /proc/self/environ included) is always
//     API-shaped-suspicious: probing for secret files is exactly
//     the traffic that must escalate, and dressing it in a static
//     extension must not hide it. (Observe still refuses to LEARN
//     these shapes; shaped means escalate, not inventory.)
//  2. Strong signals — any one is decisive, even from a browser UA
//     (SPAs call APIs from browsers), and even when the path ends
//     in a static extension (GET /api/users.css with a JSON Accept
//     is an API call in a costume, not a stylesheet):
//     - API request media type (JSON/+json, GraphQL, NDJSON,
//     gRPC/protobuf, MessagePack, CBOR, SSE), or a JSON-looking
//     body on a write method
//     - Accept asking for an API media type
//     - an "api", "graphql", "rpc", "rest", "trpc", "ajax" or
//     "openapi" path segment, or a version segment ("v1", "v2",
//     ...) followed by more path
//     - a .json/.ndjson/.graphql endpoint extension, or an api.*
//     host with an extensionless path
//     - X-Requested-With: XMLHttpRequest (XHR/fetch marker), a
//     Sec-Fetch fetch marker, a WebSocket Upgrade or a
//     method-override header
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
	// Media types are case-insensitive; "Application/XML" and
	// "TEXT/HTML" must score exactly like their lower-case forms.
	accept := strings.ToLower(headerOf(rc, "Accept"))
	ua := rc.UserAgent
	if ua == "" {
		ua = headerOf(rc, "User-Agent")
	}
	browser := isBrowserUA(ua)
	acceptHTML := strings.Contains(accept, "text/html")
	acceptJSON := acceptWantsAPI(accept)
	jsonCT := isAPIMediaType(media)
	write := method != "GET" && method != "HEAD" && method != "OPTIONS"

	// 1. Sensitive filename / disguise shape, any extension:
	// /.env.css, /shell.php.png, /db.sql.css, /app.js.bak,
	// /etc/passwd, /proc/self/environ. A static suffix on a
	// dangerous file is a costume, not an asset.
	if hasSensitiveFilename(segs) || hasDisguiseShape(segs) {
		return true
	}

	// 2. Strong signals. These outrank a static extension.
	strong := jsonCT || acceptJSON || hasAPISegment(segs) ||
		hasAPIExtension(segs) || isAPIHostExtensionless(rc, segs) ||
		strings.EqualFold(headerOf(rc, "X-Requested-With"), "XMLHttpRequest") ||
		hasAPIKeyHeader(rc) || isFetchSignal(rc) ||
		strings.HasPrefix(strings.ToLower(headerOf(rc, "Authorization")), "bearer ") ||
		(write && looksLikeJSONBody(rc.Body))
	if strong {
		// Browser navigation to e.g. /api/docs is a page view.
		// A fetch/XHR/WebSocket marker voids the exception: a
		// navigation never sends one, whatever Accept claims.
		if method == "GET" && acceptHTML && browser && !jsonCT && !acceptJSON &&
			!isFetchSignal(rc) {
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

// isAPIMediaType extends isJSONMediaType with the non-JSON API
// media types: gRPC/protobuf, MessagePack, CBOR and SSE. A
// request speaking one of these is never a page navigation.
func isAPIMediaType(media string) bool {
	if isJSONMediaType(media) {
		return true
	}
	switch media {
	case "application/grpc", "application/grpc+proto",
		"application/protobuf", "application/x-protobuf",
		"application/msgpack", "application/x-msgpack",
		"application/cbor", "text/event-stream",
		"application/x-ndjson", "application/ndjson":
		return true
	}
	return strings.HasPrefix(media, "application/grpc+") ||
		strings.HasSuffix(media, "+protobuf")
}

func acceptWantsAPI(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		mt := strings.TrimSpace(part)
		if i := strings.IndexByte(mt, ';'); i >= 0 {
			mt = strings.TrimSpace(mt[:i])
		}
		if isAPIMediaType(strings.ToLower(mt)) {
			return true
		}
	}
	return false
}

// hasAPISegment reports whether the path carries an API marker
// segment: api/graphql/rpc/rest/trpc/ajax/openapi anywhere, or a
// version segment (v + digits) that is not the final segment.
// (trpc/ajax/openapi were classify-strong but missing here, so
// curl /trpc/users scored as a page for learning/escalation.)
func hasAPISegment(segs []string) bool {
	for i, s := range segs {
		switch strings.ToLower(s) {
		case "api", "graphql", "rpc", "rest", "trpc", "ajax", "openapi":
			return true
		}
		if i < len(segs)-1 && isVersionSegment(s) {
			return true
		}
	}
	return false
}

// hasAPIExtension reports a JSON/API endpoint extension on the
// final segment: /admin/users.json from curl used to score only
// the two weak signals and miss the threshold.
func hasAPIExtension(segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	last := strings.ToLower(segs[len(segs)-1])
	i := strings.LastIndexByte(last, '.')
	if i <= 0 {
		return false
	}
	switch last[i+1:] {
	case "json", "jsonapi", "ndjson", "jsonl", "graphql", "gql":
		return true
	}
	return false
}

// isAPIHostExtensionless reports an api.* host serving an
// extensionless path — the whole host is the API marker.
func isAPIHostExtensionless(rc *core.RequestContext, segs []string) bool {
	if !strings.HasPrefix(strings.ToLower(rc.Host), "api.") || len(segs) == 0 {
		return false
	}
	return !strings.Contains(segs[len(segs)-1], ".")
}

// isFetchSignal reports fetch/XHR/WebSocket markers a plain
// navigation never sends: Sec-Fetch-Dest: empty, Sec-Fetch-Mode:
// cors, a WebSocket Upgrade, or a method-override header.
func isFetchSignal(rc *core.RequestContext) bool {
	if rc.Headers == nil {
		return false
	}
	if strings.EqualFold(headerOf(rc, "Sec-Fetch-Dest"), "empty") ||
		strings.EqualFold(headerOf(rc, "Sec-Fetch-Mode"), "cors") {
		return true
	}
	if strings.Contains(strings.ToLower(headerOf(rc, "Upgrade")), "websocket") {
		return true
	}
	return headerOf(rc, "X-HTTP-Method-Override") != "" ||
		headerOf(rc, "X-Method-Override") != ""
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
	"apikey": true, "tfstate": true, "htaccess": true,
	"netrc": true, "envrc": true,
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

// hasDisguiseShape reports the classify-severe path shapes that
// must escalate here too and must never be learned into the
// inventory (see Observe): hidden segments, .env at any depth,
// OS credential sequences, credential-material files, dangerous
// inner extensions (shell.php.png), backup/config final
// extensions (app.js.bak, settings.toml), and a dangerous or
// credential file as a path prefix with a static tail
// (shell.php/foo.css, credentials.json/foo.css). It is narrower
// than hasSensitiveFilename on purpose: /config/users and
// /api/config.json are plausible endpoints and stay learnable,
// while /config.yml is a file probe and does not.
func hasDisguiseShape(segs []string) bool {
	lower := make([]string, len(segs))
	for i, s := range segs {
		lower[i] = strings.ToLower(s)
	}
	for i := 0; i+1 < len(lower); i++ {
		a, b := lower[i], lower[i+1]
		if a == "etc" && (b == "passwd" || b == "shadow" || b == "sudoers" || b == "gshadow") ||
			a == "proc" && (b == "self" || b == "thread-self" || isAllDigits(b)) ||
			(a == "windows" || a == "winnt") && b == "system32" {
			return true
		}
	}
	staticTail := hasStaticExtension(segs)
	for i, seg := range lower {
		last := i == len(lower)-1
		if strings.HasPrefix(seg, ".env") {
			return true
		}
		if strings.HasPrefix(seg, ".") && seg != ".well-known" {
			return true // hidden segment at any depth
		}
		if !last && staticTail && (seg == "credentials" || seg == "secrets") {
			return true
		}
		if strings.HasSuffix(seg, "~") {
			return true
		}
		if isHardSensitiveName(seg) {
			return true
		}
		tokens := strings.Split(seg, ".")
		if len(tokens) < 2 {
			continue
		}
		if softSensitiveStems[strings.TrimSpace(tokens[0])] {
			return true // credentials.json, passwd.txt, ...
		}
		for j, tok := range tokens[1:] {
			tok = strings.TrimSpace(tok)
			finalTok := j == len(tokens)-2
			switch {
			case !finalTok && dangerousExts[tok]:
				return true // shell.php.png, db.sql.css
			case finalTok && last && sensitiveFinalExts[tok]:
				return true // app.js.bak, settings.toml, dump.sql
			case !last && staticTail && tok != "com" && dangerousExts[tok]:
				return true // shell.php/foo.css (PATH_INFO costume)
			case softSensitiveStems[tok] && !finalTok:
				return true
			}
		}
	}
	return false
}

// isHardSensitiveName mirrors classify's hard-sensitive stems for
// the shapes that must not be learned: key files, wp-config,
// appsettings.<env>.json, auth.json, apikey/access_token/
// private_key/service-account credential files, SSH key material.
func isHardSensitiveName(seg string) bool {
	stem := seg
	if i := strings.IndexByte(stem, '.'); i > 0 {
		stem = stem[:i]
	}
	stem = strings.TrimSpace(stem)
	tokens := strings.Split(seg, ".")
	hasSuffix := len(tokens) >= 2
	switch stem {
	case ".htpasswd", ".htaccess", ".npmrc", ".dockercfg",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"authorized_keys", "known_hosts", "wp-config", "phpinfo":
		return true
	case "web", "appsettings":
		for _, tok := range tokens[1:] {
			switch strings.TrimSpace(tok) {
			case "config", "json", "xml", "cnf":
				return true
			}
		}
		return false
	case "apikey", "api_key", "api-key",
		"access_token", "access-token", "refresh_token", "refresh-token",
		"private_key", "private-key", "keystore":
		return hasSuffix
	case "auth", "wallet":
		if hasSuffix {
			switch strings.TrimSpace(tokens[1]) {
			case "json", "yml", "yaml", "toml", "txt":
				return true
			}
		}
		return false
	}
	return hasSuffix && (strings.Contains(stem, "service-account") ||
		strings.Contains(stem, "service_account"))
}

var softSensitiveStems = map[string]bool{
	"passwd": true, "shadow": true, "credentials": true,
	"credential": true, "secrets": true, "secret": true,
	"password": true, "htpasswd": true,
	"client_secret": true, "client-secret": true,
}

// dangerousExts mirrors classify's dangerous-extension set:
// executable, backup, data-dump and credential extensions. As an
// inner extension or a static-tailed path prefix it proves a
// disguise.
var dangerousExts = map[string]bool{
	"bak": true, "bkp": true, "old": true, "orig": true,
	"save": true, "swp": true, "swo": true, "tmp": true,
	"backup": true, "sql": true, "db": true, "sqlite": true,
	"sqlite3": true, "mdb": true, "rdb": true, "log": true,
	"ini": true, "conf": true, "env": true, "pem": true,
	"key": true, "p12": true, "pfx": true, "keystore": true,
	"yml": true, "yaml": true, "toml": true, "cfg": true,
	"cnf": true, "config": true, "properties": true,
	"tfstate": true, "tfvars": true, "kdbx": true, "ovpn": true,
	"ppk": true, "php": true, "phtml": true, "phar": true,
	"phps": true, "inc": true, "asp": true, "aspx": true,
	"asa": true, "asax": true, "ascx": true, "ashx": true,
	"asmx": true, "axd": true, "svc": true, "jsp": true,
	"jspx": true, "jsw": true, "jsv": true, "jspa": true,
	"jhtml": true, "cfm": true, "cfml": true, "cfc": true,
	"pl": true, "cgi": true, "py": true, "pyc": true,
	"pyo": true, "rb": true, "rhtml": true, "erb": true,
	"shtml": true, "stm": true, "sh": true, "bash": true,
	"zsh": true, "exe": true, "dll": true, "so": true,
	"jar": true, "war": true, "com": true, "bat": true,
	"cmd": true, "ps1": true, "zip": true, "tar": true,
	"gz": true, "tgz": true, "rar": true, "7z": true,
	"php3": true, "php4": true, "php5": true, "php7": true,
	"php8": true,
}

// sensitiveFinalExts mirrors classify's severe-in-final-position
// subset: backups, dumps and credential/config material.
var sensitiveFinalExts = map[string]bool{
	"bak": true, "bkp": true, "old": true, "orig": true,
	"save": true, "swp": true, "swo": true, "tmp": true,
	"backup": true, "sql": true, "db": true, "sqlite": true,
	"sqlite3": true, "mdb": true, "rdb": true, "log": true,
	"ini": true, "conf": true, "env": true, "pem": true,
	"key": true, "p12": true, "pfx": true, "keystore": true,
	"yml": true, "yaml": true, "toml": true, "cfg": true,
	"cnf": true, "config": true, "properties": true,
	"tfstate": true, "tfvars": true, "kdbx": true, "ovpn": true,
	"ppk": true, "exe": true, "dll": true, "so": true,
	"jar": true, "war": true, "com": true, "bat": true,
	"cmd": true, "ps1": true, "sh": true, "bash": true,
	"zsh": true, "phar": true,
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

// isBrowserUA matches mainstream browser user agents and rejects
// programmatic clients dressed in a Mozilla token (headless
// Chrome, bots, HTTP libraries, scanners) — the same rule
// classify applies, so a HeadlessChrome probe of /api/docs with
// an HTML Accept no longer reads as a navigation here while
// classify scores it unknown. It is only a weak negative signal:
// browsers call APIs too, so it never vetoes a strong signal.
func isBrowserUA(ua string) bool {
	if !strings.Contains(ua, "Mozilla/") {
		return false
	}
	lower := strings.ToLower(ua)
	for _, marker := range []string{
		"headlesschrome", "curl/", "wget/", "python-requests",
		"python-httpx", "aiohttp", "go-http-client", "okhttp",
		"postmanruntime", "insomnia", "axios/", "node-fetch",
		"libwww-perl", "httpie", "scrapy", "bot", "spider",
		"crawler", "nuclei", "sqlmap", "nikto", "nmap", "zgrab",
		"masscan", "ffuf", "gobuster", "dirbuster", "wpscan",
		"hydra", "burp", "zap/",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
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
