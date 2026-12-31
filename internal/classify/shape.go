package classify

import (
	"bytes"
	"net/url"
	"path"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Shape is the single request-shape verdict every stage routes on.
// It bundles the concrete path pieces with the four questions the
// rest of the system used to answer from private copies of the
// heuristics: is this a sensitive/disguised target, must it never be
// learned, does it end in a static-asset extension, and does it look
// like an API call.
//
// Shape is deliberately conservative on APIShaped (the learning /
// escalation shape): a plain curl to an extensionless path is not
// shaped here even though classify's unknown-API routing is more
// aggressive (see looksLikeAPI). One owner, two named thresholds.
type Shape struct {
	// Path is the concrete path with query/fragment stripped and
	// redundant slashes/dot segments cleaned.
	Path string
	// Segments are the percent-decoded path segments.
	Segments []string
	// Ext is the lower-cased final extension without the dot, or ""
	// when the final segment has no extension (a leading dot does
	// not count: ".env" has no extension in this vocabulary).
	Ext string
	// Sensitive reports a sensitive filename token or a disguise
	// shape: probing for secret files must always escalate, whatever
	// final extension the costume wears.
	Sensitive bool
	// Disguise is the narrower severe-disguise verdict: these shapes
	// must escalate AND must never be learned into the inventory.
	Disguise bool
	// StaticAsset reports a static-asset final extension (the
	// learning view: map/archive/document assets included).
	StaticAsset bool
	// APIShaped is the API-shape verdict used by endpoint learning
	// and escalation.
	APIShaped bool
}

// ShapeOf computes the shared shape of rc. A nil or pathless request
// has the zero Shape.
func ShapeOf(rc *core.RequestContext) Shape {
	if rc == nil || rc.Path == "" {
		return Shape{}
	}
	method := strings.ToUpper(strings.TrimSpace(rc.Method))
	if method == "" {
		method = "GET"
	}
	clean := CleanConcretePath(rc.Path)
	segs := SplitPathSegments(clean)
	ext := tailExtension(segs)
	disguise := hasDisguiseShape(segs)
	sh := Shape{
		Path:        clean,
		Segments:    segs,
		Ext:         ext,
		Sensitive:   hasSensitiveFilename(segs) || disguise,
		Disguise:    disguise,
		StaticAsset: hasStaticAssetTail(segs),
	}
	sh.APIShaped = apiShaped(rc, method, segs, ext, sh.Sensitive)
	return sh
}

// ShapeFromPath computes the shared shape of a bare path with a
// synthetic GET request. detect uses it after canonicalising its own
// path so its sensitive/static verdicts come from the same owner.
func ShapeFromPath(p string) Shape {
	return ShapeOf(&core.RequestContext{Method: "GET", Path: p})
}

// Probe is the probe-seeking category of one path. It lives here so
// the sensitive-probe list and the shape tables share one owner;
// detect maps its event categories onto these values.
type Probe int

const (
	ProbeNone Probe = iota
	ProbeAdmin
	ProbeAPI
	ProbeAuth
	ProbeSecret
	ProbeBackup
)

// ProbePath normalises p for probe detection (bounded repeated
// percent-decoding, separator folding, lower-casing, semicolon
// path-parameter stripping, dot-segment cleaning) and returns its
// category, whether it is a strong sensitive probe target, and the
// normalised path.
func ProbePath(p string) (Probe, bool, string) {
	p = NormalizeProbePath(p)
	switch {
	case containsAny(p, "/.env", "/.git", "/.svn", "/.aws", "/.ssh",
		"web.config", "/credentials", "/.ini", "/config.php",
		"/config.json", "/config.yaml", "/config.yml", "/.htpasswd"):
		return ProbeSecret, true, p
	case containsAny(p, "/backup", ".sql", ".bak", ".dump",
		"/db.sql", "/dump", ".tar.gz", ".tgz"):
		return ProbeBackup, true, p
	case containsAny(p, "/wp-admin", "/phpmyadmin", "/adminer",
		"/administrator", "/admin", "/manager", "/console",
		"/actuator", "/server-status", "/cgi-bin", "/xmlrpc"):
		return ProbeAdmin, true, p
	case containsAny(p, "/wp-login", "/login", "/signin",
		"/sign-in", "/auth/", "/oauth"):
		return ProbeAuth, false, p
	case containsAny(p, "/api/", "/api", "/v1/", "/v2/", "/v3/",
		"/graphql", "/swagger", "/openapi", "/rest/"):
		return ProbeAPI, false, p
	}
	return ProbeNone, false, p
}

// NormalizeProbePath canonicalises a path for probe detection.
func NormalizeProbePath(p string) string {
	if p == "" {
		return "/"
	}
	// Bounded repeated unescape: %252e%252eenv and friends must
	// classify like /.env. rc.Path is usually already decoded once
	// by net/url, but double-encoding is a classic evasion.
	for i := 0; i < 2; i++ {
		u, err := url.PathUnescape(p)
		if err != nil || u == p {
			break
		}
		p = u
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.ToLower(p)
	// Strip ;path-params ("/admin;.css", "/.env;x") segment-wise.
	if strings.Contains(p, ";") {
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			if j := strings.IndexByte(seg, ';'); j >= 0 {
				segs[i] = seg[:j]
			}
		}
		p = strings.Join(segs, "/")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if cleaned := path.Clean(p); cleaned != "." {
		p = cleaned
	}
	return p
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// CleanConcretePath strips any query/fragment and cleans redundant
// slashes and dot segments from a concrete request path.
func CleanConcretePath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	return path.Clean(p)
}

// SplitPathSegments splits a cleaned absolute path into
// percent-decoded segments. "/" yields no segments.
func SplitPathSegments(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	raw := strings.Split(p, "/")
	for i, s := range raw {
		if u, err := url.PathUnescape(s); err == nil {
			raw[i] = u
		}
	}
	return raw
}

// DisguiseShape reports whether decoded segments carry a severe
// disguise/sensitive shape that must escalate and must never be
// learned into the inventory.
func DisguiseShape(segs []string) bool { return hasDisguiseShape(segs) }

// AssetTail reports whether the final decoded segment carries a
// static-asset extension in the learning view.
func AssetTail(segs []string) bool { return hasStaticAssetTail(segs) }

// StaticAssetExtension reports whether ext (without dot, lower case)
// is a static-asset extension from the shared table. It includes the
// archive/document/map extensions endpoint learning treats as
// non-learnable assets.
func StaticAssetExtension(ext string) bool { return staticAssetExt(ext) }

// IsStaticExtension is classify's classification view of a static
// extension: feed/XML/audio types count as static here, while source
// maps and archives keep their scored/Other buckets.
func IsStaticExtension(ext string) bool { return isStaticExt(ext) }

// MediaTypeOf returns the request's bare media type (lower-case,
// parameters stripped), or "".
func MediaTypeOf(rc *core.RequestContext) string {
	ct := rc.ContentType
	if ct == "" && rc.Headers != nil {
		ct = rc.Headers.Get("Content-Type")
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func apiShaped(rc *core.RequestContext, method string, segs []string, ext string, sensitive bool) bool {
	media := MediaTypeOf(rc)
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
	if sensitive {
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
	if (method == "GET" || method == "HEAD") && hasStaticAssetTail(segs) {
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

// IsJSONMediaType reports whether media names a JSON document type
// (JSON, +json, GraphQL, NDJSON): the OpenAPI importer's preferred
// response content type shares the same rule.
func IsJSONMediaType(media string) bool { return isJSONMediaType(media) }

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
func hasAPISegment(segs []string) bool {
	kind, _ := apiPathMarker(segs)
	return kind != ""
}

func apiPathMarker(segs []string) (kind, segment string) {
	for i, s := range segs {
		switch strings.ToLower(s) {
		case "api", "graphql", "rpc", "rest", "trpc", "ajax", "openapi":
			return "segment", s
		}
		if i < len(segs)-1 && isVersionSegment(s) {
			return "version", s
		}
	}
	return "", ""
}

// hasAPIExtension reports a JSON/API endpoint extension on the
// final segment: /admin/users.json from curl used to score only
// the two weak signals and miss the threshold.
func hasAPIExtension(segs []string) bool {
	return apiEndpointExtension(tailExtension(segs))
}

func apiEndpointExtension(ext string) bool {
	switch ext {
	case "json", "jsonapi", "ndjson", "jsonl", "graphql", "gql":
		return true
	}
	return false
}

// isAPIHostExtensionless reports an api.* host serving an
// extensionless path �� the whole host is the API marker.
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

// Static-asset extensions in the shared table. staticBaseExtensions
// are assets in both views; staticAssetOnly are endpoint-learning
// assets (archives/documents/source maps), staticClassifyOnly are
// classify-static types (feeds/XML/audio) that keep their own buckets
// in endpoint learning (XML APIs are real; .zip is a scored download).
var staticBaseExtensions = map[string]bool{
	"html": true, "htm": true, "css": true, "js": true,
	"mjs": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "svg": true, "ico": true, "webp": true,
	"avif": true, "bmp": true, "tif": true, "tiff": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true,
	"eot": true, "mp3": true, "mp4": true, "webm": true,
	"ogg": true, "wav": true, "pdf": true, "txt": true,
	"wasm": true,
}

var staticAssetOnly = map[string]bool{
	"map": true, "zip": true, "gz": true, "tar": true, "md": true,
}

var staticClassifyOnly = map[string]bool{
	"xml": true, "flac": true, "webmanifest": true, "rss": true, "atom": true,
}

func staticAssetExt(ext string) bool {
	return staticBaseExtensions[ext] || staticAssetOnly[ext]
}

func hasStaticAssetTail(segs []string) bool {
	return staticAssetExt(tailExtension(segs))
}

// tailExtension returns the lower-cased final extension without the
// dot. A leading dot only (".env") is not an extension here.
func tailExtension(segs []string) string {
	if len(segs) == 0 {
		return ""
	}
	last := strings.ToLower(segs[len(segs)-1])
	i := strings.LastIndexByte(last, '.')
	if i <= 0 {
		return ""
	}
	return last[i+1:]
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
// must escalate and must never be learned into the inventory:
// hidden segments, .env at any depth, OS credential sequences,
// credential-material files, dangerous inner extensions
// (shell.php.png), backup/config final extensions (app.js.bak,
// settings.toml), and a dangerous or credential file as a path
// prefix with a static tail (shell.php/foo.css,
// credentials.json/foo.css). It is narrower than
// hasSensitiveFilename on purpose: /config/users and
// /api/config.json are plausible endpoints and stay learnable,
// while /config.yml is a file probe and does not.
func hasDisguiseShape(segs []string) bool {
	lower := make([]string, len(segs))
	for i, s := range segs {
		lower[i] = strings.ToLower(s)
	}
	if hasSensitiveSequence(lower) {
		return true
	}
	staticTail := hasStaticAssetTail(segs)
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
		if isHardSensitiveFile(seg) {
			return true
		}
		tokens := strings.Split(seg, ".")
		if len(tokens) < 2 {
			continue
		}
		if isSoftSensitiveStem(strings.TrimSpace(tokens[0])) {
			return true // credentials.json, passwd.txt, ...
		}
		for j, tok := range tokens[1:] {
			tok = strings.TrimSpace(tok)
			finalTok := j == len(tokens)-2
			switch {
			case !finalTok && isDangerousExt(tok):
				return true // shell.php.png, db.sql.css
			case finalTok && last && isSensitiveFinalExt(tok):
				return true // app.js.bak, settings.toml, dump.sql
			case !last && staticTail && tok != "com" && isDangerousExt(tok):
				return true // shell.php/foo.css (PATH_INFO costume)
			case isSoftSensitiveStem(tok) && !finalTok:
				return true
			}
		}
	}
	return false
}

// isBrowserUA matches mainstream browser user agents and rejects
// programmatic clients dressed in a Mozilla token (headless
// Chrome, bots, HTTP libraries, scanners). It is only a weak
// negative signal: browsers call APIs too, so it never vetoes a
// strong signal.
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
