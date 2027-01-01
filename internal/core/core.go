// Package core defines the shared contracts every YingShield module
// builds against. Community Edition code lives in this repository
// (AGPL-3.0); commercial modules implement these same interfaces from
// a separate private repository and are never copied in here.
//
// Contract invariants (pinned by core_test.go):
//
//   - Action values are a closed set. Anything outside it is invalid:
//     String reports "unknown", Valid reports false, and consumers
//     must fail closed rather than proxy the request.
//   - The zero Decision is ActionAllow with no module attribution.
//     That makes a forgotten return value indistinguishable from an
//     explicit allow, so modules must always construct decisions
//     explicitly, with Module set; Decision.Valid rejects the zero
//     value for exactly this reason.
//   - Decision.Score is a non-negative risk contribution. Negative
//     scores never subtract risk (see TotalScore).
//   - A RequestContext belongs to exactly one request, is not safe
//     for concurrent use, and must not be retained by modules.
//     Modules treat it as read-only; only the pipeline appends to
//     Decisions, and only the proxy/challenge layer sets Verified.
package core

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/mc-yzy15/YingShield/internal/decoy"
)

// Action is the verdict a module returns for a request.
type Action int

const (
	// ActionAllow passes the request to the next module / upstream.
	ActionAllow Action = iota
	// ActionBlock rejects the request outright.
	ActionBlock
	// ActionChallenge requires human verification (YingShield's
	// original proof-of-work challenge; see internal/challenge).
	ActionChallenge
	// ActionRateLimit rejects the request as over quota (HTTP 429).
	ActionRateLimit
	// ActionLog only records the match, never blocks (observation mode).
	ActionLog
)

func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "allow"
	case ActionBlock:
		return "block"
	case ActionChallenge:
		return "challenge"
	case ActionRateLimit:
		return "rate_limit"
	case ActionLog:
		return "log"
	default:
		return "unknown"
	}
}

// Valid reports whether a is one of the defined actions. Consumers
// must treat an invalid action as a module bug and fail closed.
func (a Action) Valid() bool {
	switch a {
	case ActionAllow, ActionBlock, ActionChallenge, ActionRateLimit, ActionLog:
		return true
	default:
		return false
	}
}

// Terminal reports whether a ends pipeline evaluation: the request is
// rejected or challenged and later modules do not run. Allow and Log
// are non-terminal; invalid actions are not terminal either, so
// callers must check Valid separately and fail closed on invalid.
func (a Action) Terminal() bool {
	switch a {
	case ActionBlock, ActionChallenge, ActionRateLimit:
		return true
	default:
		return false
	}
}

// ParseAction converts an action name (as produced by String) back to
// an Action. Unknown names, including "unknown", are an error: there
// is no valid Action for them.
func ParseAction(s string) (Action, error) {
	switch s {
	case "allow":
		return ActionAllow, nil
	case "block":
		return ActionBlock, nil
	case "challenge":
		return ActionChallenge, nil
	case "rate_limit":
		return ActionRateLimit, nil
	case "log":
		return ActionLog, nil
	default:
		return ActionAllow, fmt.Errorf("core: unknown action %q", s)
	}
}

// Decision is one module's verdict plus the reason, for logs and panel.
//
// The zero value is ActionAllow with empty Module/RuleID/Reason and
// Score 0. Modules must not return it implicitly: always set Action
// and Module explicitly so an allow is a deliberate, attributable
// verdict. RuleID and Reason are for logs/panel only and must never
// be reflected to the client (they would teach attackers the rules).
type Decision struct {
	Action Action
	Module string
	RuleID string
	Reason string
	Source string
	// Score is the risk contribution, >= 0; 0 means none. Negative
	// values are invalid and are ignored by TotalScore rather than
	// subtracting risk accumulated by earlier modules.
	Score int
}

// Valid reports whether d is a well-formed decision: a defined
// action, module attribution, and a non-negative score. In
// particular the zero Decision is invalid.
func (d Decision) Valid() bool {
	return d.Action.Valid() && d.Module != "" && d.Score >= 0
}

// RequestContext carries everything modules need about one request.
// It is built once per request by the proxy. Modules treat it as
// read-only and must not retain it past Inspect; the pipeline alone
// appends to Decisions. It is not safe for concurrent use: one
// goroutine evaluates one request at a time.
//
// The zero value is usable (empty strings, nil Headers — Header.Get
// on a nil map is safe, Header.Set is not, so modules must never
// write to Headers). Verified defaults to false, which is the safe
// direction: an unbuilt context is an unverified client.
type RequestContext struct {
	ID           string
	StartedAt    time.Time
	Zone         string // registrable domain, e.g. example.com.cn
	Host         string // full hostname, e.g. api.example.com
	ClientIP     string
	Method       string
	Path         string
	EscapedPath  string
	RuleExcepted func(module, ruleID string) bool
	Query        string
	UserAgent    string
	Headers      http.Header
	// Body holds up to the inspection limit of the request body
	// (proxy-populated, restored for upstream). Empty for GET/no body.
	Body []byte
	// BodyTruncated is true when the body exceeded the inspection
	// limit; modules must not assume Body is complete.
	BodyTruncated bool
	// ContentType is the request Content-Type header value.
	ContentType string
	// Verified is true when the client holds a valid challenge cookie.
	Verified bool
	// Decisions accumulated by earlier modules in the pipeline.
	Decisions []Decision
}

// TotalScore sums the risk score contributions accumulated so far.
//
// It is nil-safe (a nil context scores 0). Negative contributions
// are ignored: a buggy or hostile module must not be able to cancel
// risk recorded by earlier modules. The sum saturates at math.MaxInt
// instead of overflowing, so a huge score can never wrap around to
// a small or negative total and slip under a threshold.
func (rc *RequestContext) TotalScore() int {
	if rc == nil {
		return 0
	}
	total := 0
	for _, d := range rc.Decisions {
		if d.Score <= 0 {
			continue
		}
		if total > math.MaxInt-d.Score {
			return math.MaxInt
		}
		total += d.Score
	}
	return total
}

// Module is one stage of the detection pipeline. Implementations must
// be safe for concurrent use (one instance serves all requests), must
// not retain or mutate the RequestContext, must return a Valid
// decision (explicit Action, Module set to Name()), and should honour
// ctx cancellation. Name must be stable and unique within a pipeline:
// it is the attribution key in logs, events and the panel.
type Module interface {
	Name() string
	Inspect(ctx context.Context, rc *RequestContext) Decision
}

// ProtectionLevel is the only coarse knob Community Edition exposes.
// Fine-grained settings are a commercial feature.
type ProtectionLevel string

const (
	LevelLow         ProtectionLevel = "low"
	LevelMedium      ProtectionLevel = "medium"
	LevelHigh        ProtectionLevel = "high"
	LevelUnderAttack ProtectionLevel = "under_attack"
)

// Valid reports whether l is one of the defined levels. The zero
// value ("") is invalid: configuration loading must substitute a
// default explicitly instead of letting "" flow into preset lookup,
// where an unrecognised level could silently mean the weakest preset.
func (l ProtectionLevel) Valid() bool {
	switch l {
	case LevelLow, LevelMedium, LevelHigh, LevelUnderAttack:
		return true
	default:
		return false
	}
}

func (l ProtectionLevel) String() string {
	if l.Valid() {
		return string(l)
	}
	return "unknown"
}

// ParseProtectionLevel converts a level name back to a
// ProtectionLevel, rejecting anything undefined (including "").
func ParseProtectionLevel(s string) (ProtectionLevel, error) {
	l := ProtectionLevel(s)
	if !l.Valid() {
		return "", fmt.Errorf("core: unknown protection level %q", s)
	}
	return l, nil
}

// UpstreamServer is one server in an nginx-style upstream group.
// Weight 0 means the default weight 1. Backup servers receive
// traffic only when every primary has failed (or is marked down by
// MaxFails/FailTimeoutSeconds passive health checking).
type UpstreamServer struct {
	URL    string `json:"url"`
	Weight int    `json:"weight,omitempty"`
	Backup bool   `json:"backup,omitempty"`
	// MaxFails is the number of consecutive failures after which
	// the server is skipped for FailTimeoutSeconds (nginx
	// max_fails/fail_timeout). Zero disables passive marking.
	MaxFails           int `json:"max_fails,omitempty"`
	FailTimeoutSeconds int `json:"fail_timeout_seconds,omitempty"`
	// SlowStartSeconds ramps the effective weight back up linearly
	// after the server recovers from being marked down.
	SlowStartSeconds int `json:"slow_start_seconds,omitempty"`
	// MaxConns caps concurrent requests to this server; servers at
	// the cap are skipped while another server has capacity.
	MaxConns int `json:"max_conns,omitempty"`
}

// HeaderKV is one configured header name/value pair. Value may
// contain nginx-style $variables (see KnownVariable).
type HeaderKV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ReturnRule is nginx's return directive: a status code with an
// optional redirect URL (3xx) or response text. URL and Text may
// contain $variables.
type ReturnRule struct {
	Code int    `json:"code"`
	URL  string `json:"url,omitempty"`
	Text string `json:"text,omitempty"`
}

// RewriteRule is one nginx rewrite directive. Flag is one of
// "last", "break", "redirect", "permanent" or "".
type RewriteRule struct {
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	Flag        string `json:"flag,omitempty"`
}

// ProxyTimeouts maps proxy_connect_timeout / proxy_read_timeout /
// proxy_send_timeout, in seconds. Zero keeps the built-in default.
type ProxyTimeouts struct {
	ConnectSeconds int `json:"connect_seconds,omitempty"`
	ReadSeconds    int `json:"read_seconds,omitempty"`
	SendSeconds    int `json:"send_seconds,omitempty"`
}

// AccessRule is one allow/deny directive, evaluated in order; the
// first matching rule wins. CIDR is an IP, a CIDR range, or "all".
type AccessRule struct {
	Action string `json:"action"` // "allow" or "deny"
	CIDR   string `json:"cidr"`
}

// BasicUser is one auth_basic credential. PasswordHash accepts the
// htpasswd formats nginx accepts: bcrypt ($2y$/$2a$/$2b$), Apache
// apr1 ($apr1$) and {SHA} base64 SHA-1.
type BasicUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

// AuthBasicOptions is auth_basic plus its user source: an htpasswd
// file (reloaded when it changes) and/or inline users.
type AuthBasicOptions struct {
	Realm        string      `json:"realm"`
	HtpasswdFile string      `json:"htpasswd_file,omitempty"`
	Users        []BasicUser `json:"users,omitempty"`
}

// ErrorPage is one error_page directive: responses with one of
// Codes are replaced by an internal redirect to URI. ResponseCode,
// when non-zero, overrides the status sent to the client (nginx
// error_page 404 =200 /empty.gif).
type ErrorPage struct {
	Codes        []int  `json:"codes"`
	URI          string `json:"uri"`
	ResponseCode int    `json:"response_code,omitempty"`
}

// LimitReqOptions is limit_req: a token bucket refilling at
// RatePerSecond with Burst extra tokens, keyed by the Key variable
// template (default $remote_addr, nginx's $binary_remote_addr
// equivalent). Excess requests are rejected with StatusCode
// (default 503, nginx limit_req_status) unless DryRun.
type LimitReqOptions struct {
	Zone          string  `json:"zone,omitempty"`
	RatePerSecond float64 `json:"rate_per_second"`
	Burst         int     `json:"burst,omitempty"`
	NoDelay       bool    `json:"nodelay,omitempty"`
	DryRun        bool    `json:"dry_run,omitempty"`
	StatusCode    int     `json:"status_code,omitempty"`
	Key           string  `json:"key,omitempty"`
}

// LimitConnOptions is limit_conn: at most Max concurrent requests
// per Key (default $remote_addr).
type LimitConnOptions struct {
	Zone       string `json:"zone,omitempty"`
	Max        int    `json:"max"`
	DryRun     bool   `json:"dry_run,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Key        string `json:"key,omitempty"`
}

// GzipOptions is the gzip_* directive family for response
// compression. Types defaults to ["text/html"] (nginx's default);
// MinLength defaults to 20; CompLevel 1-9 defaults to 1 (nginx
// gzip_comp_level default).
type GzipOptions struct {
	Enabled     bool     `json:"enabled"`
	Types       []string `json:"types,omitempty"`
	MinLength   int64    `json:"min_length,omitempty"`
	CompLevel   int      `json:"comp_level,omitempty"`
	Vary        *bool    `json:"vary,omitempty"`
	Proxied     string   `json:"proxied,omitempty"` // any|no-cache|no-store|private|expired|auth|off
	Disable     []string `json:"disable,omitempty"` // User-Agent regexes (gzip_disable)
	HTTPVersion string   `json:"http_version,omitempty"`
}

// CookieRewrite is one proxy_cookie_path / proxy_cookie_domain
// replacement pair. From may be a literal prefix or a regex when it
// starts with "~" / "~*".
type CookieRewrite struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// CookieFlagRewrite is one proxy_cookie_flags rule: Flags are
// appended to Set-Cookie headers whose cookie name matches the
// Name regex (or literal name).
type CookieFlagRewrite struct {
	Name  string `json:"name"`
	Flags string `json:"flags"`
}

// ProxyRedirect is one proxy_redirect replacement for the Location
// response header. From "off" disables redirect rewriting.
type ProxyRedirect struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ProxyOptions is the proxy_* directive family beyond
// proxy_set_header and the timeouts (which live on SiteOptions).
// Pointer booleans distinguish "unset" (built-in default) from an
// explicit on/off, which location inheritance depends on.
type ProxyOptions struct {
	// Buffering is proxy_buffering: buffer the upstream response
	// (up to BufferBytes in memory) before sending it to the
	// client. Unset keeps YingShield's streaming default, which
	// SSE/LLM token streams require; nginx defaults to on.
	Buffering        *bool `json:"buffering,omitempty"`
	RequestBuffering *bool `json:"request_buffering,omitempty"`
	BufferBytes      int64 `json:"buffer_bytes,omitempty"`
	// BusyBuffersBytes is proxy_busy_buffers_size: once this much
	// of a buffered response is held, sending starts even if the
	// upstream has not finished.
	BusyBuffersBytes int64 `json:"busy_buffers_bytes,omitempty"`

	// Cache is proxy_cache with an in-memory cache (CachePath is
	// accepted for migration; entries live in memory, see the
	// support matrix). CacheValidSeconds is proxy_cache_valid for
	// cacheable statuses; zero honours upstream freshness headers.
	Cache                 *bool    `json:"cache,omitempty"`
	CacheValidSeconds     int      `json:"cache_valid_seconds,omitempty"`
	CacheKey              string   `json:"cache_key,omitempty"`
	CacheBypass           []string `json:"cache_bypass,omitempty"`
	CacheNoCache          []string `json:"cache_no_cache,omitempty"`
	CacheUseStale         []string `json:"cache_use_stale,omitempty"`
	CacheMinUses          int      `json:"cache_min_uses,omitempty"`
	CacheHeaders          *bool    `json:"cache_headers,omitempty"`
	IgnoreHeaders         []string `json:"ignore_headers,omitempty"`
	CachePath             string   `json:"cache_path,omitempty"`
	CacheLock             *bool    `json:"cache_lock,omitempty"`
	CacheRevalidate       *bool    `json:"cache_revalidate,omitempty"`
	CacheBackgroundUpdate *bool    `json:"cache_background_update,omitempty"`
	CacheConvertHead      *bool    `json:"cache_convert_head,omitempty"`
	CachePurgeMethod      string   `json:"cache_purge_method,omitempty"`
	CacheMaxEntries       int      `json:"cache_max_entries,omitempty"`
	CacheMaxEntryBytes    int64    `json:"cache_max_entry_bytes,omitempty"`

	HideHeaders         []string            `json:"hide_headers,omitempty"`
	PassHeaders         []string            `json:"pass_headers,omitempty"`
	PassRequestHeaders  *bool               `json:"pass_request_headers,omitempty"`
	PassRequestBody     *bool               `json:"pass_request_body,omitempty"`
	SetBody             *string             `json:"set_body,omitempty"`
	Method              string              `json:"method,omitempty"`
	IgnoreClientAbort   *bool               `json:"ignore_client_abort,omitempty"`
	NextUpstream        []string            `json:"next_upstream,omitempty"`
	NextUpstreamTries   int                 `json:"next_upstream_tries,omitempty"`
	NextUpstreamTimeout int                 `json:"next_upstream_timeout_seconds,omitempty"`
	HTTPVersion         string              `json:"http_version,omitempty"`
	Redirects           []ProxyRedirect     `json:"redirects,omitempty"`
	CookiePath          []CookieRewrite     `json:"cookie_path,omitempty"`
	CookieDomain        []CookieRewrite     `json:"cookie_domain,omitempty"`
	CookieFlags         []CookieFlagRewrite `json:"cookie_flags,omitempty"`

	// SSLVerify is proxy_ssl_verify. Unset or true verifies the
	// upstream certificate against the system roots plus
	// SSLTrustedCertificate; verification is on by default
	// (nginx defaults it off — YingShield does not).
	SSLVerify             *bool    `json:"ssl_verify,omitempty"`
	SSLTrustedCertificate string   `json:"ssl_trusted_certificate,omitempty"`
	SSLName               string   `json:"ssl_name,omitempty"`
	SSLServerName         *bool    `json:"ssl_server_name,omitempty"`
	SSLProtocols          []string `json:"ssl_protocols,omitempty"`
	SSLCiphers            []string `json:"ssl_ciphers,omitempty"`
	SSLSessionReuse       *bool    `json:"ssl_session_reuse,omitempty"`

	InterceptErrors      *bool  `json:"intercept_errors,omitempty"`
	Bind                 string `json:"bind,omitempty"`
	Protocol             *bool  `json:"protocol,omitempty"`
	SocketKeepalive      *bool  `json:"socket_keepalive,omitempty"`
	Keepalive            int    `json:"keepalive,omitempty"`
	KeepaliveTimeoutSecs int    `json:"keepalive_timeout_seconds,omitempty"`
}

// SiteOptions carries the nginx server/location directives that
// exist at both levels. It is embedded in Site and Location, so the
// JSON form is flat at both levels. Location values inherit from
// the site when unset (nginx inheritance: a location defining any
// add_header, for example, inherits none of the server's).
type SiteOptions struct {
	Root               string        `json:"root,omitempty"`
	Index              string        `json:"index,omitempty"`
	AutoIndex          *bool         `json:"autoindex,omitempty"`
	AutoIndexFormat    string        `json:"autoindex_format,omitempty"` // html|json|xml
	AutoIndexLocalTime *bool         `json:"autoindex_localtime,omitempty"`
	TryFiles           []string      `json:"try_files,omitempty"`
	Return             *ReturnRule   `json:"return,omitempty"`
	Rewrites           []RewriteRule `json:"rewrites,omitempty"`
	AddHeaders         []HeaderKV    `json:"add_headers,omitempty"`
	AddTrailers        []HeaderKV    `json:"add_trailers,omitempty"`
	ProxySetHeaders    []HeaderKV    `json:"proxy_set_headers,omitempty"`
	// ClientMaxBodyBytes is client_max_body_size. Zero means
	// unlimited (nginx defaults to 1m; YingShield keeps its
	// historical unlimited default so existing uploads do not
	// break — set it explicitly to enforce a cap).
	ClientMaxBodyBytes int64         `json:"client_max_body_bytes,omitempty"`
	ProxyTimeouts      ProxyTimeouts `json:"proxy_timeouts,omitempty"`
	Proxy              *ProxyOptions `json:"proxy,omitempty"`
	// UpstreamLB is the upstream balancing method: round_robin
	// (weighted, default), least_conn, ip_hash, random or hash
	// (with UpstreamHashKey as the variable template).
	UpstreamLB      string `json:"upstream_lb,omitempty"`
	UpstreamHashKey string `json:"upstream_hash_key,omitempty"`

	Gzip         *GzipOptions      `json:"gzip,omitempty"`
	Expires      string            `json:"expires,omitempty"`
	ETag         *bool             `json:"etag,omitempty"`
	Charset      string            `json:"charset,omitempty"`
	CharsetTypes []string          `json:"charset_types,omitempty"`
	Types        map[string]string `json:"types,omitempty"`
	DefaultType  string            `json:"default_type,omitempty"`

	AccessRules []AccessRule      `json:"access_rules,omitempty"`
	AuthBasic   *AuthBasicOptions `json:"auth_basic,omitempty"`
	Satisfy     string            `json:"satisfy,omitempty"` // all|any
	ErrorPages  []ErrorPage       `json:"error_pages,omitempty"`
	LimitReq    *LimitReqOptions  `json:"limit_req,omitempty"`
	LimitConn   *LimitConnOptions `json:"limit_conn,omitempty"`

	LogFormat string `json:"log_format,omitempty"`
	// AccessLog is access_log: "" or "off" disables it, otherwise
	// a file path appended to per request.
	AccessLog string `json:"access_log,omitempty"`
	ErrorLog  string `json:"error_log,omitempty"`

	ServerTokens         *bool `json:"server_tokens,omitempty"`
	UnderscoresInHeaders *bool `json:"underscores_in_headers,omitempty"`

	// RealIPHeader/SetRealIPFrom/RealIPRecursive are the
	// real_ip_header family (the trust_proxy mapping): when the
	// immediate peer is inside SetRealIPFrom, the client IP is
	// taken from the named header.
	RealIPHeader    string   `json:"real_ip_header,omitempty"`
	SetRealIPFrom   []string `json:"set_real_ip_from,omitempty"`
	RealIPRecursive *bool    `json:"real_ip_recursive,omitempty"`

	ClientHeaderTimeoutSeconds int   `json:"client_header_timeout_seconds,omitempty"`
	ClientBodyTimeoutSeconds   int   `json:"client_body_timeout_seconds,omitempty"`
	ClientHeaderBufferBytes    int64 `json:"client_header_buffer_bytes,omitempty"`
	ClientBodyBufferBytes      int64 `json:"client_body_buffer_bytes,omitempty"`
	KeepaliveTimeoutSeconds    int   `json:"keepalive_timeout_seconds,omitempty"`
	KeepaliveRequests          int   `json:"keepalive_requests,omitempty"`

	// SSLProtocols/SSLCiphers/HTTP2 are the server-side TLS
	// policy for this hostname (ssl_protocols, ssl_ciphers,
	// http2). They take effect through the SNI-aware TLS config
	// the proxy package builds for the listener.
	SSLProtocols []string `json:"ssl_protocols,omitempty"`
	SSLCiphers   []string `json:"ssl_ciphers,omitempty"`
	HTTP2        *bool    `json:"http2,omitempty"`

	// Sendfile/TCPNopush/TCPNodelay/OpenFileCache are accepted
	// for migration. Go's net/http already uses sendfile for
	// static files and TCP_NODELAY by default; TCP_NOPUSH and
	// the open-file cache have no Go equivalent and are
	// documented no-ops (the OS page cache covers the latter).
	Sendfile      *bool `json:"sendfile,omitempty"`
	TCPNopush     *bool `json:"tcp_nopush,omitempty"`
	TCPNodelay    *bool `json:"tcp_nodelay,omitempty"`
	OpenFileCache *bool `json:"open_file_cache,omitempty"`

	AbsoluteRedirect *bool `json:"absolute_redirect,omitempty"`
	PortInRedirect   *bool `json:"port_in_redirect,omitempty"`
	MergeSlashes     *bool `json:"merge_slashes,omitempty"`
}

// Location is one nginx location block. Modifier is "=", "^~", "~",
// "~*" or "" (prefix). A location with no upstream/root/return of
// its own inherits the site's action, which is how header-only or
// auth-only locations are expressed.
type UpstreamHealthCheck struct {
	Path             string `json:"path"`
	IntervalSeconds  int    `json:"interval_seconds,omitempty"`
	TimeoutSeconds   int    `json:"timeout_seconds,omitempty"`
	FailureThreshold int    `json:"failure_threshold,omitempty"`
	SuccessThreshold int    `json:"success_threshold,omitempty"`
}

type Location struct {
	Path        string               `json:"path"`
	Modifier    string               `json:"modifier,omitempty"`
	Upstream    string               `json:"upstream,omitempty"`
	Upstreams   []UpstreamServer     `json:"upstreams,omitempty"`
	HealthCheck *UpstreamHealthCheck `json:"health_check,omitempty"`
	SiteOptions
}

// Site is one protected hostname inside a zone. Host and Upstream
// are the original fields and keep working unchanged; everything
// else is the nginx-semantics extension. A site needs at least one
// action — Upstream, Upstreams, Root, Return, or a location that
// provides one.
type Site struct {
	Host        string               `json:"host"`
	Decoy       *decoy.Config        `json:"decoy,omitempty"`
	Upstream    string               `json:"upstream,omitempty"` // e.g. http://127.0.0.1:8080
	Upstreams   []UpstreamServer     `json:"upstreams,omitempty"`
	HealthCheck *UpstreamHealthCheck `json:"health_check,omitempty"`
	Locations   []Location           `json:"locations,omitempty"`
	SiteOptions
}

// ZoneConfig is one Cloudflare-style zone: a registrable domain and
// the hostnames under it. Community Edition allows exactly one zone
// with at most ten hostnames.
type ZoneConfig struct {
	Zone  string `json:"zone"`
	Sites []Site `json:"sites"`
}

// knownVariables is the closed set of nginx-style $variables
// YingShield expands in header values, return/rewrite targets, log
// formats and cache/limit keys. $http_<name> (any request header)
// is handled separately in KnownVariable. Configuration validation
// rejects unknown variables so a typo fails at load time instead of
// silently expanding to an empty string at request time.
var knownVariables = map[string]bool{
	"host": true, "server_name": true, "server_port": true,
	"remote_addr": true, "remote_port": true, "remote_user": true,
	"binary_remote_addr":        true,
	"proxy_add_x_forwarded_for": true,
	"scheme":                    true, "request_uri": true, "uri": true,
	"request_method": true, "request": true, "server_protocol": true,
	"args": true, "query_string": true,
	"content_type": true, "content_length": true,
	"document_root": true, "request_filename": true,
	"upstream_addr": true, "upstream_status": true,
	"upstream_cache_status": true, "upstream_response_time": true,
	"status": true, "body_bytes_sent": true, "bytes_sent": true,
	"request_time": true, "time_local": true, "time_iso8601": true,
	"ssl_protocol": true, "ssl_cipher": true,
	"gzip_ratio": true, "connection": true, "request_id": true,
	"limit_rate": true, "msec": true,
}

// KnownVariable reports whether name (without the $) is a variable
// YingShield expands. http_<header> names are always known.
func KnownVariable(name string) bool {
	if knownVariables[name] {
		return true
	}
	return len(name) > len("http_") && name[:len("http_")] == "http_"
}

// ScanVariables returns the $variable names referenced by s, in
// order of appearance. Both $name and ${name} forms are recognised;
// a $ not followed by a name start (letter or underscore) is a
// literal dollar, not a variable. Capture references ($1) are not
// variables and are not returned; callers that must reject them
// check for them separately.
func ScanVariables(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			continue
		}
		if s[i+1] == '{' {
			end := i + 2
			for end < len(s) && isVariableChar(s[end]) {
				end++
			}
			if end > i+2 && end < len(s) && s[end] == '}' {
				out = append(out, s[i+2:end])
				i = end
			}
			continue
		}
		if !isVariableStart(s[i+1]) {
			continue
		}
		end := i + 1
		for end < len(s) && isVariableChar(s[end]) {
			end++
		}
		out = append(out, s[i+1:end])
		i = end - 1
	}
	return out
}

func isVariableStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isVariableChar(c byte) bool {
	return isVariableStart(c) || (c >= '0' && c <= '9')
}
