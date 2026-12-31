// Package panel serves the YingShield Community Edition management
// panel: a small server-rendered dashboard, a JSON stats API, the
// open-source credits page, and a health check.
//
// The panel depends only on the small interfaces defined here, so the
// events/statistics implementation can evolve (or be replaced by a
// commercial module) without import cycles. Standard library only.
//
// Security model: the panel discloses operational data (client IPs,
// probed paths, block reasons, zone, version) and, when a ConfigStore
// is wired, accepts coarse configuration changes on POST /api/config
// behind a per-process CSRF token plus Origin/Sec-Fetch checks (see
// api.go). Two modes:
//
//   - Deps.AuthToken set: every route except /healthz requires the
//     token (Authorization: Bearer or X-YingShield-Panel-Token).
//     Required whenever the panel listens on a non-loopback address.
//     TODO(integration): cmd/yingshield must generate/persist a panel
//     token in config and pass it here; commercial builds should
//     replace the shared token with per-operator accounts + sessions.
//   - No token: loopback-only development mode. Only requests whose
//     RemoteAddr is a loopback address are served, and their Host
//     must also be a loopback name (or listed in Deps.AllowedHosts,
//     for a local reverse proxy under another hostname). The Host
//     check alone is not access control — a remote client can forge
//     "Host: localhost" — so the source-address check is what keeps
//     an unauthenticated panel off the network even if it is bound
//     to a non-loopback address; the Host check additionally blocks
//     DNS-rebinding reads from attacker websites.
package panel

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Stats is a point-in-time snapshot of request outcomes.
type Stats struct {
	TotalRequests int64 `json:"total_requests"`
	Allowed       int64 `json:"allowed"`
	Blocked       int64 `json:"blocked"`
	Challenged    int64 `json:"challenged"`
	RateLimited   int64 `json:"rate_limited"`
	Logged        int64 `json:"logged"`
	// UniqueIPs is the cumulative distinct client IP count when
	// the provider tracks it; zero means unknown and the panel
	// derives a labelled sample count instead.
	UniqueIPs int64 `json:"unique_ips,omitempty"`
}

// Event is one recorded request decision, for the recent-events list.
type Event struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id,omitempty"`
	Zone      string    `json:"zone,omitempty"`
	Host      string    `json:"host"`
	ClientIP  string    `json:"client_ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Action    string    `json:"action"`
	Module    string    `json:"module,omitempty"`
	RuleID    string    `json:"rule_id,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Score     int       `json:"score,omitempty"`
	// StatusCode is the upstream response status when recorded;
	// zero means not recorded (the response-status distribution
	// is then honestly absent rather than synthesized).
	StatusCode int `json:"status_code,omitempty"`
}

// StatsProvider supplies current counters. Implementations must be
// safe for concurrent use.
type StatsProvider interface {
	Stats() Stats
}

// EventLister supplies recent events, newest first. Implementations
// must be safe for concurrent use and must honor limit (<= 0 may
// return no events).
type EventLister interface {
	Events(limit int) []Event
}

// AIStatus is a point-in-time snapshot of the AI-defense stage, for
// display. It mirrors the aicheck counters plus the coarse config
// preset (mode/provider/model), but is defined here so the panel
// keeps depending only on its own small interfaces; the wiring layer
// adapts aicheck.Stats + config into this shape.
//
// State is derived by the panel, never trusted from the provider:
// "not_wired" (no provider), "off", "degraded" (e.g. heuristic
// fallback while the local model engine is unavailable) or
// "running". Keeping not_wired distinct from off/running matters:
// an unwired or missing AI stage must not look like "all normal,
// zero triggers".
type AIStatus struct {
	Configured          bool   `json:"configured"`
	State               string `json:"state"`
	Enabled             bool   `json:"enabled"`
	Mode                string `json:"mode"` // off / local / cloud / unknown
	Provider            string `json:"provider,omitempty"`
	Model               string `json:"model,omitempty"`
	ModelPinned         bool   `json:"model_pinned"`
	Degraded            bool   `json:"degraded"`
	DegradedReason      string `json:"degraded_reason,omitempty"`
	FailMode            string `json:"fail_mode,omitempty"`
	UnknownAPIPolicy    string `json:"unknown_api_policy,omitempty"`
	EndpointCount       int    `json:"endpoint_count"`
	ShadowEndpointCount int    `json:"shadow_endpoint_count"`
	// ResourceSummary is the operator-facing resource estimate
	// (download/memory/1-core cap, or cloud billing). Figures in it
	// are estimates and the panel labels them as such.
	ResourceSummary string `json:"resource_summary,omitempty"`
	Triggered       uint64 `json:"triggered"`
	Calls           uint64 `json:"calls"`
	CacheHits       uint64 `json:"cache_hits"`
	BudgetRejected  uint64 `json:"budget_rejected"`
	Errors          uint64 `json:"errors"` // includes ai_unavailable outcomes
	Timeouts        uint64 `json:"timeouts"`
	Blocks          uint64 `json:"blocks"`
	Challenges      uint64 `json:"challenges"`
	CacheEntries    int    `json:"cache_entries"`
}

// AIStatusProvider supplies the AI-defense snapshot.
// Implementations must be safe for concurrent use.
type AIStatusProvider interface {
	AIStatus() AIStatus
}

// Deps wires the panel to the rest of the system. Stats and Events
// may be nil; the panel then serves zero values instead of failing,
// which keeps first-boot (no traffic yet) and tests simple.
type Deps struct {
	Stats   StatsProvider
	Events  EventLister
	Metrics http.Handler
	// AI supplies AI-defense status. Nil is shown explicitly as
	// "not wired" rather than as a healthy zero: the operator must
	// be able to tell "AI off / not integrated" from "AI running".
	AI AIStatusProvider
	// Series supplies trend buckets; nil derives labelled hourly
	// buckets from the recent-events sample.
	Series SeriesProvider
	// Geo supplies the 24h attack-map aggregation; nil renders
	// the basemap with an explicit not-wired note and no points.
	Geo GeoProvider
	// Endpoints supplies the API endpoint inventory; nil is
	// shown as not wired.
	Endpoints     EndpointProvider
	ImportOpenAPI func(io.Reader) (int, error)
	Models        ModelManager
	// System supplies runtime/module status; nil is shown as
	// not wired.
	System SystemProvider
	// Certificates supplies the TLS certificate inventory; nil is
	// shown as not wired (no invented certificate rows).
	Certificates CertificateProvider
	// MigrationPreview parses an nginx configuration tree on the
	// host and returns the migration preview report (read-only;
	// includes confined to the import root). Nil disables the
	// migration endpoint honestly instead of pretending.
	MigrationPreview func(path string) (any, error)
	// Config is the coarse-configuration store. Nil makes the
	// panel read-only: configuration forms are disabled and
	// POST /api/config refuses, rather than pretending a change
	// took effect.
	Config       ConfigStore
	ReloadConfig func() (ConfigApplyResult, error)
	// Zone is the protected registrable domain, shown on the dashboard.
	Zone string
	// Level is the current coarse protection level.
	Level core.ProtectionLevel
	// Version is the build version string, shown in the footer area.
	Version string
	// AuthToken, when non-empty, is required on every route except
	// /healthz. Set it whenever the panel is reachable beyond
	// loopback; without it the panel serves loopback sources only.
	AuthToken string
	// AllowedHosts optionally restricts acceptable Host headers
	// (hostnames or IPs, port ignored). Loopback hosts are always
	// allowed. When empty and AuthToken is set, any Host is accepted
	// (authentication is the gate); when empty and no token is set,
	// only loopback Hosts from loopback sources are accepted.
	AllowedHosts []string
}

type handler struct {
	importMu sync.Mutex
	deps     Deps
	// csrfToken guards the one state-changing route
	// (POST /api/config). It is random per process, embedded in
	// the dashboard, and required as a header, so a cross-site
	// form/fetch cannot forge a configuration change even in
	// loopback no-token mode. Empty (rand failure) disables
	// configuration changes entirely: fail closed.
	csrfToken string
}

// New returns the panel HTTP handler.
//
// Routes:
//
//	GET  /              HTML dashboard (all module sections)
//	GET  /api/stats     JSON statistics + AI + geo + system snapshot
//	GET  /api/events    JSON recent events (?limit&q&action&module&host&ip)
//	GET  /api/config    JSON coarse configuration snapshot (no secrets)
//	POST /api/config    apply a coarse configuration patch (CSRF-guarded)
//	GET  /api/endpoints JSON endpoint inventory
//	GET  /credits       open-source credits page （开源致谢）
//	GET  /static/...    embedded frontend + vendored map assets
//	GET  /healthz       health check
func New(deps Deps) http.Handler {
	h := &handler{deps: deps}
	if raw := make([]byte, 32); true {
		if _, err := rand.Read(raw); err == nil {
			h.csrfToken = hex.EncodeToString(raw)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.dashboard)
	mux.HandleFunc("GET /api/stats", h.apiStats)
	mux.HandleFunc("GET /api/events", h.apiEvents)
	mux.HandleFunc("GET /api/events.jsonl", h.exportEvents)
	if deps.Metrics != nil {
		mux.Handle("GET /metrics", deps.Metrics)
	}
	mux.HandleFunc("GET /api/config", h.apiConfig)
	mux.HandleFunc("POST /api/config", h.apiConfigApply)
	if deps.ReloadConfig != nil {
		mux.HandleFunc("POST /api/config/reload", h.apiConfigReload)
	}
	mux.HandleFunc("GET /api/endpoints", h.apiEndpoints)
	mux.HandleFunc("POST /api/endpoints/import", h.apiOpenAPIImport)
	mux.HandleFunc("GET /api/model/status", h.apiModelStatus)
	mux.HandleFunc("POST /api/model/download", h.apiModelDownload)
	mux.HandleFunc("GET /api/certificates", h.apiCertificates)
	mux.HandleFunc("POST /api/certificates/obtain", h.apiCertificateObtain)
	mux.HandleFunc("POST /api/migrate/nginx/preview", h.apiMigrateNginxPreview)
	mux.HandleFunc("GET /credits", h.credits)
	mux.HandleFunc("GET /static/panel.css", staticAsset("text/css; charset=utf-8", panelCSS))
	mux.HandleFunc("GET /static/panel.js", staticAsset("text/javascript; charset=utf-8", panelJS))
	for name, body := range vendorAssets {
		mux.HandleFunc("GET /static/vendor/"+name, staticAsset(vendorContentType(name), body))
	}
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.HandleFunc("GET /.well-known/security.txt", staticAsset("text/plain; charset=utf-8", securityText))
	return securityHeaders(h.guard(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		// The frontend is separate embedded files served from
		// /static/ (see web.go); nothing inline, no external
		// origins, no images/fonts/forms.
		h.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), display-capture=()")
		h.Set("Cache-Control", "no-store")
		if r.TLS != nil {
			// No includeSubDomains: the panel may sit on a shared
			// subdomain and must not pin HSTS onto siblings.
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// guard enforces Host allowlisting (DNS-rebinding defence),
// cross-site fetch rejection for the JSON API, and token auth.
// /healthz is exempt from all three and discloses nothing beyond
// liveness, so local monitoring keeps working.
func (h *handler) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/.well-known/security.txt" {
			next.ServeHTTP(w, r)
			return
		}
		if !h.hostAllowed(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host not allowed"})
			return
		}
		// Browsers tag subresource/fetch requests; a cross-site tag
		// on the API means another origin is probing the panel.
		if strings.HasPrefix(r.URL.Path, "/api/") &&
			r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request rejected"})
			return
		}
		if h.deps.AuthToken != "" && !h.tokenOK(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="yingshield-panel"`)
			if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/metrics" {
				w.Header().Add("WWW-Authenticate", `Basic realm="yingshield-panel"`)
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed decides whether the request may reach the panel at
// all. Without a token the panel is loopback-only: the source
// address must be loopback, because the Host header is
// client-controlled and a remote attacker can forge
// "Host: localhost". With a token, remote sources are allowed and
// the token check in guard is the gate; the Host rules below then
// only narrow which virtual hosts are served.
func (h *handler) hostAllowed(r *http.Request) bool {
	if h.deps.AuthToken == "" && !isLoopbackRemoteAddr(r.RemoteAddr) {
		return false
	}
	hostport := r.Host
	host := hostport
	if hst, _, err := net.SplitHostPort(hostport); err == nil {
		host = hst
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if isLoopbackHost(host) {
		return true
	}
	for _, allowed := range h.deps.AllowedHosts {
		a := strings.Trim(strings.ToLower(strings.TrimSpace(allowed)), "[]")
		if hst, _, err := net.SplitHostPort(a); err == nil {
			a = hst
		}
		if host == a {
			return true
		}
	}
	// No allowlist configured: authenticated mode accepts any Host
	// (the token is the gate); unauthenticated mode is loopback-only.
	return len(h.deps.AllowedHosts) == 0 && h.deps.AuthToken != ""
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackRemoteAddr reports whether a request's RemoteAddr is a
// loopback IP. Anything unparseable (including an empty RemoteAddr)
// is not loopback, so unauthenticated access fails closed.
func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := remoteAddr
	if hst, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = hst
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i] // strip IPv6 zone, e.g. ::1%lo
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// tokenOK compares SHA-256 digests in constant time so neither the
// token length nor a matching prefix leaks through timing.
func (h *handler) tokenOK(r *http.Request) bool {
	presented := r.Header.Get("X-YingShield-Panel-Token")
	if presented == "" {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			presented = strings.TrimPrefix(auth, "Bearer ")
		} else if username, password, ok := r.BasicAuth(); ok && username == "admin" {
			presented = password
		}
	}
	if presented == "" {
		return false
	}
	want := sha256.Sum256([]byte(h.deps.AuthToken))
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func (h *handler) stats() Stats {
	if h.deps.Stats == nil {
		return Stats{}
	}
	s := h.deps.Stats.Stats()
	// A buggy provider must not render negative counters.
	s.TotalRequests = max(s.TotalRequests, 0)
	s.Allowed = max(s.Allowed, 0)
	s.Blocked = max(s.Blocked, 0)
	s.Challenged = max(s.Challenged, 0)
	s.RateLimited = max(s.RateLimited, 0)
	s.Logged = max(s.Logged, 0)
	s.UniqueIPs = max(s.UniqueIPs, 0)
	return s
}

// aiStatus returns the sanitized AI-defense snapshot. With no
// provider wired it reports Configured=false / State="not_wired"
// so the dashboard and API say so explicitly instead of presenting
// healthy-looking zeros.
func (h *handler) aiStatus() AIStatus {
	if h.deps.AI == nil {
		return AIStatus{Configured: false, State: "not_wired", Mode: "unknown"}
	}
	s := h.deps.AI.AIStatus()
	s.Configured = true
	s.Mode = strings.ToLower(cleanField(s.Mode, 16))
	if s.Mode == "" {
		s.Mode = "unknown"
	}
	s.Provider = cleanRedacted(s.Provider, 128)
	s.Model = cleanRedacted(s.Model, 128)
	s.DegradedReason = cleanRedacted(s.DegradedReason, 256)
	s.FailMode = cleanField(s.FailMode, 32)
	s.UnknownAPIPolicy = cleanField(s.UnknownAPIPolicy, 32)
	s.ResourceSummary = cleanRedacted(s.ResourceSummary, 512)
	s.EndpointCount = max(s.EndpointCount, 0)
	s.ShadowEndpointCount = max(s.ShadowEndpointCount, 0)
	s.CacheEntries = max(s.CacheEntries, 0)
	switch {
	case !s.Enabled || s.Mode == "off":
		s.State = "off"
	case s.Degraded:
		s.State = "degraded"
	default:
		s.State = "running"
	}
	return s
}

func (h *handler) events(limit int) []Event {
	if h.deps.Events == nil || limit <= 0 {
		return nil
	}
	evts := h.deps.Events.Events(limit)
	// Never trust the provider to honour the limit: a buggy or
	// hostile EventLister must not bloat the response.
	if len(evts) > limit {
		evts = evts[:limit]
	}
	out := make([]Event, len(evts))
	for i, e := range evts {
		out[i] = sanitizeEvent(e)
	}
	return out
}

// Event fields are attacker-controlled (paths, hosts, reasons quoting
// request data). html/template and encoding/json escape them, but
// control/bidi characters and unbounded lengths still enable display
// spoofing and response bloat, so fields are cleaned and capped.
// Path and Reason additionally pass credential redaction: a probed
// /reset/<token> or a reason quoting a matched value must not turn
// the panel into a credential display case for whoever can read it.
func sanitizeEvent(e Event) Event {
	e.RequestID = cleanField(e.RequestID, 128)
	e.Zone = cleanField(e.Zone, 255)
	e.Host = cleanField(e.Host, 255)
	e.ClientIP = cleanField(e.ClientIP, 64)
	e.Method = cleanField(e.Method, 16)
	e.Path = cleanRedacted(e.Path, 512)
	e.Action = cleanField(e.Action, 32)
	e.Module = cleanField(e.Module, 64)
	e.RuleID = cleanField(e.RuleID, 64)
	e.Reason = cleanRedacted(e.Reason, 256)
	e.Score = min(max(e.Score, 0), 100)
	if e.StatusCode < 100 || e.StatusCode > 599 {
		e.StatusCode = 0
	}
	if e.Time.IsZero() || e.Time.Year() < 2000 || e.Time.Year() > 2100 {
		e.Time = time.Time{}
	} else {
		// One timezone everywhere: dashboard and JSON both UTC.
		e.Time = e.Time.UTC()
	}
	return e
}

func cleanField(s string, maxRunes int) string {
	return truncateRunes(cleanRunes(s), maxRunes)
}

// cleanRedacted cleans, redacts credential-shaped substrings, then
// truncates — in that order, so a secret straddling the length cap
// is removed whole rather than shown in part.
func cleanRedacted(s string, maxRunes int) string {
	return truncateRunes(redactSecrets(cleanRunes(s)), maxRunes)
}

func cleanRunes(s string) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	b.Grow(len(s))
	combining := 0
	for _, r := range s {
		// Control, format (bidi/zero-width) and line/paragraph
		// separators enable row spoofing in the operator's table.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		// Cap stacked combining marks (zalgo) at two per base
		// character; legitimate accents need at most that.
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			combining++
			if combining > 2 {
				continue
			}
		} else {
			combining = 0
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateRunes(s string, maxRunes int) string {
	if runes := []rune(s); len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}

var (
	// scheme://user:pass@host — password in URL userinfo.
	reURLUserinfo = regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^/\s@]+(@)`)
	// key=value / key: value for credential-shaped keys, including
	// "Authorization: Bearer <token>" as one value.
	reCredentialKV = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|token|secret|password|passwd|session(?:id)?|credential)s?\b(\s*[:=]\s*)((?:bearer|basic)\s+\S+|"[^"]*"|'[^']*'|[^\s&;,]+)`)
	reBearer       = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	// Well-known token shapes.
	reKnownToken = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	// Path segment after a credential-bearing segment name:
	// /reset/<token>, /api/keys/<key>, /invite/<code> …
	reSensitiveSegment = regexp.MustCompile(`(?i)(/(?:password-reset|reset|api/keys|keys|tokens?|secrets?|invite|verify|confirm)/)[^/\s?#]+`)
	reEmail            = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	reLongHex          = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	reLongToken        = regexp.MustCompile(`[A-Za-z0-9+/_=-]{40,}`)
)

// redactSecrets replaces credential-shaped substrings with
// "[redacted]". It is a display-layer safety net, not a parser:
// upstream modules should still avoid quoting request data in
// reasons, but if one does, the panel does not republish it.
func redactSecrets(s string) string {
	s = reURLUserinfo.ReplaceAllString(s, "${1}[redacted]${2}")
	s = reCredentialKV.ReplaceAllString(s, "${1}${2}[redacted]")
	s = reBearer.ReplaceAllString(s, "${1} [redacted]")
	s = reJWT.ReplaceAllString(s, "[redacted]")
	s = reKnownToken.ReplaceAllString(s, "[redacted]")
	s = reSensitiveSegment.ReplaceAllString(s, "${1}[redacted]")
	s = reEmail.ReplaceAllString(s, "[redacted]")
	s = reLongHex.ReplaceAllString(s, "[redacted]")
	// Long mixed-case alphanumeric runs are token-shaped; a long
	// single-case slug is left alone to keep paths readable.
	s = reLongToken.ReplaceAllStringFunc(s, func(m string) string {
		var upper, lower, digit bool
		for _, r := range m {
			switch {
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsLower(r):
				lower = true
			case unicode.IsDigit(r):
				digit = true
			}
		}
		if upper && lower && digit {
			return "[redacted]"
		}
		return m
	})
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *handler) healthz(w http.ResponseWriter, r *http.Request) {
	// Liveness only: no service/version fingerprint for scanners.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *handler) apiStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"zone":             cleanField(h.deps.Zone, 255),
		"protection_level": cleanField(string(h.deps.Level), 32),
		"version":          cleanField(h.deps.Version, 64),
		"stats":            h.stats(),
		"ai":               h.aiStatus(),
		"geo":              h.geoSnapshot(),
		"system":           h.systemStatus(),
		"config":           h.configSnapshot(),
		"generated_at":     time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *handler) apiEvents(w http.ResponseWriter, r *http.Request) {
	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	// With search filters, fetch the widest sample the API allows,
	// filter it, then cut to the requested limit, so search covers
	// more than the page being returned. Without filters, fetch
	// exactly the requested limit. The scope is reported honestly.
	fetch := limit
	q := r.URL.Query()
	if q.Get("q") != "" || q.Get("action") != "" || q.Get("module") != "" ||
		q.Get("host") != "" || q.Get("ip") != "" {
		fetch = 200
	}
	sample := h.events(fetch)
	filtered := filterEvents(sample, r.URL.Query())
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	if filtered == nil {
		filtered = []Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":       filtered,
		"sample_scope": len(sample),
	})
}

// credit is one third-party project listed on the credits page.
// Kind records how each project relates to YingShield, so
// attribution stays honest: YingShield's human verification is an
// original implementation and no third-party CAPTCHA code is
// integrated.
type credit struct {
	Name    string
	Author  string
	Repo    string
	License string
	Kind    string // 规则底座 / 设计参照 / 功能参照 / 机制参照 / 模型候选（未整合）/ 引擎（opt-in 标签）/ 引擎候选（未整合）
	Note    string
}

// crsVersion is the single panel-side source for the embedded CRS
// version; docs/CREDITS.md and THIRD_PARTY_NOTICES.md carry the same
// version and must be updated together when the ruleset is bumped.
// TestCredits locks the rendered page to this version.
const crsVersion = "4.32.0"

var credits = []credit{
	{
		Name:    "OWASP CRS (Core Rule Set) " + crsVersion,
		Author:  "OWASP Foundation / CRS project (Copyright (c) 2006-2020 Trustwave and contributors; Copyright (c) 2021-2026 CRS project)",
		Repo:    "https://github.com/coreruleset/coreruleset",
		License: "Apache-2.0",
		Kind:    "规则底座",
		Note:    "检测规则集底座：基于 OWASP CRS " + crsVersion + "（2026-12-22 发布）筛选转换的高置信子集，筛选/转换已标注修改；不是完整的 CRS。Apache-2.0 归属义务见随附 THIRD_PARTY_NOTICES.md 与 docs/CREDITS.md。",
	},
	{
		Name:    "golang.org/x/crypto (acme/autocert)",
		Author:  "The Go Authors / Go project",
		Repo:    "https://github.com/golang/crypto",
		License: "BSD-3-Clause",
		Kind:    "整合库",
		Note:    "ACME 协议客户端：向 Let's Encrypt / ZeroSSL 申请与续期证书（x/net、x/text 为传递依赖，同为 BSD-3-Clause，go.mod 钉版）。",
	},
	{
		Name:    "ALTCHA",
		Author:  "altcha-org (BAU Software s.r.o.)",
		Repo:    "https://github.com/altcha-org/altcha",
		License: "MIT",
		Kind:    "设计参照",
		Note:    "自部署 PoW 人机验证的设计参照（签名挑战、无状态校验、难度成本模型）；瀛盾的人机验证为原创实现，未整合其代码。",
	},
	{
		Name:    "Cap",
		Author:  "tiagozip",
		Repo:    "https://github.com/tiagozip/cap",
		License: "Apache-2.0",
		Kind:    "功能参照",
		Note:    "浏览器环境检测、siteverify 兼容接口、站点密钥管理、抗 GPU PoW 与挑战难度自适应等思路参照，自行实现。",
	},
	{
		Name:    "Anubis",
		Author:  "Xe Iaso / Techaro (TecharoHQ)",
		Repo:    "https://github.com/TecharoHQ/anubis",
		License: "MIT",
		Kind:    "机制参照",
		Note:    "全站 PoW 挑战页机制参照；不使用其品牌与吉祥物形象。",
	},
	// Model candidates and the inference engine are listed for
	// transparency before any model is enabled, so enabling one
	// can never silently skip attribution. The BERT upstream
	// snapshot is pinned but its runnable ONNX artifact is not,
	// and no model is downloaded or enabled; the onnxruntime_go
	// engine code is integrated behind the opt-in build tag
	// yingshield_ort only (absent from the default build). The
	// wording must track those facts exactly; when a runnable
	// artifact is pinned (fixed revision + checksum) and
	// verified, Kind/Note must be updated again.
	{
		Name:    "bert-base-uncased-webattack",
		Author:  "xxhama",
		Repo:    "https://huggingface.co/xxhama/bert-base-uncased-webattack",
		License: "Apache-2.0",
		Kind:    "模型候选（未整合）",
		Note:    "本地 AI 检查默认分类器（BERT 级，Apache-2.0）：基于钉版上游快照 856ac73d78af600ec8005e5c6e52caedb6379484 导出 INT8 ONNX。模型与词表已钉版，托管地址指向 GitHub model release；自动下载未接线。可选 yingshield_ort 构建需手动校验并安装文件，默认构建走启发式。共享 VM 实测：模型约 181 MB、峰值进程内存约 320 MB（含 Python/ORT）、单推理线程 seq64 约 40 ms。",
	},
	{
		Name:    "Qwen2.5-0.5B-Instruct-GGUF",
		Author:  "Qwen",
		Repo:    "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF",
		License: "Apache-2.0",
		Kind:    "模型候选（未整合）",
		Note:    "可选本地小 LLM 候选（GGUF Q4，仅异步第二意见）：尚未钉版（unpinned）、未下载、未整合；启用前须固定上游版本并校验和，届时更新本条为实际整合口径。",
	},
	{
		Name:    "onnxruntime_go",
		Author:  "yalue (Nathan Otterness)",
		Repo:    "https://github.com/yalue/onnxruntime_go",
		License: "MIT",
		Kind:    "引擎（opt-in 标签）",
		Note:    "本地模型推理引擎绑定（MIT）：引擎代码位于 opt-in build tag yingshield_ort 之后（按 v1.38.1 核实，internal/localmodel/engine_ort.go），默认构建不含、未随附；标签构建须自备版本匹配的 libonnxruntime 并随附 MIT 许可证全文。当前默认本地模式为启发式降级。",
	},
	{
		Name:    "ONNX Runtime",
		Author:  "Microsoft",
		Repo:    "https://github.com/microsoft/onnxruntime",
		License: "MIT",
		Kind:    "引擎候选（未整合）",
		Note:    "本地模型推理运行时（MIT）：仅 opt-in 标签构建需要版本匹配的 libonnxruntime 共享库（按 1.31.0 核实）随二进制分发并附 MIT 全文与 ThirdPartyNotices.txt；默认构建未整合、未随附、永不静默下载。",
	},
	{
		Name:    "DB-IP Lite（IP to Country Lite 数据库）",
		Author:  "DB-IP",
		Repo:    "https://db-ip.com/db/download/ip-to-country-lite",
		License: "CC BY 4.0",
		Kind:    "地理数据源（离线默认）",
		Note:    "攻击地图默认离线数据源：运营者自行下载免费月度 CSV 并以 geo.database_path 指向，数据库不随瀛盾分发、不自动下载。CC BY 4.0 要求归属：攻击地图页脚带 DB-IP 链接。离线解析，IP 不离开本机。",
	},
	{
		Name:    "IPinfo Lite",
		Author:  "IPinfo",
		Repo:    "https://ipinfo.io/lite",
		License: "CC BY-SA 4.0",
		Kind:    "地理数据源（在线可选）",
		Note:    "可选在线渠道（geo.provider=ipinfo）：国家级、无请求上限、商用可用，须归属标注（地图页脚链接），运营者自备免费 token。启用后攻击来源 IP 发送至 ipinfo.io；默认不启用。",
	},
	{
		Name:    "FreeIPAPI",
		Author:  "FreeIPAPI",
		Repo:    "https://freeipapi.com",
		License: "免费计划条款（商用可用）",
		Kind:    "地理数据源（在线可选）",
		Note:    "可选在线渠道（geo.provider=freeipapi）：城市级、无需账号、60 次/分钟、免费计划商用可用。启用后攻击来源 IP 发送至 freeipapi.com；默认不启用。",
	},
	{
		Name:    "dklyIPdatabase",
		Author:  "dkly",
		Repo:    "https://ipinfo.dkly.net",
		License: "服务条款（运营者自备 key）",
		Kind:    "地理数据源（在线可选）",
		Note:    "可选在线渠道（geo.provider=dkly）：运营者自备 API key，瀛盾不内置任何 key。启用后攻击来源 IP 发送至 ipinfo.dkly.net；默认不启用。",
	},
	{
		Name:    "d3-geo 3.1.1 / d3-array 3.2.4",
		Author:  "Mike Bostock",
		Repo:    "https://github.com/d3/d3-geo",
		License: "ISC",
		Kind:    "面板地图库（vendor）",
		Note:    "攻击地图的地图投影与路径生成。minified 构建原样 vendor 在 internal/panel/web/vendor/，由面板同源静态路由离线服务，不依赖 CDN；ISC 许可证全文随附（LICENSE-d3-geo.txt / LICENSE-d3-array.txt）。d3-geo 含 GeographicLib 派生代码，其通知在同一许可证文件中。",
	},
	{
		Name:    "topojson-client 3.1.0",
		Author:  "Michael Bostock",
		Repo:    "https://github.com/topojson/topojson-client",
		License: "ISC",
		Kind:    "面板地图库（vendor）",
		Note:    "把 TopoJSON 底图数据解码为 GeoJSON。minified 构建原样 vendor 在 internal/panel/web/vendor/，离线同源服务；ISC 许可证全文随附（LICENSE-topojson-client.txt）。",
	},
	{
		Name:    "world-atlas 2.0.2（Natural Earth 4.1.0 底图数据）",
		Author:  "Michael Bostock（打包）；Natural Earth（数据）",
		Repo:    "https://github.com/topojson/world-atlas",
		License: "ISC（打包）/ 公有领域（Natural Earth 数据）",
		Kind:    "面板地图底图（vendor）",
		Note:    "攻击地图世界底图：land-110m（1:110m 陆地轮廓）。Natural Earth 地图数据为公有领域，可自由使用与再分发；world-atlas 打包为 ISC，许可证全文随附（LICENSE-world-atlas.txt）。文件经一处修改 vendor：包装为脚本赋值（land-110m.js），使面板可在 script-src 'self' 下同源离线服务，不放宽 CSP、不依赖地图瓦片服务。",
	},
}

type pageData struct {
	Zone    string
	Level   string
	Version string
	Stats   Stats
	AI      AIStatus
	Events  []Event // recent events for the overview table
	Attacks []Event // non-allow subset for the attack-events section
	Logs    []Event // initial log rows; search goes through the API
	Credits []credit
	// Module sections.
	Overview  overviewView
	Geo       GeoSnapshot
	Endpoints EndpointSnapshot
	System    SystemStatus
	Config    ConfigSnapshot
	// Certificates is the TLS certificate inventory; CertCoverage
	// maps each protected hostname to its covering certificate.
	Certificates CertificateSnapshot
	CertCoverage []certCoverageRow
	// CSRFToken guards POST /api/config; embedded only in the
	// dashboard, never in JSON responses.
	CSRFToken       string
	ModelManagement bool
	OpenAPIImport   bool
	CanReloadConfig bool
	// SampleData marks preview renders with sample data so they
	// can never be mistaken for live traffic. Always false in
	// production rendering.
	SampleData bool
}

func (h *handler) data() pageData {
	sample := h.events(200)
	recent := sample
	if len(recent) > 8 {
		recent = recent[:8]
	}
	logs := sample
	if len(logs) > 20 {
		logs = logs[:20]
	}
	attacks := make([]Event, 0, 8)
	for _, e := range sample {
		if e.Action != "allow" && e.Action != "" {
			attacks = append(attacks, e)
			if len(attacks) >= 8 {
				break
			}
		}
	}
	cfg := h.configSnapshot()
	certs := h.certificateSnapshot()
	return pageData{
		Zone:            cleanField(h.deps.Zone, 255),
		Level:           cleanField(string(h.deps.Level), 32),
		Version:         cleanField(h.deps.Version, 64),
		Stats:           h.stats(),
		AI:              h.aiStatus(),
		Events:          recent,
		Attacks:         attacks,
		Logs:            logs,
		Credits:         credits,
		Overview:        h.overview(sample),
		Geo:             h.geoSnapshot(),
		Endpoints:       h.endpointSnapshot(),
		System:          h.systemStatus(),
		Config:          cfg,
		Certificates:    certs,
		CertCoverage:    certCoverage(cfg.Sites, certs),
		CSRFToken:       h.csrfToken,
		ModelManagement: h.deps.Models != nil,
		OpenAPIImport:   h.deps.ImportOpenAPI != nil,
		CanReloadConfig: h.deps.ReloadConfig != nil,
	}
}

func (h *handler) dashboard(w http.ResponseWriter, r *http.Request) {
	render(w, dashboardTemplate, h.data())
}

func (h *handler) credits(w http.ResponseWriter, r *http.Request) {
	render(w, creditsTemplate, h.data())
}

func render(w http.ResponseWriter, tmpl *template.Template, data pageData) {
	// Buffer first so a template error yields a clean 500 instead of
	// a truncated 200 page.
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "render failed"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	_, _ = w.Write(buf.Bytes())
}
