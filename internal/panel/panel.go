// Package panel serves the YingShield Community Edition management
// panel: a small server-rendered dashboard, a JSON stats API, the
// open-source credits page, and a health check.
//
// The panel depends only on the small interfaces defined here, so the
// events/statistics implementation can evolve (or be replaced by a
// commercial module) without import cycles. Standard library only.
//
// Security model: the panel is read-only (GET only, no state-changing
// routes, so there is no CSRF surface to token-protect), but it does
// disclose operational data (client IPs, probed paths, block reasons,
// zone, version). Two modes:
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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"strconv"
	"strings"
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
}

// Event is one recorded request decision, for the recent-events list.
type Event struct {
	Time     time.Time `json:"time"`
	Host     string    `json:"host"`
	ClientIP string    `json:"client_ip"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Action   string    `json:"action"`
	Module   string    `json:"module,omitempty"`
	RuleID   string    `json:"rule_id,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Score    int       `json:"score,omitempty"`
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

// Deps wires the panel to the rest of the system. Stats and Events
// may be nil; the panel then serves zero values instead of failing,
// which keeps first-boot (no traffic yet) and tests simple.
type Deps struct {
	Stats  StatsProvider
	Events EventLister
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
	deps Deps
}

// New returns the panel HTTP handler.
//
// Routes:
//
//	GET /           HTML dashboard
//	GET /api/stats  JSON statistics snapshot
//	GET /api/events JSON recent events (?limit=N, default 50, max 200)
//	GET /credits    open-source credits page （开源致谢）
//	GET /healthz    health check
func New(deps Deps) http.Handler {
	h := &handler{deps: deps}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.dashboard)
	mux.HandleFunc("GET /api/stats", h.apiStats)
	mux.HandleFunc("GET /api/events", h.apiEvents)
	mux.HandleFunc("GET /credits", h.credits)
	mux.HandleFunc("GET /healthz", h.healthz)
	return securityHeaders(h.guard(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		// The panel ships no scripts, images, fonts or forms; the
		// only inline content is the <style> block.
		h.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		h.Set("Cache-Control", "no-store")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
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
		if r.URL.Path == "/healthz" {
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
	return h.deps.Stats.Stats()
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
func sanitizeEvent(e Event) Event {
	e.Host = cleanField(e.Host, 255)
	e.ClientIP = cleanField(e.ClientIP, 64)
	e.Method = cleanField(e.Method, 16)
	e.Path = cleanField(e.Path, 512)
	e.Action = cleanField(e.Action, 32)
	e.Module = cleanField(e.Module, 64)
	e.RuleID = cleanField(e.RuleID, 64)
	e.Reason = cleanField(e.Reason, 256)
	return e
}

func cleanField(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > maxRunes {
		s = string(runes[:maxRunes]) + "…"
	}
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
		"generated_at":     time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *handler) apiEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "limit must be a non-negative integer",
			})
			return
		}
		limit = n
	}
	if limit > 200 {
		limit = 200
	}
	events := h.events(limit)
	if events == nil {
		events = []Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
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
	Kind    string // 规则底座 / 设计参照 / 功能参照 / 机制参照
	Note    string
}

var credits = []credit{
	{
		Name:    "OWASP CRS (Core Rule Set) 4.32.0",
		Author:  "OWASP Foundation / CRS project",
		Repo:    "https://github.com/coreruleset/coreruleset",
		License: "Apache-2.0",
		Kind:    "规则底座",
		Note:    "检测规则集底座：基于 OWASP CRS 4.32.0（2026-12-22 发布）筛选转换的高置信子集，筛选/转换已标注修改；不是完整的 CRS。",
	},
	{
		Name:    "ALTCHA",
		Author:  "altcha-org (BAU Software s.r.o.)",
		Repo:    "https://github.com/altcha-org/altcha",
		License: "MIT",
		Kind:    "设计参照",
		Note:    "自部署 PoW 人机验证的设计参照；瀛盾的人机验证为原创实现，未整合其代码。",
	},
	{
		Name:    "Cap",
		Author:  "tiagozip",
		Repo:    "https://github.com/tiagozip/cap",
		License: "Apache-2.0",
		Kind:    "功能参照",
		Note:    "浏览器环境检测、siteverify 兼容接口、站点密钥与面板等思路参照，自行实现。",
	},
	{
		Name:    "Anubis",
		Author:  "Xe Iaso / Techaro (TecharoHQ)",
		Repo:    "https://github.com/TecharoHQ/anubis",
		License: "MIT",
		Kind:    "机制参照",
		Note:    "全站 PoW 挑战页机制参照；不使用其品牌形象。",
	},
}

type pageData struct {
	Zone    string
	Level   string
	Version string
	Stats   Stats
	Events  []Event
	Credits []credit
}

func (h *handler) data() pageData {
	return pageData{
		Zone:    cleanField(h.deps.Zone, 255),
		Level:   cleanField(string(h.deps.Level), 32),
		Version: cleanField(h.deps.Version, 64),
		Stats:   h.stats(),
		Events:  h.events(20),
		Credits: credits,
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

// Flat ink plus one accent; adapts to the system appearance via
// prefers-color-scheme, with no in-page toggle and no gradients.
const pageCSS = `
:root { color-scheme: light dark; --accent: #0a64d8; }
body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  background: #ffffff; color: #16181d; line-height: 1.55; }
main { max-width: 880px; margin: 0 auto; padding: 32px 20px 16px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 28px 0 10px; }
.sub { color: #5b6068; margin: 0 0 8px; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 12px; margin: 18px 0 4px; }
.card { border: 1px solid #e2e4e8; border-radius: 12px; padding: 14px 16px; }
.card .n { font-size: 26px; font-weight: 650; }
.card .l { color: #5b6068; font-size: 13px; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e4e8;
  vertical-align: top; word-break: break-all; }
th { color: #5b6068; font-weight: 600; }
.empty { color: #5b6068; }
footer { max-width: 880px; margin: 0 auto; padding: 18px 20px 36px;
  color: #5b6068; font-size: 14px; border-top: 1px solid #e2e4e8; }
nav { margin: 10px 0 0; font-size: 14px; }
nav a { margin-right: 16px; }
@media (prefers-color-scheme: dark) {
  body { background: #101216; color: #eceef2; }
  .sub, .card .l, th, .empty, footer { color: #9aa0aa; }
  .card { border-color: #2a2e36; }
  th, td { border-bottom-color: #2a2e36; }
  footer { border-top-color: #2a2e36; }
  :root { --accent: #5ea2f0; }
}
`

const pageHead = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{template "title" .}} · YingShield 瀛盾</title>
<style>` + pageCSS + `</style>
</head>
<body>
<main>
`

const pageFoot = `</main>
<footer>
<p><a href="https://ai.yzy15.dpdns.org">本项目由瀛光 AI 赞助</a>{{if .Version}} · YingShield {{.Version}}{{end}}</p>
</footer>
</body>
</html>
`

var dashboardTemplate = template.Must(template.New("dashboard").Parse(
	pageHead + `
{{define "title"}}管理面板{{end}}
<h1>YingShield 瀛盾</h1>
<p class="sub">防御 AI 自动化探测、扫描与攻击{{if .Zone}} · Zone: {{.Zone}}{{end}}{{if .Level}} · 保护等级: {{.Level}}{{end}}</p>
<nav><a href="/">概览</a><a href="/credits">开源致谢</a><a href="/api/stats">API</a></nav>

<div class="cards">
  <div class="card"><div class="n">{{.Stats.TotalRequests}}</div><div class="l">总请求</div></div>
  <div class="card"><div class="n">{{.Stats.Allowed}}</div><div class="l">放行</div></div>
  <div class="card"><div class="n">{{.Stats.Blocked}}</div><div class="l">拦截</div></div>
  <div class="card"><div class="n">{{.Stats.Challenged}}</div><div class="l">人机验证</div></div>
  <div class="card"><div class="n">{{.Stats.RateLimited}}</div><div class="l">限流</div></div>
  <div class="card"><div class="n">{{.Stats.Logged}}</div><div class="l">仅记录</div></div>
</div>

<h2>最近事件</h2>
{{if .Events}}
<table>
<tr><th>时间</th><th>主机</th><th>客户端</th><th>请求</th><th>动作</th><th>原因</th></tr>
{{range .Events}}
<tr>
  <td>{{.Time.Format "2006-01-02 15:04:05"}}</td>
  <td>{{.Host}}</td>
  <td>{{.ClientIP}}</td>
  <td>{{.Method}} {{.Path}}</td>
  <td>{{.Action}}</td>
  <td>{{.Reason}}</td>
</tr>
{{end}}
</table>
{{else}}
<p class="empty">暂无事件。</p>
{{end}}
` + pageFoot))

var creditsTemplate = template.Must(template.New("credits").Parse(
	pageHead + `
{{define "title"}}开源致谢{{end}}
<h1>开源致谢</h1>
<p class="sub">YingShield 使用与参照了以下开源项目，在此致谢。
检测规则集以 OWASP CRS 为底座筛选转换；瀛盾的人机验证为原创实现，设计/功能/机制参照均为学习思路后自行实现，未整合其代码。</p>
<nav><a href="/">概览</a><a href="/credits">开源致谢</a><a href="/api/stats">API</a></nav>

<table>
<tr><th>项目</th><th>作者</th><th>许可证</th><th>使用方式</th><th>说明</th></tr>
{{range .Credits}}
<tr>
  <td><a href="{{.Repo}}">{{.Name}}</a><br>{{.Repo}}</td>
  <td>{{.Author}}</td>
  <td>{{.License}}</td>
  <td>{{.Kind}}</td>
  <td>{{.Note}}</td>
</tr>
{{end}}
</table>
` + pageFoot))
