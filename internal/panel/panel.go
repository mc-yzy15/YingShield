// Package panel serves the YingShield Community Edition management
// panel: a small server-rendered dashboard, a JSON stats API, the
// open-source credits page, and a health check.
//
// The panel depends only on the small interfaces defined here, so the
// events/statistics implementation can evolve (or be replaced by a
// commercial module) without import cycles. Standard library only.
package panel

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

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
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy",
			"default-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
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
	return h.deps.Events.Events(limit)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *handler) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "yingshield-panel",
	})
}

func (h *handler) apiStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"zone":             h.deps.Zone,
		"protection_level": string(h.deps.Level),
		"version":          h.deps.Version,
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
// Kind distinguishes code we integrate from projects we only
// reference, so attribution stays honest.
type credit struct {
	Name    string
	Author  string
	Repo    string
	License string
	Kind    string // 整合使用 / 功能参照 / 机制参照
	Note    string
}

var credits = []credit{
	{
		Name:    "ALTCHA",
		Author:  "altcha-org (BAU Software s.r.o.)",
		Repo:    "https://github.com/altcha-org/altcha",
		License: "MIT",
		Kind:    "整合使用",
		Note:    "人机验证 widget 与服务端库，PoW 机制，完全自部署。",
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
		Zone:    h.deps.Zone,
		Level:   string(h.deps.Level),
		Version: h.deps.Version,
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		// Headers may already be sent; nothing useful left to do
		// beyond ending the response.
		return
	}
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
<p class="sub">YingShield 使用或参照了以下开源项目，在此致谢。
整合使用的项目保留其版权与许可证声明；功能/机制参照为学习思路后自行实现。</p>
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
