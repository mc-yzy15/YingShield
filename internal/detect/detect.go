// Package detect implements behavior-chain scoring for AI-automated
// probing, scanning and attack reconnaissance.
//
// The module never blocks on its own in Community Edition v0.1: it
// returns ActionAllow with a risk Score contribution and human-readable
// reasons, and the pipeline makes the final decision (allow, challenge,
// rate-limit or block) from the accumulated score. This keeps a single
// heuristic from taking a site down on a false positive.
//
// State is per client IP, in memory only, concurrent-safe and bounded:
// at most Config.MaxIPs clients are tracked, each with at most
// Config.MaxEventsPerIP recent events inside Config.Window.
package detect

import (
	"context"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Config tunes the detector. The zero value is valid; unset fields
// fall back to the defaults in DefaultConfig. Community Edition
// exposes only coarse protection levels to users, so these knobs are
// for the pipeline/integration layer, not end-user settings.
type Config struct {
	// Window is how long per-IP history is remembered.
	Window time.Duration
	// VelocityWindow is the short window for request-velocity scoring.
	VelocityWindow time.Duration
	// MaxIPs bounds tracked clients; the least recently seen client
	// is evicted when a new one arrives at capacity.
	MaxIPs int
	// MaxEventsPerIP bounds stored events per client.
	MaxEventsPerIP int
	// Now is the injectable time source for tests. When nil, the
	// request's StartedAt is used, falling back to time.Now.
	Now func() time.Time
}

// DefaultConfig returns the v0.1 defaults.
func DefaultConfig() Config {
	return Config{
		Window:         2 * time.Minute,
		VelocityWindow: 10 * time.Second,
		MaxIPs:         10000,
		MaxEventsPerIP: 128,
	}
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.Window <= 0 {
		c.Window = d.Window
	}
	if c.VelocityWindow <= 0 {
		c.VelocityWindow = d.VelocityWindow
	}
	if c.VelocityWindow > c.Window {
		c.VelocityWindow = c.Window
	}
	if c.MaxIPs <= 0 {
		c.MaxIPs = d.MaxIPs
	}
	if c.MaxEventsPerIP <= 0 {
		c.MaxEventsPerIP = d.MaxEventsPerIP
	}
	return c
}

// category classifies probe-like paths for sequence detection.
type category int

const (
	catNone category = iota
	catAdmin
	catAPI
	catAuth
	catSecret
	catBackup
)

type event struct {
	at        time.Time
	path      string // normalized, truncated
	cat       category
	sensitive bool // strong probe target (secret/backup/admin tooling)
	static    bool // static asset, excluded from enumeration/velocity
}

type ipState struct {
	events   []event
	lastSeen time.Time
}

// Module is the behavior-chain detector. It implements core.Module.
type Module struct {
	cfg Config

	mu  sync.Mutex
	ips map[string]*ipState
}

// New returns a detector with default configuration.
func New() *Module { return NewWithConfig(Config{}) }

// NewWithConfig returns a detector with the given configuration;
// unset fields take defaults.
func NewWithConfig(cfg Config) *Module {
	return &Module{cfg: cfg.withDefaults(), ips: make(map[string]*ipState)}
}

// Name implements core.Module.
func (m *Module) Name() string { return "detect" }

// signal is one scored observation.
type signal struct {
	rule   string
	score  int
	reason string
}

// Inspect implements core.Module. It always returns ActionAllow;
// Score carries the risk contribution for the pipeline to act on.
func (m *Module) Inspect(_ context.Context, rc *core.RequestContext) core.Decision {
	if rc == nil {
		return core.Decision{Action: core.ActionAllow, Module: m.Name()}
	}
	now := m.now(rc)
	ev := classify(rc, now)

	var signals []signal
	signals = append(signals, userAgentSignals(rc)...)
	signals = append(signals, headerSignals(rc)...)

	if ip := strings.TrimSpace(rc.ClientIP); ip != "" {
		signals = append(signals, m.track(ip, ev, now)...)
	} else if ev.sensitive {
		signals = append(signals, signal{
			rule:   "sensitive-path",
			score:  10,
			reason: fmt.Sprintf("sensitive path probed: %s", ev.path),
		})
	}

	total := 0
	primary := ""
	best := -1
	reasons := make([]string, 0, len(signals))
	for _, s := range signals {
		total += s.score
		reasons = append(reasons, s.reason)
		if s.score > best {
			best, primary = s.score, s.rule
		}
	}
	if total > 100 {
		total = 100
	}
	if len(signals) > 1 {
		primary = "behavior-chain"
	}

	return core.Decision{
		Action: core.ActionAllow, // never block directly in CE v0.1
		Module: m.Name(),
		RuleID: primary,
		Reason: strings.Join(reasons, "; "),
		Score:  total,
	}
}

func (m *Module) now(rc *core.RequestContext) time.Time {
	if m.cfg.Now != nil {
		return m.cfg.Now()
	}
	if !rc.StartedAt.IsZero() {
		return rc.StartedAt
	}
	return time.Now()
}

// track records the event for ip and scores the recent pattern.
// The caller-visible result is computed under the lock; the work is
// bounded by MaxEventsPerIP so the critical section stays short.
func (m *Module) track(ip string, ev event, now time.Time) []signal {
	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.ips[ip]
	if !ok {
		if len(m.ips) >= m.cfg.MaxIPs {
			m.evictOldestLocked()
		}
		st = &ipState{}
		m.ips[ip] = st
	}

	// Prune events outside the window, then append the new one.
	cutoff := now.Add(-m.cfg.Window)
	kept := st.events[:0]
	for _, e := range st.events {
		if e.at.After(cutoff) {
			kept = append(kept, e)
		}
	}
	st.events = append(kept, ev)
	if len(st.events) > m.cfg.MaxEventsPerIP {
		st.events = append([]event(nil),
			st.events[len(st.events)-m.cfg.MaxEventsPerIP:]...)
	}
	st.lastSeen = now

	return m.scorePattern(st.events, now)
}

func (m *Module) evictOldestLocked() {
	oldestIP := ""
	var oldest time.Time
	for ip, st := range m.ips {
		if oldestIP == "" || st.lastSeen.Before(oldest) {
			oldestIP, oldest = ip, st.lastSeen
		}
	}
	if oldestIP != "" {
		delete(m.ips, oldestIP)
	}
}

// scorePattern derives chain signals from one client's recent events,
// which include the current request as the last element.
func (m *Module) scorePattern(events []event, now time.Time) []signal {
	var signals []signal

	distinctPaths := make(map[string]struct{})
	distinctSensitive := make(map[string]struct{})
	velocity := 0
	velCutoff := now.Add(-m.cfg.VelocityWindow)
	for _, e := range events {
		if e.static {
			continue
		}
		distinctPaths[e.path] = struct{}{}
		if e.sensitive {
			distinctSensitive[e.path] = struct{}{}
		}
		if e.at.After(velCutoff) {
			velocity++
		}
	}

	// Rapid enumeration of distinct sensitive (404-ish probe) paths:
	// .env, .git, wp-admin, backups and friends. A human rarely
	// touches three of these; a scanner walks a wordlist.
	switch n := len(distinctSensitive); {
	case n >= 8:
		signals = append(signals, signal{"sensitive-enumeration", 50,
			fmt.Sprintf("enumerated %d distinct sensitive paths in %s", n, m.cfg.Window)})
	case n >= 5:
		signals = append(signals, signal{"sensitive-enumeration", 30,
			fmt.Sprintf("enumerated %d distinct sensitive paths in %s", n, m.cfg.Window)})
	case n >= 3:
		signals = append(signals, signal{"sensitive-enumeration", 15,
			fmt.Sprintf("enumerated %d distinct sensitive paths in %s", n, m.cfg.Window)})
	case n == 1 && events[len(events)-1].sensitive:
		signals = append(signals, signal{"sensitive-path", 10,
			fmt.Sprintf("sensitive path probed: %s", events[len(events)-1].path)})
	}

	// Broad path enumeration (wordlist walking), static assets excluded.
	switch n := len(distinctPaths); {
	case n >= 40:
		signals = append(signals, signal{"path-enumeration", 35,
			fmt.Sprintf("requested %d distinct paths in %s", n, m.cfg.Window)})
	case n >= 20:
		signals = append(signals, signal{"path-enumeration", 20,
			fmt.Sprintf("requested %d distinct paths in %s", n, m.cfg.Window)})
	}

	// Sequential admin/api/auth/secret probing: several probe
	// categories touched in a short chain is the shape of an agent
	// mapping the attack surface step by step.
	probeCount := 0
	cats := make(map[category]struct{})
	for _, e := range events {
		if e.cat != catNone {
			probeCount++
			cats[e.cat] = struct{}{}
		}
	}
	switch {
	case probeCount >= 5 && len(cats) >= 4:
		signals = append(signals, signal{"probe-sequence", 40,
			fmt.Sprintf("sequential probing across %d categories (%d probe requests)", len(cats), probeCount)})
	case probeCount >= 4 && len(cats) >= 3:
		signals = append(signals, signal{"probe-sequence", 25,
			fmt.Sprintf("sequential probing across %d categories (%d probe requests)", len(cats), probeCount)})
	}

	// Request velocity over the short window (non-static only, so a
	// normal page load with many assets does not count).
	switch {
	case velocity >= 120:
		signals = append(signals, signal{"velocity", 50,
			fmt.Sprintf("high request velocity: %d requests in %s", velocity, m.cfg.VelocityWindow)})
	case velocity >= 60:
		signals = append(signals, signal{"velocity", 30,
			fmt.Sprintf("high request velocity: %d requests in %s", velocity, m.cfg.VelocityWindow)})
	case velocity >= 30:
		signals = append(signals, signal{"velocity", 15,
			fmt.Sprintf("high request velocity: %d requests in %s", velocity, m.cfg.VelocityWindow)})
	}

	return signals
}

// scannerUAs are substrings (lowercase) identifying known scanning /
// attack tooling. Generic HTTP clients score lower, separately.
var scannerUAs = []string{
	"nmap", "masscan", "zgrab", "nikto", "sqlmap", "nuclei",
	"gobuster", "dirbuster", "dirsearch", "ffuf", "feroxbuster",
	"hydra", "medusa", "metasploit", "acunetix", "nessus",
	"openvas", "wpscan", "whatweb", "arachni", "burpsuite",
	"owasp zap", "zaproxy", "qualys",
	"python-httpx", "scrapy", "headlesschrome",
}

var automationUAs = []string{
	"curl/", "wget/", "python-requests", "go-http-client",
	"libwww-perl", "okhttp", "axios/", "node-fetch", "aiohttp",
}

func userAgentSignals(rc *core.RequestContext) []signal {
	ua := strings.TrimSpace(rc.UserAgent)
	if ua == "" {
		return []signal{{"empty-user-agent", 15, "empty User-Agent"}}
	}
	lower := strings.ToLower(ua)
	for _, s := range scannerUAs {
		if strings.Contains(lower, s) {
			return []signal{{"scanner-user-agent", 40,
				fmt.Sprintf("scanner User-Agent: %s", truncate(ua, 80))}}
		}
	}
	for _, s := range automationUAs {
		if strings.Contains(lower, s) {
			return []signal{{"automation-user-agent", 10,
				fmt.Sprintf("automation User-Agent: %s", truncate(ua, 80))}}
		}
	}
	return nil
}

func headerSignals(rc *core.RequestContext) []signal {
	// Real browsers almost always send Accept-Language. Its absence
	// is weak evidence alone (API clients omit it legitimately), so
	// it only scores for browser-like User-Agents, and only a little.
	if rc.Headers.Get("Accept-Language") != "" {
		return nil
	}
	if strings.Contains(strings.ToLower(rc.UserAgent), "mozilla/") {
		return []signal{{"missing-accept-language", 10,
			"browser-like User-Agent without Accept-Language"}}
	}
	return nil
}

// classify normalizes the path and tags probe categories.
func classify(rc *core.RequestContext, now time.Time) event {
	p := normalizePath(rc.Path)
	ev := event{at: now, path: truncate(p, 256), static: isStatic(p)}

	switch {
	case containsAny(p, "/.env", "/.git", "/.svn", "/.aws", "/.ssh",
		"web.config", "/credentials", "/.ini", "/config.php",
		"/config.json", "/config.yaml", "/config.yml", "/.htpasswd"):
		ev.cat, ev.sensitive = catSecret, true
	case containsAny(p, "/backup", ".sql", ".bak", ".dump",
		"/db.sql", "/dump", ".tar.gz", ".tgz"):
		ev.cat, ev.sensitive = catBackup, true
	case containsAny(p, "/wp-admin", "/phpmyadmin", "/adminer",
		"/administrator", "/admin", "/manager", "/console",
		"/actuator", "/server-status", "/cgi-bin", "/xmlrpc"):
		ev.cat, ev.sensitive = catAdmin, true
	case containsAny(p, "/wp-login", "/login", "/signin",
		"/sign-in", "/auth/", "/oauth"):
		ev.cat = catAuth
	case containsAny(p, "/api/", "/api", "/v1/", "/v2/", "/v3/",
		"/graphql", "/swagger", "/openapi", "/rest/"):
		ev.cat = catAPI
	}
	return ev
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	p = strings.ToLower(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if cleaned := path.Clean(p); cleaned != "." {
		p = cleaned
	}
	return p
}

var staticExts = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".png": true,
	".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".avif": true, ".woff": true,
	".woff2": true, ".ttf": true, ".otf": true, ".map": true,
}

func isStatic(p string) bool {
	return staticExts[path.Ext(p)]
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// compile-time check that Module satisfies the shared contract.
var _ core.Module = (*Module)(nil)
