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
	"hash/fnv"
	"net"
	"net/url"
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
	// LongWindow is how long sensitive-probe history is remembered
	// for slow-probing detection (probes spaced beyond Window).
	LongWindow time.Duration
	// Now is the injectable time source for tests. When nil,
	// time.Now is used. rc.StartedAt is deliberately NOT trusted:
	// a skewed or replayed timestamp would poison window pruning,
	// velocity counts and eviction order.
	Now func() time.Time
}

// DefaultConfig returns the v0.1 defaults.
func DefaultConfig() Config {
	return Config{
		Window:         2 * time.Minute,
		VelocityWindow: 10 * time.Second,
		MaxIPs:         10000,
		MaxEventsPerIP: 128,
		LongWindow:     time.Hour,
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
	if c.LongWindow <= c.Window {
		c.LongWindow = d.LongWindow
	}
	// Hard caps: a misconfiguration must not turn the bounded state
	// into a memory-exhaustion vector.
	if c.MaxIPs > 100000 {
		c.MaxIPs = 100000
	}
	if c.MaxEventsPerIP > 1024 {
		c.MaxEventsPerIP = 1024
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
	at time.Time
	// pathHash/uaHash instead of the strings themselves: distinct
	// counting only needs equality, and storing up to 256-byte paths
	// for MaxIPs x MaxEventsPerIP events was a memory-exhaustion
	// surface (worst case hundreds of MB).
	pathHash  uint64
	uaHash    uint64
	cat       category
	sensitive bool // strong probe target (secret/backup/admin tooling)
	static    bool // static asset, excluded from enumeration/velocity
	login     bool // POST login attempt (credential-stuffing shape)
	credHash  uint64
	keyHash   uint64
}

// slowEvent is one sensitive probe remembered over LongWindow.
type slowEvent struct {
	pathHash uint64
	at       time.Time
}

const maxSlowEvents = 32

type ipState struct {
	events   []event
	slow     []slowEvent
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
	now := m.now()
	ev, curPath := classify(rc, now)
	args := argValues(rc, true)
	ev.login = isLoginPost(rc, ev, args)
	ev.credHash = credentialHash(args)
	ev.keyHash = apiKeyHash(rc, args)

	var signals []signal
	signals = append(signals, userAgentSignals(rc)...)
	signals = append(signals, headerSignals(rc)...)
	signals = append(signals, bodySignals(rc, args)...)

	// Only track syntactically valid IPs. A garbage/oversized
	// ClientIP (e.g. a spoofed forwarding header upstream) must not
	// become an unbounded map key an attacker can churn.
	if ip := net.ParseIP(strings.TrimSpace(rc.ClientIP)); ip != nil {
		signals = append(signals, m.track(ip.String(), ev, curPath, now)...)
	} else if ev.sensitive {
		signals = append(signals, signal{
			rule:   "sensitive-path",
			score:  10,
			reason: fmt.Sprintf("sensitive path probed: %s", curPath),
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

func (m *Module) now() time.Time {
	if m.cfg.Now != nil {
		return m.cfg.Now()
	}
	return time.Now() // carries a monotonic reading; StartedAt may not
}

// track records the event for ip and scores the recent pattern.
// The caller-visible result is computed under the lock; the work is
// bounded by MaxEventsPerIP so the critical section stays short.
func (m *Module) track(ip string, ev event, curPath string, now time.Time) []signal {
	m.mu.Lock()
	st, ok := m.ips[ip]
	if !ok {
		if len(m.ips) >= m.cfg.MaxIPs {
			m.evictSampledLocked(now)
		}
		st = &ipState{}
		m.ips[ip] = st
	}
	// Clock stepped backwards (NTP correction, fake clock): never
	// let per-IP time go backwards, or pruning/velocity break.
	if now.Before(st.lastSeen) {
		now = st.lastSeen
		ev.at = now
	}

	cutoff := now.Add(-m.cfg.Window)
	kept := st.events[:0]
	for _, e := range st.events {
		if e.at.After(cutoff) && !e.at.After(now) {
			kept = append(kept, e)
		}
	}
	st.events = append(kept, ev)
	if len(st.events) > m.cfg.MaxEventsPerIP {
		st.events = append([]event(nil),
			st.events[len(st.events)-m.cfg.MaxEventsPerIP:]...)
	}
	if ev.sensitive {
		longCutoff := now.Add(-m.cfg.LongWindow)
		slow := st.slow[:0]
		for _, e := range st.slow {
			if e.at.After(longCutoff) {
				slow = append(slow, e)
			}
		}
		st.slow = append(slow, slowEvent{pathHash: ev.pathHash, at: now})
		if len(st.slow) > maxSlowEvents {
			st.slow = append([]slowEvent(nil), st.slow[len(st.slow)-maxSlowEvents:]...)
		}
	}
	st.lastSeen = now

	// Snapshot and score outside the lock: scoring allocates maps,
	// and holding the global lock through it serializes all traffic
	// (an IP-churn attacker could stall every other client).
	events := append([]event(nil), st.events...)
	slow := append([]slowEvent(nil), st.slow...)
	m.mu.Unlock()

	return m.scorePattern(events, slow, curPath, now)
}

// evictSampledLocked evicts one client examining at most 8 map
// entries (Go map iteration starts at a random bucket). The previous
// full scan was O(MaxIPs) under the global lock on every new IP:
// rotating source IPs turned eviction itself into a CPU/lock DoS.
// Expired entries are preferred; otherwise the oldest sampled wins.
func (m *Module) evictSampledLocked(now time.Time) {
	cutoff := now.Add(-m.cfg.LongWindow)
	victim := ""
	var victimSeen time.Time
	examined := 0
	for ip, st := range m.ips {
		if st.lastSeen.Before(cutoff) {
			delete(m.ips, ip)
			return
		}
		if victim == "" || st.lastSeen.Before(victimSeen) {
			victim, victimSeen = ip, st.lastSeen
		}
		examined++
		if examined >= 8 {
			break
		}
	}
	if victim != "" {
		delete(m.ips, victim)
	}
}

// scorePattern derives chain signals from one client's recent events,
// which include the current request as the last element.
func (m *Module) scorePattern(events []event, slow []slowEvent, curPath string, now time.Time) []signal {
	var signals []signal

	distinctPaths := make(map[uint64]struct{})
	distinctSensitive := make(map[uint64]struct{})
	distinctUAs := make(map[uint64]struct{})
	velocity := 0
	velCutoff := now.Add(-m.cfg.VelocityWindow)
	for _, e := range events {
		if e.static {
			continue
		}
		distinctPaths[e.pathHash] = struct{}{}
		distinctUAs[e.uaHash] = struct{}{}
		if e.sensitive {
			distinctSensitive[e.pathHash] = struct{}{}
		}
		if e.at.After(velCutoff) && !e.at.After(now) {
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
	case n == 2:
		signals = append(signals, signal{"sensitive-enumeration", 10,
			"probed 2 distinct sensitive paths"})
	case n == 1 && events[len(events)-1].sensitive:
		signals = append(signals, signal{"sensitive-path", 10,
			fmt.Sprintf("sensitive path probed: %s", curPath)})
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

	// Slow probing: sensitive paths spaced beyond Window evade the
	// enumeration signal above. Count distinct sensitive paths seen
	// over LongWindow but older than Window (disjoint from the
	// short-window count, so no double counting).
	{
		shortCutoff := now.Add(-m.cfg.Window)
		longCutoff := now.Add(-m.cfg.LongWindow)
		slowDistinct := make(map[uint64]struct{})
		for _, e := range slow {
			if e.at.After(longCutoff) && !e.at.After(shortCutoff) {
				slowDistinct[e.pathHash] = struct{}{}
			}
		}
		switch n := len(slowDistinct); {
		case n >= 7:
			signals = append(signals, signal{"slow-sensitive-enumeration", 35,
				fmt.Sprintf("slow-probed %d distinct sensitive paths in %s", n, m.cfg.LongWindow)})
		case n >= 4:
			signals = append(signals, signal{"slow-sensitive-enumeration", 20,
				fmt.Sprintf("slow-probed %d distinct sensitive paths in %s", n, m.cfg.LongWindow)})
		}
	}

	// Credential stuffing shape: many login POSTs, especially with
	// many distinct usernames, from one IP in the window. A human
	// mistyping a password is a handful of attempts, one username.
	{
		logins := 0
		creds := make(map[uint64]struct{})
		keys := make(map[uint64]struct{})
		for _, e := range events {
			if e.login {
				logins++
				if e.credHash != 0 {
					creds[e.credHash] = struct{}{}
				}
			}
			if e.keyHash != 0 {
				keys[e.keyHash] = struct{}{}
			}
		}
		switch {
		case logins >= 20 || len(creds) >= 15:
			signals = append(signals, signal{"credential-stuffing", 45,
				fmt.Sprintf("%d login POSTs with %d distinct usernames in %s", logins, len(creds), m.cfg.Window)})
		case logins >= 10 || len(creds) >= 8:
			signals = append(signals, signal{"credential-stuffing", 30,
				fmt.Sprintf("%d login POSTs with %d distinct usernames in %s", logins, len(creds), m.cfg.Window)})
		case logins >= 6 && len(creds) >= 4:
			signals = append(signals, signal{"credential-stuffing", 15,
				fmt.Sprintf("%d login POSTs with %d distinct usernames in %s", logins, len(creds), m.cfg.Window)})
		}
		// API key probing: rotating many distinct keys from one IP.
		// Legit clients present one key, rotation is a few.
		switch {
		case len(keys) >= 10:
			signals = append(signals, signal{"api-key-probing", 45,
				fmt.Sprintf("%d distinct API keys presented in %s", len(keys), m.cfg.Window)})
		case len(keys) >= 5:
			signals = append(signals, signal{"api-key-probing", 30,
				fmt.Sprintf("%d distinct API keys presented in %s", len(keys), m.cfg.Window)})
		}
	}

	// Shared-IP (NAT/CGNAT/campus) discount: many distinct
	// User-Agents behind one IP means aggregate velocity/enumeration
	// is likely many humans, not one scanner. Halve those two
	// signals; sensitive-path signals are NOT discounted (humans
	// behind NAT still do not walk .env/.git wordlists). Residual:
	// one bad actor behind NAT can still raise the shared score;
	// the pipeline should challenge, not block, on detect alone.
	sharedIP := len(distinctUAs) >= 8
	if sharedIP {
		for i := range signals {
			if signals[i].rule == "path-enumeration" {
				signals[i].score /= 2
				signals[i].reason += " (shared-IP discount)"
			}
		}
	}

	// Request velocity over the short window (non-static only, so a
	// normal page load with many assets does not count).
	velScore := 0
	switch {
	case velocity >= 120:
		velScore = 50
	case velocity >= 60:
		velScore = 30
	case velocity >= 30:
		velScore = 15
	}
	if velScore > 0 {
		reason := fmt.Sprintf("high request velocity: %d requests in %s", velocity, m.cfg.VelocityWindow)
		if sharedIP {
			velScore /= 2
			reason += " (shared-IP discount)"
		}
		signals = append(signals, signal{"velocity", velScore, reason})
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
func hashStr(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func classify(rc *core.RequestContext, now time.Time) (event, string) {
	p := normalizePath(rc.Path)
	ev := event{at: now, pathHash: hashStr(truncate(p, 256)), uaHash: hashStr(rc.UserAgent)}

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
	// Static-asset exclusion must not be a bypass: appending ".css"
	// to /.env or /admin previously made the probe invisible to
	// enumeration/velocity scoring. Only uncategorised paths count
	// as static.
	ev.static = ev.cat == catNone && isStatic(p)
	return ev, truncate(p, 256)
}

func normalizePath(p string) string {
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
