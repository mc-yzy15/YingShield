// Package aicheck is YingShield's AI second-opinion stage: requests
// that no deterministic rule matched but whose shape is suspicious
// (unknown API surface, malformed-looking payloads, mid-range
// behavioural score) can be sent to a Provider — a local small model
// by default, or a Yingguang-hosted cloud model — for classification.
//
// Safety invariants, by design:
//
//   - The AI can only add risk. A malicious verdict blocks or
//     challenges; a benign or low-confidence verdict is ActionLog
//     with a non-negative score. This module never returns
//     ActionAllow for a request the AI actually judged, so a fooled
//     or prompt-injected model can never cancel score accumulated by
//     earlier modules or wave a request through on its own. (The
//     only Allow is "trigger did not fire": the AI was not asked.)
//   - Provider failure never takes the site down and is never
//     silently treated as benign: the decision is ActionLog (or
//     ActionChallenge in FailChallenge mode) and its Reason carries
//     the machine-readable marker "ai_unavailable". There is
//     deliberately no fail-block mode.
//   - Cost is bounded: a per-minute call budget and a bounded,
//     TTL'd verdict cache cap how often the provider is invoked,
//     so an attacker spraying weird requests cannot run up an
//     unbounded model bill or exhaust local inference capacity.
//   - Every provider call runs under a timeout; a hung provider
//     degrades to the fail mode instead of hanging the pipeline.
package aicheck

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Verdict is a Provider's classification of one request. Confidence
// is the provider's confidence in the verdict, in [0, 1]; values
// outside that range (including NaN/Inf) are treated as a provider
// error, not clamped, so a broken model fails visibly.
type Verdict struct {
	Malicious  bool
	Confidence float64
	Category   string // e.g. "sqli", "xss", "scanner", "benign"
	Reason     string // human-readable, logs/panel only
}

// Input is everything the provider may see about a request. It
// deliberately excludes client IP, host and headers beyond
// UserAgent/ContentType: classification should judge the request's
// shape, not who sent it. Body is a copy the provider may retain;
// Signals are the trigger's machine-readable reasons for asking.
type Input struct {
	Method, Path, Query, ContentType, UserAgent string
	Body                                        []byte
	Signals                                     []string
}

// Provider is an AI classifier backend (local model, cloud model,
// or a fake in tests). Implementations must be safe for concurrent
// use — one provider serves all requests — and should honour ctx
// cancellation; the module enforces its timeout regardless, but a
// provider that ignores ctx leaks its goroutine until it returns.
type Provider interface {
	Name() string
	Classify(ctx context.Context, in Input) (Verdict, error)
}

// Trigger decides whether a request is worth an AI call and, if so,
// which signals made it suspicious (e.g. "unknown_api",
// "weird_shape", "mid_score"). It is supplied by the caller, which
// owns the policy of what "rule missed but shape is odd" means.
// A nil Trigger never fires: the AI stage is inert until wired up.
type Trigger func(rc *core.RequestContext) (bool, []string)

// FailMode is what happens when the provider is unavailable, errors,
// times out, or returns an invalid verdict.
type FailMode int

const (
	// FailOpen logs the request with a small score and lets the
	// pipeline continue. This is the default: an AI outage must
	// never become a site outage.
	FailOpen FailMode = iota
	// FailChallenge asks the client to solve the human-verification
	// challenge instead. Suitable for high-protection zones where
	// an unverified client should not reach an unknown API surface
	// while the classifier is down. Verified clients still pass.
	FailChallenge
	// There is deliberately no FailBlock: "AI is down" must never
	// turn into "whole site returns 403".
)

func (f FailMode) String() string {
	switch f {
	case FailOpen:
		return "fail_open"
	case FailChallenge:
		return "fail_challenge"
	default:
		return "unknown"
	}
}

// Verdict-to-action mapping thresholds. Fixed, not configurable:
// the mapping is a safety contract other modules and the panel
// reason about, not a tuning knob.
const (
	// BlockThreshold: malicious at or above this confidence blocks.
	BlockThreshold = 0.9
	// ChallengeThreshold: malicious at or above this confidence
	// (but below BlockThreshold) challenges and adds score.
	ChallengeThreshold = 0.6
)

// Risk scores contributed per outcome, on the same scale as the
// rules module (deterministic probes score 50–90).
const (
	ScoreBlock            = 90 // malicious, confidence >= 0.9
	ScoreChallenge        = 60 // malicious, confidence >= 0.6
	ScoreUnavailable      = 10 // provider down/error/timeout (fail-open)
	ScoreUnavailableChall = 50 // provider down, FailChallenge mode
	ScoreBudgetExceeded   = 10 // skipped: per-minute budget exhausted
	// Malicious below ChallengeThreshold scores proportionally:
	// round(confidence * scoreLogMax), so 0.59 → 24, 0.1 → 4.
	scoreLogMax = 40
)

// Defaults applied for zero-valued Config fields.
const (
	DefaultTimeout           = 3 * time.Second
	DefaultMaxCallsPerMinute = 60
	DefaultCacheTTL          = 5 * time.Minute
	DefaultCacheMaxEntries   = 4096
)

// Config wires a Module. Zero fields take the defaults above.
type Config struct {
	Provider Provider
	Trigger  Trigger
	// Timeout bounds one provider call. <= 0 uses DefaultTimeout;
	// there is no "no timeout" setting.
	Timeout time.Duration
	// MaxCallsPerMinute is the provider-call budget over a sliding
	// 60s window. 0 uses the default; negative means unlimited
	// (only sensible for a free local model). Cache hits and
	// untriggered requests never consume budget.
	MaxCallsPerMinute int
	// CacheTTL is how long a verdict is reused for similar
	// requests. 0 uses the default; negative disables the cache.
	CacheTTL time.Duration
	// CacheMaxEntries bounds the verdict cache (LRU eviction).
	// 0 uses the default; negative disables the cache.
	CacheMaxEntries int
	// FailMode defaults to FailOpen; unrecognised values also fall
	// back to FailOpen rather than failing closed.
	FailMode FailMode
}

// Stats is a point-in-time snapshot of the module's counters, for
// the panel. All counters are monotonic since construction.
type Stats struct {
	Triggered      uint64 `json:"triggered"`       // trigger fired
	Calls          uint64 `json:"calls"`           // provider invocations
	CacheHits      uint64 `json:"cache_hits"`      // served from verdict cache
	BudgetRejected uint64 `json:"budget_rejected"` // skipped: budget exhausted
	Errors         uint64 `json:"errors"`          // provider error/invalid/panic/timeout
	Timeouts       uint64 `json:"timeouts"`        // subset of Errors
	Blocks         uint64 `json:"blocks"`
	Challenges     uint64 `json:"challenges"`
	CacheEntries   int    `json:"cache_entries"`
	Provider       string `json:"provider"`
	FailMode       string `json:"fail_mode"`
}

type cacheEntry struct {
	key     string
	verdict Verdict
	expires time.Time
}

// Module is the AI-check pipeline stage. Safe for concurrent use.
type Module struct {
	provider Provider
	provName string
	trigger  Trigger
	timeout  time.Duration
	failMode FailMode

	maxPerMinute int // <=0 after construction means unlimited
	cacheTTL     time.Duration
	cacheMax     int // <=0 means cache disabled

	now func() time.Time // injectable for tests

	// mu guards the budget window and the cache. It is never held
	// across a provider call.
	mu        sync.Mutex
	callTimes []time.Time // provider call start times, ascending
	cache     map[string]*list.Element
	lru       *list.List // front = most recently used

	triggered      atomic.Uint64
	calls          atomic.Uint64
	cacheHits      atomic.Uint64
	budgetRejected atomic.Uint64
	errors         atomic.Uint64
	timeouts       atomic.Uint64
	blocks         atomic.Uint64
	challenges     atomic.Uint64
}

var _ core.Module = (*Module)(nil)

// New builds a Module from cfg, applying defaults. A nil Provider
// is allowed: triggered requests then take the fail path with
// ai_unavailable, which is how a zone without a model configured
// behaves — visibly, not silently benign.
func New(cfg Config) *Module {
	m := &Module{
		provider: cfg.Provider,
		trigger:  cfg.Trigger,
		timeout:  cfg.Timeout,
		failMode: cfg.FailMode,
		now:      time.Now,
		cache:    make(map[string]*list.Element),
		lru:      list.New(),
	}
	if m.timeout <= 0 {
		m.timeout = DefaultTimeout
	}
	if m.failMode != FailChallenge {
		m.failMode = FailOpen
	}
	m.maxPerMinute = cfg.MaxCallsPerMinute
	if m.maxPerMinute == 0 {
		m.maxPerMinute = DefaultMaxCallsPerMinute
	}
	m.cacheTTL = cfg.CacheTTL
	if m.cacheTTL == 0 {
		m.cacheTTL = DefaultCacheTTL
	}
	m.cacheMax = cfg.CacheMaxEntries
	if m.cacheMax == 0 {
		m.cacheMax = DefaultCacheMaxEntries
	}
	if m.cacheTTL < 0 || m.cacheMax < 0 {
		m.cacheTTL, m.cacheMax = 0, 0
	}
	m.provName = providerName(cfg.Provider)
	return m
}

// Name returns the module name used in decisions and logs.
func (m *Module) Name() string { return "aicheck" }

// Stats returns a snapshot of the counters for the panel.
func (m *Module) Stats() Stats {
	m.mu.Lock()
	entries := len(m.cache)
	m.mu.Unlock()
	return Stats{
		Triggered:      m.triggered.Load(),
		Calls:          m.calls.Load(),
		CacheHits:      m.cacheHits.Load(),
		BudgetRejected: m.budgetRejected.Load(),
		Errors:         m.errors.Load(),
		Timeouts:       m.timeouts.Load(),
		Blocks:         m.blocks.Load(),
		Challenges:     m.challenges.Load(),
		CacheEntries:   entries,
		Provider:       m.provName,
		FailMode:       m.failMode.String(),
	}
}

// Inspect runs the trigger, and if it fires, obtains a verdict
// (cache → budget → provider) and maps it to a decision. It never
// mutates rc and never returns a negative score.
func (m *Module) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	if rc == nil {
		return core.Decision{Action: core.ActionAllow, Module: m.Name(), Reason: "ai_not_triggered: nil request context"}
	}
	fired, signals := m.runTrigger(rc)
	if !fired {
		// The AI was not asked; this Allow carries no AI judgement
		// and adds no score either way.
		return core.Decision{Action: core.ActionAllow, Module: m.Name(), Reason: "ai_not_triggered"}
	}
	return m.inspectTriggered(ctx, rc, signals)
}

// InspectWithSignals is Inspect for callers that make the trigger
// decision themselves (aidefense, which sees classify results and
// prior pipeline decisions the Trigger func cannot): the caller
// passes the machine-readable signals that fired, and the verdict
// machinery — cache, budget, fail mode, add-risk-only mapping —
// is identical. An empty signals slice means "not triggered" and
// returns the same no-judgement Allow as an unfired trigger.
func (m *Module) InspectWithSignals(ctx context.Context, rc *core.RequestContext, signals []string) core.Decision {
	if rc == nil {
		return core.Decision{Action: core.ActionAllow, Module: m.Name(), Reason: "ai_not_triggered: nil request context"}
	}
	if len(signals) == 0 {
		return core.Decision{Action: core.ActionAllow, Module: m.Name(), Reason: "ai_not_triggered"}
	}
	return m.inspectTriggered(ctx, rc, signals)
}

func (m *Module) inspectTriggered(ctx context.Context, rc *core.RequestContext, signals []string) core.Decision {
	m.triggered.Add(1)
	signals = sanitizeSignals(signals)
	if ctx == nil {
		ctx = context.Background()
	}

	key := ""
	if m.cacheMax > 0 {
		key = cacheKey(rc)
		if v, ok := m.cacheGet(key); ok {
			m.cacheHits.Add(1)
			return m.decide(v, signals, true)
		}
	}

	if m.provider == nil {
		return m.unavailable(signals, "no provider configured")
	}
	if !m.reserveBudget() {
		m.budgetRejected.Add(1)
		return core.Decision{
			Action: core.ActionLog,
			Module: m.Name(),
			RuleID: "YS-AI-005",
			Reason: fmt.Sprintf("ai_budget_exceeded: provider=%s limit=%d/min signals=%s",
				m.provName, m.maxPerMinute, strings.Join(signals, ",")),
			Score: ScoreBudgetExceeded,
		}
	}

	in := Input{
		Method:      rc.Method,
		Path:        rc.Path,
		Query:       rc.Query,
		ContentType: rc.ContentType,
		UserAgent:   rc.UserAgent,
		Body:        append([]byte(nil), rc.Body...),
		Signals:     append([]string(nil), signals...),
	}
	verdict, err := m.classify(ctx, in)
	if err != nil {
		return m.unavailable(signals, err.Error())
	}
	if key != "" {
		m.cachePut(key, verdict)
	}
	return m.decide(verdict, signals, false)
}

// runTrigger calls the trigger. A panicking trigger means we do
// not know whether the request is suspicious, so it is treated as
// fired (with a trigger_panic signal) and the normal provider/fail
// machinery decides — never a silent allow.
func (m *Module) runTrigger(rc *core.RequestContext) (fired bool, signals []string) {
	if m.trigger == nil {
		return false, nil
	}
	defer func() {
		if r := recover(); r != nil {
			m.errors.Add(1)
			fired = true
			signals = []string{"trigger_panic"}
		}
	}()
	return m.trigger(rc)
}

// classify calls the provider under the module timeout. The call
// runs in its own goroutine so a provider that ignores ctx still
// cannot hang the pipeline past the timeout; the buffered channel
// lets that goroutine exit whenever the provider eventually returns.
func (m *Module) classify(ctx context.Context, in Input) (Verdict, error) {
	cctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	type result struct {
		v   Verdict
		err error
	}
	ch := make(chan result, 1)
	m.calls.Add(1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{err: fmt.Errorf("provider panic: %v", r)}
			}
		}()
		v, err := m.provider.Classify(cctx, in)
		ch <- result{v: v, err: err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			m.errors.Add(1)
			if cctx.Err() == context.DeadlineExceeded {
				m.timeouts.Add(1)
			}
			return Verdict{}, r.err
		}
		if err := validateVerdict(r.v); err != nil {
			m.errors.Add(1)
			return Verdict{}, err
		}
		return r.v, nil
	case <-cctx.Done():
		m.errors.Add(1)
		if cctx.Err() == context.DeadlineExceeded {
			m.timeouts.Add(1)
		}
		return Verdict{}, fmt.Errorf("provider call: %w", cctx.Err())
	}
}

func validateVerdict(v Verdict) error {
	if math.IsNaN(v.Confidence) || math.IsInf(v.Confidence, 0) ||
		v.Confidence < 0 || v.Confidence > 1 {
		return fmt.Errorf("provider returned invalid confidence %v", v.Confidence)
	}
	return nil
}

// decide maps a verdict to a decision. This is the only place AI
// output becomes an action, and it can only add risk: benign is
// Log/0, never Allow, and every score is >= 0.
func (m *Module) decide(v Verdict, signals []string, cached bool) core.Decision {
	category := sanitize(v.Category, 64)
	if category == "" {
		category = "unspecified"
	}
	reason := sanitize(v.Reason, 256)
	suffix := ""
	if cached {
		suffix = " cached=true"
	}
	base := fmt.Sprintf("provider=%s category=%s confidence=%.2f signals=%s%s",
		m.provName, category, v.Confidence, strings.Join(signals, ","), suffix)
	if reason != "" {
		base += ": " + reason
	}

	switch {
	case v.Malicious && v.Confidence >= BlockThreshold:
		m.blocks.Add(1)
		return core.Decision{Action: core.ActionBlock, Module: m.Name(),
			RuleID: "YS-AI-001", Reason: "ai_malicious " + base, Score: ScoreBlock}
	case v.Malicious && v.Confidence >= ChallengeThreshold:
		m.challenges.Add(1)
		return core.Decision{Action: core.ActionChallenge, Module: m.Name(),
			RuleID: "YS-AI-002", Reason: "ai_malicious " + base, Score: ScoreChallenge}
	case v.Malicious:
		return core.Decision{Action: core.ActionLog, Module: m.Name(),
			RuleID: "YS-AI-003", Reason: "ai_suspect " + base,
			Score: int(math.Round(v.Confidence * scoreLogMax))}
	default:
		// Benign is Log with zero score — explicitly not Allow.
		// The AI having no objection must not read as clearance
		// and must not offset earlier modules' score.
		return core.Decision{Action: core.ActionLog, Module: m.Name(),
			RuleID: "YS-AI-003", Reason: "ai_benign " + base, Score: 0}
	}
}

// unavailable is the fail path: never Block, never silent. The
// ai_unavailable marker lets logs/panel/alerting distinguish "AI
// said fine" from "AI could not be asked".
func (m *Module) unavailable(signals []string, cause string) core.Decision {
	reason := fmt.Sprintf("ai_unavailable: provider=%s fail_mode=%s signals=%s: %s",
		m.provName, m.failMode, strings.Join(signals, ","), sanitize(cause, 256))
	if m.failMode == FailChallenge {
		m.challenges.Add(1)
		return core.Decision{Action: core.ActionChallenge, Module: m.Name(),
			RuleID: "YS-AI-004", Reason: reason, Score: ScoreUnavailableChall}
	}
	return core.Decision{Action: core.ActionLog, Module: m.Name(),
		RuleID: "YS-AI-004", Reason: reason, Score: ScoreUnavailable}
}

// reserveBudget records a provider call against the sliding
// 60-second window, reporting whether the call may proceed.
func (m *Module) reserveBudget() bool {
	if m.maxPerMinute < 0 {
		return true // unlimited
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	// callTimes is ascending; drop everything at or before cutoff.
	i := 0
	for i < len(m.callTimes) && !m.callTimes[i].After(cutoff) {
		i++
	}
	m.callTimes = append(m.callTimes[:0], m.callTimes[i:]...)
	if len(m.callTimes) >= m.maxPerMinute {
		return false
	}
	m.callTimes = append(m.callTimes, now)
	return true
}

// cacheKey identifies "the same kind of request": method +
// normalised path + body hash, plus a query hash. The query is
// included beyond the minimal triple because payloads routinely
// ride in the query string; keying without it would replay a
// verdict earned by ?q=hello onto ?q=<script>…. The whole key is
// hashed so attacker-controlled path length cannot bloat memory.
func cacheKey(rc *core.RequestContext) string {
	bodyHash := sha256.Sum256(rc.Body)
	queryHash := sha256.Sum256([]byte(rc.Query))
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(rc.Method)))
	h.Write([]byte{0})
	h.Write([]byte(normalizePath(rc.Path)))
	h.Write([]byte{0})
	h.Write(queryHash[:])
	h.Write([]byte{0})
	h.Write(bodyHash[:])
	return hex.EncodeToString(h.Sum(nil))
}

// normalizePath canonicalises a path for cache keying: percent-
// decoding (twice, for double-encoded probes), backslash folding,
// dot-segment cleaning, lower-casing, and collapsing per-instance
// segments (numeric ids, UUIDs, long hex) so /user/123 and
// /user/456 share a verdict while distinct routes do not.
func normalizePath(p string) string {
	for i := 0; i < 2; i++ {
		if dec, err := url.PathUnescape(p); err == nil {
			if dec == p {
				break
			}
			p = dec
		} else {
			break
		}
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	p = strings.ToLower(p)
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case s == "":
		case isAllDigits(s):
			segs[i] = "{n}"
		case isUUID(s):
			segs[i] = "{uuid}"
		case len(s) >= 16 && isHex(s):
			segs[i] = "{hex}"
		}
	}
	return strings.Join(segs, "/")
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func isHex(s string) bool {
	for _, r := range s {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f') {
			return false
		}
	}
	return s != ""
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f') {
				return false
			}
		}
	}
	return true
}

func (m *Module) cacheGet(key string) (Verdict, bool) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	el, ok := m.cache[key]
	if !ok {
		return Verdict{}, false
	}
	entry := el.Value.(*cacheEntry)
	if !now.Before(entry.expires) {
		m.lru.Remove(el)
		delete(m.cache, key)
		return Verdict{}, false
	}
	m.lru.MoveToFront(el)
	return entry.verdict, true
}

func (m *Module) cachePut(key string, v Verdict) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if el, ok := m.cache[key]; ok {
		entry := el.Value.(*cacheEntry)
		entry.verdict = v
		entry.expires = m.now().Add(m.cacheTTL)
		m.lru.MoveToFront(el)
		return
	}
	el := m.lru.PushFront(&cacheEntry{key: key, verdict: v, expires: m.now().Add(m.cacheTTL)})
	m.cache[key] = el
	for len(m.cache) > m.cacheMax {
		back := m.lru.Back()
		if back == nil {
			break
		}
		m.lru.Remove(back)
		delete(m.cache, back.Value.(*cacheEntry).key)
	}
}

// providerName reads the provider's name once, defensively: a nil
// or panicking provider must not break module construction.
func providerName(p Provider) (name string) {
	if p == nil {
		return "none"
	}
	defer func() {
		if recover() != nil || name == "" {
			name = "unknown"
		}
	}()
	return sanitize(p.Name(), 64)
}

// sanitize makes provider/trigger-supplied text safe for logs and
// the panel: control characters (including newlines, so a crafted
// verdict cannot forge log lines) become spaces, and the result is
// truncated to maxRunes.
func sanitize(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxRunes {
		s = string([]rune(s)[:maxRunes])
	}
	return s
}

func sanitizeSignals(signals []string) []string {
	if len(signals) > 16 {
		signals = signals[:16]
	}
	out := make([]string, 0, len(signals))
	for _, s := range signals {
		if s = sanitize(s, 64); s != "" {
			out = append(out, s)
		}
	}
	return out
}
