// Package endpoint maintains the API endpoint inventory for one
// YingShield site: which (method, path-template) pairs are known
// APIs, where that knowledge came from, and a summary of each
// endpoint's parameters.
//
// The inventory has three sources, in decreasing authority:
//
//   - SourceManual:  declared by the operator.
//   - SourceOpenAPI: imported from an OpenAPI 3.x document
//     (see ImportOpenAPI).
//   - SourceLearned: promoted from observed traffic once an
//     API-shaped request pattern has been seen LearnThreshold
//     times AND carries multi-source evidence (see Observe: at
//     least two distinct sources (IPv4 address or IPv6 /64;
//     aliases/rotation/garbage collapse to one), and either
//     three or more distinct sources or an observation span of at least ten
//     minutes). A single source can never promote a pattern, no
//     matter how often or how long it probes — otherwise an
//     automated prober could mint its own "known endpoint" pass
//     by repeating a request. Patterns below the bar are "shadow
//     candidates": they are tracked (bounded, LRU-evicted) but do
//     not match.
//
// The point of the inventory is the split it enables downstream:
// requests that Match a known endpoint get schema-aware inspection,
// static assets pass by default, and API-shaped requests that match
// nothing (IsAPIShaped && Match == nil) are exactly the unknown /
// shadow-API surface that AI-automated probing hits first, so they
// can be escalated to deeper inspection.
//
// Cold start is the sharp edge of that split: on a fresh site every
// legitimate API call is "unknown" until traffic learning promotes
// it, so a challenge-by-default policy challenges real users. The
// probation tier (Trust, CandidateTrust) softens exactly that
// window without weakening the promotion bar: a candidate that has
// been observed repeatedly from at least two distinct sources AND
// has actually been served successfully (upstream 2xx) to at least
// two distinct sources is TrustWarming — downstream may score and
// inspect it instead of challenging it, while it is still not a
// known endpoint (no schema trust, still AI-inspected). A single
// source never warms, however often it asks; demand alone never
// warms either — without multi-source upstream success (the
// signature of real clients reaching a real endpoint, typically
// bootstrapped by the first browser users who solve the challenge
// and retry verified) a candidate stays fully unknown. Pure
// API-client sites with no browser bootstrap should import OpenAPI
// or declare endpoints manually instead of relying on warming.
//
// Memory is bounded on every axis an attacker controls: the number
// of endpoints, the number of shadow candidates, the length of a
// learned path, and the number of parameters recorded per learned
// endpoint all have caps. Learned endpoints and candidates are
// evicted least-recently-observed first; manual and OpenAPI
// endpoints are never evicted to make room — if the registry is
// full of them, new additions are rejected instead (ErrRegistryFull
// for Add/ImportOpenAPI, a silent no-promotion for Observe).
//
// A Registry is safe for concurrent use. Endpoint values handed out
// (Match, Endpoints) are deep copies; mutating them does not affect
// the registry.
package endpoint

import (
	"container/list"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/args"
	"github.com/mc-yzy15/YingShield/internal/core"
)

// Source records where an endpoint definition came from.
type Source string

const (
	// SourceOpenAPI: imported from an OpenAPI 3.x document.
	SourceOpenAPI Source = "openapi"
	// SourceLearned: promoted from observed traffic (see Observe).
	SourceLearned Source = "learned"
	// SourceManual: declared by the operator via Add.
	SourceManual Source = "manual"
)

// Valid reports whether s is one of the defined sources.
func (s Source) Valid() bool {
	switch s {
	case SourceOpenAPI, SourceLearned, SourceManual:
		return true
	default:
		return false
	}
}

func (s Source) String() string {
	if s.Valid() {
		return string(s)
	}
	return "unknown"
}

// authority ranks sources for match tie-breaking and eviction
// protection: manual beats OpenAPI beats learned.
func (s Source) authority() int {
	switch s {
	case SourceManual:
		return 3
	case SourceOpenAPI:
		return 2
	case SourceLearned:
		return 1
	default:
		return 0
	}
}

// ParamLocation is where a parameter travels in the request.
type ParamLocation string

const (
	ParamPath   ParamLocation = "path"
	ParamQuery  ParamLocation = "query"
	ParamHeader ParamLocation = "header"
	ParamCookie ParamLocation = "cookie"
	ParamBody   ParamLocation = "body"
)

// Param is one entry of an endpoint's schema summary: a parameter's
// name, location, JSON-ish type ("string", "integer", "number",
// "boolean", "object", "array"; empty means unknown) and whether it
// is required. For learned endpoints Required means "present in
// every observation so far", so it can only flip from true to false
// as more traffic is seen.
type Param struct {
	Name     string        `json:"name"`
	In       ParamLocation `json:"in"`
	Type     string        `json:"type,omitempty"`
	Format   string        `json:"format,omitempty"`
	Required bool          `json:"required,omitempty"`
}

// Schema is the parameter summary of an endpoint. ContentTypes
// lists the request media types the endpoint is known to accept
// (from OpenAPI requestBody, or observed Content-Type values for
// learned endpoints); it is empty when unknown.
type Schema struct {
	Params       []Param  `json:"params,omitempty"`
	ContentTypes []string `json:"content_types,omitempty"`
}

// Endpoint is one known API operation. Path is a template such as
// "/api/users/{id}": a "{name}" placeholder matches one non-empty
// path segment (or part of a segment, e.g. "/files/{name}.json").
// Method is an upper-case HTTP method; "" matches any method and is
// only meaningful for manual entries. Observations counts how many
// observed requests matched this endpoint (for learned endpoints it
// includes the observations that promoted it).
type Endpoint struct {
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Source       Source    `json:"source"`
	Schema       Schema    `json:"schema"`
	Observations int64     `json:"observations,omitempty"`
	FirstSeen    time.Time `json:"first_seen,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
}

// Candidate is a shadow-API pattern: an API-shaped (method,
// normalized path template) seen in traffic but not yet carrying
// enough evidence to promote to a learned endpoint. Sources is
// the number of distinct sources observed (capped, see
// Observe); a candidate stuck at Sources == 1 is exactly what a
// single prober looks like. SuccessCount / SuccessSources count
// only observations the upstream answered 2xx (see
// ObserveWithStatus for the status contract): they are the
// evidence that real clients are being served by a real
// endpoint, and they drive the probation tier (TrustWarming)
// and the success-substitutes-for-span promotion path.
type Candidate struct {
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	Count          int64     `json:"count"`
	Sources        int       `json:"sources,omitempty"`
	SuccessCount   int64     `json:"success_count,omitempty"`
	SuccessSources int       `json:"success_sources,omitempty"`
	FirstSeen      time.Time `json:"first_seen,omitempty"`
	LastSeen       time.Time `json:"last_seen,omitempty"`
}

// Trust is how much the inventory vouches for one (method, path):
// the graduated answer between "unknown API, challenge it" and
// "known endpoint". It exists for cold start: a fresh site's
// legitimate APIs are all unknown until learning promotes them,
// and challenging every one of them until then is the false-
// positive surface operators actually feel.
type Trust int

const (
	// TrustNone: no inventory evidence. The zero value fails
	// closed — an uninitialised answer is "unknown", never
	// probation.
	TrustNone Trust = iota
	// TrustWarming: a shadow candidate with repeated multi-source
	// demand AND multi-source upstream success (see
	// CandidateTrust). Downstream may downgrade a challenge to
	// score-plus-inspection for it; it is NOT a known endpoint —
	// no schema trust, and rules/CRS/AI inspection still apply.
	TrustWarming
	// TrustKnown: the request matches a known endpoint (manual,
	// OpenAPI or promoted learned), exactly as Match reports.
	TrustKnown
)

func (t Trust) String() string {
	switch t {
	case TrustWarming:
		return "warming"
	case TrustKnown:
		return "known"
	default:
		return "none"
	}
}

// Valid reports whether t is a defined trust level.
func (t Trust) Valid() bool { return t >= TrustNone && t <= TrustKnown }

// Stats is a point-in-time snapshot of registry occupancy.
type Stats struct {
	Endpoints  int   `json:"endpoints"`
	Candidates int   `json:"candidates"`
	Promoted   int64 `json:"promoted_total"`
	Evicted    int64 `json:"evicted_total"`
}

// ErrRegistryFull is returned by Add and ImportOpenAPI when the
// endpoint cap is reached and no learned endpoint can be evicted
// to make room (manual/OpenAPI endpoints are never evicted).
var ErrRegistryFull = errors.New("endpoint: registry full")

// Hard caps on Config values. withDefaults clamps every field
// into [default, cap] (or the default when unset), so no
// configuration — hostile or merely fat-fingered — can unbound
// registry memory.
const (
	maxConfigEndpoints  = 65536
	maxConfigCandidates = 65536
	maxConfigThreshold  = 100000
)

// Config bounds a Registry. Zero fields take the defaults from
// DefaultConfig; negative values are clamped to the defaults and
// oversized values to the hard caps above, so a misconfiguration
// can never unbound memory.
type Config struct {
	// LearnThreshold is how many times an API-shaped pattern must
	// be observed before it is promoted to a learned endpoint.
	LearnThreshold int
	// MaxEndpoints caps known endpoints (all sources combined).
	MaxEndpoints int
	// MaxCandidates caps shadow candidates awaiting promotion.
	MaxCandidates int
}

// DefaultConfig returns the production defaults: promote after 5
// observations, at most 4096 endpoints and 4096 shadow candidates.
func DefaultConfig() Config {
	return Config{LearnThreshold: 5, MaxEndpoints: 4096, MaxCandidates: 4096}
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.LearnThreshold <= 0 {
		c.LearnThreshold = d.LearnThreshold
	}
	if c.LearnThreshold > maxConfigThreshold {
		c.LearnThreshold = maxConfigThreshold
	}
	if c.MaxEndpoints <= 0 {
		c.MaxEndpoints = d.MaxEndpoints
	}
	if c.MaxEndpoints > maxConfigEndpoints {
		c.MaxEndpoints = maxConfigEndpoints
	}
	if c.MaxCandidates <= 0 {
		c.MaxCandidates = d.MaxCandidates
	}
	if c.MaxCandidates > maxConfigCandidates {
		c.MaxCandidates = maxConfigCandidates
	}
	return c
}

// Bounds on attacker-controlled strings recorded during learning.
const (
	maxLearnPathLen   = 2048 // longer paths are never learned
	maxLearnSegments  = 64
	maxParamsPerLearn = 64  // parameters recorded per learned endpoint
	maxParamNameLen   = 128 // longer parameter names are skipped
	maxBodyScanBytes  = 64 << 10
)

// entry is the internal, mutable form of an Endpoint.
type entry struct {
	ep     Endpoint
	segs   []string // template segments, pre-split for matching
	static int      // number of fully static segments (specificity)
	params int      // number of {placeholder}s (specificity)
	// Learned-endpoint parameter statistics; nil for other sources,
	// whose schema is authoritative and never rewritten by traffic.
	paramStats map[string]*paramStat
	// lruElem is this entry's slot in Registry.learnedLRU, set only
	// while the endpoint's source is learned.
	lruElem *list.Element
}

type paramStat struct {
	param Param
	seen  int64
}

// Promotion evidence bar (see Observe). Promotion requires at
// least minPromoteSources distinct sources, and either
// fastPromoteSources distinct sources or an observation span of at
// least minPromoteSpan. Distinct IPs are only tracked up to
// maxTrackedSources per candidate — enough to clear the bar,
// never enough to bloat memory.
const (
	minPromoteSources  = 2
	fastPromoteSources = 3
	minPromoteSpan     = 10 * time.Minute
	maxTrackedSources  = 8
)

// candidate is the internal form of Candidate plus learning state.
type candidate struct {
	cand    Candidate
	sources map[string]struct{} // distinct sourceKeys, capped
	// successSources is the subset of sources the upstream has
	// answered 2xx at least once, capped the same way. It is the
	// evidence demand alone cannot fake: minting it requires
	// reaching a real endpoint and being served, from more than
	// one source identity.
	successSources map[string]struct{}
	// knownStatus counts observations whose upstream status was
	// reported (status != 0). Once any status is known, promotion
	// additionally requires multi-source success (see
	// promotable): a candidate the upstream has only ever refused
	// (401/422/…) is a target list, not an endpoint population.
	knownStatus int64
	paramStats  map[string]*paramStat
	ctypes      map[string]bool
	lruElem     *list.Element
}

// promotable reports whether the candidate's evidence clears the
// anti-poisoning bar: count at threshold, never a single source,
// and either enough distinct sources, a long enough span, or
// sustained multi-source upstream success. The success path
// substitutes for the ten-minute span only — never for the
// source bar: a small site's two real users, both being served
// 2xx repeatedly, should not wait ten minutes for the endpoint
// to be recognised.
//
// Once any upstream status is known, multi-source success is
// additionally REQUIRED, whatever the source count or span: a
// three-source fleet that only ever collects 401/422 from a
// real-but-refusing endpoint (the classic verified-prober
// pattern: solve the challenge, enumerate admin routes, harvest
// refusals) must not mint a known endpoint out of refusals.
// Status-blind observation (Observe, status 0 throughout) keeps
// the demand-only bar, since a caller that cannot report status
// cannot report success either; the data plane always reports
// status, so production learning always carries the success
// requirement. An endpoint that legitimately never returns 2xx
// to anyone is declared manually or imported from OpenAPI, not
// learned.
func (c *candidate) promotable(threshold int) bool {
	if c.cand.Count < int64(threshold) {
		return false
	}
	n := len(c.sources)
	if n < minPromoteSources {
		return false // one prober can never mint a known endpoint
	}
	if c.knownStatus > 0 && len(c.successSources) < minPromoteSources {
		return false // refusals alone never mint a known endpoint
	}
	if n >= fastPromoteSources {
		return true
	}
	if len(c.successSources) >= minPromoteSources &&
		c.cand.SuccessCount >= int64(threshold) {
		return true
	}
	return c.cand.LastSeen.Sub(c.cand.FirstSeen) >= minPromoteSpan
}

// Probation (TrustWarming) bar. Deliberately below promotion —
// probation only downgrades a challenge to score-plus-inspection,
// it grants no schema trust — but every element is anti-poisoning
// load-bearing: repeated demand, at least two distinct sources,
// and upstream 2xx served to at least two distinct sources. A
// single source can never warm a candidate, and neither can a
// multi-source fleet whose requests never succeed.
const (
	warmMinObservations   = 3
	warmMinSources        = 2
	warmMinSuccessSources = 2
)

// warming reports whether the candidate clears the probation bar.
// The observation floor is capped by the configured learn
// threshold so a low-threshold registry warms no later than it
// could promote.
func (c *candidate) warming(threshold int) bool {
	floor := warmMinObservations
	if threshold < floor {
		floor = threshold
	}
	return c.cand.Count >= int64(floor) &&
		len(c.sources) >= warmMinSources &&
		len(c.successSources) >= warmMinSuccessSources
}

// Registry is the endpoint inventory for one site. The zero value
// is not usable; construct with NewRegistry.
type Registry struct {
	mu  sync.RWMutex
	cfg Config
	now func() time.Time

	endpoints  map[string]*entry // key: method + "\x00" + template
	index      map[indexKey]map[string]*entry
	learnedLRU *list.List // of *entry, front = least recently observed
	candidates map[string]*candidate
	candLRU    *list.List // of *candidate, front = least recently observed

	promoted int64
	evicted  int64
	stateDir string
	flushMu  sync.Mutex
	dirty    bool
}

// indexKey buckets endpoints by method, segment count and the first
// two segments (each "*" when that segment contains a placeholder),
// so Match only scans templates that could possibly match.
type indexKey struct {
	method string
	segs   int
	s0, s1 string
}

// NewRegistry returns an empty registry bounded by cfg.
func NewRegistry(cfg Config) *Registry {
	return &Registry{
		cfg:        cfg.withDefaults(),
		now:        time.Now,
		endpoints:  make(map[string]*entry),
		index:      make(map[indexKey]map[string]*entry),
		learnedLRU: list.New(),
		candidates: make(map[string]*candidate),
		candLRU:    list.New(),
	}
}

func keyOf(method, template string) string { return method + "\x00" + template }

// Add registers one endpoint. An empty Source means SourceManual.
// The method is upper-cased and the path template cleaned (duplicate
// slashes and a trailing slash are removed); an invalid template
// (no leading slash, query/fragment, malformed placeholder) is an
// error. Adding an endpoint whose (method, template) already exists
// replaces its definition, keeping the observation counters; a
// learned endpoint replaced by a manual/OpenAPI one stops being
// evictable. If the registry is full, the least recently observed
// learned endpoint is evicted to make room; if none can be, Add
// returns ErrRegistryFull and changes nothing.
func (r *Registry) Add(ep Endpoint) error {
	ep, err := normalizeEndpoint(ep)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addLocked(ep)
}

// addLocked inserts or replaces one already-normalized endpoint.
func (r *Registry) addLocked(ep Endpoint) error {
	key := keyOf(ep.Method, ep.Path)
	if old, ok := r.endpoints[key]; ok {
		r.replaceLocked(old, ep)
		return nil
	}
	if len(r.endpoints) >= r.cfg.MaxEndpoints {
		if !r.evictLearnedLocked() {
			return ErrRegistryFull
		}
	}
	e := newEntry(ep)
	r.endpoints[key] = e
	r.indexAddLocked(key, e)
	if ep.Source == SourceLearned {
		e.lruElem = r.learnedLRU.PushBack(e)
	}
	return nil
}

// replaceLocked swaps an existing entry's definition in place,
// preserving observation counters and first-seen time.
func (r *Registry) replaceLocked(old *entry, ep Endpoint) {
	ep.Observations = old.ep.Observations
	ep.FirstSeen = old.ep.FirstSeen
	ep.LastSeen = old.ep.LastSeen
	elem := old.lruElem
	*old = *newEntry(ep)
	old.lruElem = elem
	if ep.Source != SourceLearned {
		if old.lruElem != nil {
			r.learnedLRU.Remove(old.lruElem)
			old.lruElem = nil
		}
	} else if old.lruElem == nil {
		old.lruElem = r.learnedLRU.PushBack(old)
	}
	// Index key cannot change: method, template and segment shape
	// are identical by construction (same map key).
}

func newEntry(ep Endpoint) *entry {
	segs := splitPath(ep.Path)
	e := &entry{ep: ep, segs: segs}
	for _, s := range segs {
		n := strings.Count(s, "{")
		e.params += n
		if n == 0 {
			e.static++
		}
	}
	return e
}

func indexKeyFor(e *entry) indexKey {
	k := indexKey{method: e.ep.Method, segs: len(e.segs), s0: "*", s1: "*"}
	if len(e.segs) > 0 && !strings.Contains(e.segs[0], "{") {
		k.s0 = e.segs[0]
	}
	if len(e.segs) > 1 && !strings.Contains(e.segs[1], "{") {
		k.s1 = e.segs[1]
	}
	return k
}

func (r *Registry) indexAddLocked(key string, e *entry) {
	ik := indexKeyFor(e)
	bucket := r.index[ik]
	if bucket == nil {
		bucket = make(map[string]*entry)
		r.index[ik] = bucket
	}
	bucket[key] = e
}

func (r *Registry) removeLocked(key string, e *entry) {
	delete(r.endpoints, key)
	ik := indexKeyFor(e)
	if bucket := r.index[ik]; bucket != nil {
		delete(bucket, key)
		if len(bucket) == 0 {
			delete(r.index, ik)
		}
	}
	if e.lruElem != nil {
		r.learnedLRU.Remove(e.lruElem)
		e.lruElem = nil
	}
}

// evictLearnedLocked drops the least recently observed learned
// endpoint. It reports whether one was evicted.
func (r *Registry) evictLearnedLocked() bool {
	front := r.learnedLRU.Front()
	if front == nil {
		return false
	}
	e := front.Value.(*entry)
	r.removeLocked(keyOf(e.ep.Method, e.ep.Path), e)
	r.evicted++
	return true
}

// Match returns the known endpoint for (method, path), or nil if
// the request hits no known endpoint. The path may carry a query
// string and redundant slashes; percent-escapes are decoded per
// segment. An empty method matches endpoints of any method;
// endpoints registered with an empty method match any query method.
// When several templates match, the most specific wins: more static
// segments, then fewer placeholders, then higher source authority
// (manual > OpenAPI > learned). The returned Endpoint is a copy.
func (r *Registry) Match(method, p string) *Endpoint {
	segs := splitPath(cleanConcretePath(p))
	method = strings.ToUpper(strings.TrimSpace(method))
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.matchLocked(method, segs)
	if e == nil {
		return nil
	}
	ep := e.snapshot()
	return &ep
}

// matchLocked finds the best matching entry; caller holds mu (read
// or write).
func (r *Registry) matchLocked(method string, segs []string) *entry {
	s0, s1 := "*", "*"
	if len(segs) > 0 {
		s0 = segs[0]
	}
	if len(segs) > 1 {
		s1 = segs[1]
	}
	methods := []string{method, ""}
	if method == "" {
		// Any-method query: every method bucket is a candidate.
		// This is a panel/diagnostic path, not the hot path, so a
		// full scan is acceptable and simpler than bucket fan-out.
		var best *entry
		for _, e := range r.endpoints {
			if len(e.segs) == len(segs) && templateMatches(e.segs, segs) {
				if best == nil || moreSpecific(e, best) {
					best = e
				}
			}
		}
		return best
	}
	var best *entry
	seen := make(map[*entry]bool)
	for _, m := range methods {
		for _, a := range [2]string{s0, "*"} {
			for _, b := range [2]string{s1, "*"} {
				bucket := r.index[indexKey{method: m, segs: len(segs), s0: a, s1: b}]
				for _, e := range bucket {
					if seen[e] {
						continue
					}
					seen[e] = true
					if templateMatches(e.segs, segs) && (best == nil || moreSpecific(e, best)) {
						best = e
					}
				}
			}
		}
	}
	return best
}

// moreSpecific reports whether a should win over b for the same
// concrete path. Ties keep the incumbent, so results are stable
// within one call regardless of map iteration order only when the
// templates differ in specificity or authority; fully tied
// templates (same shape, same source) are interchangeable.
func moreSpecific(a, b *entry) bool {
	if a.static != b.static {
		return a.static > b.static
	}
	if a.params != b.params {
		return a.params < b.params
	}
	return a.ep.Source.authority() > b.ep.Source.authority()
}

// templateMatches reports whether concrete segments match template
// segments. A "{name}" placeholder matches any non-empty run of
// characters within its segment.
func templateMatches(tmpl, segs []string) bool {
	if len(tmpl) != len(segs) {
		return false
	}
	for i := range tmpl {
		if !segmentMatches(tmpl[i], segs[i]) {
			return false
		}
	}
	return true
}

func segmentMatches(tmpl, seg string) bool {
	if !strings.Contains(tmpl, "{") {
		return tmpl == seg
	}
	// A placeholder matches within one segment only. A decoded
	// segment containing a separator came from an encoded slash
	// (%2f / %5c) — e.g. /api/files/..%2f..%2f.env decoding to
	// "../../.env" — and must not satisfy {id}; dot segments
	// (%2e%2e) likewise never fill a placeholder.
	if strings.ContainsAny(seg, `/\`) || seg == "." || seg == ".." {
		return false
	}
	// Walk literal/placeholder alternation. Each placeholder must
	// consume at least one character; literals must appear in
	// order, the last one anchored at the end.
	rest := seg
	for {
		open := strings.IndexByte(tmpl, '{')
		if open < 0 {
			return rest == tmpl
		}
		lit := tmpl[:open]
		if !strings.HasPrefix(rest, lit) {
			return false
		}
		rest = rest[len(lit):]
		close := strings.IndexByte(tmpl[open:], '}')
		if close < 0 {
			return false // invalid template; Add rejects these
		}
		tmpl = tmpl[open+close+1:]
		if tmpl == "" {
			return rest != ""
		}
		// Placeholder consumes up to the next literal.
		next := tmpl
		if i := strings.IndexByte(tmpl, '{'); i >= 0 {
			next = tmpl[:i]
		}
		idx := strings.Index(rest[1:], next) // at least one char consumed
		if idx < 0 {
			return false
		}
		rest = rest[1+idx:]
	}
}

// Observe records one request for traffic learning; it is
// ObserveWithStatus with an unknown (0) response status. Callers
// that know the upstream status should prefer ObserveWithStatus
// so 404/403 probing never counts as a learning sample.
func (r *Registry) Observe(rc *core.RequestContext) (promoted bool) {
	return r.ObserveWithStatus(rc, 0)
}

// ObserveWithStatus records one request and its upstream response
// status for traffic learning. Only API-shaped requests
// (IsAPIShaped) are recorded; anything else is ignored.
//
// Status contract: status MUST be the upstream's response status
// for a request that actually reached the upstream. A
// WAF-generated response (challenge page, block, rate-limit)
// must never be reported here, whatever its status code: the
// challenge page is served 200, so reporting it would count
// "was challenged" as "upstream served 2xx" and let a
// multi-source prober fleet warm — then promote — its own target
// list without a single request reaching the origin. Callers
// that cannot tell whether the upstream was reached must not
// call this at all for that request.
//
// A 404, 403, 405 or 410 response is never a learning sample —
// the endpoint does not exist, refused the caller, does not
// implement this method, or is gone, so counting it would let a
// prober teach the registry its own target list. 429 and 5xx are
// likewise never samples: rate-limiting and upstream failure say
// nothing about whether the endpoint legitimately exists, and
// both are statuses a WAF or a dying origin produces under
// exactly the probing this learning must not reward. All of
// these are ignored entirely (status 0 means unknown and does
// count toward demand, but never toward success evidence; the
// multi-source bar below still applies). A 2xx additionally
// records success evidence (Candidate.SuccessCount /
// SuccessSources); other counted statuses (401, 3xx, 422, …)
// record demand only — the endpoint may exist, but nobody was
// served. Disguise/sensitive
// shapes (hasDisguiseShape: /.env.css, /shell.php.png,
// /credentials.json) and static-extension tails
// (/api/admin/delete.css) are likewise never learned, however
// many sources repeat them: shaped means escalate, not
// inventory, and a costume must not mint a known endpoint.
//
// If the request already matches a known endpoint, that endpoint's
// observation counter is bumped (and, for learned endpoints, its
// parameter summary refined). Otherwise the path is normalized to
// a template (NormalizePath) and counted as a shadow candidate.
// A candidate is promoted to a learned endpoint (and this returns
// true) only when ALL of the following hold:
//
//   - at least LearnThreshold observations;
//   - at least two distinct sources (see sourceKey: a distinct
//     IPv4 address or IPv6 /64; address aliases, IPv6 rotation
//     inside one /64, and empty/unparseable ClientIP values all
//     collapse to one source) — a single source NEVER promotes,
//     however often or however long it probes;
//   - and either three or more distinct sources, an observation
//     span (first to last) of at least ten minutes, or sustained
//     multi-source upstream success (2xx served to at least two
//     distinct sources, at least LearnThreshold successes in
//     total) substituting for the span;
//   - and, once any upstream status is known, 2xx served to at
//     least two distinct sources — refusals (401/422/…) alone
//     never promote, however many sources collect them.
//
// So a lone automated prober repeating POST /api/admin/delete
// stays a shadow candidate forever, while a real endpoint used by
// several clients, or by two clients over time, is learned.
// Promotion respects the endpoint cap: the least recently
// observed learned endpoint is evicted to make room, and if the
// registry is full of manual/OpenAPI endpoints the candidate
// simply stays a candidate and promotion is retried on the next
// observation. ObserveWithStatus never retains rc.
func (r *Registry) ObserveWithStatus(rc *core.RequestContext, status int) (promoted bool) {
	if !learnableStatus(status) {
		return false
	}
	if rc == nil || rc.Path == "" || len(rc.Path) > maxLearnPathLen {
		return false
	}
	if !IsAPIShaped(rc) {
		return false
	}
	method := strings.ToUpper(strings.TrimSpace(rc.Method))
	if method == "" {
		method = "GET"
	}
	clean := cleanConcretePath(rc.Path)
	segs := splitPath(clean)
	if len(segs) > maxLearnSegments {
		return false
	}
	// A decoded segment carrying a separator (%2f/%5c) or a dot
	// segment (%2e%2e) is a traversal-shaped probe, not an
	// endpoint shape: never learn it into a template.
	for _, s := range segs {
		if strings.ContainsAny(s, `/\`) || s == "." || s == ".." {
			return false
		}
	}
	now := r.now()
	params := observedParams(rc)

	r.mu.Lock()
	defer r.mu.Unlock()

	if e := r.matchLocked(method, segs); e != nil {
		e.ep.Observations++
		if e.ep.FirstSeen.IsZero() {
			e.ep.FirstSeen = now
		}
		e.ep.LastSeen = now
		if e.ep.Source == SourceLearned {
			r.dirty = true
			if e.paramStats == nil {
				e.paramStats = make(map[string]*paramStat)
			}
			mergeParamStats(e.paramStats, params)
			noteContentType(&e.ep.Schema, rc)
			if e.lruElem != nil {
				r.learnedLRU.MoveToBack(e.lruElem)
			}
		}
		return false
	}

	// Never learn a disguise/sensitive shape or a static-costume
	// tail into the inventory, however many sources repeat it:
	// multi-source repetition of /.env.css or
	// /api/admin/delete.css is a scanner fleet, not an endpoint
	// discovery. (A manually/OpenAPI-declared endpoint with such
	// a path still bumps above; only learning is refused.)
	// Semicolon/colon/control segment tricks are refused for the
	// same reason: the template would encode the costume.
	if hasDisguiseShape(segs) || hasStaticExtension(segs) {
		return false
	}
	for _, s := range segs {
		if strings.ContainsAny(s, ";:") || hasControlByte(s) {
			return false
		}
	}

	template := NormalizePath(clean)
	r.dirty = true
	key := keyOf(method, template)
	c := r.candidates[key]
	if c == nil {
		if len(r.candidates) >= r.cfg.MaxCandidates {
			r.evictCandidateLocked()
		}
		c = &candidate{
			cand:           Candidate{Method: method, Path: template, FirstSeen: now},
			sources:        make(map[string]struct{}),
			successSources: make(map[string]struct{}),
			paramStats:     make(map[string]*paramStat),
			ctypes:         make(map[string]bool),
		}
		c.lruElem = r.candLRU.PushBack(c)
		r.candidates[key] = c
	} else {
		r.candLRU.MoveToBack(c.lruElem)
	}
	c.cand.Count++
	c.cand.LastSeen = now
	// Track distinct sources for the promotion bar, keyed by
	// sourceKey so one host cannot look multi-source through
	// address aliases or IPv6 rotation.
	src := sourceKey(rc.ClientIP)
	if len(c.sources) < maxTrackedSources {
		c.sources[src] = struct{}{}
	}
	c.cand.Sources = len(c.sources)
	if status != 0 {
		c.knownStatus++
	}
	// Success evidence: only a real upstream 2xx (see the status
	// contract on ObserveWithStatus). Status 0 (unknown) and
	// counted non-2xx statuses record demand above, never success.
	if status >= 200 && status <= 299 {
		c.cand.SuccessCount++
		if len(c.successSources) < maxTrackedSources {
			c.successSources[src] = struct{}{}
		}
		c.cand.SuccessSources = len(c.successSources)
	}
	mergeParamStats(c.paramStats, params)
	if ct := mediaTypeOf(rc); ct != "" && len(c.ctypes) < 4 {
		c.ctypes[ct] = true
	}

	if !c.promotable(r.cfg.LearnThreshold) {
		return false
	}
	// Promote. Make room first; if we cannot, stay a candidate.
	if len(r.endpoints) >= r.cfg.MaxEndpoints && !r.evictLearnedLocked() {
		return false
	}
	ep := Endpoint{
		Method:       method,
		Path:         template,
		Source:       SourceLearned,
		Observations: c.cand.Count,
		FirstSeen:    c.cand.FirstSeen,
		LastSeen:     now,
	}
	for ct := range c.ctypes {
		ep.Schema.ContentTypes = append(ep.Schema.ContentTypes, ct)
	}
	sort.Strings(ep.Schema.ContentTypes)
	e := newEntry(ep)
	e.paramStats = c.paramStats
	r.endpoints[key] = e
	r.indexAddLocked(key, e)
	e.lruElem = r.learnedLRU.PushBack(e)
	r.candLRU.Remove(c.lruElem)
	delete(r.candidates, key)
	r.promoted++
	return true
}

// learnableStatus reports whether an upstream response status may
// count as a traffic-learning sample at all. 0 means the caller
// does not know the status (Observe): it counts as demand, never
// as success. Negative values are caller bugs and never count.
// 404/403/405/410 (does not exist / refused / wrong method /
// gone), 429 (rate-limited) and 5xx (upstream or WAF failure)
// never count — see ObserveWithStatus.
func learnableStatus(status int) bool {
	switch {
	case status == 0:
		return true
	case status < 0:
		return false
	case status == 404 || status == 403 || status == 405 ||
		status == 410 || status == 429:
		return false
	case status >= 500:
		return false
	default:
		return true
	}
}

// CandidateTrust reports how much the inventory vouches for
// (method, path): TrustKnown when Match would hit, TrustWarming
// when the normalized template is a shadow candidate that has
// cleared the probation bar (repeated demand from at least two
// distinct sources, with upstream 2xx served to at least two
// distinct sources), and TrustNone otherwise.
//
// The candidate lookup is by normalized template, exactly as
// Observe recorded it: /api/users/42 warms /api/users/{id} and
// therefore /api/users/99, but a non-identifier segment never
// rides a warmed template (/api/admin does not match a warmed
// /api/{id}). Disguise/sensitive shapes are never recorded as
// candidates, so they can never report TrustWarming. An empty
// method is treated as GET, matching Observe.
//
// TrustWarming is a challenge-downgrade signal only. It must
// never skip rule/CRS/AI inspection or grant schema trust: the
// endpoint is still unlisted, it has merely demonstrated that
// real clients from multiple sources are being served by it.
func (r *Registry) CandidateTrust(method, p string) Trust {
	if len(p) > maxLearnPathLen {
		return TrustNone
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	clean := cleanConcretePath(p)
	segs := splitPath(clean)
	if len(segs) > maxLearnSegments {
		return TrustNone
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.matchLocked(method, segs) != nil {
		return TrustKnown
	}
	c := r.candidates[keyOf(method, NormalizePath(clean))]
	if c == nil || !c.warming(r.cfg.LearnThreshold) {
		return TrustNone
	}
	return TrustWarming
}

// sourceKey canonicalises a ClientIP into the identity the
// promotion bar counts. The raw string must never be the key:
// "::1", "0:0:0:0:0:0:0:1", "::ffff:192.0.2.1" and "192.0.2.1"
// are one host wearing four spellings, an IPv6 /64 can rotate
// through unlimited addresses, and a garbage string (spoofed
// forwarding header, port suffix, bracket form) is not an
// identity at all. So: IPv4 counts per address, IPv6 per /64
// (the usual per-subscriber allocation; rotation inside it is
// one source), v4-mapped forms unmap to the IPv4 address, zones
// are dropped, and empty/unparseable values collapse to the one
// shared "unknown" source — traffic without a real client
// identity can never look multi-source.
func sourceKey(clientIP string) string {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addrSourceKey(addr)
	}
	if host, _, err := net.SplitHostPort(ip); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addrSourceKey(addr)
		}
	}
	if strings.HasPrefix(ip, "[") && strings.HasSuffix(ip, "]") {
		if addr, err := netip.ParseAddr(ip[1 : len(ip)-1]); err == nil {
			return addrSourceKey(addr)
		}
	}
	return ""
}

func addrSourceKey(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func hasControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// evictCandidateLocked drops one shadow candidate to make room.
// A plain LRU eviction lets a single-source flood of unique
// paths evict a near-promotion multi-source candidate — the
// exact evidence the bar exists to collect — so the scan from
// the LRU end prefers the first weak candidate (fewer than
// minPromoteSources sources: one prober's noise) within a
// bounded window, then the first candidate that has not cleared
// the probation bar (a warming candidate is serving real users;
// evicting it re-challenges them), and only evicts the LRU head
// when the window holds nothing weaker. The window bound keeps a
// flood from forcing an O(cap) scan per insertion.
func (r *Registry) evictCandidateLocked() {
	front := r.candLRU.Front()
	if front == nil {
		return
	}
	target := front
	var firstCold *list.Element
	const scanWindow = 64
	n := 0
	for e := front; e != nil && n < scanWindow; e = e.Next() {
		n++
		c := e.Value.(*candidate)
		if len(c.sources) < minPromoteSources {
			target = e
			firstCold = nil
			break
		}
		if firstCold == nil && !c.warming(r.cfg.LearnThreshold) {
			firstCold = e
		}
	}
	if firstCold != nil {
		target = firstCold
	}
	c := target.Value.(*candidate)
	r.candLRU.Remove(target)
	delete(r.candidates, keyOf(c.cand.Method, c.cand.Path))
	r.evicted++
}

// Endpoints returns a snapshot of all known endpoints, sorted by
// path then method. The values are deep copies.
func (r *Registry) Endpoints() []Endpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Endpoint, 0, len(r.endpoints))
	for _, e := range r.endpoints {
		out = append(out, e.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// Candidates returns the current shadow candidates, most-observed
// first. These are API-shaped patterns below the promotion
// threshold — the raw material of shadow-API discovery.
func (r *Registry) Candidates() []Candidate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Candidate, 0, len(r.candidates))
	for _, c := range r.candidates {
		out = append(out, c.cand)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// Len returns the number of known endpoints.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.endpoints)
}

// Stats returns registry occupancy and lifetime counters.
func (r *Registry) Stats() Stats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return Stats{
		Endpoints:  len(r.endpoints),
		Candidates: len(r.candidates),
		Promoted:   r.promoted,
		Evicted:    r.evicted,
	}
}

// snapshot deep-copies the entry's endpoint, deriving the schema
// parameter list from learning statistics for learned endpoints.
func (e *entry) snapshot() Endpoint {
	ep := e.ep
	ep.Schema.Params = nil
	ep.Schema.ContentTypes = append([]string(nil), e.ep.Schema.ContentTypes...)
	if e.ep.Source == SourceLearned && e.paramStats != nil {
		ep.Schema.Params = paramsFromStats(e.paramStats, e.ep.Observations)
	} else if len(e.ep.Schema.Params) > 0 {
		ep.Schema.Params = append([]Param(nil), e.ep.Schema.Params...)
	}
	return ep
}

func paramsFromStats(stats map[string]*paramStat, observations int64) []Param {
	if len(stats) == 0 {
		return nil
	}
	out := make([]Param, 0, len(stats))
	for _, st := range stats {
		p := st.param
		p.Required = observations > 0 && st.seen >= observations
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].In != out[j].In {
			return out[i].In < out[j].In
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// normalizeEndpoint validates and canonicalizes an endpoint being
// added manually or via OpenAPI import.
func normalizeEndpoint(ep Endpoint) (Endpoint, error) {
	ep.Method = strings.ToUpper(strings.TrimSpace(ep.Method))
	if ep.Method != "" && !validMethodToken(ep.Method) {
		return Endpoint{}, fmt.Errorf("endpoint: invalid method %q", ep.Method)
	}
	if ep.Source == "" {
		ep.Source = SourceManual
	}
	if !ep.Source.Valid() {
		return Endpoint{}, fmt.Errorf("endpoint: invalid source %q", ep.Source)
	}
	tmpl, err := normalizeTemplate(ep.Path)
	if err != nil {
		return Endpoint{}, err
	}
	ep.Path = tmpl
	// Bound the stored schema: parameter count and every string
	// in it are attacker-influenced when the document is
	// untrusted, so each is capped (count and length alike).
	if len(ep.Schema.Params) > 512 {
		ep.Schema.Params = ep.Schema.Params[:512]
	}
	for i := range ep.Schema.Params {
		p := &ep.Schema.Params[i]
		p.Name = truncate(p.Name, maxParamNameLen)
		p.Type = truncate(p.Type, 64)
		p.Format = truncate(p.Format, 64)
		p.In = ParamLocation(truncate(string(p.In), 32))
	}
	if len(ep.Schema.ContentTypes) > 16 {
		ep.Schema.ContentTypes = ep.Schema.ContentTypes[:16]
	}
	for i := range ep.Schema.ContentTypes {
		ep.Schema.ContentTypes[i] = truncate(ep.Schema.ContentTypes[i], 128)
	}
	ep.Observations = 0
	ep.FirstSeen = time.Time{}
	ep.LastSeen = time.Time{}
	return ep, nil
}

func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

func validMethodToken(m string) bool {
	for _, c := range []byte(m) {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return len(m) > 0 && len(m) <= 32
}

// normalizeTemplate cleans a path template and validates its
// placeholders. It does not rewrite placeholder names.
func normalizeTemplate(p string) (string, error) {
	if p == "" || p[0] != '/' {
		return "", fmt.Errorf("endpoint: path template %q must start with /", p)
	}
	if strings.ContainsAny(p, "?#") {
		return "", fmt.Errorf("endpoint: path template %q must not contain query or fragment", p)
	}
	if lower := strings.ToLower(p); strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", fmt.Errorf("endpoint: path template %q must not contain encoded separators", p)
	}
	if len(p) > maxLearnPathLen {
		return "", fmt.Errorf("endpoint: path template too long (%d bytes)", len(p))
	}
	clean := path.Clean(p)
	for _, seg := range splitPath(clean) {
		if err := validateSegment(seg); err != nil {
			return "", fmt.Errorf("endpoint: path template %q: %w", p, err)
		}
	}
	return clean, nil
}

func validateSegment(seg string) error {
	for {
		open := strings.IndexByte(seg, '{')
		close := strings.IndexByte(seg, '}')
		if open < 0 && close < 0 {
			return nil
		}
		if open < 0 || close < open {
			return errors.New("unbalanced braces")
		}
		name := seg[open+1 : close]
		if name == "" {
			return errors.New("empty placeholder")
		}
		for _, c := range []byte(name) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
				return fmt.Errorf("invalid placeholder name %q", name)
			}
		}
		seg = seg[close+1:]
	}
}

// cleanConcretePath strips any query/fragment and cleans redundant
// slashes and dot segments from a concrete request path.
func cleanConcretePath(p string) string {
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

// splitPath splits a cleaned absolute path into percent-decoded
// segments. "/" yields no segments.
func splitPath(p string) []string {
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

// NormalizePath turns a concrete request path into a template by
// replacing identifier-looking segments with "{id}":
//
//   - all-digit segments ("42", "007")
//   - UUIDs ("550e8400-e29b-41d4-a716-446655440000", any version)
//   - long hex strings (>= 16 hex chars, e.g. Mongo ObjectIds)
//   - ULIDs (26 Crockford-base32 chars)
//   - ISO dates ("2026-12-30")
//
// Everything else is kept verbatim, so version segments ("v1"),
// slugs ("getting-started") and short hex-ish words ("deadbeef")
// survive. Query strings are stripped and redundant slashes
// cleaned. NormalizePath is purely syntactic; it does not consult
// the registry.
func NormalizePath(p string) string {
	segs := splitPath(cleanConcretePath(p))
	if len(segs) == 0 {
		return "/"
	}
	for i, s := range segs {
		if isIdentifierSegment(s) {
			segs[i] = "{id}"
		}
	}
	return "/" + strings.Join(segs, "/")
}

func isIdentifierSegment(s string) bool {
	if s == "" {
		return false
	}
	if isAllDigits(s) {
		return true
	}
	if isUUID(s) || isISODate(s) {
		return true
	}
	if len(s) >= 16 && isHex(s) {
		return true
	}
	if len(s) == 26 && isULID(s) {
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return len(s) > 0
}

// isUUID matches the canonical 8-4-4-4-12 hex layout, any version
// or variant: for template purposes all of them are identifiers.
func isUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func isISODate(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	return isAllDigits(s[:4]) && isAllDigits(s[5:7]) && isAllDigits(s[8:10])
}

// isULID matches Crockford base32 (digits and letters except
// I, L, O, U), case-insensitively, and requires at least one digit
// so a 26-letter word is not mistaken for an identifier.
func isULID(s string) bool {
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'A' && c <= 'Z' && c != 'I' && c != 'L' && c != 'O' && c != 'U':
		case c >= 'a' && c <= 'z' && c != 'i' && c != 'l' && c != 'o' && c != 'u':
		default:
			return false
		}
	}
	return hasDigit
}

// observedParams is the endpoint-learning view over internal/args:
// query parameters (type inferred from the first value) and, when
// the body is a JSON object within the scan cap, its top-level
// fields with their JSON kinds. The result is bounded and sorted
// for determinism.
func observedParams(rc *core.RequestContext) []Param {
	boundedRC := *rc
	if len(boundedRC.Body) > maxBodyScanBytes {
		boundedRC.Body = nil
	}
	res := args.Extract(&boundedRC)
	var out []Param
	queryTypes := map[string]string{}
	if res.ParseErrorsBySource[args.SourceQuery] == 0 {
		for _, a := range res.BySource(args.SourceQuery) {
			if _, seen := queryTypes[a.Name]; !seen {
				queryTypes[a.Name] = inferScalarType(a.Value)
			}
		}
	}
	names := make([]string, 0, len(queryTypes))
	for name := range queryTypes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !learnableParamName(name) {
			continue
		}
		out = append(out, Param{Name: name, In: ParamQuery, Type: queryTypes[name]})
	}
	if body := rc.Body; len(body) > 0 && len(body) <= maxBodyScanBytes && !rc.BodyTruncated &&
		res.ParseErrorsBySource[args.SourceJSON] == 0 {
		bodyTypes := map[string]string{}
		for _, f := range res.JSONFields {
			if _, seen := bodyTypes[f.Name]; seen {
				continue
			}
			bodyTypes[f.Name] = observedFieldType(f)
		}
		names = names[:0]
		for name := range bodyTypes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if !learnableParamName(name) {
				continue
			}
			out = append(out, Param{Name: name, In: ParamBody, Type: bodyTypes[name]})
		}
	}
	if len(out) > maxParamsPerLearn {
		out = out[:maxParamsPerLearn]
	}
	return out
}

// observedFieldType maps an args JSON kind to the endpoint
// vocabulary (integer is split out of number by text shape).
func observedFieldType(f args.JSONField) string {
	switch f.Kind {
	case "bool":
		return "boolean"
	case "number":
		return inferScalarType(f.Text)
	case "string":
		return "string"
	case "null":
		return "null"
	case "object":
		return "object"
	case "array":
		return "array"
	}
	return "string"
}

func learnableParamName(name string) bool {
	if name == "" || len(name) > maxParamNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

// inferScalarType guesses a JSON-ish type for a query value.
func inferScalarType(v string) string {
	switch v {
	case "true", "false":
		return "boolean"
	}
	if v != "" {
		if _, err := strconv.ParseInt(v, 10, 64); err == nil {
			return "integer"
		}
		if _, err := strconv.ParseFloat(v, 64); err == nil &&
			strings.ContainsAny(v, ".eE") {
			return "number"
		}
	}
	return "string"
}

// mergeParamStats folds one request's parameters into learning
// statistics, widening types on conflict (integer+number → number,
// anything else → string) and respecting the per-endpoint cap.
func mergeParamStats(stats map[string]*paramStat, params []Param) {
	for _, p := range params {
		k := string(p.In) + "\x00" + p.Name
		if st, ok := stats[k]; ok {
			st.seen++
			st.param.Type = widenType(st.param.Type, p.Type)
			continue
		}
		if len(stats) >= maxParamsPerLearn {
			continue
		}
		stats[k] = &paramStat{param: p, seen: 1}
	}
}

func widenType(a, b string) string {
	if a == b || a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if (a == "integer" && b == "number") || (a == "number" && b == "integer") {
		return "number"
	}
	return "string"
}

// mediaTypeOf returns the request's bare media type (lower-case,
// parameters stripped), or "".
func mediaTypeOf(rc *core.RequestContext) string {
	ct := rc.ContentType
	if ct == "" && rc.Headers != nil {
		ct = rc.Headers.Get("Content-Type")
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func noteContentType(schema *Schema, rc *core.RequestContext) {
	ct := mediaTypeOf(rc)
	if ct == "" || len(schema.ContentTypes) >= 4 {
		return
	}
	for _, have := range schema.ContentTypes {
		if have == ct {
			return
		}
	}
	schema.ContentTypes = append(schema.ContentTypes, ct)
	sort.Strings(schema.ContentTypes)
}
