package aidefense

import (
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/detect"
)

// Post-response feedback: the pentest chain tracker
// (detect.PentestTracker) scores the *sequence* a client produces,
// which is only knowable after each response — status and body
// size included. Inspect runs before the upstream answers, so the
// data plane must report every completed request back through
// PostResponseHook; the accumulated chain score then feeds the
// client's *next* Inspect decision. It can never retroactively
// block the request that produced it.
//
// Wiring (proxy + main, owned outside this package):
//
//   - proxy defines, without importing aidefense:
//
//         type PostResponseFunc func(rc *core.RequestContext, status int, responseBytes int64)
//         func WithPostResponse(fn PostResponseFunc) Option
//
//     wraps the ResponseWriter in a status/bytes recorder, and
//     calls the hook exactly once per request on *every* exit
//     path (proxied, blocked, challenged, rate-limited, 502) —
//     WAF-generated responses are chain evidence too. The one
//     call, deferred right after rc is built and w is wrapped:
//
//         defer func() { h.postResponse(rc, rec.Status(), rec.Bytes()) }()
//
//     (guarded by a nil check on the option). Status is the final
//     status written to the client (200 when only Write was
//     called); responseBytes is body bytes written, or -1 when
//     unmeasured. The hook must be called with the same rc the
//     pipeline inspected, after the response is complete, and
//     must not retain rc afterwards (PostResponse does not).
//
//   - main passes the module method directly — the signature is
//     deliberately primitive so no adapter is needed:
//
//         proxyOpts = append(proxyOpts, proxy.WithPostResponse(ai.PostResponse))
//
//     The module is always constructed, even when AI inspection is
//     off, so endpoint learning and the pentest tracker stay wired;
//     only the model stage itself is absent.
//
// Endpoint learning lives in Inventory.Observe (status-aware:
// 404/403/405/410 probes never count as learning samples) and
// Inspect never learns status-blind. A module used without the
// hook therefore does not learn endpoints — wiring PostResponse is
// part of constructing the data plane, not an optional extra.

// PostResponseHook receives one completed request with the final
// status and response body size written to the client.
// responseBytes <= 0 means unknown (see detect.PentestSignals).
// Implementations must be safe for concurrent use, must not
// retain rc, and should be cheap: this runs on the data plane
// after every response.
type PostResponseHook interface {
	PostResponse(rc *core.RequestContext, status int, responseBytes int64)
}

var _ PostResponseHook = (*Module)(nil)

// pentestHalfLife is how fast an accumulated chain score decays
// when the client stops producing chain evidence. It matches the
// tracker's window so both sides age out together: a sustained
// chain re-emits per epoch and holds its score, a stopped one is
// gone within a few minutes.
const pentestHalfLife = 2 * time.Minute

// pentestMaxClients bounds the accumulator exactly like the
// tracker bounds its state (sampled eviction at capacity), so IP
// churn cannot grow it without limit.
const pentestMaxClients = 10000

type pentestAccum struct {
	score   float64
	reasons []string // most recent increment's reasons, capped
	updated time.Time
}

// pentestState is the per-client decaying accumulator for tracker
// increments. The tracker emits deltas; this turns them into the
// standing score Inspect adds to the next request.
type pentestState struct {
	mu      sync.Mutex
	clients map[string]*pentestAccum
}

func newPentestState() *pentestState {
	return &pentestState{clients: make(map[string]*pentestAccum)}
}

func (s *pentestState) decayed(a *pentestAccum, now time.Time) float64 {
	if !now.After(a.updated) {
		return a.score
	}
	halfLives := float64(now.Sub(a.updated)) / float64(pentestHalfLife)
	return a.score * math.Pow(0.5, halfLives)
}

// add folds one tracker increment into the client's standing
// score, decaying what was there first. The standing score is
// capped at the tracker's MaxScore: increments are already
// budgeted per epoch, and the cap keeps a long chain from
// ratcheting past the tracker's own ceiling via decay arithmetic.
func (s *pentestState) add(ip string, delta int, reasons []string, now time.Time) {
	if delta <= 0 || ip == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.clients[ip]
	if !ok {
		if len(s.clients) >= pentestMaxClients {
			s.evictSampledLocked(now)
		}
		a = &pentestAccum{updated: now}
		s.clients[ip] = a
	}
	a.score = math.Min(s.decayed(a, now)+float64(delta),
		float64(detect.DefaultPentestConfig().MaxScore))
	a.updated = now
	if len(reasons) > 0 {
		a.reasons = append([]string(nil), reasons...)
		if len(a.reasons) > 4 {
			a.reasons = a.reasons[len(a.reasons)-4:]
		}
	}
}

// score returns the client's current decayed chain score and the
// reasons behind its most recent increment. Expired entries are
// dropped on read.
func (s *pentestState) score(ip string, now time.Time) (int, []string) {
	if ip == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.clients[ip]
	if !ok {
		return 0, nil
	}
	v := s.decayed(a, now)
	if v < 1 {
		delete(s.clients, ip)
		return 0, nil
	}
	return int(math.Round(v)), a.reasons
}

// evictSampledLocked mirrors the tracker's sampled eviction:
// examine at most 8 entries, preferring decayed-to-nothing ones.
func (s *pentestState) evictSampledLocked(now time.Time) {
	victim := ""
	var victimScore float64
	examined := 0
	for ip, a := range s.clients {
		v := s.decayed(a, now)
		if v < 1 {
			delete(s.clients, ip)
			return
		}
		if victim == "" || v < victimScore {
			victim, victimScore = ip, v
		}
		examined++
		if examined >= 8 {
			break
		}
	}
	if victim != "" {
		delete(s.clients, victim)
	}
}

// PostResponse implements PostResponseHook: it feeds the completed
// request to the pentest chain tracker (with the endpoint
// inventory verdict only this module can give) and accumulates
// any increment for the client's next Inspect. Nil-safe: a nil
// module (AI defense disabled) or nil rc is a no-op, so main may
// wire the method value unconditionally.
//
// Verified clients are still observed: solving one challenge does
// not make a subsequent probing chain benign, and the verified
// pipeline path does not run this module's Inspect anyway.
func (m *Module) PostResponse(rc *core.RequestContext, status int, responseBytes int64) {
	if m == nil || rc == nil {
		return
	}
	// Chain evidence runs before endpoint learning so this request's
	// own promotion cannot retroactively make it "known inventory"
	// for its own evidence.
	m.ai.observe(rc, status, responseBytes, m.inventory.EndpointKnowledge(rc), m.now())
	// Endpoint learning, status-aware. Inventory.Observe skips WAF
	// responses and endpoint_discovery:false.
	m.inventory.Observe(rc, status)
}

// wafEnforced reports whether any pipeline module enforced
// against this request (block/challenge/rate-limit). Such a
// response was generated by the WAF, not served by the upstream,
// whatever status it carried.
func wafEnforced(rc *core.RequestContext) bool {
	for _, d := range rc.Decisions {
		switch d.Action {
		case core.ActionBlock, core.ActionChallenge, core.ActionRateLimit:
			return true
		}
	}
	return false
}

// PentestScore returns the client's current accumulated chain
// score (0 when none), for the panel and tests.
func (m *Module) PentestScore(clientIP string) int {
	if m == nil {
		return 0
	}
	return m.ai.score(clientIP, m.now())
}

// clientKey canonicalises the accumulator key the same way the
// tracker keys its state, so Inspect and PostResponse agree on
// identity. Unparseable IPs key to "" and never accumulate (the
// tracker likewise refuses to track them).
func clientKey(ip string) string {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return ""
	}
	return parsed.String()
}
