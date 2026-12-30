// Package tests provides a black-box integration test harness for
// YingShield Community Edition. It depends only on the shared
// contracts in internal/core and the standard library, never on
// unfinished feature modules, so it stays green while the swarm
// builds those modules in parallel.
//
// The harness models the externally observable behaviour the real
// proxy + pipeline must exhibit (see README.md for the planned e2e
// matrix). It is test scaffolding, not production code: the real
// pipeline owns the final verdict semantics, and when it lands the
// e2e tests should point at it instead of at Harness.
package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// VerifiedCookie is the placeholder challenge-cookie name the harness
// recognises. The challenge module owns the real name/format; update
// this constant (and the e2e tests) when it lands.
const VerifiedCookie = "yingshield_verified"

// DummyUpstream is a throwaway origin server for tests. It echoes the
// request it received as JSON and counts hits, so tests can assert
// both that a request was proxied and exactly what arrived.
type DummyUpstream struct {
	Server *httptest.Server
	hits   atomic.Int64
}

// NewDummyUpstream starts a dummy origin on 127.0.0.1. Call Close
// when done (or register it with t.Cleanup in tests).
func NewDummyUpstream() *DummyUpstream {
	d := &DummyUpstream{}
	d.Server = httptest.NewServer(http.HandlerFunc(d.serve))
	return d
}

func (d *DummyUpstream) serve(w http.ResponseWriter, r *http.Request) {
	d.hits.Add(1)
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/healthz" {
		_, _ = w.Write([]byte(`{"ok":true,"service":"dummy-upstream"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"service":    "dummy-upstream",
		"method":     r.Method,
		"host":       r.Host,
		"path":       r.URL.Path,
		"query":      r.URL.RawQuery,
		"user_agent": r.UserAgent(),
	})
}

// URL is the base URL tests should configure as a site upstream.
func (d *DummyUpstream) URL() string { return d.Server.URL }

// Hits reports how many requests reached the dummy origin. Blocked,
// challenged, rate-limited and unknown-host requests must not move it.
func (d *DummyUpstream) Hits() int64 { return d.hits.Load() }

// Close shuts the dummy origin down.
func (d *DummyUpstream) Close() { d.Server.Close() }

// FakeModule is a scriptable core.Module for tests. With no Fn it
// allows everything; the constructors below cover the common verdicts.
type FakeModule struct {
	ModuleName string
	Fn         func(ctx context.Context, rc *core.RequestContext) core.Decision
	calls      atomic.Int64
}

// Name implements core.Module.
func (m *FakeModule) Name() string { return m.ModuleName }

// Inspect implements core.Module. It is safe for concurrent use and
// does not retain the RequestContext.
func (m *FakeModule) Inspect(ctx context.Context, rc *core.RequestContext) core.Decision {
	m.calls.Add(1)
	if m.Fn == nil {
		return core.Decision{Action: core.ActionAllow, Module: m.ModuleName}
	}
	d := m.Fn(ctx, rc)
	if d.Module == "" {
		d.Module = m.ModuleName
	}
	return d
}

// Calls reports how many requests this module inspected.
func (m *FakeModule) Calls() int64 { return m.calls.Load() }

// AllowModule always allows.
func AllowModule(name string) *FakeModule { return &FakeModule{ModuleName: name} }

// FixedModule always returns the same decision.
func FixedModule(name string, d core.Decision) *FakeModule {
	return &FakeModule{ModuleName: name, Fn: func(context.Context, *core.RequestContext) core.Decision {
		return d
	}}
}

// BlockModule always blocks with the given rule and score.
func BlockModule(name, ruleID, reason string, score int) *FakeModule {
	return FixedModule(name, core.Decision{
		Action: core.ActionBlock, RuleID: ruleID, Reason: reason, Score: score,
	})
}

// ChallengeModule always requires human verification.
func ChallengeModule(name, ruleID, reason string, score int) *FakeModule {
	return FixedModule(name, core.Decision{
		Action: core.ActionChallenge, RuleID: ruleID, Reason: reason, Score: score,
	})
}

// RateLimitModule always rejects as over quota (HTTP 429).
func RateLimitModule(name, ruleID, reason string) *FakeModule {
	return FixedModule(name, core.Decision{
		Action: core.ActionRateLimit, RuleID: ruleID, Reason: reason,
	})
}

// LogModule only records a match, never blocks (observation mode).
func LogModule(name, ruleID, reason string, score int) *FakeModule {
	return FixedModule(name, core.Decision{
		Action: core.ActionLog, RuleID: ruleID, Reason: reason, Score: score,
	})
}

// FuncModule builds a FakeModule from an arbitrary verdict function,
// e.g. "challenge scanner user agents unless already verified".
func FuncModule(name string, fn func(ctx context.Context, rc *core.RequestContext) core.Decision) *FakeModule {
	return &FakeModule{ModuleName: name, Fn: fn}
}

// NewRequestContext builds a core.RequestContext from an HTTP request
// the way the proxy is expected to: host without port, client IP
// without port, verified flag from the challenge cookie.
func NewRequestContext(r *http.Request, zone string) *core.RequestContext {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	clientIP := r.RemoteAddr
	if ip, _, err := net.SplitHostPort(clientIP); err == nil {
		clientIP = ip
	}
	verified := false
	if c, err := r.Cookie(VerifiedCookie); err == nil && c.Value == "1" {
		verified = true
	}
	return &core.RequestContext{
		ID:        fmt.Sprintf("test-%d", time.Now().UnixNano()),
		StartedAt: time.Now(),
		Zone:      zone,
		Host:      host,
		ClientIP:  clientIP,
		Method:    r.Method,
		Path:      r.URL.Path,
		Query:     r.URL.RawQuery,
		UserAgent: r.UserAgent(),
		Headers:   r.Header.Clone(),
		Verified:  verified,
	}
}

// RunModules feeds rc through modules in order, appending every
// decision to rc.Decisions, and returns the terminal decision.
// Allow and Log continue to the next module; Block, Challenge and
// RateLimit stop the pipeline. If nothing stops it, the final
// decision is Allow. This mirrors the contract the real pipeline
// must implement; it is not the production pipeline.
func RunModules(ctx context.Context, rc *core.RequestContext, modules []core.Module) core.Decision {
	for _, m := range modules {
		d := m.Inspect(ctx, rc)
		rc.Decisions = append(rc.Decisions, d)
		switch d.Action {
		case core.ActionBlock, core.ActionChallenge, core.ActionRateLimit:
			return d
		}
	}
	return core.Decision{Action: core.ActionAllow, Module: "harness"}
}

// Harness is a minimal black-box stand-in for proxy + pipeline:
// route by Host to a configured upstream, run modules, map the
// verdict to an HTTP response, proxy allowed requests for real.
//
// Status mapping (asserted by the e2e matrix):
//   - unknown host: 404, upstream never contacted
//   - Block: 403, Challenge: 403, RateLimit: 429
//     (all with X-YingShield-Action / -Module / -Rule headers)
//   - Allow / Log: proxied to the upstream
//
// In Observation mode every terminal verdict is downgraded to Log:
// the request is proxied and the would-be action is reported in the
// X-YingShield-Observed-Action header instead.
type Harness struct {
	Zone        string            // zone reported in RequestContext
	Sites       map[string]string // hostname -> upstream base URL
	Modules     []core.Module
	Observation bool
}

// ServeHTTP implements http.Handler.
func (h *Harness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := NewRequestContext(r, h.Zone)
	upstream, ok := h.Sites[rc.Host]
	if !ok {
		w.Header().Set("X-YingShield-Action", "unknown_host")
		http.Error(w, "unknown host", http.StatusNotFound)
		return
	}

	final := RunModules(r.Context(), rc, h.Modules)
	w.Header().Set("X-YingShield-Score", fmt.Sprint(rc.TotalScore()))

	if final.Action != core.ActionAllow && final.Action != core.ActionLog {
		if h.Observation {
			w.Header().Set("X-YingShield-Observed-Action", final.Action.String())
			w.Header().Set("X-YingShield-Module", final.Module)
			w.Header().Set("X-YingShield-Rule", final.RuleID)
		} else {
			w.Header().Set("X-YingShield-Action", final.Action.String())
			w.Header().Set("X-YingShield-Module", final.Module)
			w.Header().Set("X-YingShield-Rule", final.RuleID)
			status := http.StatusForbidden
			if final.Action == core.ActionRateLimit {
				status = http.StatusTooManyRequests
				w.Header().Set("Retry-After", "60")
			}
			http.Error(w, final.Action.String(), status)
			return
		}
	}

	target, err := url.Parse(upstream)
	if err != nil {
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		// Preserve the public Host so the upstream (and tests) see
		// the protected hostname, not 127.0.0.1:<port>.
		req.Host = rc.Host
	}
	proxy.ServeHTTP(w, r)
}
