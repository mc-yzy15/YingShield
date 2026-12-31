package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/pipeline"
	"github.com/mc-yzy15/YingShield/internal/ratelimit"
)

// countingModule stands in for a pipeline stage (notably CRS) and
// records how often it actually executed, so tests can prove a
// rate-limited request never reached it.
type countingModule struct {
	name     string
	decision core.Decision
	decide   func(rc *core.RequestContext) core.Decision
	ran      int
}

func (m *countingModule) Name() string { return m.name }

func (m *countingModule) Inspect(_ context.Context, rc *core.RequestContext) core.Decision {
	m.ran++
	if m.decide != nil {
		return m.decide(rc)
	}
	return m.decision
}

func allowModule(name string, score int) *countingModule {
	return &countingModule{name: name, decision: core.Decision{Action: core.ActionAllow, Module: name, Score: score}}
}

func testRC(ip, path string) *core.RequestContext {
	return &core.RequestContext{ClientIP: ip, Host: "example.com", Method: "GET", Path: path}
}

func TestAssembleModulesOrder(t *testing.T) {
	modules := assembleModules(
		allowModule("rules", 0), allowModule("detect", 0),
		ratelimit.New(1, time.Minute), allowModule("crs", 0), allowModule("aidefense", 0),
	)
	var names []string
	for _, m := range modules {
		names = append(names, m.Name())
	}
	if got, want := strings.Join(names, ","), "rules,detect,ratelimit,crs,aidefense"; got != want {
		t.Fatalf("module order = %s, want %s (limiter must precede CRS)", got, want)
	}
	// Nil stages (ruleset off, AI disabled) are dropped, order kept.
	modules = assembleModules(nil, allowModule("detect", 0), ratelimit.New(1, time.Minute), nil, nil)
	if len(modules) != 2 || modules[0].Name() != "detect" || modules[1].Name() != "ratelimit" {
		t.Fatalf("nil filtering broke order: %v", modules)
	}
}

// Review H1: the limiter runs before CRS, so a rate-limited request
// must not execute the CRS module at all. Within the limit, scoring
// and the score-threshold challenge behave exactly as before; only
// the excess request is refused, other clients are unaffected.
func TestRateLimitedRequestSkipsCRS(t *testing.T) {
	own := allowModule("rules", 0)
	detector := allowModule("detect", 10)
	crs := &countingModule{name: "crs", decision: core.Decision{Action: core.ActionLog, Module: "crs", Score: 50}}
	ai := allowModule("aidefense", 0)
	pipe := pipeline.New(assembleModules(own, detector, ratelimit.New(1, time.Minute), crs, ai)...).
		WithOptions(pipeline.WithScoreThreshold(60))

	// Within limit: every module runs, detect 10 + CRS 50 reaches
	// the threshold and challenges, as before the reorder.
	got := pipe.Inspect(context.Background(), testRC("203.0.113.7", "/"))
	if got.Action != core.ActionChallenge || got.Module != "pipeline" {
		t.Fatalf("first request = %+v, want pipeline score-threshold challenge", got)
	}
	if crs.ran != 1 || ai.ran != 1 {
		t.Fatalf("first request: crs ran %d, ai ran %d, want 1/1", crs.ran, ai.ran)
	}

	// Over limit: rejected by the limiter; CRS and AI never execute.
	got = pipe.Inspect(context.Background(), testRC("203.0.113.7", "/"))
	if got.Action != core.ActionRateLimit || got.Module != "ratelimit" {
		t.Fatalf("second request = %+v, want ratelimit rejection", got)
	}
	if crs.ran != 1 || ai.ran != 1 {
		t.Fatalf("rate-limited request consumed CRS/AI: crs ran %d, ai ran %d, want still 1/1", crs.ran, ai.ran)
	}
	// Own rules and detect are ahead of the limiter by design: hard
	// blocks keep their semantics and the behaviour chain sees the
	// flood. Both are cheap and bounded.
	if own.ran != 2 || detector.ran != 2 {
		t.Fatalf("own/detect ran %d/%d, want 2/2", own.ran, detector.ran)
	}

	// Only the excess is refused: another client still gets full
	// inspection including CRS.
	got = pipe.Inspect(context.Background(), testRC("203.0.113.8", "/"))
	if got.Action != core.ActionChallenge {
		t.Fatalf("other client = %+v, want challenge (unaffected by first client's limit)", got)
	}
	if crs.ran != 2 {
		t.Fatalf("other client: crs ran %d, want 2", crs.ran)
	}
}

// Own-rule hard blocks stay ahead of the limiter and consume no
// quota; a CRS verdict, by contrast, is only reachable after paying
// a token, so CRS-bound floods are bounded per source.
func TestOwnRuleBlockDoesNotConsumeQuota(t *testing.T) {
	own := &countingModule{name: "rules", decide: func(rc *core.RequestContext) core.Decision {
		if rc.Path == "/.env" {
			return core.Decision{Action: core.ActionBlock, Module: "rules", RuleID: "YS-R-001", Score: 70}
		}
		return core.Decision{Action: core.ActionAllow, Module: "rules"}
	}}
	crs := allowModule("crs", 0)
	pipe := pipeline.New(assembleModules(own, allowModule("detect", 0), ratelimit.New(1, time.Minute), crs, nil)...).
		WithOptions(pipeline.WithScoreThreshold(60))

	if got := pipe.Inspect(context.Background(), testRC("203.0.113.7", "/.env")); got.Action != core.ActionBlock {
		t.Fatalf(".env probe = %+v, want block", got)
	}
	if crs.ran != 0 {
		t.Fatalf("blocked probe reached CRS %d times, want 0", crs.ran)
	}
	// The single token is still there for a normal request...
	if got := pipe.Inspect(context.Background(), testRC("203.0.113.7", "/")); got.Action != core.ActionAllow {
		t.Fatalf("normal request after block = %+v, want allow (block must not eat quota)", got)
	}
	if crs.ran != 1 {
		t.Fatalf("normal request: crs ran %d, want 1", crs.ran)
	}
	// ...and the next one is over limit and skips CRS.
	if got := pipe.Inspect(context.Background(), testRC("203.0.113.7", "/")); got.Action != core.ActionRateLimit {
		t.Fatalf("excess request = %+v, want rate limit", got)
	}
	if crs.ran != 1 {
		t.Fatalf("excess request reached CRS: ran %d, want 1", crs.ran)
	}
}

// The verified-cookie path uses the same order: limiter before CRS.
func TestVerifiedRateLimitedSkipsCRS(t *testing.T) {
	own := allowModule("rules", 0)
	crs := &countingModule{name: "crs", decision: core.Decision{Action: core.ActionBlock, Module: "crs", Score: 100}}
	limiter := ratelimit.New(1, time.Minute)
	pipe := pipeline.New(assembleModules(own, nil, limiter, crs, nil)...).
		WithOptions(pipeline.WithScoreThreshold(60))

	// First verified request pays a token, reaches CRS, is blocked.
	got := pipe.InspectWithPolicy(context.Background(), testRC("203.0.113.7", "/"), pipeline.PolicyVerified)
	if got.Action != core.ActionBlock || crs.ran != 1 {
		t.Fatalf("first verified = %+v crs.ran=%d, want CRS block after 1 run", got, crs.ran)
	}
	// Second is over limit: 429-equivalent, CRS not executed again.
	// (CRS-blocked requests counting against quota is what bounds
	// CRS CPU per source; previously they were free.)
	got = pipe.InspectWithPolicy(context.Background(), testRC("203.0.113.7", "/"), pipeline.PolicyVerified)
	if got.Action != core.ActionRateLimit {
		t.Fatalf("second verified = %+v, want rate limit", got)
	}
	if crs.ran != 1 {
		t.Fatalf("rate-limited verified request reached CRS: ran %d, want 1", crs.ran)
	}
}

// Review H4: a CRS load failure refuses startup instead of serving
// without the configured CRS layer; success logs version + count;
// only explicit ruleset:"off" skips CRS, without even loading it.
func TestLoadRuleModulesFailClosed(t *testing.T) {
	cfg := config.Defaults()

	own, crs, err := loadRuleModules(cfg, func() (core.Module, int, error) {
		return nil, 0, errors.New("embedded data corrupt")
	})
	if err == nil || own != nil || crs != nil {
		t.Fatalf("failing CRS load = (%v, %v, %v), want nil modules and error", own, crs, err)
	}
	if !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("error should state startup refusal: %v", err)
	}

	cfg.Ruleset = config.RulesetOff
	own, crs, err = loadRuleModules(cfg, func() (core.Module, int, error) {
		t.Fatal("loader must not run when ruleset is off")
		return nil, 0, nil
	})
	if err != nil || own != nil || crs != nil {
		t.Fatalf("ruleset off = (%v, %v, %v), want nil, nil, nil", own, crs, err)
	}

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	cfg = config.Defaults()
	fakeCRS := allowModule("crs", 0)
	own, crs, err = loadRuleModules(cfg, func() (core.Module, int, error) {
		return fakeCRS, 124, nil
	})
	if err != nil || own == nil || crs != core.Module(fakeCRS) {
		t.Fatalf("successful load = (%v, %v, %v), want own rules + CRS", own, crs, err)
	}
	logged := buf.String()
	if !strings.Contains(logged, "crs_version="+crsdata.CRSVersion) || !strings.Contains(logged, "rules=124") {
		t.Fatalf("startup log must carry CRS version and rule count, got: %s", logged)
	}
}

func TestBuildHandlersRulesetOffStarts(t *testing.T) {
	cfg := config.Defaults()
	cfg.Ruleset = config.RulesetOff
	proxyHandler, panelHandler, _, err := buildHandlers(cfg, []byte("test-secret-at-least-16-chars"), "")
	if err != nil || proxyHandler == nil || panelHandler == nil {
		t.Fatalf("ruleset off build = (%v, %v, %v), want handlers and no error", proxyHandler, panelHandler, err)
	}
}
