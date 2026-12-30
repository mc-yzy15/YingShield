package aicheck

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// fakeProvider is a scriptable Provider.
type fakeProvider struct {
	name    string
	verdict Verdict
	err     error
	delay   time.Duration // respects ctx unless ignoreCtx
	ignore  bool          // ignore ctx while delaying
	panicOn bool

	calls  atomic.Int64
	mu     sync.Mutex
	lastIn Input
}

func (f *fakeProvider) Name() string {
	if f.name == "" {
		return "fake"
	}
	return f.name
}

func (f *fakeProvider) Classify(ctx context.Context, in Input) (Verdict, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.lastIn = in
	v := f.verdict
	f.mu.Unlock()
	if f.panicOn {
		panic("model exploded")
	}
	if f.delay > 0 {
		if f.ignore {
			time.Sleep(f.delay)
		} else {
			select {
			case <-time.After(f.delay):
			case <-ctx.Done():
				return Verdict{}, ctx.Err()
			}
		}
	}
	return v, f.err
}

func alwaysTrigger(rc *core.RequestContext) (bool, []string) {
	return true, []string{"unknown_api", "weird_shape"}
}

func neverTrigger(rc *core.RequestContext) (bool, []string) { return false, nil }

func req(path string) *core.RequestContext {
	return &core.RequestContext{
		Method: "POST", Path: path, Query: "a=1",
		ContentType: "application/json", UserAgent: "test-agent",
		Body: []byte(`{"x":1}`),
	}
}

func newMod(p Provider, trig Trigger) *Module {
	return New(Config{Provider: p, Trigger: trig})
}

func TestNotTriggeredNeverCallsProvider(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Malicious: true, Confidence: 1}}
	m := newMod(p, neverTrigger)
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionAllow || d.Score != 0 || !d.Valid() {
		t.Fatalf("untriggered = %+v, want valid Allow/0", d)
	}
	if p.calls.Load() != 0 || m.Stats().Triggered != 0 {
		t.Fatalf("provider called for untriggered request: calls=%d stats=%+v", p.calls.Load(), m.Stats())
	}
}

func TestNilTriggerAndNilContext(t *testing.T) {
	p := &fakeProvider{}
	m := newMod(p, nil)
	if d := m.Inspect(context.Background(), req("/x")); d.Action != core.ActionAllow {
		t.Fatalf("nil trigger = %+v, want Allow", d)
	}
	if d := m.Inspect(nil, nil); d.Action != core.ActionAllow || !d.Valid() {
		t.Fatalf("nil rc = %+v, want valid Allow", d)
	}
	if p.calls.Load() != 0 {
		t.Fatal("provider called with nil trigger/rc")
	}
}

func TestVerdictMapping(t *testing.T) {
	cases := []struct {
		name      string
		verdict   Verdict
		wantAct   core.Action
		wantScore int
		wantMark  string
	}{
		{"block at threshold", Verdict{Malicious: true, Confidence: 0.9, Category: "sqli"}, core.ActionBlock, ScoreBlock, "ai_malicious"},
		{"block above", Verdict{Malicious: true, Confidence: 0.99, Category: "xss"}, core.ActionBlock, ScoreBlock, "ai_malicious"},
		{"challenge at threshold", Verdict{Malicious: true, Confidence: 0.6, Category: "scanner"}, core.ActionChallenge, ScoreChallenge, "ai_malicious"},
		{"challenge below block", Verdict{Malicious: true, Confidence: 0.89}, core.ActionChallenge, ScoreChallenge, "ai_malicious"},
		{"suspect log", Verdict{Malicious: true, Confidence: 0.5}, core.ActionLog, 20, "ai_suspect"},
		{"suspect low", Verdict{Malicious: true, Confidence: 0.1}, core.ActionLog, 4, "ai_suspect"},
		{"malicious zero confidence", Verdict{Malicious: true, Confidence: 0}, core.ActionLog, 0, "ai_suspect"},
		{"benign high confidence", Verdict{Malicious: false, Confidence: 0.99, Category: "benign"}, core.ActionLog, 0, "ai_benign"},
		{"benign low confidence", Verdict{Malicious: false, Confidence: 0.2}, core.ActionLog, 0, "ai_benign"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakeProvider{verdict: tc.verdict}
			m := newMod(p, alwaysTrigger)
			d := m.Inspect(context.Background(), req("/api/unknown"))
			if d.Action != tc.wantAct || d.Score != tc.wantScore {
				t.Fatalf("got %v/%d, want %v/%d (%+v)", d.Action, d.Score, tc.wantAct, tc.wantScore, d)
			}
			if !d.Valid() || d.Module != "aicheck" {
				t.Fatalf("invalid decision %+v", d)
			}
			if !strings.Contains(d.Reason, tc.wantMark) {
				t.Fatalf("reason %q missing marker %q", d.Reason, tc.wantMark)
			}
			// The core invariant: a judged request is never Allowed.
			if d.Action == core.ActionAllow {
				t.Fatal("AI judgement produced Allow")
			}
		})
	}
}

// A benign AI verdict must not reduce score accumulated earlier.
func TestBenignNeverLowersExistingScore(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Malicious: false, Confidence: 1}}
	m := newMod(p, alwaysTrigger)
	rc := req("/api/x")
	rc.Decisions = []core.Decision{{Action: core.ActionLog, Module: "detect", Score: 45}}
	before := rc.TotalScore()
	d := m.Inspect(context.Background(), rc)
	rc.Decisions = append(rc.Decisions, d)
	if rc.TotalScore() < before {
		t.Fatalf("total score dropped %d -> %d", before, rc.TotalScore())
	}
	if d.Score < 0 {
		t.Fatalf("negative score %d", d.Score)
	}
}

func TestInputPassedToProvider(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Confidence: 0.5}}
	m := newMod(p, alwaysTrigger)
	rc := req("/api/thing")
	m.Inspect(context.Background(), rc)
	p.mu.Lock()
	in := p.lastIn
	p.mu.Unlock()
	if in.Method != "POST" || in.Path != "/api/thing" || in.Query != "a=1" ||
		in.ContentType != "application/json" || in.UserAgent != "test-agent" ||
		string(in.Body) != `{"x":1}` || len(in.Signals) != 2 {
		t.Fatalf("input = %+v", in)
	}
	// Body is a copy: mutating the provider's slice must not touch rc.
	in.Body[0] = 'X'
	if rc.Body[0] == 'X' {
		t.Fatal("provider received rc.Body by reference")
	}
}

func TestBudgetExhaustion(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Malicious: false, Confidence: 0.9}}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, MaxCallsPerMinute: 2, CacheMaxEntries: -1})
	for i := 0; i < 2; i++ {
		d := m.Inspect(context.Background(), req("/api/x"))
		if !strings.Contains(d.Reason, "ai_benign") {
			t.Fatalf("call %d = %+v, want benign", i, d)
		}
	}
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionLog || d.Score != ScoreBudgetExceeded ||
		!strings.Contains(d.Reason, "ai_budget_exceeded") {
		t.Fatalf("over budget = %+v, want Log ai_budget_exceeded", d)
	}
	if p.calls.Load() != 2 {
		t.Fatalf("provider calls = %d, want 2", p.calls.Load())
	}
	st := m.Stats()
	if st.Calls != 2 || st.BudgetRejected != 1 || st.Triggered != 3 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestBudgetWindowSlides(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Confidence: 0.9}}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, MaxCallsPerMinute: 1, CacheMaxEntries: -1})
	now := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return now }

	m.Inspect(context.Background(), req("/api/x"))
	if d := m.Inspect(context.Background(), req("/api/x")); !strings.Contains(d.Reason, "ai_budget_exceeded") {
		t.Fatalf("second within minute = %+v", d)
	}
	now = now.Add(61 * time.Second)
	if d := m.Inspect(context.Background(), req("/api/x")); strings.Contains(d.Reason, "ai_budget_exceeded") {
		t.Fatalf("after window = %+v, budget should have refilled", d)
	}
	if p.calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", p.calls.Load())
	}
}

func TestCacheHitSkipsProviderAndBudget(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Malicious: true, Confidence: 0.95, Category: "sqli"}}
	// Budget of 1: the second (cached) request must still be served.
	m := New(Config{Provider: p, Trigger: alwaysTrigger, MaxCallsPerMinute: 1})
	d1 := m.Inspect(context.Background(), req("/api/users/123"))
	d2 := m.Inspect(context.Background(), req("/api/users/456")) // same normalised path
	for i, d := range []core.Decision{d1, d2} {
		if d.Action != core.ActionBlock {
			t.Fatalf("decision %d = %+v, want Block", i, d)
		}
	}
	if !strings.Contains(d2.Reason, "cached=true") {
		t.Fatalf("second reason %q missing cached=true", d2.Reason)
	}
	if p.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (cache hit)", p.calls.Load())
	}
	st := m.Stats()
	if st.CacheHits != 1 || st.BudgetRejected != 0 || st.Blocks != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestCacheKeyDistinguishesPayload(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Confidence: 0.9}}
	m := newMod(p, alwaysTrigger)
	base := req("/api/search")
	m.Inspect(context.Background(), base)

	otherQuery := req("/api/search")
	otherQuery.Query = "q=<script>alert(1)</script>"
	m.Inspect(context.Background(), otherQuery)

	otherBody := req("/api/search")
	otherBody.Body = []byte(`{"x":2}`)
	m.Inspect(context.Background(), otherBody)

	otherMethod := req("/api/search")
	otherMethod.Method = "GET"
	m.Inspect(context.Background(), otherMethod)

	if p.calls.Load() != 4 {
		t.Fatalf("calls = %d, want 4 (query/body/method must not share verdicts)", p.calls.Load())
	}
	if m.Stats().CacheHits != 0 {
		t.Fatalf("unexpected cache hits: %+v", m.Stats())
	}
}

func TestCacheTTLExpiry(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Confidence: 0.9}}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, CacheTTL: time.Minute})
	now := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return now }

	m.Inspect(context.Background(), req("/api/x"))
	now = now.Add(30 * time.Second)
	m.Inspect(context.Background(), req("/api/x"))
	if p.calls.Load() != 1 {
		t.Fatalf("within TTL calls = %d, want 1", p.calls.Load())
	}
	now = now.Add(31 * time.Second) // past TTL
	m.Inspect(context.Background(), req("/api/x"))
	if p.calls.Load() != 2 {
		t.Fatalf("after TTL calls = %d, want 2", p.calls.Load())
	}
}

func TestCacheBoundedLRU(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Confidence: 0.9}}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, CacheMaxEntries: 2, MaxCallsPerMinute: -1})
	m.Inspect(context.Background(), req("/api/a"))
	m.Inspect(context.Background(), req("/api/b"))
	m.Inspect(context.Background(), req("/api/c")) // evicts /api/a
	if got := m.Stats().CacheEntries; got != 2 {
		t.Fatalf("cache entries = %d, want 2", got)
	}
	m.Inspect(context.Background(), req("/api/b")) // still cached
	if p.calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3 (b cached)", p.calls.Load())
	}
	m.Inspect(context.Background(), req("/api/a")) // evicted, re-asked
	if p.calls.Load() != 4 {
		t.Fatalf("calls = %d, want 4 (a evicted)", p.calls.Load())
	}
}

func TestErrorsNotCached(t *testing.T) {
	p := &fakeProvider{err: errors.New("boom")}
	m := newMod(p, alwaysTrigger)
	m.Inspect(context.Background(), req("/api/x"))
	m.Inspect(context.Background(), req("/api/x"))
	if p.calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 (errors must not be cached)", p.calls.Load())
	}
}

func TestFailOpenDefault(t *testing.T) {
	p := &fakeProvider{err: errors.New("connection refused")}
	m := newMod(p, alwaysTrigger)
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionLog || d.Score != ScoreUnavailable {
		t.Fatalf("fail-open = %+v, want Log/%d", d, ScoreUnavailable)
	}
	if !strings.Contains(d.Reason, "ai_unavailable") {
		t.Fatalf("reason %q missing ai_unavailable marker", d.Reason)
	}
	if m.Stats().Errors != 1 {
		t.Fatalf("stats = %+v", m.Stats())
	}
}

func TestFailChallengeMode(t *testing.T) {
	p := &fakeProvider{err: errors.New("down")}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, FailMode: FailChallenge})
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionChallenge || d.Score != ScoreUnavailableChall ||
		!strings.Contains(d.Reason, "ai_unavailable") {
		t.Fatalf("fail-challenge = %+v", d)
	}
	if m.Stats().Challenges != 1 {
		t.Fatalf("stats = %+v", m.Stats())
	}
}

func TestNilProviderIsUnavailableNotBenign(t *testing.T) {
	m := New(Config{Trigger: alwaysTrigger})
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionLog || !strings.Contains(d.Reason, "ai_unavailable") {
		t.Fatalf("nil provider = %+v, want Log ai_unavailable", d)
	}
	if m.Stats().Provider != "none" {
		t.Fatalf("stats provider = %q", m.Stats().Provider)
	}
}

func TestInvalidConfidenceIsProviderError(t *testing.T) {
	for _, conf := range []float64{math.NaN(), math.Inf(1), -0.1, 1.5} {
		p := &fakeProvider{verdict: Verdict{Malicious: true, Confidence: conf}}
		m := newMod(p, alwaysTrigger)
		d := m.Inspect(context.Background(), req("/api/x"))
		if d.Action == core.ActionBlock || !strings.Contains(d.Reason, "ai_unavailable") {
			t.Fatalf("confidence %v = %+v, want fail path, never block on garbage", conf, d)
		}
	}
}

func TestProviderPanicRecovered(t *testing.T) {
	p := &fakeProvider{panicOn: true}
	m := newMod(p, alwaysTrigger)
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionLog || !strings.Contains(d.Reason, "ai_unavailable") {
		t.Fatalf("panic = %+v, want Log ai_unavailable", d)
	}
	if m.Stats().Errors != 1 {
		t.Fatalf("stats = %+v", m.Stats())
	}
}

func TestTriggerPanicDoesNotSilentlyAllow(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Malicious: true, Confidence: 0.95}}
	m := newMod(p, func(rc *core.RequestContext) (bool, []string) { panic("bad trigger") })
	d := m.Inspect(context.Background(), req("/api/x"))
	if d.Action != core.ActionBlock {
		t.Fatalf("trigger panic = %+v, want provider still consulted (Block)", d)
	}
	if !strings.Contains(d.Reason, "trigger_panic") {
		t.Fatalf("reason %q missing trigger_panic signal", d.Reason)
	}
}

func TestTimeoutHonouringProvider(t *testing.T) {
	p := &fakeProvider{delay: 5 * time.Second}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, Timeout: 20 * time.Millisecond})
	start := time.Now()
	d := m.Inspect(context.Background(), req("/api/x"))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("inspect took %v, timeout not enforced", elapsed)
	}
	if !strings.Contains(d.Reason, "ai_unavailable") || d.Action != core.ActionLog {
		t.Fatalf("timeout = %+v", d)
	}
	st := m.Stats()
	if st.Errors != 1 || st.Timeouts != 1 {
		t.Fatalf("stats = %+v, want 1 error / 1 timeout", st)
	}
}

func TestTimeoutIgnoringProvider(t *testing.T) {
	p := &fakeProvider{delay: 300 * time.Millisecond, ignore: true,
		verdict: Verdict{Malicious: true, Confidence: 0.99}}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, Timeout: 20 * time.Millisecond})
	start := time.Now()
	d := m.Inspect(context.Background(), req("/api/x"))
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("inspect blocked %v on ctx-ignoring provider", elapsed)
	}
	if d.Action == core.ActionBlock || !strings.Contains(d.Reason, "ai_unavailable") {
		t.Fatalf("late verdict leaked into decision: %+v", d)
	}
}

func TestContextCancellation(t *testing.T) {
	p := &fakeProvider{delay: 5 * time.Second}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, Timeout: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := m.Inspect(ctx, req("/api/x"))
	if !strings.Contains(d.Reason, "ai_unavailable") {
		t.Fatalf("cancelled = %+v", d)
	}
	if m.Stats().Timeouts != 0 {
		t.Fatalf("cancellation counted as timeout: %+v", m.Stats())
	}
}

func TestReasonSanitised(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{
		Malicious: true, Confidence: 0.95,
		Category: "sqli\nFAKE LOG LINE",
		Reason:   "bad\r\ninjected " + strings.Repeat("x", 500),
	}}
	m := newMod(p, alwaysTrigger)
	d := m.Inspect(context.Background(), req("/api/x"))
	if strings.ContainsAny(d.Reason, "\n\r") {
		t.Fatalf("reason contains raw newline: %q", d.Reason)
	}
	if len([]rune(d.Reason)) > 400 {
		t.Fatalf("reason too long: %d runes", len([]rune(d.Reason)))
	}
}

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"/api/users/123":        "/api/users/{n}",
		"/API/Users/456/":       "/api/users/{n}",
		"/api//users/./123":     "/api/users/{n}",
		"/api/users/../admin":   "/api/admin",
		"/api/%75sers/123":      "/api/users/{n}",
		"/api/%252e%252e/admin": "/admin",
		`\api\users\123`:        "/api/users/{n}",
		"/api/items/550e8400-e29b-41d4-a716-446655440000": "/api/items/{uuid}",
		"/api/items/deadbeefdeadbeef":                     "/api/items/{hex}",
		"/api/items/abc123":                               "/api/items/abc123",
		"":                                                "/",
		"relative/path":                                   "/relative/path",
	}
	for in, want := range cases {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultsApplied(t *testing.T) {
	m := New(Config{Provider: &fakeProvider{}, Trigger: alwaysTrigger})
	if m.timeout != DefaultTimeout || m.maxPerMinute != DefaultMaxCallsPerMinute ||
		m.cacheTTL != DefaultCacheTTL || m.cacheMax != DefaultCacheMaxEntries ||
		m.failMode != FailOpen {
		t.Fatalf("defaults not applied: %+v", m)
	}
	// Garbage fail mode falls back to fail-open, never closed.
	m2 := New(Config{FailMode: FailMode(99)})
	if m2.failMode != FailOpen {
		t.Fatalf("invalid fail mode = %v, want FailOpen", m2.failMode)
	}
}

func TestConcurrentUse(t *testing.T) {
	p := &fakeProvider{verdict: Verdict{Malicious: true, Confidence: 0.7, Category: "scanner"}}
	m := New(Config{Provider: p, Trigger: alwaysTrigger, MaxCallsPerMinute: 50})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				d := m.Inspect(context.Background(), req("/api/probe"))
				if !d.Valid() || d.Score < 0 {
					t.Errorf("invalid decision %+v", d)
					return
				}
				_ = m.Stats()
			}
		}(i)
	}
	wg.Wait()
	st := m.Stats()
	if st.Triggered != 32*25 {
		t.Fatalf("triggered = %d, want %d", st.Triggered, 32*25)
	}
	if st.Calls > 50 {
		t.Fatalf("budget violated under concurrency: calls=%d", st.Calls)
	}
	if st.Calls+st.CacheHits+st.BudgetRejected != st.Triggered {
		t.Fatalf("counters do not add up: %+v", st)
	}
}

// InspectWithSignals: caller-decided trigger (aidefense). Empty
// signals = not triggered (no provider call, no-judgement
// Allow); non-empty runs the same verdict machinery and the
// signals reach the provider and the decision reason.
func TestInspectWithSignals(t *testing.T) {
	fp := &fakeProvider{verdict: Verdict{Malicious: false, Confidence: 0.8, Category: "benign"}}
	m := New(Config{Provider: fp}) // no Trigger: Inspect would never fire
	rc := &core.RequestContext{Method: "GET", Path: "/search", Query: "q=x"}

	d := m.InspectWithSignals(context.Background(), rc, nil)
	if d.Action != core.ActionAllow || fp.calls.Load() != 0 {
		t.Errorf("empty signals: action=%v calls=%d, want allow/0", d.Action, fp.calls.Load())
	}
	d = m.InspectWithSignals(context.Background(), rc, []string{"shape:quote_equals"})
	if fp.calls.Load() != 1 {
		t.Fatalf("signals: calls=%d, want 1", fp.calls.Load())
	}
	// Benign verdict is Log/0, never Allow: AI cannot wave through.
	if d.Action != core.ActionLog || d.Score != 0 {
		t.Errorf("benign verdict: action=%v score=%d, want log/0", d.Action, d.Score)
	}
	if !strings.Contains(d.Reason, "shape:quote_equals") {
		t.Errorf("reason should carry signals: %q", d.Reason)
	}
	fp.mu.Lock()
	gotSignals := fp.lastIn.Signals
	fp.mu.Unlock()
	if len(gotSignals) != 1 || gotSignals[0] != "shape:quote_equals" {
		t.Errorf("provider signals=%v, want [shape:quote_equals]", gotSignals)
	}
	if d := m.InspectWithSignals(context.Background(), nil, []string{"x"}); d.Action != core.ActionAllow {
		t.Errorf("nil rc: %v, want allow", d.Action)
	}
}
