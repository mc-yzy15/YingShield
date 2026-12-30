package endpoint

import (
	"fmt"
	"testing"
)

// Cold-start probation (TrustWarming) and success-weighted
// promotion: the ramp that stops a fresh site challenging every
// legitimate API call, without opening a poisoning path.

// Two real users being served 2xx: probation after the third
// observation, promotion at the learn threshold with no
// ten-minute wait (success substitutes for span, never for the
// source bar).
func TestWarmingRampAndSuccessPromotion(t *testing.T) {
	r := NewRegistry(Config{}) // threshold 5
	ips := []string{"192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.2", "192.0.2.1"}
	wantTrust := []Trust{TrustNone, TrustNone, TrustWarming, TrustWarming, TrustKnown}
	for i, ip := range ips {
		promoted := r.ObserveWithStatus(apiReqFrom(ip, "POST", "/api/orders"), 200)
		if promoted != (i == len(ips)-1) {
			t.Fatalf("observation %d promoted=%v", i, promoted)
		}
		if got := r.CandidateTrust("POST", "/api/orders"); got != wantTrust[i] {
			t.Fatalf("after observation %d trust=%v, want %v", i, got, wantTrust[i])
		}
	}
	ep := r.Match("POST", "/api/orders")
	if ep == nil || ep.Source != SourceLearned {
		t.Fatalf("Match after success promotion = %+v", ep)
	}
}

// Probation is not promotion: while warming, the endpoint is
// still unlisted and carries no schema trust.
func TestWarmingIsNotKnown(t *testing.T) {
	r := NewRegistry(Config{})
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
		r.ObserveWithStatus(apiReqFrom(ip, "GET", "/api/widgets"), 200)
		_ = i
	}
	if got := r.CandidateTrust("GET", "/api/widgets"); got != TrustWarming {
		t.Fatalf("trust=%v, want warming", got)
	}
	if ep := r.Match("GET", "/api/widgets"); ep != nil {
		t.Fatalf("warming candidate matched as known: %+v", ep)
	}
	cands := r.Candidates()
	if len(cands) != 1 || cands[0].Count != 3 || cands[0].Sources != 2 ||
		cands[0].SuccessCount != 3 || cands[0].SuccessSources != 2 {
		t.Fatalf("Candidates = %+v, want count3 sources2 success3/2", cands)
	}
}

// A single source never warms and never promotes, even when the
// upstream serves it 2xx every time: one prober (or one NAT
// egress) is not evidence of a legitimate endpoint population.
func TestSingleSourceSuccessNeverWarms(t *testing.T) {
	r := NewRegistry(Config{})
	for i := 0; i < 50; i++ {
		if r.ObserveWithStatus(apiReqFrom("192.0.2.1", "POST", "/api/admin/delete"), 200) {
			t.Fatalf("observation %d: single source promoted on success", i)
		}
	}
	if got := r.CandidateTrust("POST", "/api/admin/delete"); got != TrustNone {
		t.Fatalf("single-source trust=%v, want none", got)
	}
	// Address aliases / empty identity are still one source.
	r2 := NewRegistry(Config{})
	for i := 0; i < 20; i++ {
		r2.ObserveWithStatus(apiReqFrom("", "POST", "/api/admin/delete"), 200)
		r2.ObserveWithStatus(apiReqFrom("garbage", "POST", "/api/admin/delete"), 200)
	}
	if got := r2.CandidateTrust("POST", "/api/admin/delete"); got != TrustNone {
		t.Fatalf("unknown-identity trust=%v, want none", got)
	}
}

// Demand without success never warms and never promotes: a
// multi-source fleet getting 401 (endpoint may exist, nobody
// served) stays fully unknown however often it asks — refusals
// are a target list, not an endpoint population. (Status-blind
// Observe keeps the legacy demand-only bar; see promotable.)
func TestDemandWithoutSuccessNeverWarms(t *testing.T) {
	for _, status := range []int{401, 302, 422} {
		r := NewRegistry(Config{})
		for i := 0; i < 30; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i%4+1)
			r.ObserveWithStatus(apiReqFrom(ip, "POST", "/api/admin/delete"), status)
		}
		if got := r.CandidateTrust("POST", "/api/admin/delete"); got != TrustNone {
			t.Errorf("status %d: trust=%v, want none", status, got)
		}
		cands := r.Candidates()
		if len(cands) != 1 || cands[0].SuccessCount != 0 || cands[0].SuccessSources != 0 {
			t.Errorf("status %d: Candidates=%+v, want demand-only candidate", status, cands)
		}
	}
}

// Success must itself be multi-source: one served source plus
// another source's unserved demand is still one served identity.
func TestSuccessMustBeMultiSource(t *testing.T) {
	r := NewRegistry(Config{})
	for i := 0; i < 10; i++ {
		r.ObserveWithStatus(apiReqFrom("192.0.2.1", "GET", "/api/widgets"), 200)
		r.ObserveWithStatus(apiReqFrom("192.0.2.2", "GET", "/api/widgets"), 401)
	}
	if got := r.CandidateTrust("GET", "/api/widgets"); got != TrustNone {
		t.Fatalf("trust=%v, want none (success from one source only)", got)
	}
	if ep := r.Match("GET", "/api/widgets"); ep != nil {
		t.Fatalf("promoted on single-source success: %+v", ep)
	}
}

// Success promotion needs sustained success, not a token 2xx:
// at the threshold with fewer successes than the threshold, two
// sources still wait; the success that reaches the threshold
// promotes without the ten-minute span.
func TestSuccessPromotionNeedsSustainedSuccess(t *testing.T) {
	r := NewRegistry(Config{}) // threshold 5
	seq := []struct {
		ip     string
		status int
	}{
		{"192.0.2.1", 200}, {"192.0.2.2", 200}, {"192.0.2.1", 200},
		{"192.0.2.2", 200}, {"192.0.2.1", 401}, // count 5, success 4
	}
	for i, s := range seq {
		if r.ObserveWithStatus(apiReqFrom(s.ip, "GET", "/api/widgets"), s.status) {
			t.Fatalf("observation %d promoted with success below threshold", i)
		}
	}
	if got := r.CandidateTrust("GET", "/api/widgets"); got != TrustWarming {
		t.Fatalf("trust=%v, want warming while promotion waits", got)
	}
	if !r.ObserveWithStatus(apiReqFrom("192.0.2.2", "GET", "/api/widgets"), 200) {
		t.Fatal("fifth multi-source success should promote without span")
	}
}

// 429/5xx are never learning samples (rate-limit and failure
// statuses, including WAF-generated 503), exactly like
// 404/403/405/410; negative status is a caller bug.
func TestObserveWithStatusIgnores429And5xx(t *testing.T) {
	for _, status := range []int{429, 500, 502, 503, 504, -1} {
		r := NewRegistry(Config{LearnThreshold: 3})
		for i := 1; i <= 6; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i)
			if r.ObserveWithStatus(apiReqFrom(ip, "POST", "/api/admin/delete"), status) {
				t.Fatalf("status %d promoted", status)
			}
		}
		if len(r.Candidates()) != 0 {
			t.Errorf("status %d became a candidate: %+v", status, r.Candidates())
		}
		if got := r.CandidateTrust("POST", "/api/admin/delete"); got != TrustNone {
			t.Errorf("status %d trust=%v, want none", status, got)
		}
	}
}

// Disguise shapes never warm, however many sources are served:
// shaped means escalate, not inventory, at every trust tier.
func TestDisguiseShapesNeverWarm(t *testing.T) {
	for _, p := range []string{"/.env.css", "/shell.php.png", "/api/admin/delete.css", "/credentials.json"} {
		r := NewRegistry(Config{})
		for i := 1; i <= 6; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i)
			r.ObserveWithStatus(apiReqFrom(ip, "GET", p), 200)
		}
		if got := r.CandidateTrust("GET", p); got != TrustNone {
			t.Errorf("%s trust=%v, want none", p, got)
		}
		if len(r.Candidates()) != 0 {
			t.Errorf("%s became a candidate: %+v", p, r.Candidates())
		}
	}
}

// Warming is per normalized template: identifier segments ride
// the warmed template, non-identifier segments do not.
func TestWarmingTemplateScope(t *testing.T) {
	r := NewRegistry(Config{})
	obs := []struct{ ip, path string }{
		{"192.0.2.1", "/api/42"}, {"192.0.2.2", "/api/43"}, {"192.0.2.1", "/api/44"},
	}
	for _, o := range obs {
		r.ObserveWithStatus(apiReqFrom(o.ip, "GET", o.path), 200)
	}
	if got := r.CandidateTrust("GET", "/api/99"); got != TrustWarming {
		t.Errorf("/api/99 trust=%v, want warming (same template)", got)
	}
	if got := r.CandidateTrust("GET", "/api/admin"); got != TrustNone {
		t.Errorf("/api/admin trust=%v, want none (non-identifier segment)", got)
	}
	if got := r.CandidateTrust("POST", "/api/99"); got != TrustNone {
		t.Errorf("POST /api/99 trust=%v, want none (method-scoped)", got)
	}
}

// Listed endpoints report TrustKnown; unknown routes TrustNone;
// the zero Trust fails closed.
func TestCandidateTrustKnownAndNone(t *testing.T) {
	r := NewRegistry(Config{})
	if err := r.Add(Endpoint{Method: "GET", Path: "/api/users/{id}"}); err != nil {
		t.Fatal(err)
	}
	if got := r.CandidateTrust("GET", "/api/users/42"); got != TrustKnown {
		t.Errorf("listed trust=%v, want known", got)
	}
	if got := r.CandidateTrust("GET", "/api/unknown"); got != TrustNone {
		t.Errorf("unknown trust=%v, want none", got)
	}
	var zero Trust
	if zero != TrustNone || !zero.Valid() || zero.String() != "none" {
		t.Errorf("zero Trust = %v valid=%v", zero, zero.Valid())
	}
	if TrustWarming.String() != "warming" || TrustKnown.String() != "known" ||
		Trust(99).Valid() {
		t.Error("Trust String/Valid broken")
	}
}

// Candidate eviction under flood spares a warming candidate in
// favour of a cold multi-source one: evicting probation
// re-challenges the real users it was protecting.
func TestCandidateEvictionSparesWarming(t *testing.T) {
	r := NewRegistry(Config{MaxCandidates: 3})
	// Warming candidate, oldest in LRU.
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
		r.ObserveWithStatus(apiReqFrom(ip, "GET", "/api/warm"), 200)
	}
	// Two cold multi-source candidates (demand, no success).
	for _, p := range []string{"/api/cold-a", "/api/cold-b"} {
		for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
			r.ObserveWithStatus(apiReqFrom(ip, "GET", p), 401)
		}
	}
	// One more candidate forces an eviction.
	r.ObserveWithStatus(apiReqFrom("192.0.2.9", "GET", "/api/new"), 200)
	if got := r.CandidateTrust("GET", "/api/warm"); got != TrustWarming {
		t.Fatalf("warming candidate evicted under flood: trust=%v, candidates=%+v",
			got, r.Candidates())
	}
}
