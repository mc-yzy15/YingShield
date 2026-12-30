package classify

import (
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Probation tier (ClassCandidateAPI): an unlisted API shape with
// multi-source success evidence keeps the full inspection score
// but leaves the unknown-API class downstream challenges on.

func stateOf(s InventoryState) func(string, string) InventoryState {
	return func(string, string) InventoryState { return s }
}

func jsonPost(path string) *core.RequestContext {
	c := rc("POST", path)
	c.ContentType = "application/json"
	c.Headers = http.Header{"Accept": {"application/json"}}
	c.Body = []byte(`{"item":"book","qty":1}`)
	return c
}

func TestClassifyStateCandidateAPI(t *testing.T) {
	req := jsonPost("/api/orders")

	got := ClassifyState(req, stateOf(InventoryCandidate))
	if got.Class != ClassCandidateAPI {
		t.Fatalf("candidate: got %v %v, want candidate_api", got.Class, got.Reasons)
	}
	if got.RiskDelta != CandidateAPIRisk {
		t.Errorf("candidate risk=%d, want %d (full inspection signal kept)",
			got.RiskDelta, CandidateAPIRisk)
	}
	if CandidateAPIRisk != UnknownAPIRisk {
		t.Errorf("CandidateAPIRisk=%d, want == UnknownAPIRisk %d",
			CandidateAPIRisk, UnknownAPIRisk)
	}

	if got := ClassifyState(req, stateOf(InventoryUnknown)); got.Class != ClassUnknownAPI {
		t.Errorf("unknown: got %v, want unknown_api", got.Class)
	}
	if got := ClassifyState(req, nil); got.Class != ClassUnknownAPI {
		t.Errorf("nil state: got %v, want unknown_api (fail closed)", got.Class)
	}
	if got := ClassifyState(req, stateOf(InventoryKnown)); got.Class != ClassKnownAPI ||
		got.RiskDelta != 0 {
		t.Errorf("known: got %v risk %d, want known_api/0", got.Class, got.RiskDelta)
	}
	// The bool Classify wrapper is unchanged: no probation tier.
	if got := Classify(req, nil); got.Class != ClassUnknownAPI {
		t.Errorf("Classify wrapper: got %v, want unknown_api", got.Class)
	}
	if got := Classify(req, knownSet("POST /api/orders")); got.Class != ClassKnownAPI {
		t.Errorf("Classify wrapper known: got %v, want known_api", got.Class)
	}
}

// Probation never rescues a severe path: disguise/traversal
// demotes to Other at the severe floor whatever the inventory
// claims, candidate and known alike.
func TestClassifyStateSevereOutranksCandidate(t *testing.T) {
	for _, p := range []string{"/.env.css", "/shell.php.png", "/api/../.env", "/credentials.json"} {
		for _, s := range []InventoryState{InventoryCandidate, InventoryKnown} {
			got := ClassifyState(jsonPost(p), stateOf(s))
			if got.Class != ClassOther || got.RiskDelta < SevereFloor {
				t.Errorf("%s state=%d: got %v risk %d, want other/>=%d",
					p, s, got.Class, got.RiskDelta, SevereFloor)
			}
		}
	}
}

// Probation only re-buckets API-shaped requests: a page
// navigation or static asset the inventory calls a candidate
// keeps its ordinary class and score.
func TestClassifyStateCandidateNonAPIUnchanged(t *testing.T) {
	if got := ClassifyState(browserRC("GET", "/about"), stateOf(InventoryCandidate)); got.Class != ClassPage || got.RiskDelta != 0 {
		t.Errorf("page candidate: got %v risk %d, want page/0", got.Class, got.RiskDelta)
	}
	if got := ClassifyState(rc("GET", "/assets/app.css"), stateOf(InventoryCandidate)); got.Class != ClassStatic || got.RiskDelta != 0 {
		t.Errorf("static candidate: got %v risk %d, want static/0", got.Class, got.RiskDelta)
	}
}

// Zero values fail closed: InventoryUnknown and ClassOther.
func TestCandidateZeroValues(t *testing.T) {
	var s InventoryState
	if s != InventoryUnknown {
		t.Errorf("zero InventoryState=%d, want unknown", s)
	}
	if ClassCandidateAPI.String() != "candidate_api" || !ClassCandidateAPI.Valid() {
		t.Errorf("ClassCandidateAPI string=%q valid=%v",
			ClassCandidateAPI.String(), ClassCandidateAPI.Valid())
	}
	if Class(99).Valid() {
		t.Error("Class(99) reported valid")
	}
}
