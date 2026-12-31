package aidefense

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/classify"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/endpoint"
)

const testChromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func pageRC(query string) *core.RequestContext {
	h := http.Header{}
	h.Set("User-Agent", testChromeUA)
	h.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	return &core.RequestContext{Method: "GET", Path: "/search", Query: query,
		Host: "example.com", UserAgent: testChromeUA, Headers: h}
}

// Ordinary search/API values produce no shape signals: the AI
// budget must not burn on normal traffic.
func TestShapeSignalsLegitQuiet(t *testing.T) {
	legit := []string{
		"q=%E5%8C%97%E4%BA%AC%E5%A4%A9%E6%B0%94%E9%A2%84%E6%8A%A5", // 北京天气预报
		"q=best+coffee+shops+in+shanghai",
		"q=O'Brien+family+restaurant",
		"q=%22double+quoted+phrase%22",
		"min=100&max=500&sort=price_asc",
		"page=3&size=20",
		"utm_source=wechat&utm_medium=social&utm_campaign=newyear",
		"next=/dashboard/settings",
		"lat=39.9042&lng=116.4074&radius=1000",
		"q=1%2B1%3D2",
		"q=50%25+off+sale",
		"code=WELCOME10",
		"from=2026-12-01&to=2026-12-30",
	}
	for _, q := range legit {
		if sig := shapeSignals(pageRC(q)); sig != nil {
			t.Errorf("%s: shape signals %v, want none", q, sig)
		}
	}
	// Ordinary JSON API body.
	rc := pageRC("")
	rc.Method, rc.Path = "POST", "/api/orders"
	rc.ContentType = "application/json"
	rc.Body = []byte(`{"items":[{"sku":"A1001","qty":2}],"coupon":"NEWYEAR2027"}`)
	if sig := shapeSignals(rc); sig != nil {
		t.Errorf("json order: shape signals %v, want none", sig)
	}
}

// Score-0 page-shaped payload fragments now reach AI inspection.
func TestShapeSignalsAttackFragments(t *testing.T) {
	attack := []string{
		"q=%27+onmouseover%3Dalert%2F",       // quote_equals + event_handler
		"q=benchmark(10000000%2CMD5(1))%23",  // sql_keyword + call_shape
		"q=config.php",                       // bare sensitive filename
		"q=%3Ciframe+src%3Dhttp://x.example", // angle_pair + path_like
		"q=%24(where%3A%27a%27)",             // dollar_paren + quote_paren
	}
	for _, q := range attack {
		if sig := shapeSignals(pageRC(q)); sig == nil {
			t.Errorf("%s: no shape signals, want trigger", q)
		}
	}
}

func TestShapeSignalsRawMultipartFileAndXMLDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body string
		want                    []string
	}{
		{
			name:        "multipart file contents",
			contentType: "multipart/form-data; boundary=test-boundary",
			body: "--test-boundary\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"notes.txt\"\r\n" +
				"Content-Type: text/plain\r\n\r\n<sample onclick=\"example\">\r\n--test-boundary--\r\n",
			want: []string{"shape:angle_pair", "shape:event_handler"},
		},
		{
			name:        "XML entity declaration",
			contentType: "application/xml",
			body:        `<!DOCTYPE root [<!ENTITY fixture 'sample=(text)'>]><root>ok</root>`,
			want:        []string{"shape:quote_equals", "shape:quote_paren"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := pageRC("")
			rc.Method, rc.ContentType, rc.Body = "POST", tc.contentType, []byte(tc.body)
			got := shapeSignals(rc)
			for _, want := range tc.want {
				if !slices.Contains(got, want) {
					t.Errorf("shape signals = %v, missing %s", got, want)
				}
			}
		})
	}
}

func TestShapeSignalsBareQueryAndFormTokens(t *testing.T) {
	for _, tc := range []struct{ name, query, body string }{
		{"query", "union+select", ""},
		{"form", "", "union+select"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := pageRC(tc.query)
			if tc.body != "" {
				rc.Method, rc.ContentType, rc.Body = "POST", "application/x-www-form-urlencoded", []byte(tc.body)
			}
			if got := paramValues(rc); !slices.Equal(got, []string{"union select"}) {
				t.Fatalf("parameter haystack = %q, want decoded bare token", got)
			}
			if got := shapeSignals(rc); got != nil {
				t.Fatalf("one weak shape should not trigger on its own: %v", got)
			}
			if rc.Query != "" {
				rc.Query += "&"
			}
			rc.Query += "q=%3Csample%3E"
			if got := shapeSignals(rc); !slices.Equal(got, []string{"shape:angle_pair", "shape:sql_keyword"}) {
				t.Fatalf("shape signals = %v, want angle_pair and sql_keyword", got)
			}
		})
	}
	if got := paramValues(pageRC("union+select=")); len(got) != 0 {
		t.Fatalf("explicitly empty parameter supplied a haystack value: %q", got)
	}
}

// End to end: a score-0 page request with suspicious parameter
// shape is AI-inspected; a plain search is not. The heuristic
// degradation can challenge but never block alone.
func TestInspectShapeTrigger(t *testing.T) {
	pinNoLocalModel(t)
	m := New(config.DefaultAIDefense())
	d := m.Inspect(context.Background(), pageRC("q=best+coffee+shops"))
	if d.Action != core.ActionAllow {
		t.Errorf("plain search: %v %s, want allow", d.Action, d.Reason)
	}
	if got := m.AIStats().Triggered; got != 0 {
		t.Errorf("plain search triggered AI %d times, want 0", got)
	}
	d = m.Inspect(context.Background(), pageRC("q=benchmark(10000000%2CMD5(1))%23"))
	if got := m.AIStats().Triggered; got != 1 {
		t.Errorf("payload fragment triggered AI %d times, want 1", got)
	}
	if d.Action == core.ActionBlock {
		t.Errorf("heuristic degradation blocked alone: %v %s", d.Action, d.Reason)
	}
	if !strings.Contains(d.Reason, "shape:") {
		t.Errorf("decision reason should name shape signals: %q", d.Reason)
	}
}

// Prior pipeline score: CRS scored-but-not-blocked routes to AI;
// a lone admin-path log score does not.
func TestTriggerPriorScore(t *testing.T) {
	base := pageRC("q=hello")
	cases := []struct {
		name string
		dec  []core.Decision
		want bool
	}{
		{"crs 20", []core.Decision{{Module: "crs", Action: core.ActionLog, Score: 20}}, true},
		{"crs 10", []core.Decision{{Module: "crs", Action: core.ActionLog, Score: 10}}, false},
		{"rules admin log 25", []core.Decision{{Module: "rules", Action: core.ActionLog, Score: 25}}, false},
		{"total 30", []core.Decision{
			{Module: "rules", Action: core.ActionLog, Score: 25},
			{Module: "detect", Action: core.ActionLog, Score: 10},
		}, true},
		{"negative ignored", []core.Decision{{Module: "crs", Action: core.ActionLog, Score: -50}}, false},
		{"none", nil, false},
	}
	for _, c := range cases {
		rc := *base
		rc.Decisions = c.dec
		sig := triggerSignals(&rc, classify.ClassPage, 0, false)
		if (sig != nil) != c.want {
			t.Errorf("%s: signals=%v, want trigger=%v", c.name, sig, c.want)
		}
	}
	// Static assets skip shape but not prior score.
	rc := pageRC("q=config.php")
	if sig := triggerSignals(rc, classify.ClassStatic, 0, false); sig != nil {
		t.Errorf("static shape: %v, want none", sig)
	}
	rc.Decisions = []core.Decision{{Module: "crs", Action: core.ActionLog, Score: 20}}
	if sig := triggerSignals(rc, classify.ClassStatic, 0, false); sig == nil {
		t.Error("static with prior CRS score should trigger")
	}
}

// warmCandidate drives POST /api/orders to probation (warming)
// through the registry: 3 observations, 2 sources, upstream 200.
func warmCandidate(t *testing.T, m *Module) {
	t.Helper()
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
		m.Registry().ObserveWithStatus(&core.RequestContext{
			Method: "POST", Path: "/api/orders", ClientIP: ip,
			ContentType: "application/json",
		}, 200)
	}
	if got := m.Registry().CandidateTrust("POST", "/api/orders"); got != endpoint.TrustWarming {
		t.Fatalf("trust=%v, want warming", got)
	}
}

func apiOrdersRC() *core.RequestContext {
	h := http.Header{}
	h.Set("User-Agent", testChromeUA)
	h.Set("Accept", "application/json")
	return &core.RequestContext{Method: "POST", Path: "/api/orders",
		Host: "example.com", UserAgent: testChromeUA, Headers: h,
		ContentType: "application/json",
		Body:        []byte(`{"items":[{"sku":"A1001","qty":2}]}`)}
}

// Candidate (probation) endpoint: no +30 unknown bonus, no
// forced challenge, but base score 30 still routes to AI.
func TestInspectCandidateAPI(t *testing.T) {
	pinNoLocalModel(t)
	m := New(config.DefaultAIDefense())
	warmCandidate(t, m)
	d := m.Inspect(context.Background(), apiOrdersRC())
	if d.Action == core.ActionChallenge || d.Action == core.ActionBlock {
		t.Errorf("candidate: %v %s, want log/allow (no forced challenge)", d.Action, d.Reason)
	}
	if d.Score >= 60 {
		t.Errorf("candidate score=%d, want <60 (no +30 bonus)", d.Score)
	}
	if got := m.AIStats().Triggered; got != 1 {
		t.Errorf("candidate AI triggered %d, want 1 (score 30 inspection)", got)
	}
	if !strings.Contains(d.Reason, "candidate_api") {
		t.Errorf("candidate reason should name candidate_api signal: %q", d.Reason)
	}
	// Same request with no probation evidence: unknown, forced
	// challenge under the default policy.
	m2 := New(config.DefaultAIDefense())
	d = m2.Inspect(context.Background(), apiOrdersRC())
	if d.Action != core.ActionChallenge {
		t.Errorf("unknown api: %v %s, want challenge", d.Action, d.Reason)
	}
}

// Explicit strict policy outranks probation: under
// UnknownAPIBlock a candidate still blocks.
func TestInspectCandidateBlockPolicy(t *testing.T) {
	pinNoLocalModel(t)
	cfg := config.DefaultAIDefense()
	cfg.UnknownAPIPolicy = config.UnknownAPIBlock
	m := New(cfg)
	warmCandidate(t, m)
	d := m.Inspect(context.Background(), apiOrdersRC())
	if d.Action != core.ActionBlock {
		t.Errorf("candidate under block policy: %v %s, want block", d.Action, d.Reason)
	}
}

// WAF-generated responses must not teach the registry: a
// challenge page served as 200 is not upstream success, however
// many distinct clients get challenged on the same invented path.
func TestPostResponseEnforcedDoesNotLearn(t *testing.T) {
	pinNoLocalModel(t)
	for _, action := range []core.Action{core.ActionChallenge, core.ActionBlock, core.ActionRateLimit} {
		m := New(config.DefaultAIDefense())
		for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.1", "192.0.2.2", "192.0.2.3"} {
			rc := apiOrdersRC()
			rc.ClientIP = ip
			rc.Decisions = []core.Decision{
				{Module: "aidefense", Action: action, Score: 60, Reason: "unknown API endpoint"},
			}
			m.PostResponse(rc, 200, 1234) // challenge page status
			_ = i
		}
		if got := m.Registry().CandidateTrust("POST", "/api/orders"); got != endpoint.TrustNone {
			t.Errorf("action %v: trust=%v after enforced 200s, want none", action, got)
		}
		if st := m.Registry().Stats(); st.Endpoints != 0 || st.Candidates != 0 {
			t.Errorf("action %v: registry learned from WAF responses: %+v", action, st)
		}
	}
	// Control: the same traffic without an enforcing decision
	// (real upstream 200s) does learn and warm.
	m := New(config.DefaultAIDefense())
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
		rc := apiOrdersRC()
		rc.ClientIP = ip
		rc.Decisions = []core.Decision{
			{Module: "rules", Action: core.ActionLog, Score: 10},
		}
		m.PostResponse(rc, 200, 1234)
	}
	if got := m.Registry().CandidateTrust("POST", "/api/orders"); got != endpoint.TrustWarming {
		t.Errorf("control: trust=%v after real 200s, want warming", got)
	}
}
