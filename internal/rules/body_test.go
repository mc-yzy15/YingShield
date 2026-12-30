package rules

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func inspectRC(rc *core.RequestContext) core.Decision {
	return Default().Inspect(context.Background(), rc)
}

func TestBodyInjection(t *testing.T) {
	cases := []struct {
		name string
		rc   *core.RequestContext
		want core.Action
	}{
		{"form union select", &core.RequestContext{Method: "POST", Path: "/login",
			ContentType: "application/x-www-form-urlencoded",
			Body:        []byte("user=admin&pass=x%27+union+select+password+from+users--")}, core.ActionBlock},
		{"form tautology", &core.RequestContext{Method: "POST", Path: "/login",
			ContentType: "application/x-www-form-urlencoded",
			Body:        []byte("user=' or 1=1 --&pass=x")}, core.ActionBlock},
		{"json union select nested", &core.RequestContext{Method: "POST", Path: "/api/search",
			ContentType: "application/json",
			Body:        []byte(`{"filter":{"q":"1 UNION/**/SELECT password FROM users"}}`)}, core.ActionBlock},
		{"json script", &core.RequestContext{Method: "POST", Path: "/api/comment",
			ContentType: "application/vnd.api+json; charset=utf-8",
			Body:        []byte(`{"text":"<script>alert(1)</script>"}`)}, core.ActionBlock},
		{"json traversal arg", &core.RequestContext{Method: "POST", Path: "/api/file",
			ContentType: "application/json",
			Body:        []byte(`{"name":"../../etc/passwd"}`)}, core.ActionBlock},
		{"multipart raw union", &core.RequestContext{Method: "POST", Path: "/upload",
			ContentType: "multipart/form-data; boundary=XYZ",
			Body: []byte("--XYZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n" +
				"1 union select 2\r\n--XYZ--\r\n")}, core.ActionBlock},
		{"multipart field script", &core.RequestContext{Method: "POST", Path: "/upload",
			ContentType: "multipart/form-data; boundary=XYZ",
			Body: []byte("--XYZ\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n" +
				"<script>alert(1)</script>\r\n--XYZ--\r\n")}, core.ActionBlock},
		{"query arg union", &core.RequestContext{Method: "GET", Path: "/search",
			Query: "q=1+union+select+2"}, core.ActionBlock},
		{"normal form", &core.RequestContext{Method: "POST", Path: "/login",
			ContentType: "application/x-www-form-urlencoded",
			Body:        []byte("user=alice&pass=correct+horse+battery")}, core.ActionAllow},
		{"normal json", &core.RequestContext{Method: "POST", Path: "/api/search",
			ContentType: "application/json",
			Body:        []byte(`{"q":"select a union representative","page":2}`)}, core.ActionAllow},
		{"malformed json raw still scanned", &core.RequestContext{Method: "POST", Path: "/api/x",
			ContentType: "application/json",
			Body:        []byte(`{"q": union select`)}, core.ActionBlock},
		{"empty body post", &core.RequestContext{Method: "POST", Path: "/api/ping"}, core.ActionAllow},
	}
	for _, c := range cases {
		if got := inspectRC(c.rc); got.Action != c.want {
			t.Errorf("%s: action=%v rule=%s, want %v", c.name, got.Action, got.RuleID, c.want)
		}
	}
}

func TestArgExtractionBounds(t *testing.T) {
	rc := &core.RequestContext{Method: "POST", Path: "/x",
		ContentType: "application/json",
		Body:        []byte(`{"a":"` + strings.Repeat("x", 100000) + `"}`)}
	args := requestArgs(rc)
	// Key "a" plus the (truncated) value: keys are ARGS too.
	if len(args) != 2 {
		t.Fatalf("args = %d, want key + value", len(args))
	}
	for _, a := range args {
		if len(a) > maxArgValueLen {
			t.Fatalf("arg not bounded: %d bytes", len(a))
		}
	}
	// Deep nesting must not recurse unboundedly.
	deep := strings.Repeat(`{"a":`, 1000) + `"union select"` + strings.Repeat(`}`, 1000)
	rc.Body = []byte(deep)
	_ = requestArgs(rc) // must terminate; raw body rule still catches it
	if got := inspectRC(rc); got.Action != core.ActionBlock {
		t.Fatalf("deep json raw body: %v, want block", got.Action)
	}
}

func TestCustomBodyArgRules(t *testing.T) {
	e := New([]Rule{
		{ID: "T1", Name: "body marker", Action: core.ActionChallenge, Score: 10, BodyContains: "evil-payload"},
		{ID: "T2", Name: "arg marker", Action: core.ActionLog, Score: 5, ArgContains: "suspicious"},
	})
	rc := &core.RequestContext{Method: "POST", Path: "/", Query: "x=suspicious",
		ContentType: "text/plain", Body: []byte("has EVIL-PAYLOAD inside")}
	if got := e.Inspect(context.Background(), rc); got.RuleID != "T1" {
		t.Fatalf("got %+v, want T1 (challenge beats log)", got)
	}
}

// Bodies the engine cannot fully see (truncated prefix, opaque
// Content-Encoding) score log-level risk instead of silently
// allowing: the payload a rule would have caught can hide in the
// unseen part. Neither signal blocks or challenges on its own.
func TestOpaqueBodyScoring(t *testing.T) {
	plain := func() *core.RequestContext {
		return &core.RequestContext{Method: "POST", Path: "/api/x",
			ContentType: "application/json", Body: []byte(`{"q":"hello"}`)}
	}
	gzip := func(rc *core.RequestContext) *core.RequestContext {
		rc.Headers = http.Header{"Content-Encoding": []string{"gzip"}}
		return rc
	}

	if d := inspectRC(plain()); d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("plain body: got %+v, want clean allow", d)
	}

	rc := plain()
	rc.BodyTruncated = true
	if d := inspectRC(rc); d.Action != core.ActionLog || d.Score != ScoreBodyTruncated ||
		d.RuleID != ruleIDBodyTruncated {
		t.Fatalf("truncated body: got %+v, want log/%d/%s", d, ScoreBodyTruncated, ruleIDBodyTruncated)
	}

	if d := inspectRC(gzip(plain())); d.Action != core.ActionLog ||
		d.Score != ScoreOpaqueBodyEncoding || d.RuleID != ruleIDOpaqueBodyEncoding {
		t.Fatalf("gzip body: got %+v, want log/%d/%s", d, ScoreOpaqueBodyEncoding, ruleIDOpaqueBodyEncoding)
	}

	rc = gzip(plain())
	rc.BodyTruncated = true
	if d := inspectRC(rc); d.Action != core.ActionLog ||
		d.Score != ScoreBodyTruncated+ScoreOpaqueBodyEncoding {
		t.Fatalf("truncated gzip body: got %+v, want summed score", d)
	}

	// identity is transparent; stacked/unknown encodings are opaque.
	rc = plain()
	rc.Headers = http.Header{"Content-Encoding": []string{"identity"}}
	if d := inspectRC(rc); d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("identity encoding: got %+v, want clean allow", d)
	}
	rc.Headers = http.Header{"Content-Encoding": []string{"identity, br"}}
	if d := inspectRC(rc); d.Score != ScoreOpaqueBodyEncoding {
		t.Fatalf("stacked encoding: got %+v, want opaque score", d)
	}

	// No body, no blindness: a stray gzip header on a GET scores 0.
	rc = gzip(&core.RequestContext{Method: "GET", Path: "/api/x"})
	if d := inspectRC(rc); d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("gzip header without body: got %+v, want clean allow", d)
	}

	// A matched rule keeps its action/attribution and absorbs the
	// opaque score.
	rc = gzip(&core.RequestContext{Method: "POST", Path: "/api/x",
		ContentType: "application/json", Body: []byte(`{"q":"1 union select 2"}`)})
	d := inspectRC(rc)
	if d.Action != core.ActionBlock || d.RuleID != "YS-R-070" ||
		d.Score != 80+ScoreOpaqueBodyEncoding {
		t.Fatalf("gzip + matched rule: got %+v, want block YS-R-070 score 80+%d",
			d, ScoreOpaqueBodyEncoding)
	}

	// High1: when the proxy already handled the body, rules add
	// nothing for the same fact. Fully decompressed gzip (marked
	// inspected) scores 0 despite the Content-Encoding header —
	// including when a rule matches, which keeps its own score.
	rc = gzip(plain())
	rc.Headers.Set(bodyInspectedHeader, "gzip")
	if d := inspectRC(rc); d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("fully decompressed gzip: got %+v, want clean allow", d)
	}
	rc = gzip(&core.RequestContext{Method: "POST", Path: "/api/x",
		ContentType: "application/json", Body: []byte(`{"q":"1 union select 2"}`)})
	rc.Headers.Set(bodyInspectedHeader, "gzip")
	if d := inspectRC(rc); d.Action != core.ActionBlock || d.Score != 80 {
		t.Fatalf("decompressed gzip + matched rule: got %+v, want block score 80", d)
	}
	// Proxy-scored opaque (small br, gzip partial): neither the
	// encoding nor the truncation is re-scored here.
	for _, marker := range []string{"unsupported_content_encoding", "gzip_body_partially_inspected"} {
		rc = plain()
		rc.Headers = http.Header{"Content-Encoding": []string{"br"}}
		rc.Headers.Set(bodyOpaqueHeader, marker)
		rc.BodyTruncated = true
		if d := inspectRC(rc); d.Action != core.ActionAllow || d.Score != 0 {
			t.Fatalf("proxy-scored opaque %s: got %+v, want clean allow", marker, d)
		}
	}
	// The proxy's seeded scored decision alone also suppresses
	// re-scoring, even without the marker header.
	rc = gzip(plain())
	rc.BodyTruncated = true
	rc.Decisions = []core.Decision{{Action: core.ActionLog, Module: "proxy",
		RuleID: "gzip_body_partially_inspected", Score: 40}}
	if d := inspectRC(rc); d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("proxy decision seeded: got %+v, want clean allow", d)
	}

	// An engine with no body/arg rules is not blinded by a body it
	// never claimed to read.
	e := New([]Rule{{ID: "p", Action: core.ActionLog, Score: 5, PathContains: "/admin/"}})
	rc = gzip(plain())
	rc.BodyTruncated = true
	if d := e.Inspect(context.Background(), rc); d.Action != core.ActionAllow || d.Score != 0 {
		t.Fatalf("path-only engine: got %+v, want clean allow", d)
	}
}

// MySQL/MariaDB conditional comments execute their contents, so
// canonicalisation retains them; ordinary comments still vanish.
func TestConditionalCommentRetained(t *testing.T) {
	cases := map[string]string{
		"1 union/*!50000select*/ password": "1 union select password",
		"1 union/*! select */ password":    "1 union select password",
		"1 union/*M!100100 select*/ pw":    "1 union select pw",
		"1 union/* ordinary */select pw":   "1 union select pw",
		"1 union/*!50000select":            "1 union select ", // unterminated: retained (trailing pad)
		"a=/* unterminated":                "a=",
	}
	for in, want := range cases {
		if got := normalizeQuery(in); got != want {
			t.Errorf("normalizeQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

// Both filename= and filename*= present: backends disagree on
// which wins, so both names are inspected.
func TestMultipartDualFilename(t *testing.T) {
	rc := advMultipart(`name="f"; filename="../../secret.txt"; filename*=UTF-8''safe.txt`, "hello")
	if d := inspectRC(rc); d.Action != core.ActionBlock || d.RuleID != "YS-R-073" {
		t.Fatalf("payload in plain filename beside safe filename*: got %+v, want block YS-R-073", d)
	}
	rc = advMultipart(`name="f"; filename="safe.txt"; filename*=UTF-8''%2e%2e%2fsecret`, "hello")
	if d := inspectRC(rc); d.Action != core.ActionBlock || d.RuleID != "YS-R-073" {
		t.Fatalf("payload in filename* beside safe filename: got %+v, want block YS-R-073", d)
	}
}

// One malformed pair must not discard the valid pairs around it,
// in form bodies or the query string.
func TestPairParsingFaultTolerant(t *testing.T) {
	if d := inspectRC(advForm("note=%zz&q=x+or+1=1")); d.Action != core.ActionBlock {
		t.Fatalf("bad escape before payload: got %+v, want block", d)
	}
	if d := inspectRC(advForm("q=x+or+1=1&note=%zz")); d.Action != core.ActionBlock {
		t.Fatalf("bad escape after payload: got %+v, want block", d)
	}
	if d := inspectRC(advQuery("note=%zz&q=x+or+1=1")); d.Action != core.ActionBlock {
		t.Fatalf("query bad escape: got %+v, want block", d)
	}
	// Legitimate pairs around junk still extract (and stay allowed).
	if d := inspectRC(advForm("user=alice&note=%zz&city=beijing")); d.Action != core.ActionAllow {
		t.Fatalf("legit form with junk pair: got %+v, want allow", d)
	}
}
