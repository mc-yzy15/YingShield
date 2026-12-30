package rules

import (
	"context"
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
	if len(args) != 1 || len(args[0]) > maxArgValueLen {
		t.Fatalf("args not bounded: %d args", len(args))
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
