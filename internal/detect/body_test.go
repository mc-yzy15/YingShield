package detect

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func post(ip, path, ct, body string) *core.RequestContext {
	return &core.RequestContext{
		ClientIP: ip, Method: "POST", Path: path,
		UserAgent: "Mozilla/5.0", Headers: http.Header{"Accept-Language": {"en"}},
		ContentType: ct, Body: []byte(body),
	}
}

func TestBodyInjectionShapes(t *testing.T) {
	m := New()
	d := m.Inspect(context.Background(), post("1.2.3.4", "/search", "application/x-www-form-urlencoded",
		"q=1+union+select+password+from+users"))
	if d.Score < 20 || d.Action != core.ActionAllow {
		t.Fatalf("sqli shape: %+v", d)
	}
	d = m.Inspect(context.Background(), post("1.2.3.5", "/comment", "application/json",
		`{"text":"<script>alert(1)</script> union select"}`))
	if d.Score < 35 {
		t.Fatalf("multi-category: %+v", d)
	}
	// FP-safe: normal prose, single quotes, the word select.
	d = m.Inspect(context.Background(), post("1.2.3.6", "/comment", "application/x-www-form-urlencoded",
		"text=it's+fine+to+select+a+plan+or+two"))
	if d.Score != 0 {
		t.Fatalf("normal prose scored: %+v", d)
	}
}

func TestCredentialStuffing(t *testing.T) {
	m := New()
	var d core.Decision
	for i := 0; i < 12; i++ {
		d = m.Inspect(context.Background(), post("5.6.7.8", "/login",
			"application/x-www-form-urlencoded",
			fmt.Sprintf("username=user%d%%40example.com&password=guess%d", i, i)))
	}
	if d.Score < 30 {
		t.Fatalf("stuffing not scored: %+v", d)
	}
	// Human retrying own login: few attempts, one username.
	m2 := New()
	for i := 0; i < 4; i++ {
		d = m2.Inspect(context.Background(), post("5.6.7.9", "/login",
			"application/x-www-form-urlencoded", "username=me%40example.com&password=wrong"))
	}
	if d.Score != 0 {
		t.Fatalf("human retries scored: %+v", d)
	}
}

func TestAPIKeyProbing(t *testing.T) {
	m := New()
	var d core.Decision
	for i := 0; i < 6; i++ {
		rc := post("9.9.9.9", "/v1/models", "application/json", `{}`)
		rc.Headers.Set("Authorization", fmt.Sprintf("Bearer sk-probe-%d", i))
		d = m.Inspect(context.Background(), rc)
	}
	if d.Score < 30 {
		t.Fatalf("key probing not scored: %+v", d)
	}
	// One legit key repeated: no score.
	m2 := New()
	for i := 0; i < 6; i++ {
		rc := post("9.9.9.10", "/v1/models", "application/json", `{}`)
		rc.Headers.Set("Authorization", "Bearer sk-legit")
		d = m2.Inspect(context.Background(), rc)
	}
	if d.Score != 0 {
		t.Fatalf("legit key scored: %+v", d)
	}
}

func TestNestedJSONCredentialStuffingMatchesFlat(t *testing.T) {
	stuffingDecision := func(body string) core.Decision {
		module := New()
		var decision core.Decision
		for attempt := 0; attempt < 12; attempt++ {
			decision = module.Inspect(context.Background(), post("203.0.113.12", "/submit",
				"application/json", fmt.Sprintf(body, attempt)))
		}
		return decision
	}
	flat := `{"username":"user%d","password":"guess"}`
	want := stuffingDecision(flat)
	if want.RuleID != "credential-stuffing" || want.Score < 30 {
		t.Fatalf("flat JSON did not produce a credential-stuffing signal: %+v", want)
	}
	for _, tc := range []struct{ name, body string }{
		{"nested object", `{"user":` + flat + `}`},
		{"top-level array", `[` + flat + `]`},
		{"GraphQL variables", `{"query":"mutation Login","variables":` + flat + `}`},
		{"nested array", `{"items":[null,null,` + flat + `]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stuffingDecision(tc.body); got.Score != want.Score || got.RuleID != want.RuleID || got.Action != want.Action {
				t.Fatalf("nested decision = %+v, want the same credential signal as flat JSON: %+v", got, want)
			}
		})
	}
}
