package detect

// Adversarial tests for the body/argument signals in body.go:
// credential stuffing shapes, API-key probing shapes, POST injection
// shapes (score-only, never a hard block), hash-only storage of
// usernames/API keys, and false-positive safety for normal logins.
//
// These complement body_test.go (basic shapes) with evasion spellings,
// alternate field names/carriers, threshold boundaries and internal
// state inspection. The inspect helper already asserts every decision
// is ActionAllow; the stacked-signal test asserts it again at the
// score cap.

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

const advForm = "application/x-www-form-urlencoded"
const advJSON = "application/json"

// --- Credential stuffing shapes -------------------------------------------

func TestBodyAdvCredentialStuffingShapes(t *testing.T) {
	t.Run("json nested rotating emails", func(t *testing.T) {
		m := New()
		var d core.Decision
		for i := 0; i < 12; i++ {
			d = inspect(t, m, post("203.0.113.11", "/login", advJSON,
				fmt.Sprintf(`{"credentials":{"email":"victim%d@example.com","password":"guess%d"}}`, i, i)))
		}
		if d.Score < 30 || d.RuleID != "credential-stuffing" {
			t.Fatalf("json stuffing: %+v", d)
		}
	})

	t.Run("alternate field names", func(t *testing.T) {
		// Attackers adapt to whatever the form calls the fields; the
		// detector must recognise the common aliases for both halves.
		userFields := []string{"email", "account", "phone", "mobile", "login", "user_name"}
		passFields := []string{"pwd", "pass", "passwd", "password"}
		m := New()
		var d core.Decision
		for i := 0; i < 12; i++ {
			d = inspect(t, m, post("203.0.113.12", "/signin", advForm,
				fmt.Sprintf("%s=user%d@example.com&%s=guess%d",
					userFields[i%len(userFields)], i, passFields[i%len(passFields)], i)))
		}
		if d.Score < 30 || d.RuleID != "credential-stuffing" {
			t.Fatalf("alias-field stuffing: %+v", d)
		}
	})

	t.Run("password field on non-auth path", func(t *testing.T) {
		// Renaming the endpoint must not evade: a password field in a
		// POST is a login shape wherever it is posted.
		m := New()
		var d core.Decision
		for i := 0; i < 12; i++ {
			d = inspect(t, m, post("203.0.113.13", "/session/verify", advForm,
				fmt.Sprintf("username=user%d@example.com&password=guess%d", i, i)))
		}
		if d.Score < 30 || d.RuleID != "credential-stuffing" {
			t.Fatalf("renamed-endpoint stuffing: %+v", d)
		}
	})

	t.Run("threshold boundary", func(t *testing.T) {
		m := New()
		for i := 0; i < 5; i++ {
			d := inspect(t, m, post("203.0.113.14", "/login", advForm,
				fmt.Sprintf("username=user%d@example.com&password=guess", i)))
			if d.Score != 0 {
				t.Fatalf("attempt %d below threshold scored: %+v", i+1, d)
			}
		}
		d := inspect(t, m, post("203.0.113.14", "/login", advForm,
			"username=user5@example.com&password=guess"))
		if d.Score != 15 || d.RuleID != "credential-stuffing" {
			t.Fatalf("6th distinct login: %+v, want score 15 credential-stuffing", d)
		}
	})

	t.Run("same account password guessing escalates", func(t *testing.T) {
		// One username, many passwords: distinct-count stays 1, so the
		// raw login count must carry the signal.
		m := New()
		for i := 0; i < 9; i++ {
			d := inspect(t, m, post("203.0.113.15", "/login", advForm,
				fmt.Sprintf("username=admin@example.com&password=guess%d", i)))
			if d.Score != 0 {
				t.Fatalf("attempt %d scored early: %+v", i+1, d)
			}
		}
		d := inspect(t, m, post("203.0.113.15", "/login", advForm,
			"username=admin@example.com&password=guess9"))
		if d.Score != 30 || d.RuleID != "credential-stuffing" {
			t.Fatalf("10th guess at one account: %+v, want score 30", d)
		}
	})

	t.Run("case and whitespace variants are one identity", func(t *testing.T) {
		// "Alice@x", " alice@x " and "ALICE@X" are the same account:
		// normalisation must not let spelling variants inflate (or
		// split) the distinct-username count.
		variants := []string{
			"Alice@Example.com", "%20alice@example.com%20", "ALICE@EXAMPLE.COM",
		}
		m := New()
		for i := 0; i < 9; i++ {
			d := inspect(t, m, post("203.0.113.16", "/login", advForm,
				"username="+variants[i%len(variants)]+"&password=wrong"))
			if d.Score != 0 {
				t.Fatalf("variant attempt %d scored: %+v", i+1, d)
			}
		}
	})

	t.Run("window expiry resets stuffing", func(t *testing.T) {
		clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
		m := newTestModule(clock)
		for i := 0; i < 12; i++ {
			inspect(t, m, post("203.0.113.17", "/login", advForm,
				fmt.Sprintf("username=user%d@example.com&password=guess", i)))
		}
		clock.Advance(DefaultConfig().Window + time.Second)
		d := inspect(t, m, post("203.0.113.17", "/login", advForm,
			"username=me@example.com&password=mine"))
		if d.Score != 0 {
			t.Fatalf("login after window expiry scored: %+v", d)
		}
	})
}

// --- API key probing shapes ----------------------------------------------

func TestBodyAdvAPIKeyProbingShapes(t *testing.T) {
	// Every carrier a key can arrive in must feed the same distinct
	// counter; rotating five distinct keys through any one of them
	// scores, whatever the header/field is called.
	carriers := []struct {
		name string
		make func(i int) *core.RequestContext
	}{
		{"bearer header", func(i int) *core.RequestContext {
			rc := post("198.51.100.11", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("Authorization", fmt.Sprintf("Bearer sk-probe-%d", i))
			return rc
		}},
		{"x-api-key header", func(i int) *core.RequestContext {
			rc := post("198.51.100.12", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("X-Api-Key", fmt.Sprintf("sk-probe-%d", i))
			return rc
		}},
		{"x-auth-token header", func(i int) *core.RequestContext {
			rc := post("198.51.100.13", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("X-Auth-Token", fmt.Sprintf("tok-probe-%d", i))
			return rc
		}},
		{"json api_key field", func(i int) *core.RequestContext {
			return post("198.51.100.14", "/v1/chat/completions", advJSON,
				fmt.Sprintf(`{"api_key":"sk-probe-%d","model":"x"}`, i))
		}},
		{"form access_key field", func(i int) *core.RequestContext {
			return post("198.51.100.15", "/v1/chat/completions", advForm,
				fmt.Sprintf("access_key=sk-probe-%d&model=x", i))
		}},
		{"query api_key", func(i int) *core.RequestContext {
			rc := post("198.51.100.16", "/v1/models", advJSON, `{}`)
			rc.Query = fmt.Sprintf("api_key=sk-probe-%d", i)
			return rc
		}},
	}
	for _, c := range carriers {
		t.Run(c.name, func(t *testing.T) {
			m := New()
			var d core.Decision
			for i := 0; i < 5; i++ {
				d = inspect(t, m, c.make(i))
			}
			if d.Score != 30 || d.RuleID != "api-key-probing" {
				t.Fatalf("5 rotating keys via %s: %+v, want score 30 api-key-probing", c.name, d)
			}
		})
	}

	t.Run("rotation grace then escalation", func(t *testing.T) {
		// A client rotating a handful of its own keys is legitimate;
		// the fifth distinct key crosses into probing, the tenth
		// escalates.
		m := New()
		for i := 0; i < 4; i++ {
			rc := post("198.51.100.17", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("Authorization", fmt.Sprintf("Bearer sk-own-%d", i))
			if d := inspect(t, m, rc); d.Score != 0 {
				t.Fatalf("own key %d scored: %+v", i+1, d)
			}
		}
		var d core.Decision
		for i := 4; i < 10; i++ {
			rc := post("198.51.100.17", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("Authorization", fmt.Sprintf("Bearer sk-own-%d", i))
			d = inspect(t, m, rc)
			if i == 4 && d.Score != 30 {
				t.Fatalf("5th distinct key: %+v, want score 30", d)
			}
		}
		if d.Score != 45 || d.RuleID != "api-key-probing" {
			t.Fatalf("10th distinct key: %+v, want score 45", d)
		}
	})

	t.Run("same key via different carriers counts once", func(t *testing.T) {
		m := New()
		for i := 0; i < 9; i++ {
			var rc *core.RequestContext
			switch i % 3 {
			case 0:
				rc = post("198.51.100.18", "/v1/models", advJSON, `{}`)
				rc.Headers.Set("Authorization", "Bearer sk-same-key")
			case 1:
				rc = post("198.51.100.18", "/v1/models", advJSON, `{}`)
				rc.Headers.Set("X-Api-Key", "sk-same-key")
			default:
				rc = post("198.51.100.18", "/v1/models", advJSON, `{"api_key":"sk-same-key"}`)
			}
			if d := inspect(t, m, rc); d.Score != 0 {
				t.Fatalf("same key, carrier %d scored: %+v", i%3, d)
			}
		}
	})

	t.Run("bearer spelling variants are one key", func(t *testing.T) {
		m := New()
		for i, auth := range []string{
			"bearer sk-same", "Bearer  sk-same", "BEARER sk-same ", "Bearer sk-same",
		} {
			rc := post("198.51.100.19", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("Authorization", auth)
			if d := inspect(t, m, rc); d.Score != 0 {
				t.Fatalf("bearer variant %d (%q) scored: %+v", i, auth, d)
			}
		}
	})

	t.Run("basic auth is not key probing", func(t *testing.T) {
		// Basic credentials are login traffic, not API keys; rotating
		// them must not trip the key-probing signal.
		m := New()
		for i := 0; i < 8; i++ {
			rc := post("198.51.100.20", "/v1/models", advJSON, `{}`)
			rc.Headers.Set("Authorization", fmt.Sprintf("Basic dXNlcjpwYXNz%d", i))
			if d := inspect(t, m, rc); d.Score != 0 {
				t.Fatalf("basic auth %d scored: %+v", i, d)
			}
		}
	})
}

// --- POST injection shapes: score only, never hard-block ------------------

func TestBodyAdvInjectionScoringOnly(t *testing.T) {
	cases := []struct {
		name      string
		ct, body  string
		wantScore int
		wantRule  string
	}{
		{"sqli form", advForm, "q=1+union+select+password+from+users", 20, "body-injection-shape"},
		{"sqli double encoded", advForm, "q=%2527%2520or%25201%253D1--", 20, "body-injection-shape"},
		{"sqli comment evasion", advForm, "q=1/**/union/**/select/**/x", 20, "body-injection-shape"},
		{"sqli case evasion", advForm, "q=UNION+SeLeCt+x", 20, "body-injection-shape"},
		{"xss json nested", advJSON, `{"comment":{"html":"<img src=x onerror=alert(1)>"}}`, 20, "body-injection-shape"},
		{"traversal json", advJSON, `{"filename":"../../etc/passwd"}`, 20, "body-injection-shape"},
		{"command form", advForm, "host=127.0.0.1%3Bwhoami", 20, "body-injection-shape"},
		{"xml raw body", "text/xml", `<q>' or 1=1</q>`, 20, "body-injection-shape"},
		{"multi category", advJSON,
			`{"text":"<script>alert(1)</script> union select ../../etc/passwd"}`,
			35, "body-injection-shapes"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := New()
			d := inspect(t, m, post(fmt.Sprintf("192.0.2.%d", 11+i), "/comment", c.ct, c.body))
			if d.Action != core.ActionAllow {
				t.Fatalf("injection shape hard-blocked: %+v", d)
			}
			if d.Score != c.wantScore || d.RuleID != c.wantRule {
				t.Fatalf("got %+v, want score %d rule %s", d, c.wantScore, c.wantRule)
			}
			if d.Reason == "" {
				t.Fatalf("scored decision without reason: %+v", d)
			}
		})
	}

	t.Run("get query injection is not body scored", func(t *testing.T) {
		// Query-string shapes are the rules module's territory; detect
		// body scoring requires a POST body so normal search traffic
		// does not accumulate behavior score.
		m := New()
		rc := &core.RequestContext{
			ClientIP: "192.0.2.30", Method: http.MethodGet, Path: "/search",
			Query: "q=1+union+select+password", UserAgent: "Mozilla/5.0",
			Headers: http.Header{"Accept-Language": {"en"}},
		}
		if d := inspect(t, m, rc); d.Score != 0 {
			t.Fatalf("GET query scored by body signals: %+v", d)
		}
	})

	t.Run("security prose does not score", func(t *testing.T) {
		m := New()
		d := inspect(t, m, post("192.0.2.31", "/comment", advForm,
			"text=we+select+a+union+rep+for+the+javascript+course+script+reading"))
		if d.Score != 0 {
			t.Fatalf("benign prose scored: %+v", d)
		}
	})

	t.Run("stacked attack caps at 100 and still allows", func(t *testing.T) {
		// Stuffing + key probing + injection in every request: the
		// score saturates at the cap, but detect still never blocks
		// on its own — the pipeline decides.
		m := New()
		var d core.Decision
		for i := 0; i < 20; i++ {
			rc := post("192.0.2.32", "/login", advForm,
				fmt.Sprintf("username=user%d@example.com&password=%%27+or+1%%3D1", i))
			rc.Headers.Set("Authorization", fmt.Sprintf("Bearer sk-probe-%d", i))
			d = inspect(t, m, rc)
			if d.Action != core.ActionAllow {
				t.Fatalf("request %d hard-blocked: %+v", i, d)
			}
		}
		if d.Score != 100 {
			t.Fatalf("stacked attack score = %d, want capped 100 (%+v)", d.Score, d)
		}
	})
}

// --- Usernames and keys are stored only as hashes -------------------------

func TestBodyAdvSecretsStoredOnlyAsHashes(t *testing.T) {
	const (
		username = "victim-unique-7f3a@example.com"
		password = "P@ss-unique-9b1c-do-not-store"
		apiKey   = "sk-unique-4d2e-do-not-store"
		ip       = "203.0.113.99"
	)
	m := New()
	rc := post(ip, "/login", advForm,
		"username="+username+"&password="+password)
	rc.Headers.Set("Authorization", "Bearer "+apiKey)
	d := inspect(t, m, rc)

	// Nothing user-visible may echo the secrets back.
	for _, secret := range []string{username, password, apiKey} {
		if strings.Contains(d.Reason, secret) || strings.Contains(d.RuleID, secret) {
			t.Fatalf("decision leaks secret %q: %+v", secret, d)
		}
	}

	// Internal state dump must contain no plaintext secret, in any
	// casing, while the stored hashes are exactly the expected
	// domain-separated hashes.
	m.mu.Lock()
	dump := fmt.Sprintf("%#v", m.ips)
	st := m.ips[ip]
	m.mu.Unlock()
	if st == nil || len(st.events) != 1 {
		t.Fatalf("expected one tracked event for %s, state: %s", ip, dump)
	}
	for _, secret := range []string{username, strings.ToUpper(username), password, apiKey} {
		if strings.Contains(dump, secret) {
			t.Fatalf("internal state stores plaintext secret %q: %s", secret, dump)
		}
	}
	ev := st.events[0]
	if !ev.login {
		t.Fatalf("login POST not flagged: %+v", ev)
	}
	if want := hashStr("cred:" + username); ev.credHash != want {
		t.Fatalf("credHash = %d, want hash of username %d", ev.credHash, want)
	}
	if want := hashStr("key:" + apiKey); ev.keyHash != want {
		t.Fatalf("keyHash = %d, want hash of api key %d", ev.keyHash, want)
	}

	// Structural guarantee: the stored event types have no string
	// field at all, so plaintext cannot be retained even by a future
	// careless assignment without failing this test.
	for _, typ := range []reflect.Type{reflect.TypeOf(event{}), reflect.TypeOf(slowEvent{})} {
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).Type.Kind() == reflect.String {
				t.Fatalf("%s.%s is a string field; stored events must be hash-only",
					typ.Name(), typ.Field(i).Name)
			}
		}
	}

	// Behavioural check: distinct counting works on hashes alone —
	// same username in different case hashes identically, a different
	// username and a different key hash differently.
	rc2 := post(ip, "/login", advForm,
		"username="+strings.ToUpper(username)+"&password=whatever")
	rc2.Headers.Set("Authorization", "Bearer sk-a-different-key")
	inspect(t, m, rc2)
	m.mu.Lock()
	events := append([]event(nil), m.ips[ip].events...)
	m.mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	if events[1].credHash != events[0].credHash {
		t.Fatalf("same username, different case hashed differently: %d vs %d",
			events[0].credHash, events[1].credHash)
	}
	if events[1].keyHash == events[0].keyHash || events[1].keyHash == 0 {
		t.Fatalf("different keys must hash differently: %d vs %d",
			events[0].keyHash, events[1].keyHash)
	}
}

// --- Normal logins must not false-positive --------------------------------

func TestBodyAdvNormalLoginNoFalsePositive(t *testing.T) {
	t.Run("single form and json logins", func(t *testing.T) {
		m := New()
		if d := inspect(t, m, post("203.0.113.41", "/login", advForm,
			"username=alice@example.com&password=correct-horse")); d.Score != 0 {
			t.Fatalf("normal form login scored: %+v", d)
		}
		m2 := New()
		if d := inspect(t, m2, post("203.0.113.42", "/login", advJSON,
			`{"email":"alice@example.com","password":"correct-horse"}`)); d.Score != 0 {
			t.Fatalf("normal json login scored: %+v", d)
		}
	})

	t.Run("human password retries", func(t *testing.T) {
		m := New()
		for i := 0; i < 5; i++ {
			d := inspect(t, m, post("203.0.113.43", "/login", advForm,
				"username=alice@example.com&password=typo"))
			if d.Score != 0 {
				t.Fatalf("retry %d scored: %+v", i+1, d)
			}
		}
	})

	t.Run("household sharing one IP", func(t *testing.T) {
		// Several distinct people behind one NAT address, one login
		// each, is not stuffing.
		m := New()
		for i := 0; i < 5; i++ {
			d := inspect(t, m, post("203.0.113.44", "/login", advForm,
				fmt.Sprintf("username=family%d@example.com&password=mine", i)))
			if d.Score != 0 {
				t.Fatalf("household login %d scored: %+v", i+1, d)
			}
		}
	})

	t.Run("strong password with symbols and keywords", func(t *testing.T) {
		m := New()
		d := inspect(t, m, post("203.0.113.45", "/login", advForm,
			"username=alice%2Btag@example.com&password=correct%3Bhorse%27battery%21select"))
		if d.Score != 0 {
			t.Fatalf("symbol-heavy password scored: %+v", d)
		}
	})

	t.Run("registration with name field", func(t *testing.T) {
		m := New()
		d := inspect(t, m, post("203.0.113.46", "/register", advForm,
			"name=Alice+Liddell&email=alice@example.com&password=correct-horse"))
		if d.Score != 0 {
			t.Fatalf("normal registration scored: %+v", d)
		}
	})

	t.Run("legit api client one key normal chat body", func(t *testing.T) {
		m := New()
		for i := 0; i < 9; i++ {
			rc := post("203.0.113.47", "/v1/chat/completions", advJSON,
				`{"model":"x","messages":[{"role":"user","content":"select a plan or two, it's fine"}]}`)
			rc.Headers.Set("Authorization", "Bearer sk-legit-client")
			if d := inspect(t, m, rc); d.Score != 0 {
				t.Fatalf("legit api request %d scored: %+v", i+1, d)
			}
		}
	})
}
