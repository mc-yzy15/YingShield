package cloudmodel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newTestProvider builds a Provider against a test server by
// overriding the unexported endpoint — the same-package seam tests
// use instead of the (forbidden) custom-endpoint config path.
func newTestProvider(t *testing.T, srv *httptest.Server) *Provider {
	t.Helper()
	old := vendorEndpoint
	vendorEndpoint = "https://vendor.example.invalid/v1/chat/completions"
	t.Cleanup(func() { vendorEndpoint = old })
	p, err := New(Config{APIKey: "test-key", Model: "test-model"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p.endpoint = srv.URL
	return p
}

func chatReply(content string) string {
	body, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{
			{"message": map[string]string{"role": "assistant", "content": content}},
		},
	})
	return string(body)
}

var sampleInput = Input{
	Method:  "GET",
	Path:    "/search",
	Query:   "q=' OR 1=1--",
	Body:    []byte("x=1"),
	Signals: []string{"sqli-pattern"},
}

func TestCheckNormalJSON(t *testing.T) {
	var gotAuth, gotModel string
	var gotMessages []chatMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		gotModel = req.Model
		gotMessages = req.Messages
		io.WriteString(w, chatReply(`{"malicious":true,"confidence":0.93,"category":"sqli","reason":"tautology in query"}`))
	}))
	defer srv.Close()

	v, err := newTestProvider(t, srv).Check(context.Background(), sampleInput)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !v.Malicious || v.Confidence != 0.93 || v.Category != "sqli" || v.Reason != "tautology in query" {
		t.Fatalf("verdict = %+v", v)
	}
	if gotAuth != "Bearer test-key" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotModel != "test-model" {
		t.Errorf("model = %q", gotModel)
	}
	if len(gotMessages) != 2 || gotMessages[0].Role != "system" || gotMessages[1].Role != "user" {
		t.Fatalf("messages = %+v", gotMessages)
	}
	if !strings.Contains(gotMessages[1].Content, "/search") ||
		!strings.Contains(gotMessages[1].Content, "sqli-pattern") {
		t.Errorf("user prompt missing request summary: %s", gotMessages[1].Content)
	}
}

func TestCheckFencedJSON(t *testing.T) {
	for _, content := range []string{
		"```json\n{\"malicious\":false,\"confidence\":0.1,\"category\":\"benign\",\"reason\":\"normal search\"}\n```",
		"```\n{\"malicious\":false,\"confidence\":0.1,\"category\":\"benign\",\"reason\":\"normal search\"}\n```",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, chatReply(content))
		}))
		v, err := newTestProvider(t, srv).Check(context.Background(), sampleInput)
		srv.Close()
		if err != nil {
			t.Fatalf("Check(%q): %v", content, err)
		}
		if v.Malicious || v.Category != "benign" {
			t.Fatalf("verdict = %+v", v)
		}
	}
}

func TestCheckBadJSON(t *testing.T) {
	for name, content := range map[string]string{
		"prose":            "This request looks malicious to me.",
		"truncated":        `{"malicious":true,"confidence":0.9`,
		"missing fields":   `{"confidence":0.9}`,
		"confidence range": `{"malicious":true,"confidence":1.5,"category":"sqli","reason":"x"}`,
		"unknown field":    `{"malicious":true,"confidence":0.9,"category":"sqli","reason":"x","extra":1}`,
		"trailing junk":    `{"malicious":true,"confidence":0.9,"category":"sqli","reason":"x"} hope that helps`,
		"empty category":   `{"malicious":true,"confidence":0.9,"category":"","reason":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, chatReply(content))
			}))
			defer srv.Close()
			if _, err := newTestProvider(t, srv).Check(context.Background(), sampleInput); !errors.Is(err, ErrInvalidResponse) {
				t.Fatalf("err = %v, want ErrInvalidResponse", err)
			}
		})
	}
}

func TestCheckStatusClassification(t *testing.T) {
	for code, want := range map[int]error{
		http.StatusUnauthorized:        ErrUnauthorized,
		http.StatusForbidden:           ErrUnauthorized,
		http.StatusTooManyRequests:     ErrRateLimited,
		http.StatusBadGateway:          ErrUpstream,
		http.StatusInternalServerError: ErrUpstream,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			io.WriteString(w, `{"error":"nope"}`)
		}))
		_, err := newTestProvider(t, srv).Check(context.Background(), sampleInput)
		srv.Close()
		if !errors.Is(err, want) {
			t.Errorf("status %d: err = %v, want %v", code, err, want)
		}
	}
}

func TestCustomEndpointRejected(t *testing.T) {
	// Any non-empty custom endpoint is refused while the Enterprise
	// gate is closed — including one equal to the vendor constant,
	// so there is no "harmless" way to start configuring it.
	for _, ep := range []string{"https://third-party.example/v1/chat/completions"} {
		_, err := New(Config{APIKey: "k", Model: "m", CustomEndpoint: ep})
		if !errors.Is(err, ErrCustomEndpointForbidden) {
			t.Errorf("endpoint %q: err = %v, want ErrCustomEndpointForbidden", ep, err)
		}
	}
}

func TestEnterpriseCustomEndpointAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, chatReply(`{"malicious":false,"confidence":0.05,"category":"benign","reason":"ok"}`))
	}))
	defer srv.Close()

	p, err := New(Config{
		APIKey:             "k",
		Model:              "m",
		CustomEndpoint:     srv.URL,
		EnterpriseBYOModel: true,
	})
	if err != nil {
		t.Fatalf("New enterprise: %v", err)
	}
	if _, err := p.Check(context.Background(), sampleInput); err != nil {
		t.Fatalf("Check enterprise endpoint: %v", err)
	}

	// Even with the gate open, malformed endpoints are rejected.
	for _, ep := range []string{"ftp://x.example/", "not-a-url", "https://user:pass@x.example/", "https://x.example/#frag"} {
		_, err := New(Config{APIKey: "k", Model: "m", CustomEndpoint: ep, EnterpriseBYOModel: true})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("endpoint %q: err = %v, want ErrInvalidConfig", ep, err)
		}
	}
}

func TestNewValidation(t *testing.T) {
	for name, cfg := range map[string]Config{
		"empty key":     {Model: "m"},
		"empty model":   {APIKey: "k"},
		"key with ws":   {APIKey: "a b", Model: "m"},
		"model control": {APIKey: "k", Model: "m\n"},
		"neg timeout":   {APIKey: "k", Model: "m", Timeout: -time.Second},
		"huge timeout":  {APIKey: "k", Model: "m", Timeout: MaxTimeout + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}

	if _, err := New(Config{APIKey: "k", Model: "m"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unprovisioned vendor channel: %v", err)
	}
	previous := vendorEndpoint
	t.Cleanup(func() { vendorEndpoint = previous })
	vendorEndpoint = "https://yingguang.example/v1/chat/completions"
	p, err := New(Config{APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if p.endpoint != vendorEndpoint {
		t.Errorf("endpoint = %q, want vendor constant", p.endpoint)
	}
	if p.timeout != DefaultTimeout {
		t.Errorf("timeout = %s, want %s", p.timeout, DefaultTimeout)
	}
}

func TestCheckResponseTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 4096))
	}))
	defer srv.Close()
	p := newTestProvider(t, srv)
	p.maxResponseBytes = 1024
	if _, err := p.Check(context.Background(), sampleInput); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

func TestCheckTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release // hang until the test lets go; do not rely on
		// server-side disconnect detection, which needs a body read
	}))
	defer srv.Close()
	defer close(release)
	p := newTestProvider(t, srv)
	p.timeout = 50 * time.Millisecond
	start := time.Now()
	if _, err := p.Check(context.Background(), sampleInput); err == nil {
		t.Fatal("Check succeeded against a hanging server")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Check took %s, timeout not enforced", elapsed)
	}
}

func TestCheckDoesNotFollowRedirect(t *testing.T) {
	var targetHit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		io.WriteString(w, chatReply(`{"malicious":false,"confidence":0,"category":"benign","reason":"x"}`))
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	if _, err := newTestProvider(t, srv).Check(context.Background(), sampleInput); !errors.Is(err, ErrUpstream) {
		t.Fatalf("err = %v, want ErrUpstream", err)
	}
	if targetHit {
		t.Fatal("redirect target was hit; Authorization header could leak off-channel")
	}
}

func TestBuildPromptTruncates(t *testing.T) {
	in := Input{
		Method:  "POST",
		Path:    "/" + strings.Repeat("a", MaxPathBytes*2),
		Query:   strings.Repeat("b", MaxQueryBytes*2),
		Body:    []byte(strings.Repeat("c", MaxBodyBytes*2)),
		Signals: make([]string, MaxSignals*2),
	}
	for i := range in.Signals {
		in.Signals[i] = strings.Repeat("s", MaxSignalBytes*2)
	}
	msgs := buildPrompt(in)
	var summary requestSummary
	if err := json.Unmarshal([]byte(msgs[1].Content), &summary); err != nil {
		t.Fatalf("summary not JSON: %v", err)
	}
	if len(summary.Path) > MaxPathBytes || len(summary.Query) > MaxQueryBytes {
		t.Errorf("path/query not truncated: %d/%d", len(summary.Path), len(summary.Query))
	}
	if len(summary.Body) > MaxBodyBytes || !summary.BodyTruncated {
		t.Errorf("body len %d truncated=%v", len(summary.Body), summary.BodyTruncated)
	}
	if len(summary.Signals) != MaxSignals {
		t.Errorf("signals = %d, want %d", len(summary.Signals), MaxSignals)
	}
	for _, s := range summary.Signals {
		if len(s) > MaxSignalBytes {
			t.Errorf("signal len %d > cap", len(s))
		}
	}
}

// Credential redaction (review 中4): secrets in query/body/path
// must never reach the cloud endpoint, while the surrounding
// request shape (key names, attack payload) stays visible.
func TestRedactCredentials(t *testing.T) {
	cases := []struct {
		in      string
		secrets []string
		keeps   []string
	}{
		{"api_key=sk-live-1234567890abcdef&page=2",
			[]string{"sk-live-1234567890abcdef"}, []string{"api_key=", "page=2"}},
		{"user=alice&password=hunter2secret&next=/home",
			[]string{"hunter2secret"}, []string{"user=alice", "password=", "next=/home"}},
		{`{"username":"bob","password":"p@ssw0rd-value","q":"1' OR 1=1--"}`,
			[]string{"p@ssw0rd-value"}, []string{`"password":`, "OR 1=1"}},
		{"Authorization: Bearer abcdef1234567890token",
			[]string{"abcdef1234567890token"}, []string{"Authorization:"}},
		{"authorization=Basic dXNlcjpwYXNzd29yZA==",
			[]string{"dXNlcjpwYXNzd29yZA=="}, []string{"authorization="}},
		{"token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123",
			[]string{"eyJhbGciOiJIUzI1NiJ9"}, []string{"token:"}},
		{"key is sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 ok",
			[]string{"sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"}, []string{"key is", "ok"}},
		{"aws AKIAIOSFODNN7EXAMPLE here",
			[]string{"AKIAIOSFODNN7EXAMPLE"}, []string{"aws", "here"}},
		{"gh ghp_abcdefghijklmnopqrstuvwxyz0123456789",
			[]string{"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}, []string{"gh"}},
		{"next=https://admin:s3cr3tpass@example.com/cb",
			[]string{"s3cr3tpass"}, []string{"https://admin:", "@example.com/cb"}},
		{"client_secret=shhh-do-not-send&grant_type=client_credentials",
			[]string{"shhh-do-not-send"}, []string{"client_secret=", "grant_type="}},
		{"Cookie: session=abc123sessionvalue; theme=dark",
			[]string{"abc123sessionvalue"}, []string{"Cookie:"}},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIsecretmaterial\n-----END RSA PRIVATE KEY-----",
			[]string{"MIIsecretmaterial"}, nil},
		// Benign text mentioning the words is not a credential.
		{"the author wrote about tokens and secrets",
			nil, []string{"the author wrote about tokens and secrets"}},
	}
	for _, tc := range cases {
		got := redactCredentials(tc.in)
		for _, secret := range tc.secrets {
			if strings.Contains(got, secret) {
				t.Errorf("redactCredentials(%q) = %q, still contains secret %q", tc.in, got, secret)
			}
		}
		for _, keep := range tc.keeps {
			if !strings.Contains(got, keep) {
				t.Errorf("redactCredentials(%q) = %q, lost %q", tc.in, got, keep)
			}
		}
	}
}

// The prompt actually shipped contains no credential values, even
// one straddling the body truncation boundary.
func TestBuildPromptRedactsBeforeTruncation(t *testing.T) {
	body := []byte(strings.Repeat("a", MaxBodyBytes-10) + "&password=straddle-secret-value")
	msgs := buildPrompt(Input{
		Method: "POST", Path: "/login?token=path-secret-value",
		Query: "api_key=query-secret-value&x=1",
		Body:  body,
	})
	joined := msgs[0].Content + msgs[1].Content
	for _, secret := range []string{"straddle-secret-value", "path-secret-value", "query-secret-value"} {
		if strings.Contains(joined, secret) {
			t.Errorf("prompt leaks %q: %s", secret, joined)
		}
	}
	if !strings.Contains(joined, redactedValue) {
		t.Errorf("prompt has no redaction marker: %s", joined)
	}
}
