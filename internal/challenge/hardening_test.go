package challenge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func postVerify(c *Challenger, host, challenge, nonce string) *httptest.ResponseRecorder {
	payload, _ := json.Marshal(map[string]string{"challenge": challenge, "nonce": nonce})
	req := httptest.NewRequest(http.MethodPost,
		"http://"+host+"/login?__yingshield_verify=1", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)
	return rec
}

// A solution solved for one host must not redeem on another, and a
// legacy unbound (v1) solution must not redeem anywhere.
func TestVerifyHostBinding(t *testing.T) {
	c := New(testSecret, 10)
	challenge, _ := IssueForHost(testSecret, "a.example.com", 10, time.Minute)
	nonce := solve(t, challenge, 10)
	if rec := postVerify(c, "b.example.com", challenge, nonce); rec.Code != http.StatusForbidden {
		t.Errorf("cross-host redeem: status = %d, want 403", rec.Code)
	}
	legacy, _ := Issue(testSecret, 10, time.Minute)
	legacyNonce := solve(t, legacy, 10)
	if rec := postVerify(c, "a.example.com", legacy, legacyNonce); rec.Code != http.StatusForbidden {
		t.Errorf("legacy unbound redeem: status = %d, want 403", rec.Code)
	}
	// Proof cookie: cross-host and legacy both rejected.
	proof := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, nonce)}
	if CheckCookie(testSecret, "b.example.com", proof) {
		t.Error("proof cookie accepted on different host")
	}
	legacyProof := &http.Cookie{Name: CookieName, Value: ProofCookieValue(legacy, legacyNonce)}
	if CheckCookie(testSecret, "a.example.com", legacyProof) {
		t.Error("legacy proof cookie accepted")
	}
}

// One solution mints exactly one cookie; concurrent replays too.
func TestRedeemSingleUse(t *testing.T) {
	c := New(testSecret, 10)
	challenge, _ := IssueForHost(testSecret, "example.com", 10, time.Minute)
	nonce := solve(t, challenge, 10)
	if rec := postVerify(c, "example.com", challenge, nonce); rec.Code != http.StatusNoContent {
		t.Fatalf("first redeem: status = %d, want 204", rec.Code)
	}
	if rec := postVerify(c, "example.com", challenge, nonce); rec.Code != http.StatusForbidden {
		t.Errorf("replay redeem: status = %d, want 403", rec.Code)
	}

	challenge2, _ := IssueForHost(testSecret, "example.com", 10, time.Minute)
	nonce2 := solve(t, challenge2, 10)
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = postVerify(c, "example.com", challenge2, nonce2).Code
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, code := range codes {
		if code == http.StatusNoContent {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("concurrent redeem successes = %d, want exactly 1", ok)
	}
}

// Configured difficulty is clamped consistently for issue and page.
func TestDifficultyClampConsistency(t *testing.T) {
	for _, configured := range []int{-5, 1, 1000} {
		c := New(testSecret, configured)
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		rec := httptest.NewRecorder()
		c.ChallengePage(rec, req)
		body := rec.Body.String()
		want := c.difficulty()
		if want < MinDifficulty || want > MaxDifficulty {
			t.Errorf("configured %d: difficulty %d out of range", configured, want)
		}
		if !strings.Contains(body, "DIFFICULTY = "+itoa(want)) {
			t.Errorf("configured %d: page does not advertise clamped difficulty %d", configured, want)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// Short secrets fail closed everywhere (offline brute-force guard).
func TestShortSecretFailsClosed(t *testing.T) {
	short := []byte("short")
	if ch, _ := Issue(short, 10, time.Minute); ch != "" {
		t.Error("Issue accepted short secret")
	}
	if MakeCookie(short, "example.com", time.Hour) != nil {
		t.Error("MakeCookie accepted short secret")
	}
	cookie := MakeCookie(testSecret, "example.com", time.Hour)
	if CheckCookie(short, "example.com", cookie) {
		t.Error("CheckCookie accepted short secret")
	}
	c := New(short, 10)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("short-secret page: status = %d, want 500", rec.Code)
	}
}

// TTL caps bound replay/cookie lifetimes despite configuration.
func TestTTLCaps(t *testing.T) {
	_, expires := Issue(testSecret, 10, 24*time.Hour)
	if time.Until(expires) > MaxChallengeTTL+time.Second {
		t.Errorf("challenge TTL not capped: expires in %v", time.Until(expires))
	}
	cookie := MakeCookie(testSecret, "example.com", 365*24*time.Hour)
	if time.Until(cookie.Expires) > MaxCookieTTL+time.Second {
		t.Errorf("cookie TTL not capped: expires in %v", time.Until(cookie.Expires))
	}
}

// Verify endpoint: content-type, trailing JSON, oversized fields.
func TestVerifyEndpointHardening(t *testing.T) {
	c := New(testSecret, 10)
	challenge, _ := IssueForHost(testSecret, "example.com", 10, time.Minute)
	nonce := solve(t, challenge, 10)
	payload, _ := json.Marshal(map[string]string{"challenge": challenge, "nonce": nonce})

	// No JSON content type (cross-site simple request shape).
	req := httptest.NewRequest(http.MethodPost,
		"http://example.com/?__yingshield_verify=1", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("text/plain verify: status = %d, want 403", rec.Code)
	}

	// Trailing garbage after JSON.
	req = httptest.NewRequest(http.MethodPost,
		"http://example.com/?__yingshield_verify=1", strings.NewReader(string(payload)+"{}"))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	c.ChallengePage(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("trailing JSON verify: status = %d, want 403", rec.Code)
	}

	if Verify(testSecret, strings.Repeat("a", 100000), nonce) {
		t.Error("Verify accepted oversized challenge")
	}
	big := &http.Cookie{Name: CookieName, Value: strings.Repeat("a", 100000)}
	if CheckCookie(testSecret, "example.com", big) {
		t.Error("CheckCookie accepted oversized cookie")
	}
}

// Malleable encodings of a challenge must not parse.
func TestChallengeCanonicalForm(t *testing.T) {
	challenge, _ := IssueForHost(testSecret, "example.com", 10, time.Minute)
	parts := strings.Split(challenge, ".")
	parts[1] = "010" // leading zero: signature also breaks, both reject
	if VerifyForHost(testSecret, "example.com", strings.Join(parts, "."), "0") {
		t.Error("non-canonical difficulty accepted")
	}
	// IPv6 host normalization is consistent mint vs check.
	cookie := MakeCookie(testSecret, "[2001:db8::1]:8443", time.Hour)
	if cookie == nil || !CheckCookie(testSecret, "2001:db8::1", cookie) {
		t.Error("IPv6 host cookie round-trip failed")
	}
}
