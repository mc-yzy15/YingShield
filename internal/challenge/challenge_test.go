package challenge

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testSecret = []byte("test-secret-do-not-use-in-production")

func solve(t *testing.T, challenge string, difficulty int) string {
	t.Helper()
	for nonce := 0; ; nonce++ {
		n := strconv.Itoa(nonce)
		sum := sha256.Sum256([]byte(challenge + ":" + n))
		if LeadingZeroBits(sum[:]) >= difficulty {
			return n
		}
		if nonce > 1<<24 {
			t.Fatal("could not solve challenge")
		}
	}
}

func TestIssueVerifyRoundTrip(t *testing.T) {
	challenge, expires := Issue(testSecret, 12, time.Minute)
	if challenge == "" {
		t.Fatal("Issue returned empty challenge")
	}
	if time.Until(expires) <= 0 || time.Until(expires) > time.Minute {
		t.Fatalf("unexpected expiry %v", expires)
	}
	nonce := solve(t, challenge, 12)
	if !Verify(testSecret, challenge, nonce) {
		t.Fatal("Verify rejected a valid solution")
	}
}

func TestVerifyRejects(t *testing.T) {
	challenge, _ := Issue(testSecret, 12, time.Minute)
	nonce := solve(t, challenge, 12)

	if Verify([]byte("wrong-secret"), challenge, nonce) {
		t.Error("Verify accepted with wrong secret")
	}
	if Verify(testSecret, challenge, "") {
		t.Error("Verify accepted empty nonce")
	}
	if Verify(testSecret, "not-a-challenge", nonce) {
		t.Error("Verify accepted malformed challenge")
	}
	if Verify(nil, challenge, nonce) {
		t.Error("Verify accepted with empty secret")
	}
	// Tampering with the difficulty breaks the signature.
	parts := strings.Split(challenge, ".")
	parts[1] = "0"
	if Verify(testSecret, strings.Join(parts, "."), "0") {
		t.Error("Verify accepted tampered difficulty")
	}
	// A nonce that does not meet the difficulty is rejected.
	for n := 0; ; n++ {
		s := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(challenge + ":" + s))
		if LeadingZeroBits(sum[:]) < 12 {
			if Verify(testSecret, challenge, s) {
				t.Error("Verify accepted insufficient proof")
			}
			break
		}
	}
}

func TestVerifyExpired(t *testing.T) {
	challenge, expires := Issue(testSecret, 4, -time.Minute)
	if !expires.Before(time.Now()) {
		t.Fatalf("expected past expiry, got %v", expires)
	}
	nonce := solve(t, challenge, 4)
	if Verify(testSecret, challenge, nonce) {
		t.Error("Verify accepted expired challenge")
	}
}

func TestIssueEmptySecretFailsClosed(t *testing.T) {
	if challenge, _ := Issue(nil, 12, time.Minute); challenge != "" {
		t.Error("Issue with empty secret should return empty challenge")
	}
}

func TestDifficultyClamped(t *testing.T) {
	challenge, _ := Issue(testSecret, 1000, time.Minute)
	difficulty, _, _, ok := parseChallenge(testSecret, challenge)
	if !ok || difficulty != MaxDifficulty {
		t.Errorf("difficulty = %d, ok = %v; want %d", difficulty, ok, MaxDifficulty)
	}
}

func TestLeadingZeroBits(t *testing.T) {
	cases := []struct {
		digest []byte
		want   int
	}{
		{[]byte{0x80}, 0},
		{[]byte{0x40}, 1},
		{[]byte{0x01}, 7},
		{[]byte{0x00, 0x80}, 8},
		{[]byte{0x00, 0x0f}, 12},
		{[]byte{0x00, 0x00}, 16},
	}
	for _, tc := range cases {
		if got := LeadingZeroBits(tc.digest); got != tc.want {
			t.Errorf("LeadingZeroBits(%x) = %d, want %d", tc.digest, got, tc.want)
		}
	}
}

func TestCookieRoundTripAndHostBinding(t *testing.T) {
	cookie := MakeCookie(testSecret, "API.Example.com:8443", time.Hour)
	if cookie.Name != CookieName || !cookie.HttpOnly || cookie.Path != "/" {
		t.Fatalf("unexpected cookie attributes: %+v", cookie)
	}
	if !CheckCookie(testSecret, "api.example.com", cookie) {
		t.Error("CheckCookie rejected valid cookie for its host")
	}
	if CheckCookie(testSecret, "other.example.com", cookie) {
		t.Error("CheckCookie accepted cookie for a different host")
	}
	if CheckCookie([]byte("wrong-secret"), "api.example.com", cookie) {
		t.Error("CheckCookie accepted cookie with wrong secret")
	}
	if CheckCookie(testSecret, "api.example.com", nil) {
		t.Error("CheckCookie accepted nil cookie")
	}
	tampered := *cookie
	tampered.Value = cookie.Value[:len(cookie.Value)-1] + "A"
	if tampered.Value == cookie.Value {
		tampered.Value = cookie.Value[:len(cookie.Value)-1] + "B"
	}
	if CheckCookie(testSecret, "api.example.com", &tampered) {
		t.Error("CheckCookie accepted tampered cookie")
	}
}

func TestCookieExpired(t *testing.T) {
	cookie := MakeCookie(testSecret, "example.com", -time.Hour)
	if CheckCookie(testSecret, "example.com", cookie) {
		t.Error("CheckCookie accepted expired cookie")
	}
}

func TestProofCookie(t *testing.T) {
	challenge, _ := IssueForHost(testSecret, "example.com", 10, time.Minute)
	nonce := solve(t, challenge, 10)
	cookie := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, nonce)}
	if !IsProofCookie(cookie) {
		t.Error("IsProofCookie did not recognize proof cookie")
	}
	if !CheckCookie(testSecret, "example.com", cookie) {
		t.Error("CheckCookie rejected valid proof cookie")
	}
	// Pick a nonce verified insufficient by checking its hash: a
	// fixed "bad" nonce meets difficulty 10 with probability 1/1024
	// for a random-salt challenge (see flaky_investigation_test.go).
	for n := 0; ; n++ {
		s := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(challenge + ":" + s))
		if LeadingZeroBits(sum[:]) < 10 {
			bad := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, s)}
			if CheckCookie(testSecret, "example.com", bad) {
				t.Error("CheckCookie accepted invalid proof cookie")
			}
			break
		}
	}
}

func TestChallengePageGET(t *testing.T) {
	c := New(testSecret, 10)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/login", nil)
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	body := rec.Body.String()
	for _, want := range []string{"Verifying your browser", "sha256Hex", "DIFFICULTY = 10", "v2.10."} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
}

func TestChallengePageVerifyPOST(t *testing.T) {
	c := New(testSecret, 10)
	challenge, _ := IssueForHost(testSecret, "example.com", 10, time.Minute)
	nonce := solve(t, challenge, 10)

	payload, _ := json.Marshal(map[string]string{"challenge": challenge, "nonce": nonce})
	req := httptest.NewRequest(http.MethodPost,
		"http://example.com/login?__yingshield_verify=1", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body %q", rec.Code, rec.Body.String())
	}
	var set *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == CookieName {
			set = cookie
		}
	}
	if set == nil {
		t.Fatal("verify POST did not set the verified cookie")
	}
	if !CheckCookie(testSecret, "example.com", set) {
		t.Error("cookie set by verify POST does not pass CheckCookie")
	}
	if IsProofCookie(set) {
		t.Error("verify POST should set a signed cookie, not a proof cookie")
	}
}

func TestChallengePageVerifyPOSTRejectsBadProof(t *testing.T) {
	c := New(testSecret, 16)
	challenge, _ := Issue(testSecret, 16, time.Minute)
	payload, _ := json.Marshal(map[string]string{"challenge": challenge, "nonce": "0"})
	// Nonce "0" might theoretically solve it; if so pick another.
	if Verify(testSecret, challenge, "0") {
		payload, _ = json.Marshal(map[string]string{"challenge": challenge, "nonce": "1"})
	}
	req := httptest.NewRequest(http.MethodPost,
		"http://example.com/login?__yingshield_verify=1", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("failed verification must not set cookies")
	}
}

func TestChallengePageEmptySecret(t *testing.T) {
	c := New(nil, 10)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	rec := httptest.NewRecorder()
	c.ChallengePage(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}
