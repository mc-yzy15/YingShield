package challenge

import (
	"crypto/sha256"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// Investigation of the one-off TestProofCookie failure
// ("CheckCookie accepted invalid proof cookie"), which then passed
// 5/5 reruns.
//
// Root cause: a bug in the test, not in production code, and not a
// time-boundary effect.
//
// TestProofCookie hard-codes "999999999" as an invalid nonce for a
// difficulty-10 challenge. But IssueForHost draws a fresh random
// 16-byte salt per challenge, so SHA-256(challenge+":999999999") is
// effectively a uniform random digest: it has >= 10 leading zero
// bits with probability 2^-10 = 1/1024 ≈ 0.1%. On those runs the
// "bad" nonce is in fact a perfectly valid proof, and CheckCookie
// is correct to accept it. That matches the observed pattern: one
// failure, then 5/5 passes (P(5 passes) ≈ 99.5%).
//
// Time cannot explain the failure: the expiry check in verify only
// ever rejects (!time.Now().Before(expires)); it can never turn an
// insufficient proof into an accepted one. The one-minute TTL is
// truncated down to whole seconds in issue, so a fresh challenge is
// valid for 59-60s, while solving difficulty 10 takes ~1024 hashes
// — no boundary is anywhere near being crossed.
//
// The fix belongs in TestProofCookie: pick the invalid nonce by
// checking the hash (as TestVerifyRejects already does), instead of
// assuming a fixed nonce is invalid. The second test below shows
// that corrected pattern. No production change is needed.

// TestProofCookieHardcodedBadNonceIsSometimesValid stably
// reproduces the original failure mode: it mints fresh challenges
// exactly as TestProofCookie does until the hard-coded "bad" nonce
// happens to satisfy the difficulty (expected ~1024 attempts; the
// cap makes a miss probability ~e^-195, i.e. never in practice),
// then shows CheckCookie accepts it — correctly, because it is a
// valid proof — while still rejecting a genuinely insufficient
// nonce for the very same challenge.
func TestProofCookieHardcodedBadNonceIsSometimesValid(t *testing.T) {
	const difficulty = 10
	const hardcodedBadNonce = "999999999" // as in TestProofCookie

	for attempt := 1; attempt <= 200_000; attempt++ {
		challenge, _ := IssueForHost(testSecret, "example.com", difficulty, time.Minute)
		sum := sha256.Sum256([]byte(challenge + ":" + hardcodedBadNonce))
		if LeadingZeroBits(sum[:]) < difficulty {
			continue // the usual case: nonce really is invalid
		}
		// Reproduced: the "invalid" nonce is a valid proof for
		// this challenge, so acceptance is correct behaviour.
		t.Logf("attempt %d: nonce %q yields %d leading zero bits (difficulty %d) for challenge %s",
			attempt, hardcodedBadNonce, LeadingZeroBits(sum[:]), difficulty, challenge)
		cookie := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, hardcodedBadNonce)}
		if !CheckCookie(testSecret, "example.com", cookie) {
			t.Fatal("CheckCookie rejected a nonce that does meet the difficulty")
		}
		// Same challenge, a nonce verified insufficient by
		// construction: must be rejected. This is the
		// discrimination TestProofCookie meant to assert.
		for n := 0; ; n++ {
			s := strconv.Itoa(n)
			badSum := sha256.Sum256([]byte(challenge + ":" + s))
			if LeadingZeroBits(badSum[:]) < difficulty {
				bad := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, s)}
				if CheckCookie(testSecret, "example.com", bad) {
					t.Fatalf("CheckCookie accepted genuinely insufficient nonce %q (%d bits)",
						s, LeadingZeroBits(badSum[:]))
				}
				return
			}
		}
	}
	t.Fatal("never hit a challenge where the hard-coded nonce is valid in 200000 attempts")
}

// TestProofCookieRejectsInsufficientNonceRepeatedly is the
// corrected form of the flaky assertion, run over many fresh
// (random-salt) challenges: the invalid nonce is selected by
// checking its hash, so rejection is guaranteed by construction on
// every run, regardless of the salt draw.
func TestProofCookieRejectsInsufficientNonceRepeatedly(t *testing.T) {
	const difficulty = 10
	for i := 0; i < 256; i++ {
		challenge, _ := IssueForHost(testSecret, "example.com", difficulty, time.Minute)

		good := solve(t, challenge, difficulty)
		goodCookie := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, good)}
		if !CheckCookie(testSecret, "example.com", goodCookie) {
			t.Fatalf("iteration %d: CheckCookie rejected valid proof cookie", i)
		}

		for n := 0; ; n++ {
			s := strconv.Itoa(n)
			sum := sha256.Sum256([]byte(challenge + ":" + s))
			if LeadingZeroBits(sum[:]) < difficulty {
				bad := &http.Cookie{Name: CookieName, Value: ProofCookieValue(challenge, s)}
				if CheckCookie(testSecret, "example.com", bad) {
					t.Fatalf("iteration %d: CheckCookie accepted insufficient nonce %q (%d bits)",
						i, s, LeadingZeroBits(sum[:]))
				}
				break
			}
		}
	}
}
