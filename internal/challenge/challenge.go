// Package challenge implements YingShield's human-verification
// primitives: a proof-of-work (PoW) challenge and a signed
// "verified" cookie.
//
// This is an original implementation. ALTCHA (MIT,
// altcha-org/altcha) served only as a design reference for
// self-hosted PoW human verification; it is not integrated and
// none of its code is vendored. Cap (Apache-2.0, tiagozip/cap) is
// a feature reference and Anubis (MIT, TecharoHQ/anubis) a
// mechanism reference; see THIRD_PARTY_NOTICES.md. No code from
// the original WAF (biubo / biubo-rust) is used.
//
// How it works:
//
//   - Issue mints a signed, expiring challenge carrying a difficulty
//     (a count of leading zero bits) and a random salt.
//   - The browser searches for a nonce such that
//     SHA-256(challenge + ":" + nonce) has at least difficulty
//     leading zero bits. Solving costs CPU; verifying costs one hash.
//   - Verify checks the signature, the expiry, and the proof.
//   - MakeCookie issues an HMAC-signed, host-bound, expiring cookie
//     so a solved client is not challenged again until it expires.
//     CheckCookie validates it. As a no-JS-fetch fallback the
//     challenge page can also set a "proof cookie" carrying the
//     solved challenge+nonce; CheckCookie accepts that form only
//     for host-bound (v2, IssueForHost) challenges matching the
//     request host. Integration code
//     should upgrade a proof cookie to a signed cookie on sight
//     (see IsProofCookie).
//
// PoW proves CPU was spent, not that the client is human: a bot
// with a real browser can pay the cost and pass. It is one layer,
// priced to make automated probing/scanning at volume expensive.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CookieName is the name of the verified cookie.
const CookieName = "yingshield_verified"

// DefaultDifficulty is the default PoW difficulty in leading zero
// bits. 18 bits is ~262k hashes on average: a fraction of a second
// in a browser, expensive at scanning volume.
const DefaultDifficulty = 18

// MaxDifficulty caps difficulty so a misconfiguration cannot make
// challenges effectively unsolvable.
const MaxDifficulty = 32

// DefaultChallengeTTL bounds how long an issued challenge stays
// solvable. Short, because the stateless proof-cookie path is
// replayable until expiry (Challenger redemption is single-use).
const DefaultChallengeTTL = 5 * time.Minute

// DefaultCookieTTL is how long a verified cookie stays valid.
const DefaultCookieTTL = 24 * time.Hour

// MinSecretLength is the minimum accepted HMAC secret length. A
// short secret can be brute-forced offline from any issued
// challenge or cookie, so shorter secrets fail closed everywhere.
const MinSecretLength = 16

// MaxCookieTTL caps verified-cookie lifetime regardless of caller
// configuration, bounding how long a leaked/shared cookie works.
const MaxCookieTTL = 30 * 24 * time.Hour

// MaxChallengeTTL caps challenge lifetime, bounding the replay
// window of a solved challenge.
const MaxChallengeTTL = 15 * time.Minute

const maxChallengeLen = 512
const maxCookieLen = 1024

func validSecret(secret []byte) bool { return len(secret) >= MinSecretLength }

var b64 = base64.RawURLEncoding

func sign(secret []byte, msg string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(msg))
	return b64.EncodeToString(mac.Sum(nil))
}

func validSig(secret []byte, msg, sig string) bool {
	want := sign(secret, msg)
	return hmac.Equal([]byte(want), []byte(sig))
}

// Issue mints a signed challenge. The returned challenge string is
// opaque to the client; it embeds the difficulty and expiry, both
// covered by the HMAC, so a client cannot lower the difficulty or
// extend the expiry. ttl == 0 means DefaultChallengeTTL; a negative
// ttl mints an already-expired challenge (useful in tests). An
// empty secret fails closed and returns ("", zero time).
func Issue(secret []byte, difficulty int, ttl time.Duration) (challenge string, expires time.Time) {
	return issue(secret, "", difficulty, ttl)
}

// IssueForHost mints a challenge bound to host (v2 format). Only
// host-bound challenges may be redeemed for a verified cookie or
// carried in a proof cookie; a solution for one host is worthless
// on another. Challenger uses this form exclusively.
func IssueForHost(secret []byte, host string, difficulty int, ttl time.Duration) (challenge string, expires time.Time) {
	if normalizeHost(host) == "" {
		return "", time.Time{}
	}
	return issue(secret, normalizeHost(host), difficulty, ttl)
}

func issue(secret []byte, host string, difficulty int, ttl time.Duration) (challenge string, expires time.Time) {
	if !validSecret(secret) {
		return "", time.Time{}
	}
	if difficulty < 0 {
		difficulty = 0
	}
	if difficulty > MaxDifficulty {
		difficulty = MaxDifficulty
	}
	if ttl == 0 {
		ttl = DefaultChallengeTTL
	}
	if ttl > MaxChallengeTTL {
		ttl = MaxChallengeTTL
	}
	expires = time.Now().Add(ttl).Truncate(time.Second)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", time.Time{}
	}
	parts := []string{
		"v1",
		strconv.Itoa(difficulty),
		strconv.FormatInt(expires.Unix(), 10),
		hex.EncodeToString(salt),
	}
	if host != "" {
		parts[0] = "v2"
		parts = append(parts, b64.EncodeToString([]byte(host)))
	}
	payload := strings.Join(parts, ".")
	return payload + "." + sign(secret, "challenge:"+payload), expires
}

// parseChallenge splits and authenticates a challenge string.
// Format is validated strictly (canonical integers, fixed salt) so
// one challenge has exactly one encoding: no malleable variants
// that could dodge a single-use registry keyed on the string.
func parseChallenge(secret []byte, challenge string) (difficulty int, expires time.Time, host string, ok bool) {
	if len(challenge) > maxChallengeLen {
		return 0, time.Time{}, "", false
	}
	parts := strings.Split(challenge, ".")
	if len(parts) != 5 && len(parts) != 6 {
		return 0, time.Time{}, "", false
	}
	if (parts[0] == "v1") != (len(parts) == 5) || (parts[0] != "v1" && parts[0] != "v2") {
		return 0, time.Time{}, "", false
	}
	payload := strings.Join(parts[:len(parts)-1], ".")
	if !validSig(secret, "challenge:"+payload, parts[len(parts)-1]) {
		return 0, time.Time{}, "", false
	}
	difficulty, err := strconv.Atoi(parts[1])
	if err != nil || difficulty < 0 || difficulty > MaxDifficulty ||
		strconv.Itoa(difficulty) != parts[1] {
		return 0, time.Time{}, "", false
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || strconv.FormatInt(expUnix, 10) != parts[2] {
		return 0, time.Time{}, "", false
	}
	if salt, err := hex.DecodeString(parts[3]); err != nil || len(salt) != 16 ||
		hex.EncodeToString(salt) != parts[3] {
		return 0, time.Time{}, "", false
	}
	if parts[0] == "v2" {
		h, err := b64.DecodeString(parts[4])
		if err != nil || len(h) == 0 || b64.EncodeToString(h) != parts[4] ||
			normalizeHost(string(h)) != string(h) {
			return 0, time.Time{}, "", false
		}
		host = string(h)
	}
	return difficulty, time.Unix(expUnix, 0), host, true
}

// LeadingZeroBits counts leading zero bits in a digest.
func LeadingZeroBits(digest []byte) int {
	n := 0
	for _, b := range digest {
		if b == 0 {
			n += 8
			continue
		}
		for mask := byte(0x80); mask != 0 && b&mask == 0; mask >>= 1 {
			n++
		}
		break
	}
	return n
}

// Verify reports whether nonce solves challenge: the challenge must
// be authentic and unexpired, and SHA-256(challenge+":"+nonce) must
// have at least the challenge's difficulty in leading zero bits.
// The nonce is the decimal counter the browser searched over.
func Verify(secret []byte, challenge, nonce string) bool {
	return verify(secret, "", challenge, nonce)
}

// VerifyForHost is Verify plus host binding: the challenge must
// have been issued for host via IssueForHost. Legacy unbound (v1)
// challenges are rejected here.
func VerifyForHost(secret []byte, host, challenge, nonce string) bool {
	if normalizeHost(host) == "" {
		return false
	}
	return verify(secret, normalizeHost(host), challenge, nonce)
}

func verify(secret []byte, host, challenge, nonce string) bool {
	return verifyWithExtra(secret, host, challenge, nonce, 0)
}

func verifyWithExtra(secret []byte, host, challenge, nonce string, extra int) bool {
	if !validSecret(secret) || nonce == "" || len(nonce) > 64 {
		return false
	}
	difficulty, expires, boundHost, ok := parseChallenge(secret, challenge)
	if !ok || !time.Now().Before(expires) {
		return false
	}
	if host != "" && boundHost != host {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	return LeadingZeroBits(sum[:]) >= difficulty+extra
}

// normalizeHost lowercases a host, strips any port and trailing dot.
func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if i := strings.Index(host, "%"); i >= 0 { // IPv6 zone id
		host = host[:i]
	}
	if strings.ContainsAny(host, " \t/\\@") {
		return ""
	}
	return host
}

// MakeCookie builds the signed verified cookie for host. The value
// is host-bound and expiring, HMAC-SHA256 signed with secret.
// ttl == 0 means DefaultCookieTTL. Secure is left false because
// this helper does not know the scheme; callers serving HTTPS
// should set cookie.Secure = true (Challenger does via its field).
// MakeCookie returns nil if the secret is too short or the host
// is empty: minting a forgeable cookie would be worse than none.
func MakeCookie(secret []byte, host string, ttl time.Duration) *http.Cookie {
	if !validSecret(secret) || normalizeHost(host) == "" {
		return nil
	}
	if ttl == 0 {
		ttl = DefaultCookieTTL
	}
	if ttl > MaxCookieTTL {
		ttl = MaxCookieTTL
	}
	expires := time.Now().Add(ttl).Truncate(time.Second)
	host = normalizeHost(host)
	msg := "cookie:" + strconv.FormatInt(expires.Unix(), 10) + ":" + host
	value := strings.Join([]string{
		"v1",
		strconv.FormatInt(expires.Unix(), 10),
		b64.EncodeToString([]byte(host)),
		sign(secret, msg),
	}, ".")
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	return &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// IsProofCookie reports whether c carries a solved challenge+nonce
// (set by the challenge page's JS fallback) rather than a signed
// cookie. Integration code should replace it with MakeCookie.
func IsProofCookie(c *http.Cookie) bool {
	return c != nil && strings.HasPrefix(c.Value, "p1.")
}

// CheckCookie reports whether c is a valid verified cookie for
// host: either a signed cookie from MakeCookie (host-bound,
// unexpired, authentic) or a proof cookie whose embedded
// challenge+nonce passes Verify.
func CheckCookie(secret []byte, host string, c *http.Cookie) bool {
	if !validSecret(secret) || c == nil || c.Value == "" || len(c.Value) > maxCookieLen {
		return false
	}
	if IsProofCookie(c) {
		// p1.<challenge>.<nonce>; the challenge itself contains
		// dots, so the nonce is the last segment.
		rest := strings.TrimPrefix(c.Value, "p1.")
		i := strings.LastIndex(rest, ".")
		if i < 0 {
			return false
		}
		// Proof cookies must carry a host-bound (v2) challenge;
		// an unbound solution solved anywhere must not verify here.
		return VerifyForHost(secret, host, rest[:i], rest[i+1:])
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 4 || parts[0] != "v1" {
		return false
	}
	// Authenticate first, then expiry/host, so unauthenticated
	// input gets one undifferentiated rejection.
	msg := "cookie:" + parts[1] + ":" + normalizeHost(host)
	if !validSig(secret, msg, parts[3]) {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || strconv.FormatInt(expUnix, 10) != parts[1] ||
		!time.Now().Before(time.Unix(expUnix, 0)) {
		return false
	}
	cookieHost, err := b64.DecodeString(parts[2])
	if err != nil || b64.EncodeToString(cookieHost) != parts[2] ||
		normalizeHost(string(cookieHost)) != normalizeHost(host) {
		return false
	}
	return true
}

// ProofCookieValue builds the fallback cookie value the challenge
// page's JS sets when it cannot POST the solution back.
func ProofCookieValue(challenge, nonce string) string {
	return "p1." + challenge + "." + nonce
}
