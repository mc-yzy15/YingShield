// Package challenge implements YingShield's human-verification
// primitives: an ALTCHA-style proof-of-work (PoW) challenge and a
// signed "verified" cookie.
//
// This is an original implementation of the PoW mechanism. ALTCHA
// (MIT, altcha-org/altcha) is the chosen integration target for the
// widget; its code is not vendored here yet. No code from the
// original WAF (biubo / biubo-rust) is used.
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
//     solved challenge+nonce; CheckCookie accepts that form too
//     (it is still bound by the challenge signature and expiry, and
//     browsers scope it to the host that set it). Integration code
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
// solvable. Short, because a solved challenge is replayable until
// it expires.
const DefaultChallengeTTL = 5 * time.Minute

// DefaultCookieTTL is how long a verified cookie stays valid.
const DefaultCookieTTL = 24 * time.Hour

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
	if len(secret) == 0 {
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
	expires = time.Now().Add(ttl).Truncate(time.Second)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", time.Time{}
	}
	payload := strings.Join([]string{
		"v1",
		strconv.Itoa(difficulty),
		strconv.FormatInt(expires.Unix(), 10),
		hex.EncodeToString(salt),
	}, ".")
	return payload + "." + sign(secret, "challenge:"+payload), expires
}

// parseChallenge splits and authenticates a challenge string.
func parseChallenge(secret []byte, challenge string) (difficulty int, expires time.Time, ok bool) {
	parts := strings.Split(challenge, ".")
	if len(parts) != 5 || parts[0] != "v1" {
		return 0, time.Time{}, false
	}
	payload := strings.Join(parts[:4], ".")
	if !validSig(secret, "challenge:"+payload, parts[4]) {
		return 0, time.Time{}, false
	}
	difficulty, err := strconv.Atoi(parts[1])
	if err != nil || difficulty < 0 || difficulty > MaxDifficulty {
		return 0, time.Time{}, false
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return 0, time.Time{}, false
	}
	return difficulty, time.Unix(expUnix, 0), true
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
	if len(secret) == 0 || nonce == "" || len(nonce) > 64 {
		return false
	}
	difficulty, expires, ok := parseChallenge(secret, challenge)
	if !ok || !time.Now().Before(expires) {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	return LeadingZeroBits(sum[:]) >= difficulty
}

// normalizeHost lowercases a host, strips any port and trailing dot.
func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

// MakeCookie builds the signed verified cookie for host. The value
// is host-bound and expiring, HMAC-SHA256 signed with secret.
// ttl == 0 means DefaultCookieTTL. Secure is left false because
// this helper does not know the scheme; callers serving HTTPS
// should set cookie.Secure = true (Challenger does via its field).
func MakeCookie(secret []byte, host string, ttl time.Duration) *http.Cookie {
	if ttl == 0 {
		ttl = DefaultCookieTTL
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
	if len(secret) == 0 || c == nil || c.Value == "" {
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
		return Verify(secret, rest[:i], rest[i+1:])
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 4 || parts[0] != "v1" {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || !time.Now().Before(time.Unix(expUnix, 0)) {
		return false
	}
	cookieHost, err := b64.DecodeString(parts[2])
	if err != nil || normalizeHost(string(cookieHost)) != normalizeHost(host) {
		return false
	}
	msg := "cookie:" + parts[1] + ":" + normalizeHost(host)
	return validSig(secret, msg, parts[3])
}

// ProofCookieValue builds the fallback cookie value the challenge
// page's JS sets when it cannot POST the solution back.
func ProofCookieValue(challenge, nonce string) string {
	return "p1." + challenge + "." + nonce
}
