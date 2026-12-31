package challenge

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"
)

// Challenger serves the PoW challenge page and verifies solutions.
// The zero value is usable except Secret must be set.
type Challenger struct {
	Secret       []byte
	Difficulty   int           // leading zero bits; 0 = DefaultDifficulty
	ChallengeTTL time.Duration // 0 = DefaultChallengeTTL
	CookieTTL    time.Duration // 0 = DefaultCookieTTL
	// SecureCookies sets the Secure attribute on the verified
	// cookie. It is also set automatically on TLS requests.
	SecureCookies bool

	// spent records redeemed challenges (hash -> challenge expiry)
	// so one solution mints exactly one verified cookie, instead
	// of being replayable by anyone until the challenge expires.
	mu        sync.Mutex
	spent     map[[32]byte]time.Time
	replay    *replayJournal
	lastPrune time.Time
}

// maxSpentEntries bounds the single-use registry. Entries live at
// most MaxChallengeTTL; filling it requires that many valid PoW
// solutions, which is the expensive part by design.
const maxSpentEntries = 100000

// redeem marks challenge as spent, reporting false if it already
// was (replay) or the registry is full of unexpired entries.
func (c *Challenger) redeem(challenge string, expires time.Time) bool {
	key := sha256.Sum256([]byte(challenge))
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.replay != nil && now.Before(c.replay.uncertainUntil) {
		return false
	}
	if c.spent == nil {
		c.spent = make(map[[32]byte]time.Time)
	}
	if _, seen := c.spent[key]; seen {
		return false
	}
	if now.Sub(c.lastPrune) >= time.Minute || len(c.spent) >= maxSpentEntries {
		for k, exp := range c.spent {
			if !now.Before(exp) {
				delete(c.spent, k)
			}
		}
		c.lastPrune = now
	}
	if len(c.spent) >= maxSpentEntries {
		return false
	}
	if c.replay != nil && !c.replay.append(key, expires, c.spent, now) {
		return false
	}
	c.spent[key] = expires
	return true
}

// New returns a Challenger with default TTLs.
func New(secret []byte, difficulty int) *Challenger {
	return &Challenger{Secret: secret, Difficulty: difficulty}
}

// MinDifficulty floors Challenger difficulty: a negative or tiny
// configured value must not silently turn the check into a no-op.
const MinDifficulty = 8

func (c *Challenger) difficulty() int {
	return clampDifficulty(c.Difficulty)
}

func clampDifficulty(difficulty int) int {
	// One clamped value feeds both Issue and the page's JS.
	// Previously Difficulty > MaxDifficulty issued a 32-bit
	// challenge while the page told JS to solve the raw value,
	// which could never finish.
	if difficulty == 0 {
		return DefaultDifficulty
	}
	if difficulty < MinDifficulty {
		return MinDifficulty
	}
	if difficulty > MaxDifficulty {
		return MaxDifficulty
	}
	return difficulty
}

func (c *Challenger) challengeTTL() time.Duration {
	if c.ChallengeTTL <= 0 {
		return DefaultChallengeTTL
	}
	if c.ChallengeTTL > MaxChallengeTTL {
		return MaxChallengeTTL
	}
	return c.ChallengeTTL
}

func (c *Challenger) cookieTTL() time.Duration {
	if c.CookieTTL <= 0 {
		return DefaultCookieTTL
	}
	if c.CookieTTL > MaxCookieTTL {
		return MaxCookieTTL
	}
	return c.CookieTTL
}

// ServeHTTP lets a Challenger be used directly as an http.Handler.
func (c *Challenger) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.ChallengePage(w, r)
}

// ChallengePage handles both halves of the interstitial:
//
//   - GET (any non-verify request): serves an HTML page whose
//     inline JS solves the issued PoW challenge, POSTs the nonce
//     back, and reloads. If the POST fails, the JS falls back to
//     setting a proof cookie itself before reloading.
//   - POST ?__yingshield_verify=1 with JSON {"challenge","nonce"}:
//     verifies the proof and, on success, sets the signed,
//     host-bound verified cookie (204). Failure is 403.
func (c *Challenger) ChallengePage(w http.ResponseWriter, r *http.Request) {
	c.challengePage(w, r, c.difficulty(), false)
}

func (c *Challenger) HandlerForDifficulty(difficulty int) http.Handler {
	return c.HandlerForPolicy(difficulty, false)
}

func (c *Challenger) HandlerForPolicy(difficulty int, browserSignals bool) http.Handler {
	difficulty = clampDifficulty(difficulty)
	if browserSignals {
		difficulty = min(difficulty, MaxDifficulty-3)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.challengePage(w, r, difficulty, browserSignals)
	})
}

func IsVerificationRequest(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Query().Get("__yingshield_verify") == "1"
}

func (c *Challenger) challengePage(w http.ResponseWriter, r *http.Request, difficulty int, browserSignals bool) {
	if !validSecret(c.Secret) {
		http.Error(w, "challenge unavailable", http.StatusInternalServerError)
		return
	}
	if IsVerificationRequest(r) {
		c.verifySubmission(w, r, browserSignals)
		return
	}
	challenge, _ := IssueForHost(c.Secret, r.Host, difficulty, c.challengeTTL())
	if challenge == "" {
		http.Error(w, "challenge unavailable", http.StatusInternalServerError)
		return
	}
	challengeJSON, _ := json.Marshal(challenge)
	cookieNameJSON, _ := json.Marshal(CookieName)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-YingShield-Challenge", "1")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	signals := "null"
	if browserSignals {
		signals = browserSignalsJS
	}
	fmt.Fprintf(w, challengePageHTML, challengeJSON, difficulty, cookieNameJSON, signals)
}

func (c *Challenger) verifySubmission(w http.ResponseWriter, r *http.Request, browserSignals bool) {
	reject := func() {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "verification failed", http.StatusForbidden)
	}
	// Require JSON: a cross-site simple request (text/plain form
	// post) must not be able to redeem a solution into a cookie
	// in a victim's browser.
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		reject()
		return
	}
	var body struct {
		Challenge string `json:"challenge"`
		Nonce     string `json:"nonce"`
		Signals   *int   `json:"signals"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		reject()
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		reject()
		return
	}
	extra, nonce := 0, body.Nonce
	if browserSignals {
		if body.Signals == nil || *body.Signals < 0 || *body.Signals > 15 || body.Nonce == "" {
			reject()
			return
		}
		extra = browserWork(*body.Signals)
		nonce = fmt.Sprintf("%d.%s", *body.Signals, nonce)
	}
	if normalizeHost(r.Host) == "" || !verifyWithExtra(c.Secret, normalizeHost(r.Host), body.Challenge, nonce, extra) {
		reject()
		return
	}
	_, expires, _, ok := parseChallenge(c.Secret, body.Challenge)
	if !ok || !c.redeem(body.Challenge, expires) {
		reject() // replay of an already-redeemed solution
		return
	}
	cookie := MakeCookie(c.Secret, r.Host, c.cookieTTL())
	if cookie == nil {
		reject()
		return
	}
	if c.SecureCookies || r.TLS != nil {
		cookie.Secure = true
	}
	http.SetCookie(w, cookie)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

const browserSignalsJS = `(function () {
  var mask = navigator.webdriver === true ? 8 : 0;
  if (typeof Promise === "function" && typeof Uint8Array === "function") mask |= 1;
  try { if (document.createElement("canvas").getContext("2d")) mask |= 2; } catch (_) {}
  try {
    if (typeof WebGLRenderingContext !== "undefined" || typeof WebGL2RenderingContext !== "undefined") mask |= 4;
  } catch (_) {}
  return mask;
})()`

func browserWork(mask int) int {
	extra := 0
	if mask&8 != 0 {
		extra += 2
	}
	if mask&7 != 7 {
		extra++
	}
	return extra
}

// challengePageHTML is an original, minimal interstitial. The JS
// SHA-256 below is written from the FIPS 180-4 spec (the K table
// and initial hash values are the standard constants) so solving
// does not depend on WebCrypto availability or per-call overhead.
const challengePageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Verifying your browser</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;
display:flex;min-height:100vh;align-items:center;justify-content:center;
background:#f5f5f7;color:#1d1d1f}
@media (prefers-color-scheme:dark){body{background:#161617;color:#f5f5f7}}
main{max-width:26rem;padding:2rem;text-align:center}
h1{font-size:1.25rem;font-weight:600}
p{color:#6e6e73;line-height:1.5}
.spinner{width:2rem;height:2rem;margin:1.5rem auto;border-radius:50%%;
border:3px solid #d2d2d7;border-top-color:#6e6e73;animation:spin 0.8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<main>
<h1>Verifying your browser</h1>
<div class="spinner" aria-hidden="true"></div>
<p id="status">Checking that this request comes from a real browser.
This takes a moment and happens automatically.</p>
<noscript><p>JavaScript is required to complete this check.</p></noscript>
</main>
<script>
"use strict";
var CHALLENGE = %s;
var DIFFICULTY = %d;
var COOKIE_NAME = %s;
var SIGNALS = %s;
var WORK = SIGNALS === null ? 0 : ((SIGNALS & 8) ? 2 : 0) + ((SIGNALS & 7) === 7 ? 0 : 1);

// SHA-256 (FIPS 180-4) over an ASCII string, returning lowercase hex.
function sha256Hex(ascii) {
  var K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
           0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  var bytes = [];
  for (var i = 0; i < ascii.length; i++) bytes.push(ascii.charCodeAt(i) & 0xff);
  var bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length %% 64 !== 56) bytes.push(0);
  bytes.push(0, 0, 0, 0,
    (bitLen >>> 24) & 0xff, (bitLen >>> 16) & 0xff,
    (bitLen >>> 8) & 0xff, bitLen & 0xff);
  var w = new Array(64);
  for (var block = 0; block < bytes.length; block += 64) {
    var t;
    for (t = 0; t < 16; t++) {
      var j = block + t * 4;
      w[t] = ((bytes[j] << 24) | (bytes[j+1] << 16) |
              (bytes[j+2] << 8) | bytes[j+3]) >>> 0;
    }
    for (t = 16; t < 64; t++) {
      var s0 = (rotr(w[t-15], 7) ^ rotr(w[t-15], 18) ^ (w[t-15] >>> 3)) >>> 0;
      var s1 = (rotr(w[t-2], 17) ^ rotr(w[t-2], 19) ^ (w[t-2] >>> 10)) >>> 0;
      w[t] = (w[t-16] + s0 + w[t-7] + s1) >>> 0;
    }
    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
    for (t = 0; t < 64; t++) {
      var S1 = (rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)) >>> 0;
      var ch = ((e & f) ^ (~e & g)) >>> 0;
      var temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
      var S0 = (rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)) >>> 0;
      var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      var temp2 = (S0 + maj) >>> 0;
      h=g; g=f; f=e; e=(d+temp1)>>>0; d=c; c=b; b=a; a=(temp1+temp2)>>>0;
    }
    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
  }
  var hex = "";
  for (var n = 0; n < 8; n++) {
    var part = H[n].toString(16);
    while (part.length < 8) part = "0" + part;
    hex += part;
  }
  return hex;
}

function leadingZeroBitsHex(hex) {
  var bits = 0;
  for (var i = 0; i < hex.length; i++) {
    var nibble = parseInt(hex.charAt(i), 16);
    if (nibble === 0) { bits += 4; continue; }
    if (nibble < 2) bits += 3;
    else if (nibble < 4) bits += 2;
    else if (nibble < 8) bits += 1;
    break;
  }
  return bits;
}

var nonce = 0;
var deadline = Date.now() + 240000; // challenge expires; get a fresh one
function finish(found) {
  var status = document.getElementById("status");
  status.textContent = "Check complete. Continuing...";
  function fallback() {
    if (SIGNALS !== null) {
      status.textContent = "Verification could not be submitted. Reload to try again.";
      return;
    }
    var secure = window.location.protocol === "https:" ? "; secure" : "";
    document.cookie = COOKIE_NAME + "=p1." + CHALLENGE + "." + found +
      "; path=/; max-age=300; samesite=lax" + secure;
    window.location.reload();
  }
  if (!window.fetch) { fallback(); return; }
  var payload = {challenge: CHALLENGE, nonce: String(found)};
  if (SIGNALS !== null) payload.signals = SIGNALS;
  fetch(window.location.pathname + "?__yingshield_verify=1", {
    method: "POST",
    credentials: "same-origin",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload)
  }).then(function (resp) {
    // On HTTP rejection (expired/replayed) a proof cookie would
    // be rejected too; reload for a fresh challenge instead of
    // looping on a dead proof. Fallback is for network failure.
    window.location.reload();
  }).catch(fallback);
}
function step() {
  if (Date.now() > deadline) { window.location.reload(); return; }
  var end = nonce + 4000;
  while (nonce < end) {
    var hex = sha256Hex(CHALLENGE + ":" + (SIGNALS === null ? "" : SIGNALS + ".") + nonce);
    if (leadingZeroBitsHex(hex) >= DIFFICULTY + WORK) { finish(nonce); return; }
    nonce++;
  }
  setTimeout(step, 0);
}
step();
</script>
</body>
</html>
`
