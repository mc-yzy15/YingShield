package ratelimit

import (
	"net"
	"path"
	"strings"
	"testing"
)

// The hot-path fast paths (isCleanPath, isCanonicalIPv4,
// decodeUnreserved pass-through) must be semantics-preserving:
// every input must produce exactly what the slow path produced
// before they existed. These tests pin that equivalence against
// reference implementations over clean, dirty and adversarial
// spellings.

func referenceNormalizePath(p string) string {
	if p == "" {
		return "/"
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = decodeUnreserved(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func TestNormalizePathFastPathEquivalence(t *testing.T) {
	cases := []string{
		"", "/", "/api", "/api/v1/search", "/a.b/c-d_e~f",
		"/.hidden/file", "/..hidden", "/a.../b", "/a./b",
		"//api", "/api/", "/api//v1", "/./api", "/api/.",
		"/api/./v1", "/../api", "/api/..", "/api/../v1",
		"/%61pi", "/api/%2e%2e/v1", "/api?x=1", "/api#frag",
		"api", "api/v1", ".", "..", "./api", "../api",
		"/a/b/../../c", "////", "/.", "/..", "/a//",
		"/login", "//login", "/login/", "/./login", "/%6cogin",
		"/files/my report.pdf", "/a\\b", "/\x00", "/a/\x00/b",
	}
	for _, p := range cases {
		if got, want := normalizePath(p), referenceNormalizePath(p); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q (slow path)", p, got, want)
		}
	}
}

func TestNormalizeIPFastPathEquivalence(t *testing.T) {
	cases := []string{
		"203.0.113.7", "0.0.0.0", "255.255.255.255", "1.2.3.4",
		"01.2.3.4", "1.2.3.04", "256.1.1.1", "1.2.3", "1.2.3.4.5",
		"1.2.3.4%eth0", " 1.2.3.4 ", "", "not-an-ip",
		"::ffff:203.0.113.7", "2001:db8:85a3::8a2e:370:7334",
		"2001:0db8:0000:0000:0000:ff00:0042:8329",
		"fe80::1%en0", "::1", "1.2.3.4:80",
	}
	for _, ip := range cases {
		got := normalizeIP(ip)
		// Reference: the pre-fast-path algorithm.
		want := strings.TrimSpace(ip)
		if want == "" {
			want = "unknown"
		} else {
			if i := strings.LastIndex(want, "%"); i >= 0 {
				want = want[:i]
			}
			if parsed := net.ParseIP(want); parsed != nil {
				if v4 := parsed.To4(); v4 != nil {
					want = v4.String()
				} else {
					want = parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
				}
			}
		}
		if got != want {
			t.Errorf("normalizeIP(%q) = %q, want %q (slow path)", ip, got, want)
		}
	}
	// Canonical IPv4 must be recognised; near-misses must not be
	// (they fall through to ParseIP, which rejects or rewrites).
	for _, ip := range []string{"203.0.113.7", "0.0.0.0", "9.99.199.255"} {
		if !isCanonicalIPv4(ip) {
			t.Errorf("isCanonicalIPv4(%q) = false, want true", ip)
		}
	}
	for _, ip := range []string{"01.2.3.4", "256.0.0.1", "1.2.3", "1.2.3.4.5", "1.2.3.4000", "a.b.c.d", "1..2.3", ".1.2.3", "1.2.3."} {
		if isCanonicalIPv4(ip) {
			t.Errorf("isCanonicalIPv4(%q) = true, want false", ip)
		}
	}
}

func TestDecodeUnreservedPassthrough(t *testing.T) {
	if got := decodeUnreserved("/api/v1"); got != "/api/v1" {
		t.Errorf("decodeUnreserved clean = %q", got)
	}
	if got := decodeUnreserved("/%6cogin"); got != "/login" {
		t.Errorf("decodeUnreserved encoded = %q, want /login", got)
	}
	if got := decodeUnreserved("/%2flogin"); got != "/%2flogin" {
		t.Errorf("reserved escape must stay encoded, got %q", got)
	}
}
