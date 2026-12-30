package zone

import "testing"

// Adversarial spellings must not canonicalise into a different host
// or a fake zone.
func TestNormalizeHostAdversarial(t *testing.T) {
	for _, in := range []string{
		"example.com\\@evil.com", // backslash separator confusion
		"evil.com\\@example.com",
		".example.com", // leading dot is not a Host header form
		"..example.com",
		"example.com:+80",  // signed port
		"example.com: 80",  // space in port
		"example.com:080x", // junk port
		"exa\tmple.com",
		"example。com", // ideographic full stop
		"münchen.de",  // unicode IDN: punycode required
		"127.1", "0177.0.0.1", "0x7f000001", "2130706433",
		"127.000.0.1", "example.123", "1.2.3.4.5", "123",
		"[fe80::1%25eth0]", // zone id not accepted
		"*. *.example.com",
	} {
		if got := NormalizeHost(in); got != "" {
			t.Errorf("NormalizeHost(%q) = %q, want \"\"", in, got)
		}
		if got := RegistrableDomain(in); got != "" {
			t.Errorf("RegistrableDomain(%q) = %q, want \"\"", in, got)
		}
	}
	good := map[string]string{
		"xn--mnchen-3ya.de": "xn--mnchen-3ya.de", // punycode IDN
		"127.0.0.1.":        "127.0.0.1",         // trailing dot on IP
		"0x7f.example.com":  "0x7f.example.com",  // hex-looking label, real DNS name
		"123.example.com":   "123.example.com",
	}
	for in, want := range good {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRegistrablePrivateSuffixes(t *testing.T) {
	cases := map[string]string{
		"blog.example.blogspot.com":   "example.blogspot.com",
		"example.wordpress.com":       "example.wordpress.com",
		"app.example.firebaseapp.com": "example.firebaseapp.com",
		"example.web.app":             "example.web.app",
		"blogspot.com":                "",
		"web.app":                     "",
	}
	for in, want := range cases {
		if got := RegistrableDomain(in); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", in, got, want)
		}
	}
	if IsSubdomainOf("other.blogspot.com", "example.blogspot.com") {
		t.Error("sibling tenant must not belong to another tenant zone")
	}
}

// ParseHostStrict is the parser ownership decisions rely on: only a
// bare hostname/IP survives, every decorated spelling is rejected
// instead of being stripped into a different host.
func TestParseHostStrict(t *testing.T) {
	good := map[string]string{
		"example.com":       "example.com",
		"EXAMPLE.COM.":      "example.com",
		"api.example.com":   "api.example.com",
		"xn--mnchen-3ya.de": "xn--mnchen-3ya.de",
		"localhost":         "localhost",
		"nas":               "nas",
		"127.0.0.1":         "127.0.0.1",
		"127.0.0.1.":        "127.0.0.1",
		"::1":               "::1",
		"2001:DB8::1":       "2001:db8::1",
	}
	for in, want := range good {
		if got := ParseHostStrict(in); got != want {
			t.Errorf("ParseHostStrict(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{
		"", " example.com", "example.com ", "example.com..",
		"https://example.com", "https://evil.com@example.com",
		"user@example.com", "example.com/path", "example.com?q=1",
		"example.com#frag", "example.com:443", "example.com:",
		"*.example.com", "[::1]", "[::1]:8080", "127.0.0.1:8080",
		"münchen.de", "example。com", "exa mple.com",
		"example.com\\@evil.com", ".example.com", "a..example.com",
		"127.1", "0x7f000001", "-bad.example.com",
	} {
		if got := ParseHostStrict(in); got != "" {
			t.Errorf("ParseHostStrict(%q) = %q, want \"\"", in, got)
		}
	}
}

// A-labels must be real punycode for a non-ASCII label; a mistyped
// one must not silently become a zone/site that never matches.
func TestALabelValidation(t *testing.T) {
	for _, in := range []string{
		"xn--mnchen-3ya.de", // münchen
		"xn--bcher-kva.ch",  // bücher
		"xn--n3h.net",       // ☃
		"xn--fiqs8s.cn",     // 中国
		"XN--MNCHEN-3YA.DE", // case folds before validation
		"api.xn--mnchen-3ya.de",
	} {
		if got := NormalizeHost(in); got == "" {
			t.Errorf("NormalizeHost(%q) = \"\", want a valid A-label host", in)
		}
		if got := ParseHostStrict(in); got == "" {
			t.Errorf("ParseHostStrict(%q) = \"\", want a valid A-label host", in)
		}
	}
	for _, in := range []string{
		"xn--a.com",         // decodes to U+0080, a control
		"xn--abc-.com",      // pure-ASCII label in A-label clothing
		"xn---abc.com",      // non-canonical encoding
		"xn--.com",          // empty A-label body
		"xn--mnchen_3ya.de", // underscore is not LDH/punycode
		"xn--zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.com", // overflow/garbage
		"example.xn--a", // invalid A-label in TLD position too
	} {
		if got := NormalizeHost(in); got != "" {
			t.Errorf("NormalizeHost(%q) = %q, want \"\" (invalid A-label)", in, got)
		}
		if got := RegistrableDomain(in); got != "" {
			t.Errorf("RegistrableDomain(%q) = %q, want \"\"", in, got)
		}
	}
}

// Suffixes added to the table after the zone-limit review: the
// suffix itself is not a zone, each tenant under it is.
func TestRegistrableAddedSuffixes(t *testing.T) {
	cases := map[string]string{
		"bj.cn": "", "alice.bj.cn": "alice.bj.cn",
		"www.alice.bj.cn": "alice.bj.cn", "bob.sh.cn": "bob.sh.cn",
		"duckdns.org": "", "alice.duckdns.org": "alice.duckdns.org",
		"run.app": "", "svc.run.app": "svc.run.app",
		"trycloudflare.com": "", "x.trycloudflare.com": "x.trycloudflare.com",
		"com.es": "", "alice.com.es": "alice.com.es",
		"on.ca": "", "alice.on.ca": "alice.on.ca",
		"ca.us": "", "k12.ca.us": "", "a.k12.ca.us": "a.k12.ca.us",
		"www.a.k12.ca.us":  "a.k12.ca.us",
		"s3.amazonaws.com": "", "bucket.s3.amazonaws.com": "bucket.s3.amazonaws.com",
		"www.bucket.s3.amazonaws.com": "bucket.s3.amazonaws.com",
		"amazonaws.com":               "amazonaws.com",
		"co.com":                      "", "alice.co.com": "alice.co.com",
		"zip": "", "page": "", "mov": "",
	}
	for in, want := range cases {
		if got := RegistrableDomain(in); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", in, got, want)
		}
	}
	// Sibling tenants must not share a zone.
	if IsSubdomainOf("bob.duckdns.org", "alice.duckdns.org") {
		t.Error("sibling DuckDNS tenant must not belong to another tenant zone")
	}
	if IsSubdomainOf("alice.bj.cn", "bj.cn") {
		t.Error("provincial suffix bj.cn must not act as a zone")
	}
}

// Unspecified/multicast/broadcast IPs can never be a site host and
// must not occupy the zone slot.
func TestRegistrableNonHostIPs(t *testing.T) {
	for _, in := range []string{
		"0.0.0.0", "::", "224.0.0.1", "239.1.2.3",
		"ff02::1", "255.255.255.255",
	} {
		if got := RegistrableDomain(in); got != "" {
			t.Errorf("RegistrableDomain(%q) = %q, want \"\"", in, got)
		}
		if IsSubdomainOf(in, in) {
			t.Errorf("IsSubdomainOf(%q, %q) = true, want false", in, in)
		}
	}
}
