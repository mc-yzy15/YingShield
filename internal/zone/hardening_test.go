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
