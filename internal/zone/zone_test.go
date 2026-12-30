package zone

import "testing"

func TestNormalizeHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"EXAMPLE.COM", "example.com"},
		{"Api.Example.COM.", "api.example.com"},
		{"api.example.com:8080", "api.example.com"},
		{"api.example.com:", "api.example.com"},
		{"*.example.com", "example.com"},
		{"https://api.example.com/path?q=1", "api.example.com"},
		{"user@api.example.com:443", "api.example.com"},
		{"  example.com  ", "example.com"},
		{"localhost", "localhost"},
		{"localhost:3000", "localhost"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]:8080", "::1"},
		{"::1", "::1"},
		{"[2001:DB8::1]", "2001:db8::1"},
		{"", ""},
		{"   ", ""},
		{"exa mple.com", ""},
		{"-bad.example.com", ""},
		{"bad-.example.com", ""},
		{"a..example.com", ""},
		{"example.com:99999", ""},
		{"example.com:abc", ""},
		{"[not-an-ip]", ""},
	}
	for _, c := range cases {
		if got := NormalizeHost(c.in); got != c.want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRegistrableDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"api.example.com", "example.com"},
		{"a.b.c.example.com", "example.com"},
		{"API.Example.COM:443", "example.com"},
		{"example.com.cn", "example.com.cn"},
		{"api.example.com.cn", "example.com.cn"},
		{"a.b.example.com.cn", "example.com.cn"},
		{"example.net.cn", "example.net.cn"},
		{"www.example.co.uk", "example.co.uk"},
		{"example.com.au", "example.com.au"},
		{"shop.example.co.jp", "example.co.jp"},
		{"loja.example.com.br", "example.com.br"},
		{"example.org.tw", "example.org.tw"},
		{"user.github.io", "user.github.io"},
		{"blog.user.github.io", "user.github.io"},
		{"localhost", "localhost"},
		{"api.localhost", "localhost"},
		{"localhost:8080", "localhost"},
		{"127.0.0.1", "127.0.0.1"},
		{"203.0.113.7:8443", "203.0.113.7"},
		{"[::1]:8080", "::1"},
		{"nas", "nas"},
		{"printer.lan", "printer.lan"},
		{"com", ""},
		{"com.cn", ""},
		{"co.uk", ""},
		{"github.io", ""},
		{"999.999.999.999", ""},
		{"", ""},
		{"not a host", ""},
	}
	for _, c := range cases {
		if got := RegistrableDomain(c.in); got != c.want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsSubdomainOf(t *testing.T) {
	cases := []struct {
		host, zone string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"api.example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"*.example.com", "example.com", false}, // wildcard is not a bare host
		{"api.example.com", "*.example.com", false},
		{"API.example.com", "Example.COM.", true},
		{"API.example.com:443", "example.com", false}, // port: not bare
		{"api.example.com.cn", "example.com.cn", true},
		{"example.com.cn", "example.com.cn", true},
		{"api.example.co.uk", "example.co.uk", true},
		{"badexample.com", "example.com", false},
		{"example.com.evil.com", "example.com", false},
		{"example.com", "api.example.com", false},
		{"api.example.com", "other.com", false},
		{"api.example.com.cn", "com.cn", false},
		{"example.com.cn", "com.cn", false},
		{"api.example.com", "com", false},
		{"localhost", "localhost", true},
		{"api.localhost", "localhost", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.1:8080", "127.0.0.1", false}, // port: not bare
		{"https://evil.com@example.com", "example.com", false},
		{"api.example.com/path", "example.com", false},
		{"user@api.example.com", "example.com", false},
		{"127.0.0.2", "127.0.0.1", false},
		{"", "example.com", false},
		{"api.example.com", "", false},
	}
	for _, c := range cases {
		if got := IsSubdomainOf(c.host, c.zone); got != c.want {
			t.Errorf("IsSubdomainOf(%q, %q) = %v, want %v", c.host, c.zone, got, c.want)
		}
	}
}
