package zone

import (
	"strings"
	"testing"
)

func TestPSLExactWildcardExceptionAndUnicode(t *testing.T) {
	psl, err := parsePSL(strings.NewReader("// synthetic fixture\nck\n*.ck\n!www.ck\nexample\nhosting.example\n公司.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"ck": "", "store.ck": "", "a.store.ck": "a.store.ck", "b.a.store.ck": "a.store.ck",
		"www.ck": "www.ck", "a.www.ck": "www.ck", "hosting.example": "",
		"api.tenant.hosting.example": "tenant.hosting.example", "a.xn--55qx5d.example": "a.xn--55qx5d.example",
		"a.b.unlisted": "b.unlisted", "localhost": "localhost", "127.0.0.1": "127.0.0.1",
	} {
		if got := psl.RegistrableDomain(host); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
	for _, invalid := range []string{"// empty", "*.a.*", "!example", "../example", "128.0.0.1"} {
		if _, err := parsePSL(strings.NewReader(invalid)); err == nil {
			t.Errorf("accepted malformed PSL %q", invalid)
		}
	}
}
