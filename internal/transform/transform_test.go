package transform

import (
	"strings"
	"testing"
)

func TestURLDecode(t *testing.T) {
	cases := []struct{ in, want string }{
		{"union%20select", "union select"},
		{"union+select", "union select"},
		{"%2e%2e%2fetc%2fpasswd", "../etc/passwd"},
		{"%252eenv", "%2eenv"}, // single pass only
		{"%zz%2%", "%zz%2%"},   // invalid left as-is
		{"a%00b", "a\x00b"},    // NUL decoded, removeNulls is separate
		{"plain", "plain"},
		{"%u002eenv", "%u002eenv"}, // urlDecode does not do %u
	}
	for _, c := range cases {
		if got := URLDecode(c.in); got != c.want {
			t.Errorf("URLDecode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestURLDecodeUni(t *testing.T) {
	cases := []struct{ in, want string }{
		{"%u002eenv", ".env"},
		{"%uFF0Fetc%uFF0Fpasswd", "/etc/passwd"}, // full-width slash folds
		{"%uFF1Cscript%uFF1E", "<script>"},
		{"%u4e2d%u6587", "中文"},
		{"%41%u0042", "AB"},
		{"%u12", "%u12"}, // truncated left as-is
	}
	for _, c := range cases {
		if got := URLDecodeUni(c.in); got != c.want {
			t.Errorf("URLDecodeUni(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCaseAndNulls(t *testing.T) {
	if got := Lowercase("UnIoN SeLeCt"); got != "union select" {
		t.Errorf("Lowercase = %q", got)
	}
	if got := Uppercase("union"); got != "UNION" {
		t.Errorf("Uppercase = %q", got)
	}
	if got := RemoveNulls("un\x00ion\x00"); got != "union" {
		t.Errorf("RemoveNulls = %q", got)
	}
}

func TestWhitespace(t *testing.T) {
	if got := CompressWhitespace("union \t\n  select\r\nfrom"); got != "union select from" {
		t.Errorf("CompressWhitespace = %q", got)
	}
	if got := CompressWhitespace("  a  "); got != " a " {
		t.Errorf("CompressWhitespace edges = %q, want single spaces kept", got)
	}
	if got := RemoveWhitespace("u n\ti\no n"); got != "union" {
		t.Errorf("RemoveWhitespace = %q", got)
	}
	if got := Trim(" \t union \n"); got != "union" {
		t.Errorf("Trim = %q", got)
	}
}

func TestHTMLEntityDecode(t *testing.T) {
	cases := []struct{ in, want string }{
		{"&#46;&#46;/etc", "../etc"},
		{"&#x2e;env", ".env"},
		{"&#46env", ".env"}, // missing semicolon
		{"&lt;script&gt;", "<script>"},
		{"a &amp; b", "a & b"},
		{"&unknown;", "&unknown;"},
		{"&#x110000;", "&#x110000;"}, // out of range left as-is
	}
	for _, c := range cases {
		if got := HTMLEntityDecode(c.in); got != c.want {
			t.Errorf("HTMLEntityDecode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestJSDecode(t *testing.T) {
	cases := []struct{ in, want string }{
		{`\x75nion`, "union"},
		{"\\u002eenv", ".env"},
		{`\056env`, ".env"}, // octal
		{`a\'b\"c\\d`, `a'b"c\d`},
		{`line\nnext\ttab`, "line\nnext\ttab"},
		{"\\u{3c}script\\u{3e}", "<script>"},
		{`\xzz`, `\xzz`}, // invalid left as-is
		{`trailing\`, `trailing\`},
	}
	for _, c := range cases {
		if got := JSDecode(c.in); got != c.want {
			t.Errorf("JSDecode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCSSDecode(t *testing.T) {
	cases := []struct{ in, want string }{
		{`\75 nion`, "union"},    // hex escape + terminator space
		{`\000075nion`, "union"}, // 6-digit form
		{`expr\65 ssion`, "expression"},
		{`a\.b`, "a.b"},  // escaped char
		{"a\\\nb", "ab"}, // line continuation
		{`\3c script`, "<script"},
	}
	for _, c := range cases {
		if got := CSSDecode(c.in); got != c.want {
			t.Errorf("CSSDecode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestComments(t *testing.T) {
	if got := ReplaceComments("union/**/select"); got != "union select" {
		t.Errorf("ReplaceComments = %q", got)
	}
	if got := ReplaceComments("union/*x*/ /*y*/select"); got != "union   select" {
		t.Errorf("ReplaceComments multi = %q", got)
	}
	if got := ReplaceComments("a /* unterminated"); got != "a  " {
		t.Errorf("ReplaceComments unterminated = %q", got)
	}
	if got := ReplaceComments("a */ b"); got != "a */ b" {
		t.Errorf("ReplaceComments standalone close = %q", got)
	}
	if got := RemoveComments("union/*x*/select"); got != "unionselect" {
		t.Errorf("RemoveComments = %q", got)
	}
	if got := RemoveComments("1=1-- comment"); got != "1=1" {
		t.Errorf("RemoveComments dash = %q", got)
	}
	if got := RemoveComments("a<!--x-->b#c"); got != "ab" {
		t.Errorf("RemoveComments html/hash = %q", got)
	}
}

func TestLengthAndHashes(t *testing.T) {
	if got := Length("union"); got != "5" {
		t.Errorf("Length = %q", got)
	}
	if got := Length("中文"); got != "6" { // bytes, as ModSecurity
		t.Errorf("Length utf8 = %q", got)
	}
	if got := SHA1Hex("abc"); got != "a9993e364706816aba3e25717850c26c9cd0d89d" {
		t.Errorf("SHA1Hex = %q", got)
	}
	if got := MD5Hex("abc"); got != "900150983cd24fb0d6963f7d28e17f72" {
		t.Errorf("MD5Hex = %q", got)
	}
}

func TestBase64Decode(t *testing.T) {
	cases := []struct{ in, want string }{
		{"dW5pb24gc2VsZWN0", "union select"},
		{"dW5pb24=", "union"},
		{"dW5pb24", "union"},          // missing padding
		{"dW5p\r\nb24=", "union"},     // MIME wrapping
		{"dW5pb24=trailing", "union"}, // stops at padding
		{"dW5pb24!garbage", "union"},  // stops at invalid char
		{"!!!", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := Base64Decode(c.in); got != c.want {
			t.Errorf("Base64Decode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Bounded: a huge valid input truncates at the cap.
	big := strings.Repeat("QUJD", MaxBase64Decoded) // "ABC" repeated
	if got := Base64Decode(big); len(got) > MaxBase64Decoded {
		t.Errorf("Base64Decode output %d bytes exceeds cap %d", len(got), MaxBase64Decoded)
	}
}

func TestUTF8ToUnicode(t *testing.T) {
	if got := UTF8ToUnicode("a／b"); got != "a%uFF0Fb" {
		t.Errorf("UTF8ToUnicode = %q", got)
	}
	if got := UTF8ToUnicode("plain"); got != "plain" {
		t.Errorf("UTF8ToUnicode ascii = %q", got)
	}
	if got := UTF8ToUnicode("𝄞"); got != "%uD834%uDD1E" {
		t.Errorf("UTF8ToUnicode surrogate = %q", got)
	}
}

func TestRegistryAndChains(t *testing.T) {
	// The classic CRS chain against an evasion spelling.
	got, err := ApplyAll(
		[]string{"t:urlDecodeUni", "t:lowercase", "t:replaceComments", "t:compressWhitespace"},
		"UNION%2f%2a%2a%2fSELECT",
	)
	if err != nil {
		t.Fatal(err)
	}
	if got != "union select" {
		t.Errorf("chain = %q, want %q", got, "union select")
	}
	if _, err := Apply("t:noSuchThing", "x"); err == nil {
		t.Error("unknown transformation must error")
	}
	if _, ok := Lookup("URLDECODE"); !ok {
		t.Error("Lookup must be case-insensitive")
	}
	if len(Names()) != 28 {
		t.Errorf("Names() = %v, want 28 transformations", Names())
	}
	for _, name := range []string{"normalizepath", "removetag", "removetags", "trimleft", "trimright"} {
		if _, ok := Lookup(name); !ok {
			t.Errorf("Lookup(%q) must resolve", name)
		}
	}
}

func TestNormalizePathWin(t *testing.T) {
	cases := map[string]string{
		`..\..\windows\win.ini`:         "../../windows/win.ini",
		`c:\inetpub\wwwroot\web.config`: "c:/inetpub/wwwroot/web.config",
		`a/b/../c`:                      "a/c",
		`//server//share//file.txt`:     "/server/share/file.txt",
		`web.config::$DATA`:             "web.config",
		`file.txt:stream`:               "file.txt",
		`web.config.`:                   "web.config",
		`dir /file.txt `:                "dir/file.txt",
		`.access/`:                      ".access/",
		`../.env`:                       "../.env",
		`a/./b`:                         "a/b",
		``:                              "/",
	}
	for in, want := range cases {
		if got := NormalizePathWin(in); got != want {
			t.Errorf("NormalizePathWin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRemoveCommentsChar(t *testing.T) {
	cases := map[string]string{
		// Markers go, content stays — the opposite of removeComments.
		"union/**/select":      "unionselect",
		"union/*x*/select":     "unionxselect",
		"' or 1=1-- ":          "' or 1=1 ",
		"a#b":                  "ab",
		"<!--x-->y":            "xy",
		"select /* comment */": "select  comment ",
		"no markers here":      "no markers here",
		"a/b":                  "a/b",
		"--":                   "",
		"#":                    "",
	}
	for in, want := range cases {
		if got := RemoveCommentsChar(in); got != want {
			t.Errorf("RemoveCommentsChar(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapeSeqDecode(t *testing.T) {
	cases := map[string]string{
		`a\nb`:     "a\nb",
		`a\tb\rc`:  "a\tb\rc",
		`\\`:       `\`,
		`\a\b\f\v`: "\a\b\f\v",
		`\?\'\"`:   `?'"`,
		`\x41\x42`: "AB",
		`\X41`:     "A",
		`\101\102`: "AB",
		`\0`:       "\x00",
		`\8`:       "8",   // unrecognised: backslash drops, byte stays
		`\xag`:     "xag", // \x needs exactly two hex digits
		`trail\`:   `trail\`,
		"plain":    "plain",
	}
	for in, want := range cases {
		if got := EscapeSeqDecode(in); got != want {
			t.Errorf("EscapeSeqDecode(%q) = %q, want %q", in, got, want)
		}
	}
}
