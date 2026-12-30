package transform

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Adversarial tests for the transformations most often used to hide
// payloads from CRS rules. They pin the fail-safe behaviour promised
// by transform.go: invalid escapes are left visible instead of being
// dropped (which could glue keyword halves together), decoders make
// exactly one pass, and bounded decoders stay bounded even when the
// attacker controls the wrapping.

type adversarialCase struct {
	name string
	in   string
	want string
}

func runAdversarialCases(t *testing.T, fn Func, cases []adversarialCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := fn(c.in); got != c.want {
				t.Errorf("got %q, want %q (input %q)", got, c.want, c.in)
			}
		})
	}
}

func TestURLDecodeUniAdversarial(t *testing.T) {
	runAdversarialCases(t, URLDecodeUni, []adversarialCase{
		{"uppercase U and mixed hex", "%U0041%U004a%U004A", "AJJ"},
		{"fullwidth boundaries fold", "%uFF01%uFF5E", "!~"},
		{"just outside fullwidth does not fold", "%uFF00%uFF5F", "\uff00\uff5f"},
		{"fullwidth alphanumerics", "%uFF21%uFF22%uFF11%uFF12", "AB12"},
		{"nul and latin1", "%u0000%u00FF", "\x00\u00ff"},
		{"bmp maximum", "%uFFFF", "\uffff"},
		{"only four hex digits consumed", "%u00412", "A2"},
		{"truncated at eof left visible", "union%u12", "union%u12"},
		{"bare percent u left visible", "%u", "%u"},
		{"nonhex left visible", "%u12G4select", "%u12G4select"},
		{"invalid escape does not glue keyword", "un%uZZZZion", "un%uZZZZion"},
		{"double encoding is single pass", "%25u002eenv", "%u002eenv"},
		{"triple encoded percent is single pass", "%25252575", "%252575"},
		{"plus is space but encoded plus is plus", "a+b%2Bc", "a b+c"},
		{"mixed percent and unicode forms", "%55%u004E%49%u004F%4E", "UNION"},
		{"lone surrogate becomes replacement", "%uD800x", "\ufffdx"},
		{"surrogate pair is not combined", "%uD83D%uDE00", "\ufffd\ufffd"},
		{"percent at eof", "100%", "100%"},
	})
}

func TestJSDecodeAdversarial(t *testing.T) {
	runAdversarialCases(t, JSDecode, []adversarialCase{
		{"hex mixed case", `\x41\x4a\x4A`, "AJJ"},
		{"short hex escape left visible", `\x4`, `\x4`},
		{"nonhex hex escape left visible", `\x4g\xg4`, `\x4g\xg4`},
		{"uppercase X is not an escape", `\X41`, "X41"},
		{"uppercase U is not an escape", `\U0041`, "U0041"},
		{"truncated unicode escapes left visible", `\u12`, `\u12`},
		{"three digit unicode escape left visible", `\u123`, `\u123`},
		{"nonhex unicode escape does not glue", `\uZZZZunion`, `\uZZZZunion`},
		{"brace escape zero", `\u{0}`, "\x00"},
		{"brace escape leading zeros", `\u{000041}`, "A"},
		{"brace escape maximum", `\u{10FFFF}`, "\U0010ffff"},
		{"brace escape out of range left visible", `\u{110000}`, `\u{110000}`},
		{"brace escape empty left visible", `\u{}`, `\u{}`},
		{"brace escape nonhex left visible", `\u{ZZ}union`, `\u{ZZ}union`},
		{"brace escape unterminated left visible", `\u{41`, `\u{41`},
		{"brace escape overlong zeros left visible", `\u{00000041}`, `\u{00000041}`},
		{"octal letters", `\101\102`, "AB"},
		{"octal nul forms", `\0\00\000`, "\x00\x00\x00"},
		{"octal stops before eight", `\08`, "\x008"},
		{"eight and nine are literal escapes", `\8\9`, "89"},
		{"octal wraps into a byte", `\400\777`, "\x00\xff"},
		{"octal consumes at most three digits", `\1011`, "A1"},
		{"single letter escapes", `\n\t\r\b\f\v`, "\n\t\r\b\f\v"},
		{"unknown escapes yield the char", `\a\e\/\.\-`, "ae/.-"},
		{"quote and backslash escapes", "\\'\\\"\\\\\\`", "'\"\\`"},
		{"double escaping is single pass", `\\x41\\u0041`, `\x41\u0041`},
		{"escaped backslash before n stays literal", `\\n`, `\n`},
		{"trailing backslash left visible", `abc\`, `abc\`},
		{"hex nul preserved", `\x00a`, "\x00a"},
		{"surrogate pair is not combined", `\uD83D\uDE00`, "\ufffd\ufffd"},
		{"invalid hex does not consume payload", `\xzzunion`, `\xzzunion`},
	})
}

func TestCSSDecodeAdversarial(t *testing.T) {
	runAdversarialCases(t, CSSDecode, []adversarialCase{
		{"hex escape is greedy", `\41B`, "\u041b"},
		{"six digits stop greediness", `\000041B`, "AB"},
		{"space terminator consumed", `\41 B`, "AB"},
		{"tab terminator consumed", "\\41\tB", "AB"},
		{"lf terminator consumed", "\\41\nB", "AB"},
		{"cr terminator consumed", "\\41\rB", "AB"},
		{"crlf terminator consumed as one", "\\41\r\nB", "AB"},
		{"ff terminator consumed", "\\41\fB", "AB"},
		{"second terminator remains", `\41  B`, "A B"},
		{"terminator after space remains", "\\41 \tB", "A\tB"},
		{"zero escape becomes replacement", `\0 `, "\ufffd"},
		{"six digit zero becomes replacement", `\000000`, "\ufffd"},
		{"out of range becomes replacement", `\110000`, "\ufffd"},
		{"maximum escape", `\10FFFF`, "\U0010ffff"},
		{"surrogate becomes replacement", `\D800`, "\ufffd"},
		{"escaped punctuation", `a\.b\/c\\d`, `a.b/c\d`},
		{"escaped space is a space", `a\ b`, "a b"},
		{"escaped multibyte runes", `\／\中`, "／中"},
		{"lf line continuation", "a\\\nb", "ab"},
		{"cr line continuation", "a\\\rb", "ab"},
		{"crlf line continuation", "a\\\r\nb", "ab"},
		{"ff line continuation", "a\\\fb", "ab"},
		{"trailing backslash left visible", `abc\`, `abc\`},
		{"double escaping is single pass", `\\41`, `\41`},
		{"double escaped keyword stays encoded", `\\75 nion`, `\75 nion`},
		{"keyword without terminator", `\75nion`, "union"},
		{"hex letter extends escape", `\75e`, "\u075e"},
		{"six digits prevent hex letter extension", `\000075e`, "ue"},
		{"adjacent escapes spell keyword", `\75\6eion`, "union"},
		{"escaped nonhex letter", `\g`, "g"},
	})
}

func TestCmdLineAdversarial(t *testing.T) {
	runAdversarialCases(t, CmdLine, []adversarialCase{
		{"quoted command lowercased", `CMD.EXE /C "whoami"`, "cmd.exe /c whoami"},
		{"windows path separators unified", `C:\Windows\System32\cmd.exe`, "c:/windows/system32/cmd.exe"},
		{"repeated separators are not collapsed", `C:\\Windows//System32\\cmd.exe`, "c://windows//system32//cmd.exe"},
		{"carets inside keyword dropped", `w^ho^am^i`, "whoami"},
		{"double quotes inside keyword dropped", `wh"o"ami`, "whoami"},
		{"single quotes inside keyword dropped", `wh'o'ami`, "whoami"},
		{"backticks inside keyword dropped", "wh`o`ami", "whoami"},
		{"whitespace runs compressed edges kept", "  CMD  /C\t whoami \n", " cmd /c whoami "},
		{"unicode spaces compressed", "cmd\u00a0/c\u2003whoami", "cmd /c whoami"},
		{"zero width space preserved", "wh\u200boami", "wh\u200boami"},
		{"unicode uppercase lowercased", "ÄÖÜ.EXE", "äöü.exe"},
		{"shell separators preserved", `A;B|C&&D||E>F<G$(H)`, "a;b|c&&d||e>f<g$(h)"},
		{"environment variable preserved", `%PATH%\CMD.EXE`, "%path%/cmd.exe"},
		{"backslash before quote becomes slash", `\"C:\Windows\cmd.exe\"`, "/c:/windows/cmd.exe/"},
		{"percent encoding not decoded", `%63md.exe`, "%63md.exe"},
		{"comment markers preserved", `cmd/**/exe`, "cmd/**/exe"},
		{"only quoting characters", `"'^` + "`", ""},
		{"only whitespace", " \t\n", " "},
		{"empty", "", ""},
	})

	if got, want := CmdLine(`a\b\c`), CmdLine("a/b/c"); got != want {
		t.Errorf("backslash and slash forms differ: %q vs %q", got, want)
	}
}

func TestBase64DecodeAdversarial(t *testing.T) {
	runAdversarialCases(t, Base64Decode, []adversarialCase{
		{"urlsafe alphabet stops decoding", "Pj4-", ">>"},
		{"space stops decoding", "dW5p b24=", "uni"},
		{"tab stops decoding", "dW5p\tb24=", "uni"},
		{"nul stops decoding", "dW5p\x00b24=", "uni"},
		{"second padded value ignored", "QQ==QQ==", "A"},
		{"excess padding ignored", "QQ===", "A"},
		{"only padding", "====", ""},
		{"single character cannot decode", "Q", ""},
		{"two characters decode one byte", "QQ", "A"},
		{"three characters decode two bytes", "QUE", "AA"},
		{"binary nul bytes preserved", "AAECAw==", "\x00\x01\x02\x03"},
		{"invalid first character", "!QUJD", ""},
		{"crlf wrapping skipped", "Q\r\nUJD", "ABC"},
		{"padding in middle stops decoding", "QQ=Q", "A"},
	})
}

func TestBase64DecodeCapAdversarial(t *testing.T) {
	payload := make([]byte, MaxBase64Decoded+4096)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}

	t.Run("exactly at cap", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString(payload[:MaxBase64Decoded])
		if got := Base64Decode(encoded); got != string(payload[:MaxBase64Decoded]) {
			t.Errorf("decoded %d bytes, want exact %d-byte payload", len(got), MaxBase64Decoded)
		}
	})

	t.Run("over cap truncates to exact prefix", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString(payload)
		got := Base64Decode(encoded)
		if len(got) != MaxBase64Decoded {
			t.Fatalf("decoded %d bytes, want cap %d", len(got), MaxBase64Decoded)
		}
		if got != string(payload[:MaxBase64Decoded]) {
			t.Error("over-cap output is not the payload prefix")
		}
	})

	t.Run("huge unpadded input truncates to cap", func(t *testing.T) {
		got := Base64Decode(strings.Repeat("QUJD", MaxBase64Decoded))
		if len(got) != MaxBase64Decoded {
			t.Fatalf("decoded %d bytes, want cap %d", len(got), MaxBase64Decoded)
		}
		if !strings.HasPrefix(got, "ABCABC") || !strings.HasSuffix(got, "BCA") {
			t.Errorf("unexpected truncated pattern: prefix %q suffix %q", got[:6], got[len(got)-3:])
		}
	})

	t.Run("mime wrapping cannot bypass cap", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString(payload)
		var wrapped strings.Builder
		for len(encoded) > 64 {
			wrapped.WriteString(encoded[:64])
			wrapped.WriteString("\r\n")
			encoded = encoded[64:]
		}
		wrapped.WriteString(encoded)

		got := Base64Decode(wrapped.String())
		if len(got) != MaxBase64Decoded {
			t.Fatalf("decoded %d bytes, want cap %d", len(got), MaxBase64Decoded)
		}
		if got != string(payload[:MaxBase64Decoded]) {
			t.Error("wrapped over-cap output is not the payload prefix")
		}
	})
}

func TestUTF8ToUnicodeAdversarial(t *testing.T) {
	runAdversarialCases(t, UTF8ToUnicode, []adversarialCase{
		{"ascii controls and del unchanged", "\x00\x1f\x7f", "\x00\x1f\x7f"},
		{"first nonascii", "\u0080", "%u0080"},
		{"latin1 uppercase hex", "éÿ", "%u00E9%u00FF"},
		{"two byte maximum", "\u07ff", "%u07FF"},
		{"three byte minimum", "\u0800", "%u0800"},
		{"bmp maximum", "\uffff", "%uFFFF"},
		{"astral minimum surrogate pair", "\U00010000", "%uD800%uDC00"},
		{"astral maximum surrogate pair", "\U0010ffff", "%uDBFF%uDFFF"},
		{"emoji surrogate pair", "😀", "%uD83D%uDE00"},
		{"mixed ascii and nonascii", "a中b／c", "a%u4E2Db%uFF0Fc"},
		{"literal percent u unchanged", "%u0041", "%u0041"},
		{"actual replacement char encoded", "\ufffd", "%uFFFD"},
		{"invalid bytes left visible", "\xff\xfe", "\xff\xfe"},
		{"lone continuation byte left visible", "\x80abc", "\x80abc"},
		{"truncated two byte sequence left visible", "a\xc3", "a\xc3"},
		{"invalid continuation left visible", "a\xc3(b", "a\xc3(b"},
		{"overlong sequence left visible", "\xc0\xaf", "\xc0\xaf"},
		{"cesu surrogate bytes left visible", "\xed\xa0\x80", "\xed\xa0\x80"},
		{"truncated three byte sequence left visible", "\xe4\xb8", "\xe4\xb8"},
		{"truncated four byte sequence left visible", "\xf0\x9f\x98", "\xf0\x9f\x98"},
	})

	t.Run("bmp round trip through urlDecodeUni", func(t *testing.T) {
		const in = "中文é"
		if got := URLDecodeUni(UTF8ToUnicode(in)); got != in {
			t.Errorf("round trip = %q, want %q", got, in)
		}
	})
	t.Run("fullwidth folds on round trip", func(t *testing.T) {
		if got := URLDecodeUni(UTF8ToUnicode("／")); got != "/" {
			t.Errorf("fullwidth round trip = %q, want %q", got, "/")
		}
	})
	t.Run("astral surrogate pair does not round trip", func(t *testing.T) {
		if got := URLDecodeUni(UTF8ToUnicode("😀")); got != "\ufffd\ufffd" {
			t.Errorf("astral round trip = %q, want two replacement chars", got)
		}
	})
}

func TestReplaceCommentsAdversarial(t *testing.T) {
	runAdversarialCases(t, ReplaceComments, []adversarialCase{
		{"empty comment separates keywords", "UNION/**/SELECT", "UNION SELECT"},
		{"comment between every letter", "U/**/N/**/I/**/O/**/N", "U N I O N"},
		{"mysql conditional comment removed whole", "UNION/*!50000SELECT*/", "UNION "},
		{"conditional comment before select", "/*!50000UNION*/ SELECT", "  SELECT"},
		{"nested comment ends at first close", "/* outer /* inner */ SELECT */", "  SELECT */"},
		{"unterminated comment swallows rest", "UNION/*SELECT", "UNION "},
		{"slash star slash is unterminated", "/*/", " "},
		{"slash star star is unterminated", "/**", " "},
		{"three star comment", "/***/", " "},
		{"four star comment", "/****/", " "},
		{"spaced close does not terminate", "a/* * /b", "a "},
		{"close after slash payload", "a/*/b*/c", "a c"},
		{"extra leading slash preserved", "a//*x*/b", "a/ b"},
		{"separated markers unchanged", "/ *x*/", "/ *x*/"},
		{"dash line comment untouched", "UNION--\nSELECT", "UNION--\nSELECT"},
		{"hash line comment untouched", "UNION#\nSELECT", "UNION#\nSELECT"},
		{"line markers inside block comment removed", "UNION/*--#\n*/SELECT", "UNION SELECT"},
		{"quotes do not protect comment markers", "'/*' UNION '*/'", "' '"},
		{"adjacent comments and literal space", "a/**/ /**/b", "a   b"},
		{"nul inside comment removed", "a/*\x00*/b", "a b"},
		{"unicode inside comment removed", "a/*中文*/b", "a b"},
		{"standalone close then unterminated open", "a */ b /* c", "a */ b  "},
		{"comment at both ends", "/*x*/UNION/*y*/", " UNION "},
	})

	t.Run("many comments", func(t *testing.T) {
		in := strings.Repeat("UNION/**/SELECT;", 10000)
		want := strings.Repeat("UNION SELECT;", 10000)
		if got := ReplaceComments(in); got != want {
			t.Errorf("many comments: got %d bytes, want %d", len(got), len(want))
		}
	})
	t.Run("long unterminated comment", func(t *testing.T) {
		in := "UNION/*" + strings.Repeat("x", 100000)
		if got := ReplaceComments(in); got != "UNION " {
			t.Errorf("long unterminated comment = %q, want %q", got, "UNION ")
		}
	})
}

func TestAdversarialTransformChain(t *testing.T) {
	// Full-width %u spelling plus a SQL comment separator must still
	// normalise to the plain keyword pair CRS rules match against.
	got, err := ApplyAll(
		[]string{"t:urlDecodeUni", "t:replaceComments", "t:compressWhitespace", "t:lowercase"},
		"%uFF35%uFF2E%uFF29%uFF2F%uFF2E/**/SELECT",
	)
	if err != nil {
		t.Fatal(err)
	}
	if got != "union select" {
		t.Errorf("chain = %q, want %q", got, "union select")
	}
}
