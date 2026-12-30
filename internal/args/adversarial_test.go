package args

// Adversarial extraction tests: inputs shaped to hide a parameter
// from a naive parser while an upstream framework still sees it
// (semicolon separators, duplicate JSON keys, raw multipart
// filenames, mislabelled content types), plus the boundedness and
// never-panic guarantees on hostile bytes.
//
// A few cases pin known gaps rather than desired behaviour; they
// are marked "known gap" so a future fix updates the test instead
// of silently changing semantics.

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func advExtract(query, contentType, body string) Result {
	return Extract(&core.RequestContext{
		Query:       query,
		ContentType: contentType,
		Body:        []byte(body),
		Headers:     http.Header{},
	})
}

func advCookies(headers ...string) Result {
	return Extract(&core.RequestContext{
		Headers: http.Header{"Cookie": headers},
	})
}

// advMultipart builds a raw multipart body with boundary "B" so the
// test controls header bytes exactly (a multipart.Writer would
// escape the very filenames under test).
func advMultipart(body string) Result {
	return advExtract("", "multipart/form-data; boundary=B", body)
}

func advPart(disposition, content string) string {
	return "--B\r\nContent-Disposition: " + disposition + "\r\n\r\n" + content + "\r\n"
}

func advCheckInvariants(t *testing.T, res Result, limits Limits) {
	t.Helper()
	limits = limits.withDefaults()
	if len(res.Args) > limits.MaxArgs {
		t.Fatalf("args %d exceed MaxArgs %d", len(res.Args), limits.MaxArgs)
	}
	total := 0
	for _, a := range res.Args {
		if len(a.Name) > limits.MaxNameBytes {
			t.Fatalf("name %d bytes exceeds cap %d", len(a.Name), limits.MaxNameBytes)
		}
		if len(a.Value) > limits.MaxValueBytes {
			t.Fatalf("value %d bytes exceeds cap %d", len(a.Value), limits.MaxValueBytes)
		}
		if len(a.Filename) > limits.MaxValueBytes {
			t.Fatalf("filename %d bytes exceeds cap %d", len(a.Filename), limits.MaxValueBytes)
		}
		total += len(a.Name) + len(a.Value) + len(a.Filename)
	}
	if total > limits.MaxTotalBytes {
		t.Fatalf("total %d bytes exceeds cap %d", total, limits.MaxTotalBytes)
	}
}

func advWantValues(t *testing.T, res Result, name string, want []string) {
	t.Helper()
	if got := res.Values(name); !slices.Equal(got, want) {
		t.Fatalf("Values(%q) = %q, want %q (all args %+v)", name, got, want, res.Args)
	}
}

// --- Semicolon separator escape -------------------------------------------

func TestAdversarialSemicolonSeparators(t *testing.T) {
	// Some frameworks split parameters on ';' as well as '&'. A
	// parameter smuggled after a semicolon must still be inspected.
	t.Run("query", func(t *testing.T) {
		cases := []struct {
			query string
			name  string
			want  []string
		}{
			{"a=1;b=2", "b", []string{"2"}},
			{"a=safe;admin=true", "admin", []string{"true"}},
			{";admin=true", "admin", []string{"true"}},
			{"a=1;", "a", []string{"1"}},
			{"a=1;;b=2", "b", []string{"2"}},
			{"debug;admin=true", "admin", []string{"true"}},
			{"debug;admin=true", "debug", []string{""}},
			{"a=1;b=2;a=3", "a", []string{"1", "3"}}, // order per name kept
			{"a=1;b=%3Cscript%3E", "b", []string{"<script>"}},
		}
		for _, c := range cases {
			res := advExtract(c.query, "", "")
			advWantValues(t, res, c.name, c.want)
			for _, a := range res.Args {
				if a.Source != SourceQuery {
					t.Fatalf("query %q: source = %v, want query", c.query, a.Source)
				}
			}
		}
	})

	t.Run("form body", func(t *testing.T) {
		res := advExtract("", "application/x-www-form-urlencoded", "user=guest;admin=true&x=1")
		advWantValues(t, res, "admin", []string{"true"})
		advWantValues(t, res, "user", []string{"guest"})
		for _, a := range res.Args {
			if a.Source != SourceForm {
				t.Fatalf("source = %v, want form", a.Source)
			}
		}
	})

	t.Run("encoded semicolon does not split", func(t *testing.T) {
		// %3B is data, not a separator: the whole payload stays one
		// value, decoded, so rules see the embedded "y=evil" text.
		res := advExtract("a=x%3By%3Devil&b=2", "", "")
		advWantValues(t, res, "a", []string{"x;y=evil"})
		advWantValues(t, res, "y", nil)
		advWantValues(t, res, "b", []string{"2"})

		// Encoded '&' likewise.
		res = advExtract("a=x%26admin%3Dtrue", "", "")
		advWantValues(t, res, "a", []string{"x&admin=true"})
		advWantValues(t, res, "admin", nil)

		// Double encoding decodes exactly once.
		res = advExtract("a=x%253By", "", "")
		advWantValues(t, res, "a", []string{"x%3By"})

		// Encoded semicolon in a name is part of the name.
		res = advExtract("a%3Bb=1;c=2", "", "")
		advWantValues(t, res, "a;b", []string{"1"})
		advWantValues(t, res, "c", []string{"2"})
	})

	t.Run("bad escape between semicolons", func(t *testing.T) {
		res := advExtract("a=%zz;admin=true;b=%", "", "")
		advWantValues(t, res, "admin", []string{"true"})
		if res.ParseErrors == 0 {
			t.Fatal("expected parse error for bad escapes")
		}
	})

	t.Run("degenerate separators", func(t *testing.T) {
		for _, q := range []string{";;;", "&;&;", ";", "&&&"} {
			if res := advExtract(q, "", ""); len(res.Args) != 0 {
				t.Fatalf("query %q: args = %+v, want none", q, res.Args)
			}
		}
		// Empty names are still surfaced rather than dropped.
		res := advExtract("=x;=y", "", "")
		advWantValues(t, res, "", []string{"x", "y"})
	})
}

// --- JSON: deep nesting, duplicate keys, escapes ---------------------------

func TestAdversarialJSONDeepNesting(t *testing.T) {
	nestObj := func(n int) string {
		return strings.Repeat(`{"a":`, n) + `"leaf"` + strings.Repeat(`}`, n)
	}

	t.Run("at depth cap leaf is visible", func(t *testing.T) {
		res := advExtract("", "application/json", nestObj(DefaultLimits().MaxDepth))
		if res.Truncated || res.ParseErrors != 0 {
			t.Fatalf("res = %+v", res)
		}
		if len(res.Args) != 1 || res.Args[0].Value != "leaf" {
			t.Fatalf("args = %+v", res.Args)
		}
	})

	t.Run("past depth cap leaf is dropped and marked", func(t *testing.T) {
		res := advExtract("", "application/json", nestObj(DefaultLimits().MaxDepth+1))
		if !res.Truncated {
			t.Fatal("depth overflow did not mark truncated")
		}
		if len(res.Args) != 0 {
			t.Fatalf("leaf beyond cap emitted: %+v", res.Args)
		}
	})

	t.Run("sibling after deep subtree still extracted", func(t *testing.T) {
		// The depth-capped subtree must be skipped cleanly, not
		// abort the rest of the document.
		body := `{"deep":` + nestObj(50) + `,"after":"visible"}`
		res := ExtractWithLimits(&core.RequestContext{
			ContentType: "application/json", Body: []byte(body), Headers: http.Header{},
		}, Limits{MaxDepth: 8})
		advWantValues(t, res, "after", []string{"visible"})
		if !res.Truncated {
			t.Fatal("expected truncated")
		}
		for _, a := range res.Args {
			if a.Value == "leaf" {
				t.Fatalf("deep leaf emitted: %+v", res.Args)
			}
		}
	})

	t.Run("extreme array nesting is bounded", func(t *testing.T) {
		for _, n := range []int{5000, 20000, 100000} {
			body := strings.Repeat("[", n) + `"x"` + strings.Repeat("]", n)
			res := advExtract("", "application/json", body)
			if !res.Truncated {
				t.Fatalf("n=%d: not truncated", n)
			}
			if len(res.Args) != 0 {
				t.Fatalf("n=%d: args = %+v", n, res.Args)
			}
			advCheckInvariants(t, res, Limits{})
		}
	})

	t.Run("wide array hits arg cap", func(t *testing.T) {
		var b strings.Builder
		b.WriteByte('[')
		for i := 0; i < 2000; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%d", i)
		}
		b.WriteByte(']')
		res := advExtract("", "application/json", b.String())
		if len(res.Args) != DefaultLimits().MaxArgs || !res.Truncated {
			t.Fatalf("args=%d truncated=%v", len(res.Args), res.Truncated)
		}
	})
}

func TestAdversarialJSONDuplicateKeys(t *testing.T) {
	// Last-key-wins parsers upstream vs first-key-wins elsewhere is
	// a classic smuggling gap: every occurrence must be inspected,
	// in document order.
	t.Run("top level order preserved", func(t *testing.T) {
		res := advExtract("", "application/json", `{"role":"guest","role":"admin","role":"root"}`)
		advWantValues(t, res, "role", []string{"guest", "admin", "root"})
	})

	t.Run("nested and repeated objects", func(t *testing.T) {
		res := advExtract("", "application/json",
			`{"u":{"id":1,"id":2},"u":{"id":3}}`)
		advWantValues(t, res, "u.id", []string{"1", "2", "3"})
	})

	t.Run("unicode-escaped key is the same key", func(t *testing.T) {
		res := advExtract("", "application/json", `{"admin":false,"\u0061dmin":true}`)
		advWantValues(t, res, "admin", []string{"false", "true"})
	})

	t.Run("null does not shadow a later value", func(t *testing.T) {
		res := advExtract("", "application/json", `{"a":null,"a":"evil"}`)
		advWantValues(t, res, "a", []string{"evil"})
		res = advExtract("", "application/json", `{"a":"evil","a":null}`)
		advWantValues(t, res, "a", []string{"evil"})
	})

	t.Run("mixed types under one key", func(t *testing.T) {
		res := advExtract("", "application/json", `{"a":1,"a":"two","a":true,"a":[3],"a":{"b":4}}`)
		advWantValues(t, res, "a", []string{"1", "two", "true"})
		advWantValues(t, res, "a[0]", []string{"3"})
		advWantValues(t, res, "a.b", []string{"4"})
	})

	t.Run("path collisions keep both values", func(t *testing.T) {
		// A literal dotted key and a nested path flatten to the same
		// name; neither may swallow the other.
		res := advExtract("", "application/json", `{"a.b":"flat","a":{"b":"nested"}}`)
		advWantValues(t, res, "a.b", []string{"flat", "nested"})
		res = advExtract("", "application/json", `{"a[0]":"flat","a":["nested"]}`)
		advWantValues(t, res, "a[0]", []string{"flat", "nested"})
	})
}

func TestAdversarialJSONEscapesAndScalars(t *testing.T) {
	res := advExtract("", "application/json",
		`{"xss":"\u003cscript\u003e","slash":"a\/b","ws":"a\nb\tc",`+
			`"emoji":"\ud83d\ude00","big":1e999,"negzero":-0}`)
	advWantValues(t, res, "xss", []string{"<script>"})
	advWantValues(t, res, "slash", []string{"a/b"})
	advWantValues(t, res, "ws", []string{"a\nb\tc"})
	advWantValues(t, res, "emoji", []string{"\U0001F600"})
	advWantValues(t, res, "big", []string{"1e999"}) // number kept verbatim
	advWantValues(t, res, "negzero", []string{"-0"})

	// Lone surrogate and invalid UTF-8 degrade to U+FFFD, not a crash.
	res = advExtract("", "application/json", `{"a":"\ud800x"}`)
	if got := res.Get("a"); !strings.HasPrefix(got, "�") {
		t.Fatalf("lone surrogate = %q", got)
	}
	res = advExtract("", "application/json", "{\"a\":\"\xff\xfe\"}")
	if got := res.Get("a"); got == "" || utf8.ValidString(got) == false {
		t.Fatalf("invalid utf8 = %q", got)
	}

	// Top-level scalars are inspectable under the empty path.
	for body, want := range map[string]string{
		`"hello"`: "hello", `42`: "42", `true`: "true",
	} {
		res := advExtract("", "application/json", body)
		advWantValues(t, res, "", []string{want})
	}
	for _, body := range []string{`null`, `{}`, `[]`, `{"a":{},"b":[]}`} {
		res := advExtract("", "application/json", body)
		if len(res.Args) != 0 || res.ParseErrors != 0 {
			t.Fatalf("body %s: res = %+v", body, res)
		}
	}

	// Malformed tails keep what was complete and record the error.
	partials := []struct{ body, name, want string }{
		{`{"a":"ok","b":`, "a", "ok"},
		{`{"a":"ok","b":NaN}`, "a", "ok"},
		{`{"a":"ok",}`, "a", "ok"},
		{`["one","two",]`, "[1]", "two"},
		{`{"a":"unterminated`, "", ""},
	}
	for _, p := range partials {
		res := advExtract("", "application/json", p.body)
		if res.ParseErrors == 0 {
			t.Fatalf("body %s: expected parse error", p.body)
		}
		if p.name != "" {
			advWantValues(t, res, p.name, []string{p.want})
		}
	}
	for _, body := range []string{`{'a':1}`, `{a:1}`, `+1`, `.5`, "\xef\xbb\xbf{\"a\":1}"} {
		res := advExtract("", "application/json", body)
		if res.ParseErrors == 0 || len(res.Args) != 0 {
			t.Fatalf("body %q: res = %+v", body, res)
		}
	}

	// Known gap: a second JSON document after the first is not
	// inspected (and not flagged). Pinned so a fix is deliberate.
	res = advExtract("", "application/json", `{"a":1} {"b":2}`)
	advWantValues(t, res, "a", []string{"1"})
	advWantValues(t, res, "b", nil)
}

// --- Multipart: raw filenames and structure --------------------------------

func TestAdversarialMultipartRawFilenames(t *testing.T) {
	// The filename itself is the signal (traversal, webshell
	// extension): it must surface byte-for-byte, never basename-
	// stripped, and file contents must not leak into Value.
	cases := []struct{ disposition, want string }{
		{`form-data; name="f"; filename="../../evil.php"`, "../../evil.php"},
		{`form-data; name="f"; filename="..\..\evil.php"`, `..\..\evil.php`},
		{`form-data; name="f"; filename="....//....//evil.php"`, "....//....//evil.php"},
		{`form-data; name="f"; filename="/etc/passwd"`, "/etc/passwd"},
		{`form-data; name="f"; filename="C:\fakepath\shell.aspx"`, `C:\fakepath\shell.aspx`},
		{`form-data; name="f"; filename="a;b.php"`, "a;b.php"},
		{`form-data; name="f"; filename="a\"b.php"`, `a"b.php`},
		{`form-data; name="f"; filename="evil.php%00.jpg"`, "evil.php%00.jpg"},
		{`form-data; name="f"; filename=" evil.php "`, " evil.php "},
		{`form-data; name="f"; filename="报告.php"`, "报告.php"},
		// RFC 5987 filename* is decoded, and wins over filename.
		{`form-data; name="f"; filename*=UTF-8''%2e%2e%2fevil.php`, "../evil.php"},
		{`form-data; name="f"; filename="plain.php"; filename*=UTF-8''star.php`, "star.php"},
	}
	for _, c := range cases {
		res := advMultipart(advPart(c.disposition, "FILE-CONTENTS") + "--B--\r\n")
		if len(res.Args) != 1 {
			t.Fatalf("%s: args = %+v", c.disposition, res.Args)
		}
		a := res.Args[0]
		if a.Name != "f" || a.Value != c.want || a.Filename != c.want || a.Source != SourceMultipart {
			t.Fatalf("%s: arg = %+v, want filename %q", c.disposition, a, c.want)
		}
		if strings.Contains(a.Value, "FILE-CONTENTS") {
			t.Fatalf("%s: file contents leaked into value", c.disposition)
		}
	}
}

func TestAdversarialMultipartStructure(t *testing.T) {
	t.Run("empty filename is a field", func(t *testing.T) {
		res := advMultipart(advPart(`form-data; name="f"; filename=""`, "fieldvalue") + "--B--\r\n")
		advWantValues(t, res, "f", []string{"fieldvalue"})
		if res.Args[0].Filename != "" {
			t.Fatalf("arg = %+v", res.Args[0])
		}
	})

	t.Run("missing name and missing disposition still surface", func(t *testing.T) {
		res := advMultipart(advPart(`form-data; filename="noname.php"`, "DATA") + "--B--\r\n")
		if len(res.Args) != 1 || res.Args[0].Filename != "noname.php" {
			t.Fatalf("args = %+v", res.Args)
		}
		res = advMultipart("--B\r\nX-Custom: 1\r\n\r\nv\r\n--B--\r\n")
		advWantValues(t, res, "", []string{"v"})
	})

	t.Run("duplicate fields and files keep order", func(t *testing.T) {
		body := advPart(`form-data; name="f"`, "one") +
			advPart(`form-data; name="f"; filename="a.php"`, "DATA") +
			advPart(`form-data; name="f"`, "two") + "--B--\r\n"
		res := advMultipart(body)
		advWantValues(t, res, "f", []string{"one", "a.php", "two"})
	})

	t.Run("quoted name containing semicolon", func(t *testing.T) {
		res := advMultipart(advPart(`form-data; name="a;b"`, "v") + "--B--\r\n")
		advWantValues(t, res, "a;b", []string{"v"})
	})

	t.Run("preamble epilogue and LF-only", func(t *testing.T) {
		res := advMultipart("preamble junk\r\n" + advPart(`form-data; name="f"`, "v") + "--B--\r\nepilogue")
		advWantValues(t, res, "f", []string{"v"})
		res = advMultipart("--B\nContent-Disposition: form-data; name=\"f\"\n\nlfvalue\n--B--\n")
		advWantValues(t, res, "f", []string{"lfvalue"})
	})

	t.Run("missing closing boundary keeps partial", func(t *testing.T) {
		res := advMultipart(advPart(`form-data; name="f"`, "v"))
		advWantValues(t, res, "f", []string{"v"})
		if res.ParseErrors == 0 {
			t.Fatal("expected parse error for unterminated multipart")
		}
	})

	t.Run("boundary mismatch extracts nothing", func(t *testing.T) {
		res := advExtract("", "multipart/form-data; boundary=NOPE",
			advPart(`form-data; name="f"`, "v")+"--B--\r\n")
		if len(res.Args) != 0 || res.ParseErrors == 0 {
			t.Fatalf("res = %+v", res)
		}
	})

	t.Run("quoted boundary parameter", func(t *testing.T) {
		res := advExtract("", `multipart/form-data; boundary="B"`,
			advPart(`form-data; name="f"`, "v")+"--B--\r\n")
		advWantValues(t, res, "f", []string{"v"})
	})

	t.Run("fake boundary inside value does not split part", func(t *testing.T) {
		body := advPart(`form-data; name="f"`, "before\r\n--BX\r\nafter") +
			advPart(`form-data; name="g"`, "visible") + "--B--\r\n"
		res := advMultipart(body)
		if got := res.Get("f"); !strings.Contains(got, "before") || !strings.Contains(got, "after") {
			t.Fatalf("f = %q", got)
		}
		advWantValues(t, res, "g", []string{"visible"})
	})

	t.Run("huge file part does not hide following field", func(t *testing.T) {
		body := advPart(`form-data; name="f"; filename="x.php"`, strings.Repeat("A", 20000)) +
			advPart(`form-data; name="after"`, "visible") + "--B--\r\n"
		res := ExtractWithLimits(&core.RequestContext{
			ContentType: "multipart/form-data; boundary=B",
			Body:        []byte(body), Headers: http.Header{},
		}, Limits{MaxValueBytes: 16})
		advWantValues(t, res, "f", []string{"x.php"})
		advWantValues(t, res, "after", []string{"visible"})
	})

	t.Run("huge field truncates and following field survives", func(t *testing.T) {
		body := advPart(`form-data; name="f"`, strings.Repeat("A", 20000)) +
			advPart(`form-data; name="after"`, "visible") + "--B--\r\n"
		res := ExtractWithLimits(&core.RequestContext{
			ContentType: "multipart/form-data; boundary=B",
			Body:        []byte(body), Headers: http.Header{},
		}, Limits{MaxValueBytes: 16})
		if got := res.Get("f"); len(got) != 16 || !res.Truncated {
			t.Fatalf("f len=%d truncated=%v", len(got), res.Truncated)
		}
		advWantValues(t, res, "after", []string{"visible"})
	})
}

// --- XML: entities, XXE, structure ------------------------------------------

func TestAdversarialXMLEntities(t *testing.T) {
	t.Run("predefined and numeric entities decode", func(t *testing.T) {
		res := advExtract("", "application/xml",
			`<a b="&quot;&lt;&#60;" c='&apos;'>&lt;script&gt; &amp; &#60;&#x3c;</a>`)
		advWantValues(t, res, "a@b", []string{`"<<`})
		advWantValues(t, res, "a@c", []string{"'"})
		advWantValues(t, res, "a", []string{"<script> & <<"})
	})

	t.Run("CDATA is literal text", func(t *testing.T) {
		res := advExtract("", "application/xml",
			`<a><![CDATA[<script>alert(1)</script>]]></a>`)
		advWantValues(t, res, "a", []string{"<script>alert(1)</script>"})
	})

	t.Run("bare ampersand and unknown entity survive", func(t *testing.T) {
		res := advExtract("", "application/xml", `<a>fish & chips &nosuchentity;</a>`)
		advWantValues(t, res, "a", []string{"fish & chips &nosuchentity;"})
	})

	t.Run("internal entities are not expanded", func(t *testing.T) {
		// No DTD expansion means no billion-laughs amplification;
		// the unexpanded reference stays visible to rules.
		body := `<?xml version="1.0"?>` +
			`<!DOCTYPE lolz [<!ENTITY lol "lollollollollollollollollol">` +
			`<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">` +
			`<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>` +
			`<a>&lol3;</a>`
		res := advExtract("", "application/xml", body)
		advWantValues(t, res, "a", []string{"&lol3;"})
		advCheckInvariants(t, res, Limits{})
	})

	t.Run("external entity is never fetched", func(t *testing.T) {
		body := `<?xml version="1.0"?>` +
			`<!DOCTYPE a [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` +
			`<a>&xxe;</a>`
		res := advExtract("", "application/xml", body)
		advWantValues(t, res, "a", []string{"&xxe;"})
		for _, a := range res.Args {
			if strings.Contains(a.Value, "root:") {
				t.Fatalf("XXE expanded: %+v", a)
			}
		}
	})
}

func TestAdversarialXMLStructure(t *testing.T) {
	t.Run("comment and PI cannot smuggle elements", func(t *testing.T) {
		res := advExtract("", "application/xml",
			`<!-- <evil>payload</evil> --><?pi <evil2>x</evil2>?><a>ok</a>`)
		advWantValues(t, res, "a", []string{"ok"})
		for _, a := range res.Args {
			if strings.Contains(a.Name, "evil") || strings.Contains(a.Value, "payload") {
				t.Fatalf("comment/PI leaked: %+v", res.Args)
			}
		}
	})

	t.Run("namespaces reduce to local names", func(t *testing.T) {
		res := advExtract("", "application/xml",
			`<x:order xmlns:x="urn:e" x:id="1"><x:item>v</x:item></x:order>`)
		advWantValues(t, res, "order@id", []string{"1"})
		advWantValues(t, res, "order.item", []string{"v"})
	})

	t.Run("multiple roots and stray text", func(t *testing.T) {
		res := advExtract("", "application/xml", `<a>1</a><b>2</b>`)
		advWantValues(t, res, "a", []string{"1"})
		advWantValues(t, res, "b", []string{"2"})
		// Known gap: text before the root element is not discarded;
		// it is prepended to the first element's text.
		res = advExtract("", "application/xml", `junk<a>1</a>`)
		advWantValues(t, res, "a", []string{"junk1"})
	})

	t.Run("mismatched tags keep partial", func(t *testing.T) {
		res := advExtract("", "application/xml", `<a><b>one</a>two</b>`)
		advWantValues(t, res, "a.b", []string{"one"})
		if res.ParseErrors == 0 {
			t.Fatal("expected parse error")
		}
	})

	t.Run("duplicate elements keep order", func(t *testing.T) {
		res := advExtract("", "application/xml",
			`<r><i>1</i><i>2</i><i>3</i></r>`)
		advWantValues(t, res, "r.i", []string{"1", "2", "3"})
	})

	t.Run("deep nesting truncates path, leaf still seen", func(t *testing.T) {
		body := strings.Repeat("<a>", 100) + "leaf" + strings.Repeat("</a>", 100)
		res := ExtractWithLimits(&core.RequestContext{
			ContentType: "application/xml", Body: []byte(body), Headers: http.Header{},
		}, Limits{MaxDepth: 8})
		if !res.Truncated {
			t.Fatal("expected truncated")
		}
		found := false
		for _, a := range res.Args {
			if a.Value == "leaf" {
				found = true
			}
			if len(a.Name) > DefaultLimits().MaxNameBytes {
				t.Fatalf("name %d bytes over cap", len(a.Name))
			}
		}
		if !found {
			t.Fatalf("deep leaf missing: %+v", res.Args)
		}
	})

	t.Run("huge text and attribute truncate to cap", func(t *testing.T) {
		body := `<a b="` + strings.Repeat("B", 5000) + `">` +
			strings.Repeat("T", 5000) + `</a>`
		res := ExtractWithLimits(&core.RequestContext{
			ContentType: "application/xml", Body: []byte(body), Headers: http.Header{},
		}, Limits{MaxValueBytes: 64})
		if !res.Truncated {
			t.Fatal("expected truncated")
		}
		for _, a := range res.Args {
			if len(a.Value) > 64 {
				t.Fatalf("arg %+v over cap", a)
			}
		}
	})
}

// --- Cookies -----------------------------------------------------------------

func TestAdversarialCookies(t *testing.T) {
	t.Run("duplicates across headers keep order", func(t *testing.T) {
		res := advCookies("role=guest; x=1", "role=admin")
		advWantValues(t, res, "role", []string{"guest", "admin"})
		for _, a := range res.Args {
			if a.Source != SourceCookie {
				t.Fatalf("source = %v, want cookie", a.Source)
			}
		}
	})

	t.Run("equals signs inside value", func(t *testing.T) {
		res := advCookies("token=abc==; data=a=b=c")
		advWantValues(t, res, "token", []string{"abc=="})
		advWantValues(t, res, "data", []string{"a=b=c"})
	})

	t.Run("decoding rules", func(t *testing.T) {
		res := advCookies(`plus=a+b; encoded=%3Cscript%3E; bad=%zz; quoted="dark mode"; esc="a\"b"; single='x'; single2='xy'`)
		advWantValues(t, res, "plus", []string{"a+b"}) // '+' is literal in cookies
		advWantValues(t, res, "encoded", []string{"<script>"})
		advWantValues(t, res, "bad", []string{"%zz"}) // bad escape stays literal
		advWantValues(t, res, "quoted", []string{"dark mode"})
		advWantValues(t, res, "esc", []string{`a"b`})
		advWantValues(t, res, "single", []string{"x"}) // strconv.Unquote eats rune quotes
		advWantValues(t, res, "single2", []string{"'xy'"})
	})

	t.Run("encoded semicolon does not split", func(t *testing.T) {
		res := advCookies("a=x%3Badmin%3Dtrue; b=2")
		advWantValues(t, res, "a", []string{"x;admin=true"})
		advWantValues(t, res, "admin", nil)
		advWantValues(t, res, "b", []string{"2"})
	})

	t.Run("quoted semicolon cannot hide a parameter", func(t *testing.T) {
		// Splitting is naive about quotes, which over-approximates:
		// the smuggled pair surfaces as its own cookie.
		res := advCookies(`a="x;admin=true"; b=2`)
		if got := res.Values("admin"); len(got) != 1 || !strings.HasPrefix(got[0], "true") {
			t.Fatalf("admin = %q (args %+v)", got, res.Args)
		}
		advWantValues(t, res, "b", []string{"2"})
	})

	t.Run("degenerate pairs skipped, rest survive", func(t *testing.T) {
		res := advCookies("  spaced = value ; noequals; =noname; empty=; last=1")
		advWantValues(t, res, "spaced", []string{"value"})
		advWantValues(t, res, "empty", []string{""})
		advWantValues(t, res, "last", []string{"1"})
		advWantValues(t, res, "noequals", nil)
	})

	t.Run("comma does not split and names are case sensitive", func(t *testing.T) {
		res := advCookies("a=x,y; Session=upper; session=lower; $Version=1")
		advWantValues(t, res, "a", []string{"x,y"})
		advWantValues(t, res, "Session", []string{"upper"})
		advWantValues(t, res, "session", []string{"lower"})
		advWantValues(t, res, "$Version", []string{"1"})
	})
}

// --- Content-Type sniffing ----------------------------------------------------

func TestAdversarialContentTypeSniffing(t *testing.T) {
	cases := []struct {
		ct, body, name, want string
		source               Source
	}{
		// Missing / generic types fall back to body shape.
		{"", `{"k":"v"}`, "k", "v", SourceJSON},
		{"text/plain", `{"k":"v"}`, "k", "v", SourceJSON},
		{"application/octet-stream", `[1,2]`, "[1]", "2", SourceJSON},
		{"", " \t\r\n {\"k\":\"v\"}", "k", "v", SourceJSON},
		{"text/plain", `<a><b>v</b></a>`, "a.b", "v", SourceXML},
		{"text/html", `<svg><script>alert(1)</script></svg>`, "svg.script", "alert(1)", SourceXML},
		{"", "k=v;admin=true", "admin", "true", SourceForm},
		// Vendor suffixes and case/parameter noise.
		{"application/ld+json", `{"k":"v"}`, "k", "v", SourceJSON},
		{"image/svg+xml", `<svg><script>alert(1)</script></svg>`, "svg.script", "alert(1)", SourceXML},
		{"Application/JSON; Charset=UTF-8", `{"k":"v"}`, "k", "v", SourceJSON},
		{"application/json; charset", `{"k":"v"}`, "k", "v", SourceJSON}, // junk param salvaged
		{"application/json;;;", `{"k":"v"}`, "k", "v", SourceJSON},
		{"application/x-www-form-urlencoded;charset=UTF-8", "k=v", "k", "v", SourceForm},
	}
	for _, c := range cases {
		res := advExtract("", c.ct, c.body)
		advWantValues(t, res, c.name, []string{c.want})
		for _, a := range res.Args {
			if a.Name == c.name && a.Source != c.source {
				t.Fatalf("ct %q body %q: source = %v, want %v", c.ct, c.body, a.Source, c.source)
			}
		}
	}

	t.Run("no recognisable shape extracts nothing", func(t *testing.T) {
		for _, body := range []string{"hello;world", "\x00\xff\xfe binary garbage", "just words"} {
			res := advExtract("", "", body)
			if len(res.Args) != 0 || res.ParseErrors != 0 {
				t.Fatalf("body %q: res = %+v", body, res)
			}
		}
	})

	t.Run("declared type wins over shape", func(t *testing.T) {
		// JSON declared, form sent: parse error, no silent fallback
		// that would let the two parsers disagree unnoticed.
		res := advExtract("", "application/json", "a=1&b=2")
		if len(res.Args) != 0 || res.ParseErrors == 0 {
			t.Fatalf("res = %+v", res)
		}
		// Form declared, JSON sent: the payload still surfaces
		// (as a form name) instead of vanishing.
		res = advExtract("", "application/x-www-form-urlencoded", `{"a":"<script>"}`)
		found := false
		for _, a := range res.Args {
			if strings.Contains(a.Name, "<script>") {
				found = true
			}
		}
		if !found {
			t.Fatalf("json payload hidden by form type: %+v", res.Args)
		}
		// Multipart declared without boundary: no sniff fallback.
		res = advExtract("", "multipart/form-data", `{"k":"v"}`)
		if len(res.Args) != 0 || res.ParseErrors == 0 {
			t.Fatalf("res = %+v", res)
		}
	})

	t.Run("header fallback and precedence", func(t *testing.T) {
		res := Extract(&core.RequestContext{
			Body:    []byte(`{"a":1}`),
			Headers: http.Header{"Content-Type": {"application/json"}},
		})
		advWantValues(t, res, "a", []string{"1"})
		// Explicit ContentType field beats a conflicting header.
		res = Extract(&core.RequestContext{
			ContentType: "text/plain",
			Body:        []byte(`{"a":1}`),
			Headers:     http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		})
		advWantValues(t, res, "a", []string{"1"})
	})

	t.Run("BOM defeats sniffing (known gap)", func(t *testing.T) {
		res := advExtract("", "", "\xef\xbb\xbf{\"a\":1}")
		if len(res.Args) != 0 {
			t.Fatalf("BOM body now extracted, update this test: %+v", res.Args)
		}
	})
}

// --- Bounded truncation ---------------------------------------------------------

func TestAdversarialBoundedTruncation(t *testing.T) {
	extract := func(limits Limits, query, ct, body string) Result {
		return ExtractWithLimits(&core.RequestContext{
			Query: query, ContentType: ct, Body: []byte(body), Headers: http.Header{},
		}, limits)
	}

	t.Run("exact caps do not truncate, one over does", func(t *testing.T) {
		limits := Limits{MaxNameBytes: 4, MaxValueBytes: 8}
		res := extract(limits, "abcd=12345678", "", "")
		if res.Truncated {
			t.Fatalf("exact-cap arg marked truncated: %+v", res)
		}
		res = extract(limits, "abcde=123456789", "", "")
		if !res.Truncated || len(res.Args) != 1 ||
			len(res.Args[0].Name) != 4 || len(res.Args[0].Value) != 8 {
			t.Fatalf("res = %+v", res)
		}
	})

	t.Run("name truncation collisions keep both args", func(t *testing.T) {
		res := extract(Limits{MaxNameBytes: 4}, "prefixA=1&prefixB=2", "", "")
		advWantValues(t, res, "pref", []string{"1", "2"})
		if !res.Truncated {
			t.Fatal("expected truncated")
		}
	})

	t.Run("arg count cap", func(t *testing.T) {
		q := "a=1&b=2&c=3&d=4"
		res := extract(Limits{MaxArgs: 4}, q, "", "")
		if len(res.Args) != 4 || res.Truncated {
			t.Fatalf("res = %+v", res)
		}
		res = extract(Limits{MaxArgs: 3}, q, "", "")
		if len(res.Args) != 3 || !res.Truncated {
			t.Fatalf("res = %+v", res)
		}
	})

	t.Run("total bytes cap", func(t *testing.T) {
		// Two 6-byte args exactly fill 12; the third is dropped.
		res := extract(Limits{MaxTotalBytes: 12}, "aa=1111&bb=2222&cc=3333", "", "")
		if len(res.Args) != 2 || !res.Truncated {
			t.Fatalf("res = %+v", res)
		}
		// A first arg larger than the whole budget yields nothing,
		// but still reports truncation.
		res = extract(Limits{MaxTotalBytes: 4}, "longname=longvalue", "", "")
		if len(res.Args) != 0 || !res.Truncated {
			t.Fatalf("res = %+v", res)
		}
	})

	t.Run("multipart filename counts toward total twice", func(t *testing.T) {
		body := advPart(`form-data; name="f"; filename="x.php"`, "DATA") + "--B--\r\n"
		exact := len("f") + 2*len("x.php") // Value and Filename both hold it
		res := extract(Limits{MaxTotalBytes: exact}, "", "multipart/form-data; boundary=B", body)
		if len(res.Args) != 1 || res.Truncated {
			t.Fatalf("exact total: res = %+v", res)
		}
		res = extract(Limits{MaxTotalBytes: exact - 1}, "", "multipart/form-data; boundary=B", body)
		if len(res.Args) != 0 || !res.Truncated {
			t.Fatalf("one under total: res = %+v", res)
		}
	})

	t.Run("long filename truncates in both fields", func(t *testing.T) {
		long := strings.Repeat("a", 100) + ".php"
		body := advPart(`form-data; name="f"; filename="`+long+`"`, "DATA") + "--B--\r\n"
		res := extract(Limits{MaxValueBytes: 16}, "", "multipart/form-data; boundary=B", body)
		if len(res.Args) != 1 || len(res.Args[0].Value) != 16 ||
			len(res.Args[0].Filename) != 16 || !res.Truncated {
			t.Fatalf("res = %+v", res)
		}
	})

	t.Run("zero and negative limits take defaults", func(t *testing.T) {
		var q strings.Builder
		for i := 0; i < 600; i++ {
			fmt.Fprintf(&q, "k%d=v&", i)
		}
		for _, limits := range []Limits{{}, {MaxArgs: -5, MaxValueBytes: -1}} {
			res := extract(limits, q.String(), "", "")
			if len(res.Args) != DefaultLimits().MaxArgs || !res.Truncated {
				t.Fatalf("limits %+v: args=%d truncated=%v", limits, len(res.Args), res.Truncated)
			}
		}
		res := extract(Limits{}, "a="+strings.Repeat("v", 9000), "", "")
		if got := len(res.Get("a")); got != DefaultLimits().MaxValueBytes || !res.Truncated {
			t.Fatalf("value len=%d truncated=%v", got, res.Truncated)
		}
	})

	t.Run("truncation may split a UTF-8 rune but stays bounded", func(t *testing.T) {
		res := extract(Limits{MaxValueBytes: 5}, "a="+strings.Repeat("é", 10), "", "")
		if got := len(res.Get("a")); got != 5 || !res.Truncated {
			t.Fatalf("value len=%d truncated=%v", got, res.Truncated)
		}
	})

	t.Run("many cookies hit the arg cap", func(t *testing.T) {
		var pairs []string
		for i := 0; i < 50; i++ {
			pairs = append(pairs, fmt.Sprintf("c%d=v", i))
		}
		res := ExtractWithLimits(&core.RequestContext{
			Headers: http.Header{"Cookie": {strings.Join(pairs, "; ")}},
		}, Limits{MaxArgs: 10})
		if len(res.Args) != 10 || !res.Truncated {
			t.Fatalf("res args=%d truncated=%v", len(res.Args), res.Truncated)
		}
	})

	t.Run("clean input is neither truncated nor erroneous", func(t *testing.T) {
		res := advExtract("a=1;b=2", "application/json", `{"x":[1,2]}`)
		if res.Truncated || res.ParseErrors != 0 {
			t.Fatalf("res = %+v", res)
		}
	})
}

// --- Malformed input must never panic -------------------------------------------

func TestAdversarialMalformedNoPanic(t *testing.T) {
	bodies := []string{
		"", "\x00", "\x00\xff\xfe\xfd", strings.Repeat("\x00", 4096),
		"{", "}", "[", "]", `{"a"`, `{"a":}`, `{"a":1`, "[1,,2]",
		"<", ">", "<a", "</a>", "<a></b></c>", "<a b=>", "<a b='x>",
		"<?xml", "<!DOCTYPE", "<![CDATA[unterminated", "&amp", "&#xZZ;",
		"a=%", "a=%2", "a=%zz;b=%zz", "===", ";;;===;;;", "%00=%00",
		"--B", "--B\r\n\r\n", "--B--", "--B\r\nContent-Disposition:",
		"--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n" + strings.Repeat("A", 20000),
		strings.Repeat("{", 2000), strings.Repeat("<a>", 2000),
		strings.Repeat(`{"a":`, 2000), strings.Repeat("&", 2000),
		`{"a":"` + strings.Repeat(`\u00`, 1000) + `"}`,
		"<a>" + strings.Repeat("&lol;", 2000) + "</a>",
		"\xef\xbb\xbf", "\xff\xfe{\x00\"\x00a\x00\"\x00:\x001\x00}",
	}
	contentTypes := []string{
		"", "application/json", "application/xml", "text/xml",
		"application/x-www-form-urlencoded", "multipart/form-data; boundary=B",
		"multipart/form-data", "text/plain", "application/vnd.x+json",
		";;;", "application/json; boundary=", "\x00\xff",
	}
	small := Limits{MaxArgs: 16, MaxNameBytes: 32, MaxValueBytes: 64, MaxTotalBytes: 512, MaxDepth: 4}
	for _, ct := range contentTypes {
		for _, body := range bodies {
			for _, limits := range []Limits{{}, small} {
				res := ExtractWithLimits(&core.RequestContext{
					Query:       body, // hostile query too
					ContentType: ct,
					Body:        []byte(body),
					Headers:     http.Header{"Cookie": {body}},
				}, limits)
				advCheckInvariants(t, res, limits)
			}
		}
	}

	t.Run("every truncation of a valid document", func(t *testing.T) {
		docs := []struct{ ct, body string }{
			{"application/json", `{"user":{"name":"alice","tags":["x","y"]},"n":42}`},
			{"application/xml", `<order id="A-1"><item sku="x">widget &amp; co</item></order>`},
			{"multipart/form-data; boundary=B",
				advPart(`form-data; name="f"; filename="../../evil.php"`, "DATA") +
					advPart(`form-data; name="g"`, "value") + "--B--\r\n"},
			{"application/x-www-form-urlencoded", "a=1;b=%3Cscript%3E&c=hello+world"},
		}
		for _, doc := range docs {
			for i := 0; i <= len(doc.body); i++ {
				res := advExtract("", doc.ct, doc.body[:i])
				advCheckInvariants(t, res, Limits{})
			}
		}
	})

	t.Run("deterministic random bytes", func(t *testing.T) {
		// Fixed-seed LCG: reproducible fuzzing without a fuzz corpus.
		state := uint32(0x9e3779b9)
		next := func() byte {
			state = state*1664525 + 1013904223
			return byte(state >> 24)
		}
		alphabet := []byte("{}[]<>=&;\"'/%ab \r\n\x00\xff")
		for iter := 0; iter < 2000; iter++ {
			n := int(next()) * 4
			buf := make([]byte, n)
			for i := range buf {
				if next()%2 == 0 {
					buf[i] = alphabet[int(next())%len(alphabet)]
				} else {
					buf[i] = next()
				}
			}
			ct := contentTypes[int(next())%len(contentTypes)]
			res := ExtractWithLimits(&core.RequestContext{
				Query:       string(buf),
				ContentType: ct,
				Body:        buf,
				Headers:     http.Header{"Cookie": {string(buf)}},
			}, small)
			advCheckInvariants(t, res, small)
		}
	})

	t.Run("nil and zero contexts", func(t *testing.T) {
		if res := Extract(nil); len(res.Args) != 0 {
			t.Fatalf("nil rc: %+v", res)
		}
		if res := ExtractWithLimits(nil, small); len(res.Args) != 0 {
			t.Fatalf("nil rc with limits: %+v", res)
		}
		if res := Extract(&core.RequestContext{}); len(res.Args) != 0 {
			t.Fatalf("zero rc: %+v", res)
		}
	})
}
