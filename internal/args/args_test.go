package args

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func rc(query, contentType string, body string) *core.RequestContext {
	return &core.RequestContext{
		Query:       query,
		ContentType: contentType,
		Body:        []byte(body),
		Headers:     http.Header{},
	}
}

func TestQueryExtraction(t *testing.T) {
	res := Extract(rc("b=2&a=hello+world&a=%3Cscript%3E&empty=&flag", "", ""))
	if got := res.Values("a"); len(got) != 2 || got[0] != "hello world" || got[1] != "<script>" {
		t.Fatalf("a = %q", got)
	}
	if res.Get("b") != "2" || res.Get("empty") != "" || res.Get("flag") != "" {
		t.Fatalf("unexpected args: %+v", res.Args)
	}
	for _, a := range res.Args {
		if a.Source != SourceQuery {
			t.Fatalf("source = %v, want query", a.Source)
		}
	}
}

func TestQuerySemicolonAndBadEscape(t *testing.T) {
	// Semicolon-separated pairs must not vanish; a bad escape must
	// not take the whole query down with it.
	res := Extract(rc("a=1;b=2&c=%zz&d=4", "", ""))
	if res.Get("a") != "1" || res.Get("b") != "2" || res.Get("d") != "4" {
		t.Fatalf("args = %+v", res.Args)
	}
	if res.ParseErrors == 0 {
		t.Fatal("expected a recorded parse error for %zz")
	}
}

func TestURLEncodedBody(t *testing.T) {
	res := Extract(rc("", "application/x-www-form-urlencoded; charset=UTF-8",
		"user=admin&pass=p%40ss+word&user=second"))
	if got := res.Values("user"); len(got) != 2 || got[1] != "second" {
		t.Fatalf("user = %q", got)
	}
	if res.Get("pass") != "p@ss word" {
		t.Fatalf("pass = %q", res.Get("pass"))
	}
	if res.Args[0].Source != SourceForm {
		t.Fatalf("source = %v, want form", res.Args[0].Source)
	}
}

func TestJSONFlattening(t *testing.T) {
	body := `{"user":{"name":"alice","tags":["x","y"],"age":30,"admin":false,"nick":null},
		"items":[{"id":1},{"id":2}],"score":1.5e3,"dup":1,"dup":2}`
	res := Extract(rc("", "application/json", body))
	want := map[string]string{
		"user.name":    "alice",
		"user.tags[0]": "x",
		"user.tags[1]": "y",
		"user.age":     "30",
		"user.admin":   "false",
		"items[0].id":  "1",
		"items[1].id":  "2",
		"score":        "1.5e3",
	}
	for name, value := range want {
		if got := res.Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
	if got := res.Values("dup"); len(got) != 2 {
		t.Errorf("duplicate keys lost: %q", got)
	}
	if got := res.Values("user.nick"); len(got) != 0 {
		t.Errorf("null leaf emitted: %q", got)
	}
	if res.ParseErrors != 0 {
		t.Errorf("parse errors = %d", res.ParseErrors)
	}
}

func TestJSONTopLevelArrayAndVendorType(t *testing.T) {
	res := Extract(rc("", "application/vnd.api+json", `["a", 42]`))
	if res.Get("[0]") != "a" || res.Get("[1]") != "42" {
		t.Fatalf("args = %+v", res.Args)
	}
}

func TestJSONTrailingDataAttribution(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		errors       int
	}{
		{"second value", `{"id":2}`, 1},
		{"garbage", " garbage", 1},
		{"whitespace", " \t\r\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Extract(rc("q=ok", "application/json", `{"id":1}`+tc.suffix))
			if res.ParseErrors != tc.errors || res.ParseErrorsBySource[SourceJSON] != tc.errors || res.ParseErrorsBySource[SourceQuery] != 0 {
				t.Fatalf("parse errors = %d, by source = %v; want %d JSON errors only", res.ParseErrors, res.ParseErrorsBySource, tc.errors)
			}
			if fields := res.BySource(SourceJSON); len(fields) != 1 || fields[0].Name != "id" || fields[0].Value != "1" {
				t.Fatalf("expected first document to remain available for inspection, got %+v", fields)
			}
		})
	}
}

func TestJSONMalformedPartial(t *testing.T) {
	res := Extract(rc("", "application/json", `{"a":"1","b":`))
	if res.Get("a") != "1" {
		t.Fatalf("partial extraction lost a: %+v", res.Args)
	}
	if res.ParseErrors == 0 {
		t.Fatal("expected parse error")
	}
}

func TestJSONDepthCap(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 100) + `"leaf"` + strings.Repeat(`}`, 100)
	res := ExtractWithLimits(rc("", "application/json", deep), Limits{MaxDepth: 8})
	if !res.Truncated {
		t.Fatal("depth cap did not mark truncated")
	}
	for _, a := range res.Args {
		if a.Value == "leaf" {
			t.Fatal("leaf beyond depth cap was emitted")
		}
	}
}

func TestMultipart(t *testing.T) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("title", "hello world"); err != nil {
		t.Fatal(err)
	}
	fw, err := w.CreateFormFile("upload", "../../evil.php")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("<?php system($_GET['c']);")); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("after", "still here"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res := Extract(&core.RequestContext{
		ContentType: w.FormDataContentType(),
		Body:        buf.Bytes(),
		Headers:     http.Header{},
	})
	if res.Get("title") != "hello world" || res.Get("after") != "still here" {
		t.Fatalf("fields = %+v", res.Args)
	}
	found := false
	for _, a := range res.Args {
		if a.Name == "upload" {
			found = true
			if a.Filename != "../../evil.php" || a.Value != "../../evil.php" {
				t.Fatalf("file arg = %+v", a)
			}
			if a.Source != SourceMultipart {
				t.Fatalf("source = %v", a.Source)
			}
		}
	}
	if !found {
		t.Fatal("file part missing")
	}
}

func TestMultipartNoBoundary(t *testing.T) {
	res := Extract(rc("", "multipart/form-data", "garbage"))
	if res.ParseErrors == 0 || len(res.Args) != 0 {
		t.Fatalf("res = %+v", res)
	}
}

func TestXMLExtraction(t *testing.T) {
	body := `<?xml version="1.0"?><order id="A-1"><item sku="x">widget</item>` +
		`<note>fish &amp; chips</note><empty/></order>`
	res := Extract(rc("", "application/xml", body))
	if res.Get("order@id") != "A-1" || res.Get("order.item@sku") != "x" ||
		res.Get("order.item") != "widget" || res.Get("order.note") != "fish & chips" {
		t.Fatalf("args = %+v", res.Args)
	}
}

func TestXMLMalformedPartial(t *testing.T) {
	res := Extract(rc("", "text/xml", `<a><b>one</b><c>two`))
	if res.Get("a.b") != "one" {
		t.Fatalf("args = %+v", res.Args)
	}
}

func TestCookies(t *testing.T) {
	r := rc("", "", "")
	r.Headers["Cookie"] = []string{
		`session=abc123; theme="dark mode"; encoded=%3Cscript%3E`,
		`second=2; broken-pair; =noname`,
	}
	res := Extract(r)
	if res.Get("session") != "abc123" || res.Get("theme") != "dark mode" ||
		res.Get("encoded") != "<script>" || res.Get("second") != "2" {
		t.Fatalf("args = %+v", res.Args)
	}
	for _, a := range res.Args {
		if a.Source != SourceCookie {
			t.Fatalf("source = %v, want cookie", a.Source)
		}
	}
}

func TestSniffingUnknownContentType(t *testing.T) {
	if res := Extract(rc("", "", `{"k":"v"}`)); res.Get("k") != "v" {
		t.Fatalf("json sniff: %+v", res.Args)
	}
	if res := Extract(rc("", "text/plain", `<a><b>v</b></a>`)); res.Get("a.b") != "v" {
		t.Fatalf("xml sniff: %+v", res.Args)
	}
	if res := Extract(rc("", "", `k=v&x=1`)); res.Get("k") != "v" {
		t.Fatalf("form sniff: %+v", res.Args)
	}
}

func TestCaps(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 100; i++ {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString("k")
		b.WriteString(strings.Repeat("x", 10))
		b.WriteByte('=')
		b.WriteString(strings.Repeat("v", 100))
	}
	res := ExtractWithLimits(rc(b.String(), "", ""), Limits{
		MaxArgs: 10, MaxNameBytes: 4, MaxValueBytes: 8, MaxTotalBytes: 100,
	})
	if !res.Truncated {
		t.Fatal("caps did not mark truncated")
	}
	if len(res.Args) > 10 {
		t.Fatalf("args = %d, want <= 10", len(res.Args))
	}
	total := 0
	for _, a := range res.Args {
		if len(a.Name) > 4 || len(a.Value) > 8 {
			t.Fatalf("oversized arg: %+v", a)
		}
		total += len(a.Name) + len(a.Value)
	}
	if total > 100 {
		t.Fatalf("total bytes = %d, want <= 100", total)
	}
}

func TestNilAndEmpty(t *testing.T) {
	if res := Extract(nil); len(res.Args) != 0 || res.Truncated {
		t.Fatalf("nil rc: %+v", res)
	}
	if res := Extract(&core.RequestContext{}); len(res.Args) != 0 {
		t.Fatalf("zero rc: %+v", res)
	}
	r := rc("", "application/json", `{"a":1}`)
	r.BodyTruncated = true
	if res := Extract(r); !res.Truncated {
		t.Fatal("BodyTruncated not propagated")
	}
}

func TestCombinedSources(t *testing.T) {
	r := rc("q=1", "application/json", `{"q":2}`)
	r.Headers["Cookie"] = []string{"q=3"}
	res := Extract(r)
	if got := res.Values("q"); len(got) != 3 || got[0] != "1" || got[1] != "2" || got[2] != "3" {
		t.Fatalf("q across sources = %q", got)
	}
}

func FuzzExtract(f *testing.F) {
	seeds := []struct{ ct, body string }{
		{"application/json", `{"a":[1,{"b":"c"}]}`},
		{"application/json", `{"a":`},
		{"application/xml", `<a b="c">text<b/></a>`},
		{"application/xml", `<a><b`},
		{"application/x-www-form-urlencoded", "a=%zz&b=2;c"},
		{"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--x--\r\n"},
		{"", "\x00\xff\xfe binary = garbage"},
	}
	for _, s := range seeds {
		f.Add(s.ct, s.body, "x=1;y=%zz")
	}
	f.Fuzz(func(t *testing.T, contentType, body, query string) {
		r := &core.RequestContext{
			Query:       query,
			ContentType: contentType,
			Body:        []byte(body),
			Headers:     http.Header{"Cookie": {query}},
		}
		res := Extract(r) // must never panic
		limits := DefaultLimits()
		if len(res.Args) > limits.MaxArgs {
			t.Fatalf("args %d exceed cap %d", len(res.Args), limits.MaxArgs)
		}
		for _, a := range res.Args {
			if len(a.Name) > limits.MaxNameBytes || len(a.Value) > limits.MaxValueBytes {
				t.Fatalf("oversized arg from fuzz input: name %d value %d", len(a.Name), len(a.Value))
			}
		}
	})
}
