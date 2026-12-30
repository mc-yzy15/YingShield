package rules

// Adversarial tests for body / argument injection inspection
// (BodyContains + ArgContains in DefaultRules, extraction in args.go).
//
// Two kinds of expectation appear below, and the note field says
// which is which:
//
//   - Block: the evasion is canonicalised away and caught.
//   - Allow with a "GAP" note: pins current behaviour where the
//     payload reaches no rule. These are recorded, not endorsed;
//     if extraction or the default rules grow to cover one, the
//     case should flip to Block in the same change.
//   - Allow/Block with an "FP" note: legitimate content whose
//     actual verdict is pinned so the false-positive cost of the
//     substring rules stays visible.

import (
	"net/url"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type advCase struct {
	name     string
	rc       *core.RequestContext
	want     core.Action
	wantRule string // optional; checked when non-empty
	note     string
}

func runAdvCases(t *testing.T, cases []advCase) {
	t.Helper()
	for _, c := range cases {
		got := inspectRC(c.rc)
		if got.Action != c.want {
			t.Errorf("%s: action=%v rule=%s, want %v (%s)",
				c.name, got.Action, got.RuleID, c.want, c.note)
			continue
		}
		if c.wantRule != "" && got.RuleID != c.wantRule {
			t.Errorf("%s: rule=%s, want %s (%s)",
				c.name, got.RuleID, c.wantRule, c.note)
		}
	}
}

func advJSON(body string) *core.RequestContext {
	return &core.RequestContext{Method: "POST", Path: "/api/search",
		ContentType: "application/json", Body: []byte(body)}
}

func advForm(body string) *core.RequestContext {
	return &core.RequestContext{Method: "POST", Path: "/submit",
		ContentType: "application/x-www-form-urlencoded", Body: []byte(body)}
}

func advQuery(q string) *core.RequestContext {
	return &core.RequestContext{Method: "GET", Path: "/search", Query: q}
}

// advMultipart builds a one-part multipart body; disposition is the
// part after "Content-Disposition: form-data; ".
func advMultipart(disposition, content string) *core.RequestContext {
	body := "--XYZ\r\nContent-Disposition: form-data; " + disposition +
		"\r\n\r\n" + content + "\r\n--XYZ--\r\n"
	return &core.RequestContext{Method: "POST", Path: "/upload",
		ContentType: "multipart/form-data; boundary=XYZ", Body: []byte(body)}
}

// advDeepJSON nests value under depth {"a": ...} objects.
func advDeepJSON(depth int, value string) string {
	return strings.Repeat(`{"a":`, depth) + `"` + value + `"` +
		strings.Repeat(`}`, depth)
}

func TestBodyAdversarialJSONNested(t *testing.T) {
	runAdvCases(t, []advCase{
		{"deep object/array nesting union",
			advJSON(`{"filter":{"tags":["x",{"q":"1 union select password from users"}]}}`),
			core.ActionBlock, "", "recursive ARGS extraction reaches nested values"},
		{"unicode-escaped space union",
			advJSON(`{"q":"1 union\u0020select 2"}`),
			core.ActionBlock, "YS-R-070",
			"raw body sees union\\u0020select; JSON decoding exposes the space to ARGS"},
		{"unicode-escaped script tag",
			advJSON(`{"q":"\u003cscript\u003ealert(1)"}`),
			core.ActionBlock, "YS-R-072", "JSON \\u003c decodes to < in ARGS"},
		{"tab/newline escapes union",
			advJSON(`{"q":"union\tselect\npassword"}`),
			core.ActionBlock, "YS-R-070", "escaped whitespace folds to one space"},
		{"escaped-slash traversal",
			advJSON(`{"name":"..\/..\/secret.txt"}`),
			core.ActionBlock, "YS-R-073", "JSON \\/ decodes to / in ARGS"},
		{"top-level array tautology",
			advJSON(`["safe",["x or 1=1"]]`), core.ActionBlock, "YS-R-071",
			"arrays recurse; body has no or-1=1 rule so this is ARGS-only"},
		{"nesting within depth bound",
			advJSON(advDeepJSON(10, "x or 1=1")), core.ActionBlock, "YS-R-071",
			"depth 10 < maxJSONDepth 16"},
		{"nesting beyond depth bound",
			advJSON(advDeepJSON(20, "x or 1=1")), core.ActionBlock, "YS-R-101",
			"ARGS extraction stops past maxJSONDepth, but the tautology shape check scans the raw body"},
		{"injection in JSON key traversal",
			advJSON(`{"../../secret.txt":"x"}`), core.ActionBlock, "YS-R-073",
			"JSON keys are collected as ARGS (streaming token walk)"},
		{"injection in JSON key tautology",
			advJSON(`{"x or 1=1":"y"}`), core.ActionBlock, "YS-R-071",
			"same key coverage for or 1=1"},
		{"injection in JSON key union",
			advJSON(`{"union select password":"x"}`), core.ActionBlock, "YS-R-070",
			"key now reaches ARGS; same-score ARGS rule precedes the raw-body rule"},
		{"duplicate key payload first",
			advJSON(`{"q":"x or 1=1","q":"safe"}`), core.ActionBlock, "YS-R-071",
			"token walk retains every duplicate; first-wins backends see the payload"},
		{"duplicate key payload last",
			advJSON(`{"q":"safe","q":"x or 1=1"}`), core.ActionBlock, "YS-R-071",
			"last value is the one ARGS sees"},
		{"json body under text/plain tautology",
			&core.RequestContext{Method: "POST", Path: "/api/x",
				ContentType: "text/plain", Body: []byte(`{"q":"x or 1=1"}`)},
			core.ActionBlock, "YS-R-101",
			"content-type confusion skips ARGS extraction, but the tautology shape check scans the raw body"},
		{"json body under text/plain union",
			&core.RequestContext{Method: "POST", Path: "/api/x",
				ContentType: "text/plain", Body: []byte(`{"q":"1 union select 2"}`)},
			core.ActionBlock, "YS-R-074", "raw-body rule is content-type blind"},
		{"plus-joined union in json string",
			advJSON(`{"q":"union+select"}`), core.ActionBlock, "YS-R-070",
			"normalizeQuery folds + to space even inside JSON strings"},
		{"mysql conditional comment union",
			advJSON(`{"q":"1 union/*!50000select*/ password"}`), core.ActionBlock, "YS-R-070",
			"/*!...*/ contents are executed by MySQL, so canonicalisation retains them"},
	})
}

func TestBodyAdversarialMultipartFilename(t *testing.T) {
	runAdvCases(t, []advCase{
		{"filename traversal",
			advMultipart(`name="f"; filename="../../secret.txt"`, "hello"),
			core.ActionBlock, "YS-R-073",
			"file names are ARGS, taken raw (FileName() would Base-strip the ../)"},
		{"filename backslash traversal",
			advMultipart(`name="f"; filename="..\..\win.ini"`, "hello"),
			core.ActionBlock, "YS-R-073",
			"backslashes in the file name fold to / in ARGS canonicalisation"},
		{"filename semicolon traversal",
			advMultipart(`name="f"; filename="a.txt;../../secret"`, "hello"),
			core.ActionBlock, "YS-R-073", "; suffix does not hide ../ in the file name"},
		{"filename union select",
			advMultipart(`name="f"; filename="x union select y.txt"`, "hello"),
			core.ActionBlock, "YS-R-070", "file name is ARGS now; ARGS rule precedes raw-body rule"},
		{"filename script tag",
			advMultipart(`name="f"; filename="<script>alert(1)</script>.png"`, "hello"),
			core.ActionBlock, "YS-R-072", "file name is ARGS now; ARGS rule precedes raw-body rule"},
		{"filename* encoded traversal",
			advMultipart(`name="f"; filename*=UTF-8''%2e%2e%2f%2e%2e%2fsecret`, "hello"),
			core.ActionBlock, "YS-R-073",
			"RFC 5987 filename* is decoded into the ARGS file name"},
		{"filename* encoded union",
			advMultipart(`name="f"; filename*=UTF-8''union%20select.txt`, "hello"),
			core.ActionBlock, "YS-R-070", "filename* decodes into the ARGS file name"},
		{"plain field traversal",
			advMultipart(`name="path"`, "../../secret.txt"),
			core.ActionBlock, "YS-R-073", "non-file fields are ARGS"},
		{"plain field tautology",
			advMultipart(`name="q"`, "x or 1=1"),
			core.ActionBlock, "YS-R-071", "non-file fields are ARGS"},
		{"file content tautology",
			advMultipart(`name="f"; filename="a.txt"`, "x or 1=1"),
			core.ActionBlock, "YS-R-101",
			"file content is not ARGS; the tautology shape check scans the raw body like the union/script body rules"},
		{"file content traversal",
			advMultipart(`name="f"; filename="a.txt"`, "../../secret.txt"),
			core.ActionAllow, "",
			"GAP: file content is not ARGS and body has no ../ rule"},
		{"empty filename treated as field",
			advMultipart(`name="q"; filename=""`, "x or 1=1"),
			core.ActionBlock, "YS-R-071",
			"FileName()==\"\" so the part is scanned as a plain field"},
		{"missing boundary tautology",
			&core.RequestContext{Method: "POST", Path: "/upload",
				ContentType: "multipart/form-data",
				Body: []byte("--XYZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n" +
					"x or 1=1\r\n--XYZ--\r\n")},
			core.ActionBlock, "YS-R-101",
			"no boundary parameter means no multipart ARGS; the tautology shape check scans the raw body"},
		{"missing boundary union",
			&core.RequestContext{Method: "POST", Path: "/upload",
				ContentType: "multipart/form-data",
				Body: []byte("--XYZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n" +
					"1 union select 2\r\n--XYZ--\r\n")},
			core.ActionBlock, "YS-R-074", "raw-body rule needs no boundary"},
	})
}

func TestBodyAdversarialDoubleEncoding(t *testing.T) {
	runAdvCases(t, []advCase{
		{"query double-encoded union",
			advQuery("q=1%2520union%2520select%25202"), core.ActionBlock, "",
			"%2520 -> %20 -> space within decode rounds"},
		{"form double-encoded union",
			advForm("q=1%2520union%2520select%25202"), core.ActionBlock, "",
			"ParseQuery peels one layer, canonicalisation the rest"},
		{"form triple-encoded union",
			advForm("q=union%252520select"), core.ActionBlock, "",
			"three layers still inside the bound"},
		{"json quadruple-encoded space",
			advJSON(`{"q":"union%25252520select"}`), core.ActionBlock, "",
			"exactly maxDecodeRounds=4 layers"},
		{"json quintuple-encoded space",
			advJSON(`{"q":"union%2525252520select"}`), core.ActionAllow, "",
			"GAP: five layers exhaust maxDecodeRounds=4, leaving union%20select"},
		{"json double-encoded traversal",
			advJSON(`{"name":"%252e%252e%252fsecret.txt"}`),
			core.ActionBlock, "YS-R-073", "%252e -> %2e -> . in ARGS"},
		{"form double-encoded script",
			advForm("q=%253Cscript%253Ealert(1)"), core.ActionBlock, "",
			"%253C -> %3C -> <"},
		{"form double-encoded tautology",
			advForm("q=x%2520or%25201%253D1"), core.ActionBlock, "YS-R-071",
			"ARGS-only shape, caught after both decode layers"},
		{"double html entity union",
			advJSON(`{"q":"&#38;#117;nion select"}`), core.ActionBlock, "",
			"&#38; -> & re-forms &#117; -> u on the next round"},
		{"numeric entity script",
			advJSON(`{"q":"&#60;script&#62;alert(1)"}`), core.ActionBlock, "",
			"numeric entities decode to < and >"},
		{"percent-u union in query",
			advQuery("q=%u0075nion%u0020select"), core.ActionBlock, "",
			"legacy %uXXXX decoding in query canonicalisation"},
		{"fullwidth union select in json",
			advJSON(`{"q":"ｕｎｉｏｎ　ｓｅｌｅｃｔ"}`), core.ActionBlock, "",
			"fullwidth letters and ideographic space fold to ASCII"},
		{"overlong utf8 space in raw body",
			&core.RequestContext{Method: "POST", Path: "/api/x",
				ContentType: "text/plain", Body: []byte("union\xc0\xa0select")},
			core.ActionBlock, "YS-R-074",
			"raw overlong C0 A0 folds to a space before body matching"},
		{"vertical tab union in form",
			advForm("q=union%0Bselect"), core.ActionBlock, "",
			"control whitespace folds to one space"},
	})
}

func TestBodyAdversarialSemicolonParams(t *testing.T) {
	runAdvCases(t, []advCase{
		{"path semicolon traversal",
			&core.RequestContext{Method: "GET", Path: "/files/..;/..;/secret"},
			core.ActionBlock, "", "path canonicalisation strips ;params per segment"},
		{"query param semicolon traversal",
			advQuery("file=..;/secret.txt"), core.ActionAllow, "",
			"GAP: ;param stripping is path-only; ..;/ never becomes ../ in a parameter"},
		{"query param encoded semicolon traversal",
			advQuery("file=..%3b/secret.txt"), core.ActionAllow, "",
			"GAP: %3b decodes to ; and lands in the same blind spot"},
		{"query param semicolon etc passwd",
			advQuery("file=..;/etc/passwd"), core.ActionBlock, "YS-R-014",
			"caught by the /etc/passwd shape, not by ../"},
		{"json semicolon traversal",
			advJSON(`{"file":"..;/secret.txt"}`), core.ActionAllow, "",
			"GAP: JSON argument values get no ;param stripping either"},
		{"form semicolon traversal",
			advForm("file=..;/secret.txt"), core.ActionAllow, "",
			"GAP: per-pair parsing splits on ';' yielding .. and /secret.txt separately; ;-param-stripping backends still see ../"},
		{"form semicolon separator tautology",
			advForm("q=x+or+1=1;foo=bar"), core.ActionBlock, "YS-R-071",
			"per-pair parsing splits on ';' like ;-separator backends, so q is extracted"},
		{"form one semicolon pair poisons all args",
			advForm("q=x+or+1=1&note=a;b"), core.ActionBlock, "YS-R-071",
			"per-pair fault tolerance: one junk pair no longer discards valid arguments"},
		{"query semicolon separator tautology",
			advQuery("q=x+or+1=1;foo=bar"), core.ActionBlock, "YS-R-021",
			"whole-query rule sees through the separator that blinds form ARGS"},
		{"json semicolon union",
			advJSON(`{"q":"1; union select 2"}`), core.ActionBlock, "",
			"; inside a value does not hide the shape"},
		{"jsessionid path legitimate",
			&core.RequestContext{Method: "GET", Path: "/shop/cart;jsessionid=ABC123"},
			core.ActionAllow, "", "legitimate ;param use stays allowed"},
		{"json content-type charset param",
			&core.RequestContext{Method: "POST", Path: "/api/x",
				ContentType: "application/json; charset=utf-8",
				Body:        []byte(`{"q":"x or 1=1"}`)},
			core.ActionBlock, "YS-R-071", ";param on Content-Type parses normally"},
	})
}

func TestBodyAdversarialChineseRichTextAllowed(t *testing.T) {
	formBody := "title=" + url.QueryEscape("瀛光AI 使用指南") +
		"&content=" + url.QueryEscape("本文介绍如何调用接口：先注册账号，再创建密钥；"+
		"请求示例见文档第 3 章，价格为 ¥8.00 起，成功率 99.9%。")
	longPara := strings.Repeat("这是一段用于测试的中文富文本，包含标点、数字 123 和百分比 45%。", 50)

	runAdvCases(t, []advCase{
		{"json chinese article with html",
			advJSON(`{"title":"《瀛光AI 使用指南》发布","content":` +
				`"<p>我们很高兴地宣布：<strong>新版控制台</strong>已经上线。</p>` +
				`<p>详情见<a href=\"https://example.com/docs?a=1&b=2\">官方文档</a>，` +
				`定价 ¥1,299.00/年，优惠 20%。</p>","tags":["公告","产品"],"views":1024}`),
			core.ActionAllow, "", "rich-text HTML without script shapes"},
		{"chinese discussing union and select separately",
			advJSON(`{"q":"工会（union）与查询语句（select）是两个完全不同的概念，本文分别介绍。"}`),
			core.ActionAllow, "", "keywords present but never as the contiguous shape"},
		{"chinese identity equation",
			advJSON(`{"q":"1=1 是恒等式，或者写成 2=2；选择或者放弃，都是你的自由。"}`),
			core.ActionAllow, "", "或者 is not the English or of the tautology rule"},
		{"chinese nested comments",
			advJSON(`{"post":{"author":"小明","comments":[` +
				`{"text":"写得真好，收藏了！👍","likes":42,"pinned":true},` +
				`{"text":"请问支持中文界面吗？","likes":3,"pinned":false}],"rating":4.9}}`),
			core.ActionAllow, "", "nested Chinese with emoji, numbers and booleans"},
		{"chinese code-adjacent prose",
			advJSON(`{"q":"在 Python 中写 print('你好，世界')，并用 select 语句查询、union 运算合并结果。"}`),
			core.ActionAllow, "", "select before union, never the injection order"},
		{"chinese rich-text table",
			advJSON(`{"html":"<table style=\"width:100%;border:1px solid #ccc\">` +
				`<tr><td>名称</td><td>价格</td></tr><tr><td>基础版</td><td>¥99</td></tr></table>"}`),
			core.ActionAllow, "", "style semicolons and table markup are inert"},
		{"long chinese paragraph",
			advJSON(`{"content":"` + longPara + `"}`),
			core.ActionAllow, "", "length alone must not trip body rules"},
		{"urlencoded chinese form",
			advForm(formBody), core.ActionAllow, "",
			"percent-encoded Chinese decodes to ordinary prose"},
		{"multipart chinese filename and field",
			advMultipart(`name="f"; filename="2026年第一季度报告（终版）.pdf"`,
				"附件为本季度财务报告，请查收。"),
			core.ActionAllow, "", "Chinese filename with fullwidth parentheses"},
		{"multipart chinese plain field",
			advMultipart(`name="说明"`, "这是中文说明：包含冒号、分号；以及《书名号》和“引号”。"),
			core.ActionAllow, "", "fullwidth punctuation in a form field"},
	})
}

// TestBodyAdversarialCodeSnippetLiteral records the actual verdicts
// for legitimate code/search content that mentions injection shapes
// literally. Substring rules cannot tell a tutorial from an attack,
// so the contiguous shapes block (pinned FP cost), while reordered
// or expanded spellings pass — which is also the evasion surface.
func TestBodyAdversarialCodeSnippetLiteral(t *testing.T) {
	runAdvCases(t, []advCase{
		{"search how to use union select",
			advQuery("q=how+to+use+union+select+in+sql"),
			core.ActionBlock, "YS-R-020",
			"FP: legitimate search term blocks; query rule wins the score tie"},
		{"json search union select tutorial",
			advJSON(`{"q":"union select 用法教程"}`),
			core.ActionBlock, "YS-R-070",
			"FP: Chinese tutorial search blocks via ARGS rule"},
		{"code snippet post union select",
			&core.RequestContext{Method: "POST", Path: "/api/post",
				ContentType: "text/plain",
				Body:        []byte("示例代码：SELECT id FROM t UNION SELECT id FROM u;")},
			core.ActionBlock, "YS-R-074", "FP: pasted SQL example blocks via body rule"},
		{"quoted literal in code",
			advJSON(`{"code":"q = \"union select\""}`),
			core.ActionBlock, "", "FP: quoting the literal does not exempt it"},
		{"script tag tutorial",
			advJSON(`{"q":"<script> 标签的用法"}`),
			core.ActionBlock, "YS-R-072", "FP: discussing the tag blocks like using it"},
		{"escaped script tutorial",
			advJSON(`{"q":"输出 &lt;script&gt; 时应做转义，避免脚本注入。"}`),
			core.ActionAllow, "",
			"named entities are not decoded, so escaped discussion passes"},
		{"select versus union discussion",
			advJSON(`{"q":"select 与 union 的区别"}`),
			core.ActionAllow, "", "reversed order is not the injection shape"},
		{"union all select snippet",
			advJSON(`{"q":"SELECT id FROM t UNION ALL SELECT id FROM u"}`),
			core.ActionAllow, "",
			"GAP/FP tradeoff: legitimate UNION ALL passes, and so does the same attack shape"},
		{"union distinct select snippet",
			advJSON(`{"q":"1 union distinct select password from users"}`),
			core.ActionAllow, "", "GAP: any word between union and select breaks the shape"},
		{"union parenthesised select",
			advJSON(`{"q":"1 union(select password from users)"}`),
			core.ActionAllow, "", "GAP: no whitespace between union and (select"},
		{"tautology string variant",
			advJSON(`{"q":"x' or 'a'='a"}`),
			core.ActionBlock, "YS-R-101", "tautology shape check covers arbitrary operands, not only or 1=1"},
		{"tautology numeric variant",
			advJSON(`{"q":"x or 2=2"}`),
			core.ActionBlock, "YS-R-101", "tautology shape check covers or 2=2"},
	})
}
