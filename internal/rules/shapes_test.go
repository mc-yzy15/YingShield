package rules

import (
	"context"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func shapeRC(query string) *core.RequestContext {
	return &core.RequestContext{Method: "GET", Path: "/search", Query: query}
}

func shapeBodyRC(ct, body string) *core.RequestContext {
	return &core.RequestContext{Method: "POST", Path: "/submit", ContentType: ct, Body: []byte(body)}
}

// Sensitive files carried in parameters without traversal: the
// LFI bucket the 2026-12-31 experiment measured as the largest
// miss class. Mentions in prose must not match.
func TestShapeSensitiveFileArg(t *testing.T) {
	eng := Default()
	block := []string{
		"q=/apache/logs/access.log",
		"q=apache2/logs/error_log",
		"file=web.config",
		"file=/srv/www/web.config",
		"q=.bash_history",
		"q=/.bash_profile",
		"q=home/user/.bashrc",
		"q=c%3A%5Cinetpub%5Cwwwroot%5Cweb.config",
		"q=/proc/self/environ",
		"q=etc/shadow",
		"q=/etc/apache2/httpd.conf",
		"q=boot.ini",
		"q=/windows/win.ini",
		"q=access.log",
		"q=/var/log/nginx/access.log",
		"q=.env",
		"q=/.git/config",
		"q=wp-config.php",
		"q=/admin/install.php",
		"q=config.inc.php",
	}
	for _, q := range block {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action != core.ActionBlock {
			t.Errorf("%s: action=%v rule=%s, want block", q, d.Action, d.RuleID)
		}
	}
	allow := []string{
		"q=access.log+%E5%88%86%E6%9E%90",                   // access.log 分析
		"q=.bashrc+%E6%80%8E%E4%B9%88%E6%94%B9",             // .bashrc 怎么改
		"q=web.config+%E9%85%8D%E7%BD%AE%E6%95%99%E7%A8%8B", // web.config 配置教程
		"q=php.ini+%E4%BF%AE%E6%94%B9%E6%96%B9%E6%B3%95",    // php.ini 修改方法
		"next=/dashboard/settings",
		"next=/products/shadow",
		"q=shadow+the+hedgehog",
		"q=error+log+analysis+tips",
		"q=%E5%A6%82%E4%BD%95%E6%9F%A5%E7%9C%8B%E6%97%A5%E5%BF%97", // 如何查看日志
	}
	for _, q := range allow {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action == core.ActionBlock || d.Action == core.ActionChallenge {
			t.Errorf("%s: action=%v rule=%s, want allow/log", q, d.Action, d.RuleID)
		}
	}
	// Body prose mentioning a system path is a tutorial, not a
	// probe: arg-only prefixes never scan the raw body.
	d := eng.Inspect(context.Background(), shapeBodyRC("application/json",
		`{"text":"配置文件在 /etc/nginx/nginx.conf，日志在 /var/log/nginx 下"}`))
	if d.Action == core.ActionBlock {
		t.Errorf("body prose /etc mention blocked: %v %s", d.Action, d.RuleID)
	}
	// But a JSON value carrying the path is an argument.
	d = eng.Inspect(context.Background(), shapeBodyRC("application/json",
		`{"file":"/etc/shadow"}`))
	if d.Action != core.ActionBlock {
		t.Errorf("json file=/etc/shadow: %v %s, want block", d.Action, d.RuleID)
	}
}

func TestShapeSQLTautology(t *testing.T) {
	eng := Default()
	block := []string{
		"q=x'+or+'a'%3D'a",
		"q=or+0%3D0--",
		"q=1)+or+('x'%3D'x",
		"q=admin'+and+'1'%3D'1",
		"q=or+name%3Dname",
		"q=hi'+or+'a'%3D'a'--",
	}
	for _, q := range block {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action != core.ActionBlock {
			t.Errorf("%s: action=%v rule=%s, want block", q, d.Action, d.RuleID)
		}
	}
	// Weak shapes score 60 (Log): the pipeline threshold
	// challenges them, but a later module's Block still wins.
	scored := []string{
		"q='+or+''%3D'", // empty-string equality
		"q=or+1%3C2",    // numeric inequality (maths search can contain)
		"q=or+cats+like+cats",
	}
	for _, q := range scored {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action != core.ActionLog || d.Score < 60 {
			t.Errorf("%s: action=%v score=%d rule=%s, want log>=60", q, d.Action, d.Score, d.RuleID)
		}
	}
	allow := []string{
		"q=tea+or+coffee+which+is+healthier",
		"q=color+palette+design", // "or" inside a word
		"q=android+phone+review", // "and" inside a word
		"q=this+or+that%3Dother", // unequal operands
		"q=1%2B1%3D2",            // maths, no keyword
		"q=O'Brien+family+restaurant",
		"filter=or%3D2", // parameter named or
	}
	for _, q := range allow {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action == core.ActionBlock || d.Action == core.ActionChallenge {
			t.Errorf("%s: action=%v rule=%s, want allow/log", q, d.Action, d.RuleID)
		}
	}
	// Tautology in a JSON body value and in raw XML body.
	d := eng.Inspect(context.Background(), shapeBodyRC("application/json", `{"q":"x' or 'a'='a"}`))
	if d.Action != core.ActionBlock {
		t.Errorf("json tautology: %v %s, want block", d.Action, d.RuleID)
	}
	d = eng.Inspect(context.Background(), shapeBodyRC("application/xml", `<q>x' or 'a'='a</q>`))
	if d.Action != core.ActionBlock {
		t.Errorf("xml tautology: %v %s, want block", d.Action, d.RuleID)
	}
}

func TestShapeLDAP(t *testing.T) {
	eng := Default()
	block := []string{
		"user=admin*)(|(userpassword=*", // contains )(| after canonicalisation? see below
		"user=*)(uid=*))(|(uid=*",
		"user=*(|(mail=*))",
		"user=x)(%26(objectclass=*",
	}
	for _, q := range block {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action != core.ActionBlock {
			t.Errorf("%s: action=%v rule=%s, want block", q, d.Action, d.RuleID)
		}
	}
	// *)( alone scores (C cast shape): Log 60, pipeline challenges.
	d := eng.Inspect(context.Background(), shapeRC("q=(char*)(buf)"))
	if d.Action != core.ActionLog || d.Score < 60 {
		t.Errorf("C cast: %v score=%d %s, want log>=60", d.Action, d.Score, d.RuleID)
	}
	// Punctuation-heavy password must not trip the wildcard rule.
	d = eng.Inspect(context.Background(), shapeBodyRC("application/json",
		`{"email":"newuser@example.com","password":"P@ss!#$%^&*()_+-=[]{}|;:,.<>?"}`))
	if d.Action == core.ActionBlock || d.Action == core.ActionChallenge {
		t.Errorf("punctuation password: %v %s, want allow/log", d.Action, d.RuleID)
	}
}

func TestShapeUnixCommand(t *testing.T) {
	eng := Default()
	scored := []string{
		"q=%3Bcat+/etc/hostname",
		"q=|id",
		"q=%26%26whoami",
		"q=$(cat+/etc/hostname)",
		"q=%3Becho$IFShello",
		"q=/bin/bash+-i",
		"q=%3Bwget+http://example.com/x",
	}
	for _, q := range scored {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action != core.ActionBlock && !(d.Action == core.ActionLog && d.Score >= 60) {
			t.Errorf("%s: action=%v score=%d rule=%s, want block or log>=60", q, d.Action, d.Score, d.RuleID)
		}
	}
	allow := []string{
		"q=tar+-czf+backup.tar.gz+/home/user/documents",
		"cat=books&page=2", // form field named cat is not a value
		"q=identity+verification+guide",
		"q=fish+%26+chips",
	}
	for _, q := range allow {
		d := eng.Inspect(context.Background(), shapeRC(q))
		if d.Action == core.ActionBlock || d.Action == core.ActionChallenge {
			t.Errorf("%s: action=%v rule=%s, want allow/log", q, d.Action, d.RuleID)
		}
	}
	// Form body field named cat must not flag via body scan
	// (unix shape is arguments-only).
	d := eng.Inspect(context.Background(), shapeBodyRC(
		"application/x-www-form-urlencoded", "name=x&cat=books"))
	if d.Action == core.ActionBlock || d.Action == core.ActionChallenge {
		t.Errorf("form cat field: %v %s, want allow/log", d.Action, d.RuleID)
	}
}

func TestShapeNullByteArg(t *testing.T) {
	eng := Default()
	d := eng.Inspect(context.Background(), shapeBodyRC("application/json",
		"{\"q\":\"file.txt\\u0000.jpg\"}"))
	if d.Action != core.ActionBlock {
		t.Errorf("json NUL arg: %v %s, want block", d.Action, d.RuleID)
	}
}

// Unknown shape kinds never match (misspelled custom rule fails
// closed in the sense of not matching everything).
func TestShapeUnknownKindNeverMatches(t *testing.T) {
	eng := New([]Rule{{ID: "X", Action: core.ActionBlock, Score: 90, Shape: ShapeKind("nope")}})
	d := eng.Inspect(context.Background(), shapeRC("q=anything"))
	if d.Action != core.ActionAllow {
		t.Errorf("unknown shape: %v, want allow", d.Action)
	}
}

// Second reinforcement round (2026-12-31): encoded traversal,
// format strings, SQL execution shapes, header injection and
// tautology extensions, measured against the experiment's
// remaining miss buckets. Legitimate look-alikes must pass.
func TestShapeSecondRound(t *testing.T) {
	eng := Default()
	block := []string{
		"q=L2V0Yy9wYXNzd2Q=",                   // base64 /etc/passwd
		"q=Li4vLi4vZXRjL3Bhc3N3ZA==",           // base64 ../../etc/passwd
		"q=..2f..2fetc2fpasswd",                // slash-stripped traversal
		"q=0x730065006c0065006300740020002a00", // UTF-16LE hex "select *"
		"q=exec+xp_cmdshell",                   // SQL exec
		"q=1;+EXEC+xp_cmdshell('whoami')",      // repo corpus shape
		"q=pg_sleep(5)--",                      // delay function
		"q=uni/**/on+sel/**/ect",               // comment-joined keywords
		"q=or+exists(select+1)",                // EXISTS tautology
		"q=or+2+between+1+and+3",               // BETWEEN tautology
		"q=group+by+userid+having+1=1--",       // HAVING tautology
		"q=||+1==1",                            // NoSQL operator tautology
		"q=database.php",                       // sensitive file additions
		"q=.passwd",
	}
	for _, q := range block {
		if d := eng.Inspect(context.Background(), shapeRC(q)); d.Action != core.ActionBlock {
			t.Errorf("block %q: got %v rule %s", q, d.Action, d.RuleID)
		}
	}
	challenge := []string{
		"q=%s%s%s%s%s",    // format-string run
		"q=%99999999999s", // absurd width
		"q=a;id;",         // semicolon command (whole-value arg)
		"q=javascript:alert(1)",
		"q=test%0d%0aBcc:+victim@example.com", // header injection
	}
	for _, q := range challenge {
		if d := eng.Inspect(context.Background(), shapeRC(q)); d.Action == core.ActionAllow {
			t.Errorf("challenge %q: got allow", q)
		}
	}
	allow := []string{
		"q=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", // JWT header segment
		"q=d41d8cd98f00b204e9800998ecf8427e",     // md5 hex
		"q=password",                             // single-case word
		"q=100%25+off+sale",                      // percent in prose
		"q=printf+format+%25s+example",           // one conversion
		"q=sleep+well+tonight",                   // sleep prose
		"q=exec+summary+2026",                    // exec prose
		"q=javascript+tutorial",                  // no colon shape
		"q=color=red;size=L",                     // semicolon list value
	}
	for _, q := range allow {
		if d := eng.Inspect(context.Background(), shapeRC(q)); d.Action == core.ActionBlock {
			t.Errorf("allow %q: blocked by %s", q, d.RuleID)
		}
	}
}
