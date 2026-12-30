package rules

import (
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Evasions that previously slipped past the default rules. Path values
// mimic what the proxy hands over (Go has already percent-decoded the
// path once); Query values are raw, exactly as received.
func TestEvasionsBlocked(t *testing.T) {
	e := Default()
	cases := []struct {
		name string
		rc   *core.RequestContext
	}{
		{"double-encoded dot env", &core.RequestContext{Path: "/%2eenv"}},
		{"triple-encoded dot env", &core.RequestContext{Path: "/%252eenv"}},
		{"semicolon param env", &core.RequestContext{Path: "/.env;.js"}},
		{"trailing dot env (windows)", &core.RequestContext{Path: "/.env."}},
		{"trailing space env (windows)", &core.RequestContext{Path: "/.env "}},
		{"null byte env", &core.RequestContext{Path: "/.env\x00.jpg"}},
		{"fullwidth env", &core.RequestContext{Path: "/．ｅｎｖ"}},
		{"git dir no trailing slash", &core.RequestContext{Path: "/.git"}},
		{"git backslash", &core.RequestContext{Path: `/.git\config`}},
		{"git credentials", &core.RequestContext{Path: "/.git-credentials"}},
		{"svn entries", &core.RequestContext{Path: "/.svn/entries"}},
		{"wp-config", &core.RequestContext{Path: "/wp-config.php"}},
		{"id_rsa", &core.RequestContext{Path: "/.ssh/id_rsa"}},
		{"semicolon traversal", &core.RequestContext{Path: "/..;/secret"}},
		{"backslash traversal", &core.RequestContext{Path: `/static/..\..\secret`}},
		{"mixed slash traversal", &core.RequestContext{Path: `/....\/secret`}},
		{"double-encoded traversal", &core.RequestContext{Path: "/%252e%252e%252fsecret"}},
		{"overlong slash traversal", &core.RequestContext{Path: "/..\xc0\xafsecret"}},
		{"overlong dots traversal", &core.RequestContext{Path: "/\xc0\xae\xc0\xae/secret"}},
		{"unicode slash traversal", &core.RequestContext{Path: "/..／secret"}},
		{"two-dot leader traversal", &core.RequestContext{Path: "/‥/secret"}},
		{"trailing traversal", &core.RequestContext{Path: "/static/.."}},
		{"etc double slash", &core.RequestContext{Path: "/etc//passwd"}},
		{"etc dot segment", &core.RequestContext{Path: "/etc/./passwd"}},
		{"query encoded traversal", &core.RequestContext{Path: "/dl", Query: "f=%2e%2e%2fsecret"}},
		{"query double-encoded traversal", &core.RequestContext{Path: "/dl", Query: "f=%252e%252e%252fsecret"}},
		{"query backslash traversal", &core.RequestContext{Path: "/dl", Query: `f=..\..\secret`}},
		{"query %u traversal", &core.RequestContext{Path: "/dl", Query: "f=%u002e%u002e%u002fsecret"}},
		{"query entity traversal", &core.RequestContext{Path: "/dl", Query: "f=&#46;&#46;/secret"}},
		{"query null byte", &core.RequestContext{Path: "/dl", Query: "f=x%00.jpg"}},
		{"union encoded space", &core.RequestContext{Path: "/s", Query: "q=1%20union%20select%20pw"}},
		{"union plus space", &core.RequestContext{Path: "/s", Query: "q=1+union+select+pw"}},
		{"union tab", &core.RequestContext{Path: "/s", Query: "q=1%09union%09select"}},
		{"union sql comment", &core.RequestContext{Path: "/s", Query: "q=1/**/union/**/select/**/pw"}},
		{"union double encoded", &core.RequestContext{Path: "/s", Query: "q=union%2520select"}},
		{"tautology spaced equals", &core.RequestContext{Path: "/s", Query: "q=x%20or%201%20=%201"}},
		{"tautology sql comment", &core.RequestContext{Path: "/s", Query: "q=x/**/or/**/1=1"}},
		{"tautology quoted", &core.RequestContext{Path: "/s", Query: "q='or'1'='1"}},
		{"script double encoded", &core.RequestContext{Path: "/c", Query: "x=%253cscript%253e"}},
		{"encoded scanner ua", &core.RequestContext{Path: "/", UserAgent: "%73qlmap/1.8"}},
	}
	for _, tc := range cases {
		if d := inspect(e, tc.rc); d.Action != core.ActionBlock {
			t.Errorf("%s: action = %v, want block (path %q query %q)", tc.name, d.Action, tc.rc.Path, tc.rc.Query)
		}
	}
}

// Legitimate look-alike paths that previously matched (or plausibly
// could) and must stay allowed.
func TestFalsePositivesAllowed(t *testing.T) {
	e := Default()
	cases := []struct {
		name string
		rc   *core.RequestContext
	}{
		{"env guide article", &core.RequestContext{Path: "/blog/.env-guide"}},
		{"environment page", &core.RequestContext{Path: "/.environment"}},
		{"gitignore file", &core.RequestContext{Path: "/.gitignore"}},
		{"gitmodules file", &core.RequestContext{Path: "/.gitmodules"}},
		{"well-known", &core.RequestContext{Path: "/.well-known/security.txt"}},
		{"bakery page", &core.RequestContext{Path: "/files/report.bakery"}},
		{"sql tutorial", &core.RequestContext{Path: "/docs/learn.sql-basics"}},
		{"phpinfo article", &core.RequestContext{Path: "/blog/phpinfo-explained"}},
		{"phpmyadmin article", &core.RequestContext{Path: "/blog/phpmyadmin-guide"}},
		{"web.config tutorial", &core.RequestContext{Path: "/docs/web.config-tutorial"}},
		{"administrator page", &core.RequestContext{Path: "/administrator"}},
		{"debugger page", &core.RequestContext{Path: "/debugger"}},
		{"swaggerly page", &core.RequestContext{Path: "/swaggerly"}},
		{"id_rsa.pub", &core.RequestContext{Path: "/keys/id_rsa.pub"}},
		{"hydra oauth client ua", &core.RequestContext{Path: "/", UserAgent: "hydra-client/2.0"}},
		{"normal search", &core.RequestContext{Path: "/search", Query: "q=union+jack+flag"}},
		{"normal math query", &core.RequestContext{Path: "/calc", Query: "expr=1+%2B+1"}},
		{"jsessionid path", &core.RequestContext{Path: "/shop/cart;jsessionid=ABC123"}},
		{"encoded legit path", &core.RequestContext{Path: "/files/my%20report.pdf"}},
		{"double encoded legit", &core.RequestContext{Path: "/files/100%2525-done"}},
	}
	for _, tc := range cases {
		if d := inspect(e, tc.rc); d.Action != core.ActionAllow {
			t.Errorf("%s: action = %v (%s), want allow", tc.name, d.Action, d.RuleID)
		}
	}
}

func TestPathSuffixRule(t *testing.T) {
	e := New([]Rule{{ID: "s", Action: core.ActionBlock, Score: 5, PathSuffix: "/secret.txt"}})
	if d := inspect(e, &core.RequestContext{Path: "/a/SECRET.TXT"}); d.RuleID != "s" {
		t.Fatalf("suffix should match case-insensitively, got %+v", d)
	}
	if d := inspect(e, &core.RequestContext{Path: "/a/secret.txt.bak"}); d.Action != core.ActionAllow {
		t.Fatalf("suffix must anchor at end, got %+v", d)
	}
}

func TestNormalizeBounds(t *testing.T) {
	// Pathological nesting terminates and stays bounded.
	s := "%2525252525252525252525252e"
	if got := normalizePath("/" + s); len(got) > len(s)+2 {
		t.Fatalf("normalization grew input: %q", got)
	}
	if got := normalizeQuery("a=/* unterminated"); got != "a=" {
		t.Fatalf("unterminated sql comment: %q", got)
	}
}
