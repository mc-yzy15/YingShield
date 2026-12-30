package crs

import (
	"strings"
	"testing"
)

const sample = `# synthetic CRS-style sample, written for this test
SecRule REQUEST_URI "@contains /admin" \
    "id:1001,phase:1,block,msg:'Admin path, restricted',severity:'CRITICAL',\
    tag:'attack-generic',log,t:none,t:lowercase"

SecRule ARGS|ARGS_GET:q|!ARGS:password "@rx (?i)union\s+select" \
    "id:1002,phase:2,deny,status:403,msg:'SQLi attempt',\
    setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}',t:urlDecodeUni"

SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto nmap" \
    "id:1003,phase:1,pass,nolog,skipAfter:END-SCANNER"

SecRule &ARGS "@gt 100" "id:1004,phase:2,block,msg:'too many args'"

SecRule REQUEST_METHOD "!@within GET HEAD POST" \
    "id:1005,phase:1,deny,msg:'odd method'"

SecRule TX:anomaly_score "@ge 5" \
    "id:1006,phase:2,block,chain,msg:'score threshold'"
SecRule REQUEST_FILENAME "@endsWith .php" "t:none,t:lowercase"

SecRule ARGS "@pmFromFile scanners.data" "id:1007,phase:2,pass"

SecAction "id:9000,phase:1,pass,setvar:tx.paranoia_level=1"
SecRule RESPONSE_BODY "@contains secret" "id:1008,phase:4,block,ctl:ruleRemoveById=1,t:unknownTransform"
SecRule ARGS "@validateByteRange 1-255" "id:1009,phase:2,block"
`

func TestParseSample(t *testing.T) {
	res, err := ParseString(sample)
	if err != nil {
		t.Fatal(err)
	}
	cov := res.Coverage()
	if cov.Rules != 9 || cov.Chained != 1 {
		t.Fatalf("coverage = %+v, want 9 rules 1 chained", cov)
	}

	r := res.Rules[0]
	if r.ID != 1001 || r.Phase != 1 || r.Disruptive != "block" ||
		r.Msg != "Admin path, restricted" || r.Severity != "CRITICAL" ||
		len(r.Tags) != 1 || r.Log == nil || !*r.Log ||
		len(r.Transformations) != 2 || r.Transformations[1] != "lowercase" {
		t.Fatalf("rule 1001 parsed wrong: %+v", r)
	}
	if r.Operator.Name != "contains" || r.Operator.Argument != "/admin" {
		t.Fatalf("operator = %+v", r.Operator)
	}

	r = res.Rules[1]
	if len(r.Variables) != 3 || r.Variables[1].Key != "q" || !r.Variables[2].Negated {
		t.Fatalf("variables = %+v", r.Variables)
	}
	if len(r.SetVars) != 1 || r.SetVars[0].Name != "tx.anomaly_score_pl1" ||
		r.SetVars[0].Op != "+=" || r.SetVars[0].Value != "%{tx.critical_anomaly_score}" {
		t.Fatalf("setvars = %+v", r.SetVars)
	}

	if res.Rules[2].SkipAfter != "END-SCANNER" || res.Rules[2].Log == nil || *res.Rules[2].Log {
		t.Fatalf("rule 1003 = %+v", res.Rules[2])
	}
	if !res.Rules[3].Variables[0].Count || res.Rules[3].Operator.Name != "gt" {
		t.Fatalf("count rule = %+v", res.Rules[3])
	}
	if !res.Rules[4].Operator.Negated || res.Rules[4].Operator.Name != "within" {
		t.Fatalf("negated operator = %+v", res.Rules[4].Operator)
	}
	chain := res.Rules[5]
	if !chain.Chain || len(chain.Children) != 1 || chain.Children[0].Operator.Name != "endsWith" {
		t.Fatalf("chain = %+v children %+v", chain, chain.Children)
	}
	if res.Rules[6].Operator.Name != "pmFromFile" || res.Rules[6].Operator.Argument != "scanners.data" {
		t.Fatalf("pmFromFile = %+v", res.Rules[6].Operator)
	}
}

func TestUnsupportedReportedNotDropped(t *testing.T) {
	res, err := ParseString(sample)
	if err != nil {
		t.Fatal(err)
	}
	// SecAction directive, RESPONSE_BODY variable, ctl action,
	// t:unknownTransform, @validateByteRange operator.
	if len(res.Unsupported) != 5 {
		t.Fatalf("unsupported = %+v, want 5 entries", res.Unsupported)
	}
	joined := ""
	for _, u := range res.Unsupported {
		joined += u.Feature + "\n"
		if u.Line == 0 || u.Raw == "" {
			t.Fatalf("unsupported missing line/raw: %+v", u)
		}
	}
	for _, want := range []string{"SecAction", "RESPONSE_BODY", "ctl", "unknownTransform", "validateByteRange"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("unsupported missing %q in:\n%s", want, joined)
		}
	}
	// Unsupported rules still parse and keep raw actions.
	last := res.Rules[len(res.Rules)-1]
	if last.ID != 1009 {
		t.Fatalf("last rule id = %d", last.ID)
	}
}

func TestBareRegexAndOperators(t *testing.T) {
	res, err := ParseString(`
SecRule REQUEST_BODY "evil-pattern" "id:1,phase:2,block"
SecRule REQUEST_FILENAME "@beginsWith /wp-" "id:2,phase:1,pass"
SecRule ARGS "@streq admin" "id:3,phase:2,pass"
SecRule TX:score "@eq 0" "id:4,phase:2,pass"
SecRule TX:score "@lt 5" "id:5,phase:2,pass"
SecRule ARGS_POST "@contains x" "id:6,phase:2,pass"
`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rules[0].Operator.Name != "rx" || res.Rules[0].Operator.Argument != "evil-pattern" {
		t.Fatalf("bare regex = %+v", res.Rules[0].Operator)
	}
	if len(res.Unsupported) != 0 {
		t.Fatalf("unexpected unsupported: %+v", res.Unsupported)
	}
}

func TestMalformed(t *testing.T) {
	for name, in := range map[string]string{
		"unterminated quote": `SecRule ARGS "@rx x" "id:1`,
		"missing actions":    `SecRule ARGS "@rx x"`,
		"bad id":             `SecRule ARGS "@rx x" "id:abc,phase:1,pass"`,
		"dangling chain":     "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,chain\"\n",
		"continuation eof":   "SecRule ARGS \"@rx x\" \\\n",
	} {
		if _, err := ParseString(in); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}

func TestEscapesAndLineNumbers(t *testing.T) {
	res, err := ParseString("# comment\n\nSecRule ARGS \"@rx a\\\"b\" \"id:7,phase:2,block,msg:'it, works'\"\n")
	if err != nil {
		t.Fatal(err)
	}
	r := res.Rules[0]
	if r.Line != 3 || r.Operator.Argument != `a"b` || r.Msg != "it, works" {
		t.Fatalf("rule = %+v op %+v", r, r.Operator)
	}
}
