package crsimport

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/crs"
	"github.com/mc-yzy15/YingShield/internal/crsdata"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

// baseRule is a valid PL1 CRITICAL detection rule that both Convert
// and FilterReason accept; tests mutate copies of it.
func baseRule() *crs.Rule {
	return &crs.Rule{
		Variables:       []crs.Variable{{Name: "ARGS"}},
		Operator:        crs.Operator{Name: "rx", Argument: `union\s+select`},
		ID:              942100,
		Phase:           2,
		Disruptive:      "block",
		Msg:             "SQL Injection Attack Detected via libinjection",
		Severity:        "CRITICAL",
		Tags:            []string{"application-multi", "paranoia-level/1"},
		Transformations: []string{"none", "urlDecodeUni", "lowercase"},
	}
}

func TestSeverityScore(t *testing.T) {
	cases := []struct {
		sev  string
		want int
	}{
		{"CRITICAL", 5},
		{"ERROR", 4},
		{"WARNING", 3},
		{"NOTICE", 2},
		// CRS writes severities upper-case, but matching is
		// case-insensitive.
		{"critical", 5},
		{"Warning", 3},
		{"notice", 2},
		// Anything else is not a scoring severity.
		{"", 0},
		{"INFO", 0},
		{"critical ", 0},
	}
	for _, tc := range cases {
		if got := SeverityScore(tc.sev); got != tc.want {
			t.Errorf("SeverityScore(%q) = %d, want %d", tc.sev, got, tc.want)
		}
	}
}

func TestParanoiaLevel(t *testing.T) {
	cases := []struct {
		name string
		tags []string
		want int
	}{
		{"nil tags", nil, 0},
		{"no paranoia tag", []string{"attack-sqli", "OWASP_CRS"}, 0},
		{"pl1 among others", []string{"attack-sqli", "paranoia-level/1", "OWASP_CRS"}, 1},
		{"pl2", []string{"paranoia-level/2"}, 2},
		{"pl4", []string{"paranoia-level/4"}, 4},
		// First paranoia-level tag wins.
		{"first wins", []string{"paranoia-level/2", "paranoia-level/1"}, 2},
		// A malformed level parses as 0 rather than erroring.
		{"malformed", []string{"paranoia-level/x"}, 0},
		{"empty level", []string{"paranoia-level/"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParanoiaLevel(tc.tags); got != tc.want {
				t.Errorf("ParanoiaLevel(%v) = %d, want %d", tc.tags, got, tc.want)
			}
		})
	}
}

// TestFilterReasonParanoiaLevel: the CE default subset is the PL1
// baseline; anything above it is filtered out with the level named.
func TestFilterReasonParanoiaLevel(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags []string
		want string // substring; empty means included
	}{
		{"pl1 included", []string{"paranoia-level/1"}, ""},
		{"no pl tag included", []string{"attack-sqli"}, ""},
		{"pl2 filtered", []string{"paranoia-level/2"}, "paranoia-level/2 above CE default baseline"},
		{"pl3 filtered", []string{"paranoia-level/3"}, "paranoia-level/3 above CE default baseline"},
		{"pl4 filtered", []string{"paranoia-level/4"}, "paranoia-level/4 above CE default baseline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := baseRule()
			r.Tags = tc.tags
			got := FilterReason(r)
			if tc.want == "" {
				if got != "" {
					t.Errorf("FilterReason = %q, want included (empty)", got)
				}
			} else if !strings.Contains(got, tc.want) {
				t.Errorf("FilterReason = %q, want substring %q", got, tc.want)
			}
		})
	}

	// PL is checked before severity: a PL2 NOTICE rule reports the
	// paranoia level, not the severity floor.
	r := baseRule()
	r.Tags = []string{"paranoia-level/2"}
	r.Severity = "NOTICE"
	if got := FilterReason(r); !strings.Contains(got, "paranoia-level/2") {
		t.Errorf("FilterReason(PL2+NOTICE) = %q, want paranoia-level reason first", got)
	}
}

// TestFilterReasonQualityAllowlist: individually measured PL2
// rules on the quality allowlist are included; other PL2 rules
// stay filtered. The allowlist is a quality filter, not a tier
// boundary (docs/CRS-STRATEGY.md §2.2).
func TestFilterReasonQualityAllowlist(t *testing.T) {
	for _, id := range []int{942330, 942340, 942370, 942520} {
		r := baseRule()
		r.ID = id
		r.Tags = []string{"paranoia-level/2"}
		if got := FilterReason(r); got != "" {
			t.Errorf("allowlisted %d filtered: %q", id, got)
		}
	}
	// 942190 is PL1 but on the quality exclusion list.
	r := baseRule()
	r.ID = 942190
	if got := FilterReason(r); got == "" {
		t.Error("quality-excluded 942190 included, want filtered")
	}
	for _, id := range []int{942120, 942180, 930121} {
		r := baseRule()
		r.ID = id
		r.Tags = []string{"paranoia-level/2"}
		if got := FilterReason(r); got == "" {
			t.Errorf("non-allowlisted PL2 %d included, want filtered", id)
		}
	}
}

// TestFilterReasonSeverityFloor: CRITICAL/ERROR/WARNING pass the CE
// default floor; NOTICE and anything weaker/unknown do not.
func TestFilterReasonSeverityFloor(t *testing.T) {
	for _, tc := range []struct {
		sev     string
		include bool
	}{
		{"CRITICAL", true},
		{"ERROR", true},
		{"WARNING", true},
		{"warning", true}, // case-insensitive
		{"NOTICE", false},
		{"notice", false},
		{"", false},
		{"INFO", false},
	} {
		r := baseRule()
		r.Severity = tc.sev
		got := FilterReason(r)
		if tc.include && got != "" {
			t.Errorf("FilterReason(severity %q) = %q, want included", tc.sev, got)
		}
		if !tc.include {
			want := "severity " + tc.sev + " below CE default floor"
			if got != want {
				t.Errorf("FilterReason(severity %q) = %q, want %q", tc.sev, got, want)
			}
		}
	}
}

// TestFilterReasonSkipAfter: pass+skipAfter rules are exclusion
// plumbing, not detections, and are excluded from the CE subset.
// Either half alone is not enough to exclude.
func TestFilterReasonSkipAfter(t *testing.T) {
	r := baseRule()
	r.Disruptive = "pass"
	r.SkipAfter = "END-REQUEST-942-APPLICATION-ATTACK-SQLI"
	if got := FilterReason(r); got != "exclusion/skip rule, not a detection rule" {
		t.Errorf("FilterReason(pass+skipAfter) = %q, want exclusion reason", got)
	}

	r = baseRule()
	r.Disruptive = "pass" // no SkipAfter: still a detection rule
	if got := FilterReason(r); got != "" {
		t.Errorf("FilterReason(pass, no skipAfter) = %q, want included", got)
	}

	r = baseRule()
	r.SkipAfter = "END-REQUEST-942-APPLICATION-ATTACK-SQLI" // block+skipAfter
	if got := FilterReason(r); got != "" {
		t.Errorf("FilterReason(block+skipAfter) = %q, want included", got)
	}
}

func TestConvertBaseline(t *testing.T) {
	got, reason := Convert(baseRule(), Options{})
	if reason != "" {
		t.Fatalf("Convert reason = %q, want empty", reason)
	}
	if got.ID != "942100" || got.Phase != 2 || got.Score != 5 ||
		got.Severity != "critical" || got.Message == "" {
		t.Errorf("Convert = %+v, want id 942100 phase 2 score 5 severity critical", got)
	}
	if got.Operator.Type != "rx" || got.Operator.Argument != `union\s+select` || got.Operator.Negated {
		t.Errorf("Operator = %+v, want rx union\\s+select not negated", got.Operator)
	}
	if len(got.Variables) != 1 || got.Variables[0].Name != "ARGS" {
		t.Errorf("Variables = %+v, want [ARGS]", got.Variables)
	}
	// Transformation names are lower-cased to engine spellings.
	want := []string{"none", "urldecodeuni", "lowercase"}
	if len(got.Transformations) != len(want) {
		t.Fatalf("Transformations = %v, want %v", got.Transformations, want)
	}
	for i := range want {
		if got.Transformations[i] != want[i] {
			t.Errorf("Transformations[%d] = %q, want %q", i, got.Transformations[i], want[i])
		}
	}
	if len(got.Children) != 0 {
		t.Errorf("Children = %+v, want none", got.Children)
	}
}

// TestConvertChainChildInheritance: CRS chain children carry no
// phase/severity/id of their own; they inherit the parent's.
func TestConvertChainChildInheritance(t *testing.T) {
	parent := baseRule()
	parent.Chain = true
	parent.Children = []*crs.Rule{{
		Variables:       []crs.Variable{{Name: "REQUEST_FILENAME"}},
		Operator:        crs.Operator{Name: "endsWith", Argument: ".php"},
		Transformations: []string{"none", "lowercase"},
		// Phase, Severity and ID deliberately zero.
	}}

	got, reason := Convert(parent, Options{})
	if reason != "" {
		t.Fatalf("Convert reason = %q, want empty", reason)
	}
	if len(got.Children) != 1 {
		t.Fatalf("Children = %+v, want exactly one", got.Children)
	}
	child := got.Children[0]
	if child.Phase != parent.Phase {
		t.Errorf("child Phase = %d, want inherited %d", child.Phase, parent.Phase)
	}
	if child.Severity != "critical" || child.Score != 5 {
		t.Errorf("child Severity/Score = %q/%d, want inherited critical/5", child.Severity, child.Score)
	}
	if child.ID != "942100" {
		t.Errorf("child ID = %q, want inherited %q", child.ID, "942100")
	}
	if child.Operator.Type != "endswith" || child.Operator.Argument != ".php" {
		t.Errorf("child Operator = %+v, want endswith .php", child.Operator)
	}
	if len(child.Variables) != 1 || child.Variables[0].Name != "REQUEST_FILENAME" {
		t.Errorf("child Variables = %+v, want [REQUEST_FILENAME]", child.Variables)
	}

	// The source child rule must not be mutated by inheritance.
	if parent.Children[0].Phase != 0 || parent.Children[0].Severity != "" || parent.Children[0].ID != 0 {
		t.Errorf("source child mutated: %+v", parent.Children[0])
	}
}

// TestConvertChainChildExplicitValuesKept: inheritance only fills
// zero fields; a child that does carry its own values keeps them.
func TestConvertChainChildExplicitValuesKept(t *testing.T) {
	parent := baseRule() // phase 2, CRITICAL, id 942100
	parent.Chain = true
	parent.Children = []*crs.Rule{{
		Variables: []crs.Variable{{Name: "ARGS"}},
		Operator:  crs.Operator{Name: "contains", Argument: "select"},
		ID:        942101,
		Phase:     1,
		Severity:  "WARNING",
	}}

	got, reason := Convert(parent, Options{})
	if reason != "" {
		t.Fatalf("Convert reason = %q, want empty", reason)
	}
	if len(got.Children) != 1 {
		t.Fatalf("Children = %+v, want exactly one", got.Children)
	}
	child := got.Children[0]
	if child.Phase != 1 || child.Severity != "warning" || child.Score != 3 || child.ID != "942101" {
		t.Errorf("child = phase %d severity %q score %d id %q, want its own 1/warning/3/942101",
			child.Phase, child.Severity, child.Score, child.ID)
	}
}

// TestConvertChainChildFailure: a child that cannot be converted
// rejects the whole rule, with the reason prefixed as a chain child.
func TestConvertChainChildFailure(t *testing.T) {
	parent := baseRule()
	parent.Chain = true
	parent.Children = []*crs.Rule{{
		Variables:       []crs.Variable{{Name: "ARGS"}},
		Operator:        crs.Operator{Name: "rx", Argument: "x"},
		Transformations: []string{"hexEncode"}, // not an engine transform
	}}

	_, reason := Convert(parent, Options{})
	if !strings.HasPrefix(reason, "chain child: ") ||
		!strings.Contains(reason, "transformation t:hexEncode not supported") {
		t.Errorf("Convert reason = %q, want chain-child transformation rejection", reason)
	}
}

// TestConvertPMFromFileInlined: @pmFromFile resolves through
// Options.DataFiles and becomes a plain @pm with the phrases joined.
func TestConvertPMFromFileInlined(t *testing.T) {
	r := baseRule()
	r.Operator = crs.Operator{Name: "pmFromFile", Argument: "scanners-user-agents.data"}
	r.Variables = []crs.Variable{{Name: "REQUEST_HEADERS", Key: "User-Agent"}}

	opts := Options{DataFiles: map[string][]string{
		"scanners-user-agents.data": {"sqlmap", "nikto", "nmap"},
	}}
	got, reason := Convert(r, opts)
	if reason != "" {
		t.Fatalf("Convert reason = %q, want empty", reason)
	}
	if got.Operator.Type != "pm" {
		t.Errorf("Operator.Type = %q, want pm (inlined from pmFromFile)", got.Operator.Type)
	}
	if got.Operator.Argument != "sqlmap nikto nmap" {
		t.Errorf("Operator.Argument = %q, want phrases space-joined", got.Operator.Argument)
	}

	// Surrounding whitespace in the file name is trimmed for lookup.
	r.Operator.Argument = "  scanners-user-agents.data  "
	if _, reason := Convert(r, opts); reason != "" {
		t.Errorf("Convert with padded file name reason = %q, want empty", reason)
	}
}

// TestConvertPMFromFileMissingData: without the data file the rule
// is rejected rather than converted to an empty phrase list.
func TestConvertPMFromFileMissingData(t *testing.T) {
	r := baseRule()
	r.Operator = crs.Operator{Name: "pmFromFile", Argument: "scanners-user-agents.data"}

	for _, opts := range []Options{
		{}, // no DataFiles at all
		{DataFiles: map[string][]string{"other.data": {"x"}}},
	} {
		_, reason := Convert(r, opts)
		if reason != "pmFromFile data not provided: scanners-user-agents.data" {
			t.Errorf("Convert reason = %q, want pmFromFile data not provided", reason)
		}
	}
}

// TestConvertXMLVariableAlternativeDropped: CRS rules commonly list
// XML:/* alongside ARGS; the engine cannot see XML bodies, so the
// XML alternative is dropped and the rule still converts on the
// supported alternatives.
func TestConvertXMLVariableAlternativeDropped(t *testing.T) {
	r := baseRule()
	r.Variables = []crs.Variable{
		{Name: "ARGS"},
		{Name: "ARGS_NAMES"},
		{Name: "XML", Key: "/*"},
		{Name: "FILES"},               // upload metadata: also unsupported
		{Name: "ARGS", Key: "/^id_/"}, // regex key: dropped too
		{Name: "REQUEST_HEADERS", Key: "User-Agent"},
	}

	got, reason := Convert(r, Options{})
	if reason != "" {
		t.Fatalf("Convert reason = %q, want empty (XML alternative dropped, not fatal)", reason)
	}
	var names []string
	for _, v := range got.Variables {
		names = append(names, v.Name)
		if v.Name == "XML" || v.Name == "FILES" {
			t.Errorf("unsupported variable %s survived conversion: %+v", v.Name, got.Variables)
		}
		if strings.HasPrefix(v.Key, "/") {
			t.Errorf("regex-keyed variable survived conversion: %+v", v)
		}
	}
	want := []string{"ARGS", "ARGS_NAMES", "REQUEST_HEADERS"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("Variables = %v, want %v", names, want)
	}
	if got.Variables[2].Key != "User-Agent" {
		t.Errorf("REQUEST_HEADERS key = %q, want User-Agent preserved", got.Variables[2].Key)
	}
}

// TestConvertOnlyUnsupportedVariables: dropping alternatives only
// works while a supported one remains; XML-only rules are rejected.
func TestConvertOnlyUnsupportedVariables(t *testing.T) {
	for _, vars := range [][]crs.Variable{
		{{Name: "XML", Key: "/*"}},
		{{Name: "FILES"}, {Name: "XML", Key: "/*"}},
		{{Name: "ARGS", Key: "/^id_/"}},
		{},
	} {
		r := baseRule()
		r.Variables = vars
		_, reason := Convert(r, Options{})
		if reason != "no supported positive variables" {
			t.Errorf("Convert(variables %v) reason = %q, want no supported positive variables", vars, reason)
		}
	}
}

// TestConvertMacroExpansionRejected: %{...} in the operator
// argument needs TX state the engine does not model; refuse rather
// than match the macro text literally.
func TestConvertMacroExpansionRejected(t *testing.T) {
	for _, arg := range []string{
		"%{tx.allowed_methods}",
		"prefix %{REQUEST_HEADERS.User-Agent} suffix",
		"%{tx.anomaly_score}",
	} {
		r := baseRule()
		r.Operator = crs.Operator{Name: "within", Argument: arg}
		_, reason := Convert(r, Options{})
		if reason != "macro expansion in operator argument" {
			t.Errorf("Convert(argument %q) reason = %q, want macro expansion rejection", arg, reason)
		}
	}

	// A bare % or braces without the %{ opener are literal text.
	r := baseRule()
	r.Operator = crs.Operator{Name: "contains", Argument: "100% {done}"}
	if _, reason := Convert(r, Options{}); reason != "" {
		t.Errorf("Convert(literal %% argument) reason = %q, want empty", reason)
	}
}

// TestConvertUnsupportedTransformationRejected: a transformation the
// engine does not implement rejects the whole rule, naming it as
// written in the source.
func TestConvertUnsupportedTransformationRejected(t *testing.T) {
	for _, tr := range []string{"hexEncode", "sqlHexDecode", "parityEven7bit"} {
		r := baseRule()
		r.Transformations = []string{"none", tr, "lowercase"}
		_, reason := Convert(r, Options{})
		want := "transformation t:" + tr + " not supported by engine"
		if reason != want {
			t.Errorf("Convert(t:%s) reason = %q, want %q", tr, reason, want)
		}
	}
}

// TestConvertTransformationAlias: CRS t:removeTags is the engine's
// removetag; the alias converts instead of being rejected.
func TestConvertTransformationAlias(t *testing.T) {
	r := baseRule()
	r.Transformations = []string{"none", "removeTags"}
	got, reason := Convert(r, Options{})
	if reason != "" {
		t.Fatalf("Convert reason = %q, want empty", reason)
	}
	if len(got.Transformations) != 2 || got.Transformations[1] != "removetag" {
		t.Errorf("Transformations = %v, want [none removetag]", got.Transformations)
	}
}

// syntheticIncluded builds n structurally valid included rules.
func syntheticIncluded(n int) []crsengine.Rule {
	rules := make([]crsengine.Rule, n)
	for i := range rules {
		rules[i] = crsengine.Rule{ID: fmt.Sprintf("9%05d", i), Phase: 2, Score: 5}
	}
	return rules
}

// TestValidateIncludedRulesFailClosed is the import-side H4
// regression test: an empty tree (zero included rules) or an
// abnormally small result must be rejected before anything is
// written over the embedded ruleset; the pinned size passes.
func TestValidateIncludedRulesFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		rules   []crsengine.Rule
		wantErr string // substring; empty means success
	}{
		{"nil from empty tree", nil, "no rules"},
		{"empty slice", []crsengine.Rule{}, "no rules"},
		{"one rule", syntheticIncluded(1), "below the fail-closed floor"},
		{"just below floor", syntheticIncluded(MinIncludedRules - 1), "below the fail-closed floor"},
		{"at floor", syntheticIncluded(MinIncludedRules), ""},
		{"pinned subset size", syntheticIncluded(131), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateIncludedRules(tc.rules)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateIncludedRules error: %v, want success", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ValidateIncludedRules error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	// Structural corruption is rejected even at full size.
	dup := syntheticIncluded(MinIncludedRules)
	dup[1].ID = dup[0].ID
	if err := ValidateIncludedRules(dup); err == nil ||
		!strings.Contains(err.Error(), "duplicate top-level rule ID") {
		t.Errorf("ValidateIncludedRules(duplicate ID) = %v, want duplicate-ID error", err)
	}
	zero := syntheticIncluded(MinIncludedRules)
	zero[0].Score = 0
	if err := ValidateIncludedRules(zero); err == nil ||
		!strings.Contains(err.Error(), "non-positive score") {
		t.Errorf("ValidateIncludedRules(zero score) = %v, want non-positive-score error", err)
	}
}

// TestImportFloorMatchesLoadFloor keeps the import-side floor and
// the load-side floor (crsdata.MinRules) from drifting apart: an
// import the tool accepts must always be a set the loader accepts.
func TestImportFloorMatchesLoadFloor(t *testing.T) {
	if MinIncludedRules != crsdata.MinRules {
		t.Errorf("MinIncludedRules = %d, crsdata.MinRules = %d; floors must match",
			MinIncludedRules, crsdata.MinRules)
	}
}
