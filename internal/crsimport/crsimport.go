// Package crsimport converts parsed OWASP CRS SecRules (internal/crs)
// into executable YingShield rules (internal/crsengine) and applies
// the Community Edition default-ruleset filter from
// docs/CRS-STRATEGY.md: a high-confidence subset that any website can
// run without breakage. Every rejected rule gets an explicit reason;
// nothing is silently dropped. PL tiering versus commercial editions
// is undecided, so the filter is documented as a quality filter, not
// a product-tier boundary.
package crsimport

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/crs"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

// SeverityScore maps CRS severity to CRS anomaly points.
func SeverityScore(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 5
	case "ERROR":
		return 4
	case "WARNING":
		return 3
	case "NOTICE":
		return 2
	}
	return 0
}

// ParanoiaLevel extracts the paranoia-level/N tag, 0 when absent.
func ParanoiaLevel(tags []string) int {
	for _, t := range tags {
		if strings.HasPrefix(t, "paranoia-level/") {
			n, _ := strconv.Atoi(strings.TrimPrefix(t, "paranoia-level/"))
			return n
		}
	}
	return 0
}

var engineOperators = map[string]bool{
	"rx": true, "contains": true, "pm": true, "streq": true,
	"beginswith": true, "endswith": true, "within": true,
	"eq": true, "gt": true, "ge": true, "lt": true, "le": true,
}

var engineVariables = map[string]bool{
	"ARGS": true, "ARGS_GET": true, "ARGS_GET_NAMES": true,
	"ARGS_NAMES": true, "ARGS_POST": true, "ARGS_POST_NAMES": true,
	"CONTENT_TYPE": true, "HTTP_HOST": true, "HTTP_REFERER": true,
	"HTTP_USER_AGENT": true, "QUERY_STRING": true, "REMOTE_ADDR": true,
	"REQUEST_BODY": true, "REQUEST_COOKIES": true,
	"REQUEST_COOKIES_NAMES": true, "REQUEST_FILENAME": true,
	"REQUEST_HEADERS": true, "REQUEST_HEADERS_NAMES": true,
	"REQUEST_LINE": true, "REQUEST_METHOD": true,
	"REQUEST_PROTOCOL": true, "REQUEST_URI": true, "REQUEST_URI_RAW": true,
}

// transformAliases maps CRS transform spellings to engine spellings.
var transformAliases = map[string]string{"removetags": "removetag"}

var engineTransforms = map[string]bool{
	"none": true, "lowercase": true, "uppercase": true,
	"urldecode": true, "urldecodeuni": true, "removenulls": true,
	"compresswhitespace": true, "removewhitespace": true,
	"htmlentitydecode": true, "jsdecode": true, "cssdecode": true,
	"trim": true, "trimleft": true, "trimright": true,
	"normalizepath": true, "removetag": true, "length": true,
	"utf8tounicode": true, "replacecomments": true, "removecomments": true,
	"base64decode": true, "cmdline": true, "sha1": true, "md5": true,
}

// Options controls conversion. DataFiles resolves @pmFromFile names to
// phrase lists (one phrase per line, CRS .data format).
type Options struct {
	DataFiles map[string][]string
}

// Convert maps one parsed CRS rule to an engine rule. The returned
// reason is non-empty when the rule cannot be executed faithfully.
func Convert(r *crs.Rule, opts Options) (crsengine.Rule, string) {
	if r.Phase != 1 && r.Phase != 2 {
		return crsengine.Rule{}, fmt.Sprintf("phase %d not request-side", r.Phase)
	}
	op := strings.ToLower(r.Operator.Name)
	arg := r.Operator.Argument
	if op == "pmfromfile" {
		phrases, ok := opts.DataFiles[strings.TrimSpace(arg)]
		if !ok {
			return crsengine.Rule{}, "pmFromFile data not provided: " + arg
		}
		op = "pm"
		arg = strings.Join(phrases, " ")
	}
	if !engineOperators[op] {
		return crsengine.Rule{}, "operator @" + r.Operator.Name + " not supported by engine"
	}
	// Macro expansion in the operator argument needs TX state the
	// engine does not model; refuse rather than match literally.
	if strings.Contains(arg, "%{") {
		return crsengine.Rule{}, "macro expansion in operator argument"
	}
	vars, reason := convertVariables(r.Variables)
	if reason != "" {
		return crsengine.Rule{}, reason
	}
	var transforms []string
	for _, t := range r.Transformations {
		name := strings.ToLower(t)
		if alias, ok := transformAliases[name]; ok {
			name = alias
		}
		if !engineTransforms[name] {
			return crsengine.Rule{}, "transformation t:" + t + " not supported by engine"
		}
		transforms = append(transforms, name)
	}
	score := SeverityScore(r.Severity)
	if score == 0 {
		return crsengine.Rule{}, "no severity (not a scoring detection rule)"
	}
	var children []crsengine.Rule
	for _, child := range r.Children {
		cc, reason := convertChild(child, r, opts)
		if reason != "" {
			return crsengine.Rule{}, "chain child: " + reason
		}
		children = append(children, cc)
	}
	return crsengine.Rule{
		Children:        children,
		ID:              strconv.Itoa(r.ID),
		Phase:           r.Phase,
		Variables:       vars,
		Operator:        crsengine.Operator{Type: op, Argument: arg, Negated: r.Operator.Negated},
		Transformations: transforms,
		Score:           score,
		Severity:        strings.ToLower(r.Severity),
		Message:         r.Msg,
		Tags:            r.Tags,
	}, ""
}

func convertVariables(in []crs.Variable) ([]crsengine.Variable, string) {
	var out []crsengine.Variable
	excludes := map[string][]string{}
	for _, v := range in {
		name := strings.ToUpper(v.Name)
		if v.Negated {
			if v.Key == "" || strings.HasPrefix(v.Key, "/") {
				return nil, "negated variable without literal key: " + v.Name
			}
			excludes[name] = append(excludes[name], v.Key)
			continue
		}
		// Unsupported alternatives (XML:/*, FILES, regex keys) are
		// dropped when supported alternatives remain: the rule still
		// inspects ARGS/headers, it just cannot see XML bodies or
		// upload metadata yet. Recorded in the import report header.
		if !engineVariables[name] || strings.HasPrefix(v.Key, "/") {
			continue
		}
		out = append(out, crsengine.Variable{Name: name, Key: v.Key, Count: v.Count})
	}
	if len(out) == 0 {
		return nil, "no supported positive variables"
	}
	for i := range out {
		if ex := excludes[out[i].Name]; len(ex) > 0 && out[i].Key == "" {
			out[i].Exclude = ex
		}
	}
	return out, ""
}

// FilterReason applies the Community Edition default-subset filter
// (docs/CRS-STRATEGY.md §2): PL1 baseline, critical/warning severity,
// request phases only. Empty string means the rule is included.
// This is a false-positive quality filter; how paranoia levels map
// to product tiers is undecided and not encoded here.
func FilterReason(r *crs.Rule) string {
	if pl := ParanoiaLevel(r.Tags); pl > 1 {
		return fmt.Sprintf("paranoia-level/%d above CE default baseline", pl)
	}
	switch strings.ToUpper(r.Severity) {
	case "CRITICAL", "ERROR", "WARNING":
	default:
		return "severity " + r.Severity + " below CE default floor"
	}
	if r.Disruptive == "pass" && r.SkipAfter != "" {
		return "exclusion/skip rule, not a detection rule"
	}
	return ""
}

// convertChild converts a chain child, inheriting phase/severity
// from the parent (CRS chain children carry neither).
func convertChild(child, parent *crs.Rule, opts Options) (crsengine.Rule, string) {
	clone := *child
	if clone.Phase == 0 {
		clone.Phase = parent.Phase
	}
	if clone.Severity == "" {
		clone.Severity = parent.Severity
	}
	if clone.ID == 0 {
		clone.ID = parent.ID
	}
	return Convert(&clone, opts)
}
