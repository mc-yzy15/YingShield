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
	"normalizepathwin": true, "normalisepathwin": true,
	"removecommentschar": true, "escapeseqdecode": true,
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

// qualityAllowlist holds individual rules above the PL1 baseline
// that measured clean enough for the CE default subset anyway
// (docs/CRS-STRATEGY.md §2.2: PL is the main reference, not the
// only standard; inclusion is decided per rule on measured data).
// Admission bar, evaluated 2026-12-31 against the interception
// experiment corpus (1676 attack / 522 legit incl. synthetic, plus
// 27 borderline reported separately): zero hits on the 522 legit
// samples and a positive incremental catch over the previous
// subset on the missed buckets. Numbers below are that evaluation;
// re-measure before extending the list. This is a quality filter,
// not a product-tier boundary — PL tiering is undecided.
var qualityAllowlist = map[int]string{
	// Auth-bypass probing 3/3: 0/522 legit, +4 incremental (sqli).
	942340: "measured 2026-12-31: 0/522 legit hits, +4 incremental attack catches",
	// Auth-bypass 4.0/4: 0/522 legit, +69 incremental (sqli/unix/nosql).
	942520: "measured 2026-12-31: 0/522 legit hits, +69 incremental attack catches",
	// Classic probing 1/3: 0/522 legit (1/27 borderline tutorial
	// quoting attack strings), +49 incremental (sqli/unix).
	942330: "measured 2026-12-31: 0/522 legit hits, +49 incremental attack catches",
	// Classic probing 2/3: 0/522 legit (2/27 borderline), +19
	// incremental (sqli/unix).
	942370: "measured 2026-12-31: 0/522 legit hits, +19 incremental attack catches",
	// Second reinforcement round (2026-12-31, same corpus, HEAD
	// baseline missed 233): 18 further rules measured 0/522 legit
	// hits with positive missed-bucket hits; as a set they cut
	// misses 233->181 before own-shape additions. 942120 and
	// 932350 were measured with 1 legit hit each and stay out:
	// the admission bar is zero legit hits.
	942430: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 16",
	921151: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 9",
	942470: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 7",
	942511: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 6",
	942390: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 5",
	942380: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 4",
	942450: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 4",
	920230: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 3",
	942251: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 2",
	933211: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	920460: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	932190: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	932231: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	941150: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	941320: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	942210: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	942300: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
	942310: "measured 2026-12-31 round2: 0/522 legit, missed-bucket hits 1",
}

// FilterReason applies the Community Edition default-subset filter
// (docs/CRS-STRATEGY.md §2): PL1 baseline plus the measured
// qualityAllowlist, critical/warning severity, request phases
// only. Empty string means the rule is included. This is a
// false-positive quality filter; how paranoia levels map to
// product tiers is undecided and not encoded here.
// qualityExclusions holds PL1-baseline rules kept out of the CE
// default subset because they fail the legit-corpus gate
// (docs/CRS-STRATEGY.md §2.2.6: a rule that fails the benign
// corpus does not enter, whatever its PL). Same measurement as
// qualityAllowlist, 2026-12-31.
var qualityExclusions = map[int]string{
	// \buser\s*\( matches ordinary GraphQL ("user(id: 42)"); with
	// the transform-truncation signal the legit corpus case scores
	// 70, i.e. challenged at medium. Incremental gain was only +8.
	942190: "fails legit-corpus gate: matches GraphQL user(...) calls (measured 2026-12-31)",
}

func FilterReason(r *crs.Rule) string {
	if reason, ok := qualityExclusions[r.ID]; ok {
		return reason
	}
	if pl := ParanoiaLevel(r.Tags); pl > 1 {
		if _, ok := qualityAllowlist[r.ID]; !ok {
			return fmt.Sprintf("paranoia-level/%d above CE default baseline", pl)
		}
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

// MinIncludedRules is the fail-closed floor for an import run: the
// pinned CRS 4.32.0 tree yields 149 included rules, so a run that
// includes dramatically fewer means the source tree is empty, the
// wrong tree, or the filter/converter collapsed — and writing its
// output would silently gut (or, for an empty tree, null out) the
// embedded ruleset. It mirrors crsdata.MinRules, which enforces
// the same floor again at load time; a test keeps the two in sync.
const MinIncludedRules = 100

// ValidateIncludedRules rejects an import result that must not be
// written over the embedded ruleset. tools/crs-import must call it
// after conversion and before writing any output file, so an
// empty tree fails the import instead of producing a null
// rules.json. Empty, abnormally small, and structurally corrupt
// sets (empty or duplicate top-level IDs, non-positive scores)
// are all errors.
func ValidateIncludedRules(included []crsengine.Rule) error {
	if len(included) == 0 {
		return fmt.Errorf("import produced no rules: source tree is empty or contains no convertible CRS rules; refusing to overwrite the embedded ruleset")
	}
	if len(included) < MinIncludedRules {
		return fmt.Errorf("import produced only %d rules, below the fail-closed floor of %d (pinned CRS tree yields 149); source tree is likely empty, incomplete, or the wrong tree; refusing to overwrite the embedded ruleset",
			len(included), MinIncludedRules)
	}
	seen := make(map[string]bool, len(included))
	for _, r := range included {
		if r.ID == "" {
			return fmt.Errorf("import produced a rule with an empty ID; refusing to overwrite the embedded ruleset")
		}
		if seen[r.ID] {
			return fmt.Errorf("import produced duplicate top-level rule ID %s; refusing to overwrite the embedded ruleset", r.ID)
		}
		seen[r.ID] = true
		if r.Score <= 0 {
			return fmt.Errorf("import produced rule %s with non-positive score %d; refusing to overwrite the embedded ruleset", r.ID, r.Score)
		}
	}
	return nil
}
