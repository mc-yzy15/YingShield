// Package crsdata embeds the Community Edition default ruleset: a
// filtered, converted subset of OWASP CRS 4.32.0 (Apache-2.0; see
// LICENSE.crs and docs/CRS-IMPORT-REPORT.md). Regenerate with
// tools/crs-fetch + tools/crs-import; never hand-edit rules.json.
package crsdata

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

// CRSVersion is the pinned upstream CRS release this subset derives from.
const CRSVersion = "4.32.0"

// MinRules is the fail-closed floor for the embedded subset. The
// pinned CRS 4.32.0 subset has 124 rules; anything dramatically
// below that means the embedded data was truncated, regenerated
// from an empty/wrong tree, or otherwise corrupted, and loading
// must fail loudly at startup instead of silently serving with a
// gutted (or zero-rule) CRS layer. The floor sits below 124 so a
// legitimate upstream refresh that drops a few rules still loads,
// but a collapse does not. crsimport.MinIncludedRules mirrors this
// value on the import side; a test keeps the two in sync. Lowering
// the floor is a deliberate, reviewed change, never a side effect
// of regenerating rules.json.
const MinRules = 100

//go:embed rules.json
var rulesJSON []byte

// Rules decodes the embedded subset. It fails closed: empty, null,
// undecodable, or abnormally small data is an error, never a
// silently empty rule slice.
func Rules() ([]crsengine.Rule, error) {
	return decodeRules(rulesJSON)
}

// decodeRules is Rules over explicit bytes, split out so tests can
// feed it the corrupted payloads an empty-tree import produces
// (notably "null", which encoding/json happily decodes to a nil
// slice without error).
func decodeRules(data []byte) ([]crsengine.Rule, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("embedded CRS subset is empty (0 bytes); refusing to run without CRS rules")
	}
	var rules []crsengine.Rule
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, fmt.Errorf("decode embedded CRS subset: %w", err)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("embedded CRS subset contains no rules (empty or null rules.json); refusing to run without CRS rules")
	}
	if len(rules) < MinRules {
		return nil, fmt.Errorf("embedded CRS subset has only %d rules, below the fail-closed floor of %d (pinned CRS %s subset has 124); data is likely truncated or regenerated from a wrong tree",
			len(rules), MinRules, CRSVersion)
	}
	// Structural sanity: a rule with no ID or no score, or a
	// duplicated top-level ID, means the generated data is corrupt
	// in a way the count check cannot see. Chain children reuse
	// their parent's ID by design, so uniqueness is top-level only.
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r.ID == "" {
			return nil, fmt.Errorf("embedded CRS subset contains a rule with an empty ID; data is corrupt")
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("embedded CRS subset contains duplicate top-level rule ID %s; data is corrupt", r.ID)
		}
		seen[r.ID] = true
		if r.Score <= 0 {
			return nil, fmt.Errorf("embedded CRS rule %s has non-positive score %d; data is corrupt", r.ID, r.Score)
		}
	}
	return rules, nil
}

// Engine builds a ready crsengine over the embedded subset.
// blockThreshold is in CRS anomaly points (critical=5, error=4,
// warning=3, notice=2); see docs/CRS-STRATEGY.md §5 for the mapping.
// Any failure to load or compile the subset is returned as an
// error; callers must treat it as a startup failure (fail-closed),
// not as "CRS optional".
func Engine(blockThreshold int) (*crsengine.Engine, error) {
	rules, err := Rules()
	if err != nil {
		return nil, err
	}
	engine, err := crsengine.New(rules, crsengine.WithBlockThreshold(blockThreshold))
	if err != nil {
		return nil, fmt.Errorf("compile embedded CRS subset (%d rules, CRS %s): %w", len(rules), CRSVersion, err)
	}
	return engine, nil
}
