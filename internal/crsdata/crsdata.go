// Package crsdata embeds the Community Edition default ruleset: a
// filtered, converted subset of OWASP CRS 4.32.0 (Apache-2.0; see
// LICENSE.crs and docs/CRS-IMPORT-REPORT.md). Regenerate with
// tools/crs-fetch + tools/crs-import; never hand-edit rules.json.
package crsdata

import (
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

// CRSVersion is the pinned upstream CRS release this subset derives from.
const CRSVersion = "4.32.0"

//go:embed rules.json
var rulesJSON []byte

// Rules decodes the embedded subset.
func Rules() ([]crsengine.Rule, error) {
	var rules []crsengine.Rule
	if err := json.Unmarshal(rulesJSON, &rules); err != nil {
		return nil, fmt.Errorf("decode embedded CRS subset: %w", err)
	}
	return rules, nil
}

// Engine builds a ready crsengine over the embedded subset.
// blockThreshold is in CRS anomaly points (critical=5, error=4,
// warning=3, notice=2); see docs/CRS-STRATEGY.md §5 for the mapping.
func Engine(blockThreshold int) (*crsengine.Engine, error) {
	rules, err := Rules()
	if err != nil {
		return nil, err
	}
	return crsengine.New(rules, crsengine.WithBlockThreshold(blockThreshold))
}
