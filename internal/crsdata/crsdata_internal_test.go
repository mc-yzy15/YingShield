package crsdata

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

// syntheticRulesJSON builds n structurally valid rules as JSON, for
// probing the fail-closed floor without touching the embedded data.
func syntheticRulesJSON(t *testing.T, n int) []byte {
	t.Helper()
	rules := make([]crsengine.Rule, n)
	for i := range rules {
		rules[i] = crsengine.Rule{
			ID:    fmt.Sprintf("9%05d", i),
			Phase: 2,
			Score: 5,
		}
	}
	data, err := json.Marshal(rules)
	if err != nil {
		t.Fatalf("marshal synthetic rules: %v", err)
	}
	return data
}

// TestDecodeRulesFailClosed is the H4 regression test: the payloads
// an empty-tree import or a truncated write produce — notably
// "null", which encoding/json decodes to a nil slice with no
// error — must all be load errors, never a silent zero-rule set.
// Abnormally small sets are rejected too; the floor itself loads.
func TestDecodeRulesFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		wantErr string // substring; empty means success
	}{
		{"nil bytes", nil, "empty"},
		{"empty bytes", []byte{}, "empty"},
		{"whitespace only", []byte(" \n"), "empty"},
		{"null from empty-tree import", []byte("null\n"), "no rules"},
		{"empty array", []byte("[]"), "no rules"},
		{"object not array", []byte("{}"), "decode embedded CRS subset"},
		{"garbage", []byte("not json"), "decode embedded CRS subset"},
		{"truncated", []byte(`[{"ID":"913100","Phase":1`), "decode embedded CRS subset"},
		{"one rule", syntheticRulesJSON(t, 1), "below the fail-closed floor"},
		{"just below floor", syntheticRulesJSON(t, MinRules-1), "below the fail-closed floor"},
		{"at floor", syntheticRulesJSON(t, MinRules), ""},
		{"pinned subset size", syntheticRulesJSON(t, 124), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := decodeRules(tc.data)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("decodeRules error: %v, want success", err)
				}
				if len(rules) < MinRules {
					t.Fatalf("decodeRules returned %d rules, want >= %d", len(rules), MinRules)
				}
				return
			}
			if err == nil {
				t.Fatalf("decodeRules succeeded with %d rules, want error containing %q",
					len(rules), tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("decodeRules error = %q, want substring %q", err, tc.wantErr)
			}
			if rules != nil {
				t.Errorf("decodeRules returned %d rules alongside error, want nil", len(rules))
			}
		})
	}
}

// TestDecodeRulesStructuralCorruption: a full-size set that is
// structurally corrupt (empty/duplicate IDs, non-positive score)
// is rejected even though it passes the count floor.
func TestDecodeRulesStructuralCorruption(t *testing.T) {
	mutate := func(t *testing.T, fn func([]crsengine.Rule)) []byte {
		t.Helper()
		var rules []crsengine.Rule
		if err := json.Unmarshal(syntheticRulesJSON(t, MinRules), &rules); err != nil {
			t.Fatalf("unmarshal synthetic rules: %v", err)
		}
		fn(rules)
		data, err := json.Marshal(rules)
		if err != nil {
			t.Fatalf("marshal mutated rules: %v", err)
		}
		return data
	}

	cases := []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{"empty ID", mutate(t, func(r []crsengine.Rule) { r[0].ID = "" }), "empty ID"},
		{"duplicate ID", mutate(t, func(r []crsengine.Rule) { r[1].ID = r[0].ID }), "duplicate top-level rule ID"},
		{"zero score", mutate(t, func(r []crsengine.Rule) { r[0].Score = 0 }), "non-positive score"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeRules(tc.data); err == nil ||
				!strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("decodeRules error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
