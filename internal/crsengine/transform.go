package crsengine

import (
	"strings"

	"github.com/mc-yzy15/YingShield/internal/transform"
)

// Transformations follow ModSecurity naming. "none" is special: in a
// transformation list it discards everything accumulated before it
// (t:none,t:lowercase means lowercase only), which CRS uses to reset
// inherited defaults. Every other name resolves through
// internal/transform so rules, the importer and the engine share one
// implementation and one registry.
func knownTransform(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "none" {
		return true
	}
	_, ok := transform.Lookup(n)
	return ok
}

// applyTransforms runs the list in order. Unknown names are ignored
// here because New already rejected them; evaluation never fails.
func applyTransforms(list []string, value string) string {
	var active []string
	for _, t := range list {
		n := strings.ToLower(strings.TrimSpace(t))
		if n == "none" {
			active = nil
			continue
		}
		active = append(active, n)
	}
	for _, n := range active {
		if fn, ok := transform.Lookup(n); ok {
			value = fn(value)
		}
	}
	return value
}
