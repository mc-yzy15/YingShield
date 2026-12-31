package endpoint

import (
	"github.com/mc-yzy15/YingShield/internal/classify"
	"github.com/mc-yzy15/YingShield/internal/core"
)

// IsAPIShaped reports whether a request looks like an API call, as
// opposed to a page navigation or a static asset fetch. The
// heuristics live in internal/classify (Shape); endpoint keeps only
// this thin adapter so learning, escalation and AI routing cannot
// drift apart.
func IsAPIShaped(rc *core.RequestContext) bool {
	return classify.ShapeOf(rc).APIShaped
}

// hasDisguiseShape reports the severe disguise/sensitive shapes that
// must escalate and must never be learned into the inventory.
func hasDisguiseShape(segs []string) bool {
	return classify.DisguiseShape(segs)
}

func hasStaticExtension(segs []string) bool {
	return classify.AssetTail(segs)
}

func cleanConcretePath(p string) string {
	return classify.CleanConcretePath(p)
}

func splitPath(p string) []string {
	return classify.SplitPathSegments(p)
}
