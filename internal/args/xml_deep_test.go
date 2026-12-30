package args

// Regression test for the XML depth quadratic: extraction used to
// re-join the element stack into a path string on every start tag
// and text flush, so deeply nested elements cost O(depth^2) —
// ~20k levels fit in a 64 KiB body. Deep elements must now be
// counted, not pathed: linear time, bounded names, deep payload
// still surfaced under the partial path, depth truncation scored.

import (
	"strings"
	"testing"
	"time"
)

func TestXMLUltraDeepNestingLinearAndPayloadSurfaced(t *testing.T) {
	const depth = 60000
	var b strings.Builder
	b.Grow(depth * 7)
	for i := 0; i < depth; i++ {
		b.WriteString("<a>")
	}
	b.WriteString(`<b id="union select">payload</b>`)
	for i := 0; i < depth; i++ {
		b.WriteString("</a>")
	}

	start := time.Now()
	res := Extract(rc("", "application/xml", b.String()))
	elapsed := time.Since(start)
	// The quadratic version copies gigabytes here (seconds to
	// tens of seconds); linear extraction is milliseconds. The
	// bound is generous for shared CI machines.
	if elapsed > 2*time.Second {
		t.Fatalf("ultra-deep XML extraction took %v, want linear-time", elapsed)
	}
	if !res.Reasons.Has(TruncationDepth) {
		t.Fatalf("reasons=%s, want depth truncation scored", res.Reasons)
	}
	foundText, foundAttr := false, false
	for _, a := range res.Args {
		if len(a.Name) > 512 {
			t.Fatalf("arg name grew with depth: %d bytes", len(a.Name))
		}
		if a.Value == "payload" {
			foundText = true
		}
		if strings.HasSuffix(a.Name, "@id") && a.Value == "union select" {
			foundAttr = true
		}
	}
	if !foundText || !foundAttr {
		t.Fatalf("deep payload lost: text=%v attr=%v args=%+v",
			foundText, foundAttr, res.Args)
	}
}
