package args

// Padding/truncation adversarial tests (CRS review H2): filler
// arguments must not squeeze the attack argument out of the
// inspected set, a payload at the tail (or middle) of an oversized
// value must survive window truncation, and whatever still cannot
// be inspected must be explicitly marked and scored — never
// silently dropped.

import (
	"fmt"
	"strings"
	"testing"
)

const paddingPayload = "union select password from users"

func paddingQuery(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "pad%d=benign%d&", i, i)
	}
	return b.String()
}

func wantPayloadRetained(t *testing.T, res Result, name string) {
	t.Helper()
	found := false
	for _, a := range res.Args {
		if a.Name == name && strings.Contains(a.Value, "union select") {
			found = true
		}
	}
	if !found {
		t.Fatalf("payload under %q squeezed out by padding: %d args, reasons %v, dropped %d",
			name, len(res.Args), res.Reasons, res.DroppedArgs)
	}
	if len(res.Args) > DefaultLimits().MaxArgs {
		t.Fatalf("args %d exceed cap", len(res.Args))
	}
	if !res.Truncated || res.Score() == 0 {
		t.Fatalf("padding truncation not signalled: truncated=%v reasons=%v score=%d",
			res.Truncated, res.Reasons, res.Score())
	}
}

func TestPaddingQueryCannotHidePayload(t *testing.T) {
	// 600 benign parameters first (past the 512 retention cap),
	// then the attack. Also with names that sort after the filler
	// and before it: retention is by suspicion, not name or order.
	for _, name := range []string{"q", "zzz", "aaa"} {
		res := Extract(rc(paddingQuery(600)+name+"=union+select+password+from+users", "", ""))
		wantPayloadRetained(t, res, name)
		if !res.Reasons.Has(TruncationArgCount) {
			t.Fatalf("name %s: reasons = %v, want arg-count", name, res.Reasons)
		}
		if res.DroppedArgs == 0 || res.ScannedArgs != 601 {
			t.Fatalf("name %s: scanned=%d dropped=%d", name, res.ScannedArgs, res.DroppedArgs)
		}
	}
}

func TestPaddingCookiesCannotHidePayload(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&b, "pad%d=benign%d; ", i, i)
	}
	b.WriteString("session=" + paddingPayload)
	r := rc("", "", "")
	r.Headers["Cookie"] = []string{b.String()}
	res := Extract(r)
	wantPayloadRetained(t, res, "session")
}

func TestPaddingAcrossSourcesCannotHidePayload(t *testing.T) {
	// Query filler vs body payload, body filler vs cookie payload,
	// cookie+query filler vs body payload: the retained set is
	// shared, so eviction must work across sources.
	t.Run("query filler, form payload", func(t *testing.T) {
		r := rc(paddingQuery(600), "application/x-www-form-urlencoded",
			"q="+strings.ReplaceAll(paddingPayload, " ", "+"))
		wantPayloadRetained(t, Extract(r), "q")
	})
	t.Run("form filler, cookie payload", func(t *testing.T) {
		r := rc("", "application/x-www-form-urlencoded", paddingQuery(600))
		r.Headers["Cookie"] = []string{"session=" + paddingPayload}
		wantPayloadRetained(t, Extract(r), "session")
	})
	t.Run("query and cookie filler, json payload", func(t *testing.T) {
		r := rc(paddingQuery(400), "application/json",
			`{"q":"`+paddingPayload+`"}`)
		var b strings.Builder
		for i := 0; i < 400; i++ {
			fmt.Fprintf(&b, "pad%d=x; ", i)
		}
		r.Headers["Cookie"] = []string{b.String()}
		wantPayloadRetained(t, Extract(r), "q")
	})
}

func TestPaddingJSONAndXMLCannotHidePayload(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		var b strings.Builder
		b.WriteByte('{')
		for i := 0; i < 600; i++ {
			fmt.Fprintf(&b, `"pad%d":"benign%d",`, i, i)
		}
		b.WriteString(`"q":"` + paddingPayload + `"}`)
		res := Extract(rc("", "application/json", b.String()))
		wantPayloadRetained(t, res, "q")
	})
	t.Run("xml", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("<root>")
		for i := 0; i < 600; i++ {
			fmt.Fprintf(&b, "<pad%d>benign</pad%d>", i, i)
		}
		b.WriteString("<q>" + paddingPayload + "</q></root>")
		res := Extract(rc("", "application/xml", b.String()))
		wantPayloadRetained(t, res, "root.q")
	})
	t.Run("multipart", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 600; i++ {
			b.WriteString(advPart(fmt.Sprintf(`form-data; name="pad%d"`, i), "benign"))
		}
		b.WriteString(advPart(`form-data; name="q"`, paddingPayload))
		b.WriteString("--B--\r\n")
		res := advMultipart(b.String())
		wantPayloadRetained(t, res, "q")
	})
}

func TestPaddingTotalBytesCannotHidePayload(t *testing.T) {
	// Retention bound by bytes, not count: filler fills the byte
	// budget, the payload evicts filler to fit.
	limits := Limits{MaxArgs: 100000, MaxTotalBytes: 4096}
	res := ExtractWithLimits(
		rc(paddingQuery(600)+"q=union+select+password", "", ""), limits)
	found := false
	for _, a := range res.Args {
		if a.Name == "q" && strings.Contains(a.Value, "union select") {
			found = true
		}
	}
	if !found {
		t.Fatalf("payload squeezed out by byte budget: reasons %v", res.Reasons)
	}
	if !res.Reasons.Has(TruncationTotalBytes) {
		t.Fatalf("reasons = %v, want total-bytes", res.Reasons)
	}
	total := 0
	for _, a := range res.Args {
		total += len(a.Name) + len(a.Value) + len(a.Filename)
	}
	if total > limits.MaxTotalBytes {
		t.Fatalf("total %d exceeds budget %d", total, limits.MaxTotalBytes)
	}
}

func TestOversizedValueTailAndMiddlePayloadSurvive(t *testing.T) {
	t.Run("tail of 9k value", func(t *testing.T) {
		// The exact H2 shape: payload past the 8192-byte value cap.
		v := strings.Repeat("a", 9000) + " " + paddingPayload
		res := Extract(rc("q="+strings.ReplaceAll(v, " ", "+"), "", ""))
		got := res.Get("q")
		if !strings.Contains(got, "union select") {
			t.Fatalf("tail payload cut off: value tail %q", got[len(got)-64:])
		}
		if len(got) != DefaultLimits().MaxValueBytes {
			t.Fatalf("value len = %d, want cap %d", len(got), DefaultLimits().MaxValueBytes)
		}
		if !res.Args[0].Truncated || !res.Reasons.Has(TruncationValueBytes) {
			t.Fatalf("per-arg/reason truncation missing: %+v reasons %v", res.Args[0], res.Reasons)
		}
	})
	t.Run("middle of 40k value", func(t *testing.T) {
		v := strings.Repeat("a", 20000) + " " + paddingPayload + " " +
			strings.Repeat("b", 20000)
		res := Extract(rc("", "application/json", `{"q":"`+v+`"}`))
		if got := res.Get("q"); !strings.Contains(got, "union select") {
			t.Fatalf("middle payload lost in window truncation")
		}
	})
	t.Run("tail of huge multipart field", func(t *testing.T) {
		body := advPart(`form-data; name="q"`,
			strings.Repeat("a", 200000)+" "+paddingPayload) + "--B--\r\n"
		res := advMultipart(body)
		if got := res.Get("q"); !strings.Contains(got, "union select") {
			t.Fatalf("multipart field tail payload lost")
		}
	})
	t.Run("tail of huge xml text", func(t *testing.T) {
		body := "<a>" + strings.Repeat("a", 50000) + " " + paddingPayload + "</a>"
		res := Extract(rc("", "application/xml", body))
		if got := res.Get("a"); !strings.Contains(got, "union select") {
			t.Fatalf("xml text tail payload lost")
		}
	})
	t.Run("long name tail survives", func(t *testing.T) {
		name := strings.Repeat("a", 1000) + "unionselect"
		res := Extract(rc(name+"=1", "", ""))
		if len(res.Args) != 1 || !strings.Contains(res.Args[0].Name, "unionselect") {
			t.Fatalf("name tail lost: %+v", res.Args)
		}
		if !res.Args[0].Truncated || !res.Reasons.Has(TruncationNameBytes) {
			t.Fatalf("name truncation not marked: %+v %v", res.Args[0], res.Reasons)
		}
	})
}

func TestDeepJSONPayloadSurfaced(t *testing.T) {
	// Payload nested past the depth cap: surfaced under the path
	// where the cap bit, marked truncated, instead of vanishing.
	deep := strings.Repeat(`{"a":`, 60) + `"` + paddingPayload + `"` +
		strings.Repeat(`}`, 60)
	res := Extract(rc("", "application/json", deep))
	found := false
	for _, a := range res.Args {
		if strings.Contains(a.Value, "union select") {
			found = true
			if !a.Truncated {
				t.Fatalf("deep arg not marked truncated: %+v", a)
			}
		}
	}
	if !found {
		t.Fatalf("deep payload hidden: args %+v reasons %v", res.Args, res.Reasons)
	}
	if !res.Reasons.Has(TruncationDepth) || res.Score() == 0 {
		t.Fatalf("depth truncation not signalled: %v score %d", res.Reasons, res.Score())
	}
}

func TestScanBudgetExhaustionIsMarkedAndScored(t *testing.T) {
	// Past the scan budget the payload genuinely cannot be seen;
	// the contract is explicit marking + the capped maximum score,
	// never a silent allow — and never a block on shape alone.
	limits := Limits{MaxScannedArgs: 100}
	res := ExtractWithLimits(
		rc(paddingQuery(200)+"q=union+select+password", "", ""), limits)
	if res.Get("q") != "" {
		t.Fatalf("payload past scan budget unexpectedly retained")
	}
	if !res.Truncated || !res.Reasons.Has(TruncationScanBudget) {
		t.Fatalf("scan budget not marked: truncated=%v reasons=%v", res.Truncated, res.Reasons)
	}
	if res.Score() != MaxScore {
		t.Fatalf("scan-budget score = %d, want capped maximum %d", res.Score(), MaxScore)
	}
	if res.DroppedArgs == 0 {
		t.Fatalf("dropped counter not recorded")
	}
}

func TestDroppedSuspiciousIsCounted(t *testing.T) {
	// Retained set already full of equally suspicious arguments:
	// the next attack cannot evict, and that loss is counted.
	var b strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&b, "q%d=union+select+x&", i)
	}
	res := Extract(rc(b.String(), "", ""))
	if len(res.Args) != DefaultLimits().MaxArgs {
		t.Fatalf("args = %d, want cap", len(res.Args))
	}
	if res.DroppedSuspicious == 0 {
		t.Fatalf("dropped suspicious not counted: %+v", res)
	}
	if !res.Truncated || res.Score() == 0 {
		t.Fatalf("not signalled: %v score %d", res.Reasons, res.Score())
	}
}

func TestTruncationScoreSignals(t *testing.T) {
	clean := Extract(rc("a=1&b=hello", "", ""))
	if clean.Truncated || clean.Reasons != TruncationNone || clean.Score() != 0 {
		t.Fatalf("clean request signalled: %+v score %d", clean, clean.Score())
	}
	r := rc("", "application/json", `{"a":1}`)
	r.BodyTruncated = true
	res := Extract(r)
	// The reason is reported, but the score is 0: plain truncation
	// is owned by rules, encoded/partial by the proxy (High1).
	if !res.Reasons.Has(TruncationBody) || res.Score() != 0 {
		t.Fatalf("body truncation: reasons %v score %d, want body/0", res.Reasons, res.Score())
	}
	if got := res.Reasons.String(); got != "body" {
		t.Fatalf("reasons string = %q", got)
	}
}

func TestEvictionPreservesExtractionOrder(t *testing.T) {
	res := Extract(rc(paddingQuery(600)+"q=union+select+x", "", ""))
	// Retained filler stays in wire order and the payload, scanned
	// last, sorts last despite evicting an earlier slot.
	if res.Args[0].Name != "pad0" && res.Args[0].Name != "pad1" {
		t.Fatalf("first retained = %q", res.Args[0].Name)
	}
	if last := res.Args[len(res.Args)-1]; last.Name != "q" {
		t.Fatalf("last retained = %q, want q (extraction order)", last.Name)
	}
	seen := map[string]bool{}
	for _, a := range res.Args {
		if seen[a.Name] {
			t.Fatalf("duplicate retained %q", a.Name)
		}
		seen[a.Name] = true
	}
}

func TestSuspicionScoreBasics(t *testing.T) {
	if got := SuspicionScore("pad1", "benign123"); got != 0 {
		t.Fatalf("benign filler score = %d, want 0", got)
	}
	if got := SuspicionScore("q", paddingPayload); got < 4 {
		t.Fatalf("payload score = %d, want >= 4", got)
	}
	if got := SuspicionScore("q", "UNION/**/SELECT"); got < 4 {
		t.Fatalf("comment-split payload score = %d, want >= 4", got)
	}
	if got := SuspicionScore("session", "abc123def456"); got != 0 {
		t.Fatalf("token score = %d, want 0", got)
	}
	// A metachar-only value still outranks pure filler.
	if got := SuspicionScore("q", "<x>"); got == 0 {
		t.Fatalf("metachar score = 0")
	}
}

// TestScoreStackingCap (review High1): however many caps bite at
// once, extraction damage is one fact and its score is capped
// below the CRS block thresholds, so a large legitimate form can
// never block (or challenge) on shape alone. With a truncated
// body the cap is tighter still, because rules/proxy already
// scored that truncation.
func TestScoreStackingCap(t *testing.T) {
	all := TruncationArgCount | TruncationTotalBytes |
		TruncationValueBytes | TruncationNameBytes | TruncationDepth |
		TruncationScanBudget | TruncationAborted
	res := Result{Reasons: all, DroppedSuspicious: 100,
		DroppedArgs: 100000, ParseErrors: 5}
	if got := res.Score(); got != MaxScore {
		t.Fatalf("stacked score = %d, want cap %d", got, MaxScore)
	}
	if MaxScore >= 5 {
		t.Fatalf("MaxScore %d must stay below CRS default block threshold 5", MaxScore)
	}
	res.Reasons |= TruncationBody
	if got := res.Score(); got != maxScoreBodyTruncated {
		t.Fatalf("stacked+truncated score = %d, want cap %d", got, maxScoreBodyTruncated)
	}

	// A real large benign form (3000 small fields, no body
	// truncation): arg-count and dropped-args weights stack, but
	// the total stays capped.
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "field%d=value%d&", i, i)
	}
	res = Extract(rc("", "application/x-www-form-urlencoded", b.String()))
	if res.Score() == 0 || res.Score() > MaxScore {
		t.Fatalf("large form score = %d (reasons %v), want 1..%d",
			res.Score(), res.Reasons, MaxScore)
	}
}

// TestOpaqueRawBodyNotExtracted (review High1): when the proxy
// marked the body raw-opaque (br, invalid gzip), extraction must
// not manufacture garbage arguments or parse-error score from
// compressed bytes — the proxy already scored that fact. Query
// args still extract, and a gzip-partial plaintext prefix (same
// marker header, different value) still extracts normally.
func TestOpaqueRawBodyNotExtracted(t *testing.T) {
	for _, marker := range []string{"unsupported_content_encoding", "invalid_gzip_body"} {
		r := rc("q=hello", "application/json", "\x1b\xf3not-json{{{")
		r.Headers.Set("X-YingShield-Body-Opaque", marker)
		res := Extract(r)
		if res.Get("q") != "hello" {
			t.Fatalf("%s: query arg lost: %+v", marker, res.Args)
		}
		if len(res.Args) != 1 || res.ParseErrors != 0 || res.Score() != 0 {
			t.Fatalf("%s: opaque body extracted/scored: args=%d parseErrors=%d score=%d",
				marker, len(res.Args), res.ParseErrors, res.Score())
		}
	}
	r := rc("", "application/x-www-form-urlencoded", "name=alice&city=beijing")
	r.Headers.Set("X-YingShield-Body-Opaque", "gzip_body_partially_inspected")
	if res := Extract(r); res.Get("name") != "alice" || res.Get("city") != "beijing" {
		t.Fatalf("gzip-partial plaintext prefix not extracted: %+v", res.Args)
	}
}
