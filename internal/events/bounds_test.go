package events

// Bounded-storage tests: the event store must stay bounded in bytes
// and in count no matter what an attacker (or a buggy caller) feeds
// it, queries must filter exactly, concurrent panel reads must be
// race-safe against pipeline writes, and sensitive request data
// (query string, headers, body) must never enter an event — the
// store is memory-only and writes nothing to disk.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// boundsFieldCaps mirrors the sanitize caps in events.go. If a cap
// changes there, this table must change with it — that is the point:
// a silent cap raise would silently raise worst-case memory.
var boundsFieldCaps = []struct {
	name string
	cap  int
	get  func(Event) string
}{
	{"RequestID", 64, func(e Event) string { return e.RequestID }},
	{"Zone", 255, func(e Event) string { return e.Zone }},
	{"Host", 255, func(e Event) string { return e.Host }},
	{"IP", 64, func(e Event) string { return e.IP }},
	{"Method", 16, func(e Event) string { return e.Method }},
	{"Path", 512, func(e Event) string { return e.Path }},
	{"Module", 64, func(e Event) string { return e.Module }},
	{"Rule", 64, func(e Event) string { return e.Rule }},
	{"Reason", 512, func(e Event) string { return e.Reason }},
}

func boundsHugeEvent(fill byte) Event {
	huge := strings.Repeat(string(fill), 1<<20) // 1 MiB per field
	return Event{
		RequestID: huge, Zone: huge, Host: huge, IP: huge,
		Method: huge, Path: huge, Module: huge, Rule: huge,
		Reason: huge, Action: core.ActionBlock, Score: 1 << 30,
	}
}

func boundsEventBytes(e Event) int {
	n := 0
	for _, f := range boundsFieldCaps {
		n += len(f.get(e))
	}
	return n
}

func boundsMaxEventBytes() int {
	n := 0
	for _, f := range boundsFieldCaps {
		n += f.cap
	}
	return n
}

// Every string field is truncated to its byte cap (prefix kept), the
// score is clamped at both ends, and a full ring of worst-case
// events stays under capacity × per-event byte cap — including its
// JSON encoding, which is what the panel ships.
func TestBoundsByteCapsPerFieldAndAggregate(t *testing.T) {
	s := NewMemoryStore(32)
	for i := 0; i < 32; i++ {
		s.Add(boundsHugeEvent(byte('a' + i%26)))
	}
	// Score clamps low as well as high.
	s.Add(Event{Action: core.ActionAllow, Score: -5})

	got := s.Query(Filter{Limit: 1})
	if len(got) != 1 || got[0].Score != 0 {
		t.Fatalf("negative score not clamped to 0: %+v", got)
	}

	all := s.Query(Filter{})
	if len(all) != 32 {
		t.Fatalf("retained %d events, want capacity 32", len(all))
	}
	total := 0
	for _, e := range all[:31] { // last slot is the score-clamp event
		if e.Score != 1000 {
			t.Fatalf("score = %d, want clamped 1000", e.Score)
		}
		for _, f := range boundsFieldCaps {
			v := f.get(e)
			if len(v) != f.cap {
				t.Fatalf("%s len = %d, want exactly cap %d", f.name, len(v), f.cap)
			}
			if strings.Trim(v, v[:1]) != "" {
				t.Fatalf("%s prefix not preserved after truncation", f.name)
			}
		}
		if b := boundsEventBytes(e); b > boundsMaxEventBytes() {
			t.Fatalf("event bytes = %d, want <= %d", b, boundsMaxEventBytes())
		}
		total += boundsEventBytes(e)
	}
	if want := 31 * boundsMaxEventBytes(); total != want {
		t.Fatalf("aggregate retained bytes = %d, want %d", total, want)
	}

	// Encoded form is bounded too: per-event JSON overhead (keys,
	// time, action name, punctuation) stays well under 512 bytes.
	data, err := MarshalEvents(all)
	if err != nil {
		t.Fatal(err)
	}
	if bound := len(all) * (boundsMaxEventBytes() + 512); len(data) > bound {
		t.Fatalf("encoded %d bytes for %d events, want <= %d", len(data), len(all), bound)
	}

	// Multibyte input truncates by bytes, not runes, and the result
	// still marshals (invalid UTF-8 at the cut is replaced, never
	// emitted raw).
	s2 := NewMemoryStore(1)
	s2.Add(Event{Path: strings.Repeat("界", 1000), Action: core.ActionBlock})
	e := s2.Query(Filter{})[0]
	if len(e.Path) > 512 {
		t.Fatalf("multibyte path len = %d bytes, want <= 512", len(e.Path))
	}
	if _, err := json.Marshal(e); err != nil {
		t.Fatalf("truncated multibyte event must marshal: %v", err)
	}
}

// The ring never retains more than capacity, however many events are
// added; lifetime counters stay exact and the survivors are the most
// recent events in chronological order.
func TestBoundsCountCapRingAndCounters(t *testing.T) {
	const capacity, added = 64, 10000
	s := NewMemoryStore(capacity)
	for i := 0; i < added; i++ {
		s.Add(Event{RequestID: fmt.Sprint(i), Action: core.ActionLog})
		if s.Len() > capacity {
			t.Fatalf("Len = %d exceeds capacity %d after %d adds", s.Len(), capacity, i+1)
		}
	}
	if s.Capacity() != capacity || s.Len() != capacity {
		t.Fatalf("capacity/len = %d/%d, want %d/%d", s.Capacity(), s.Len(), capacity, capacity)
	}
	st := s.Stats()
	if st.Total != capacity || st.Recorded != added || st.Dropped != added-capacity {
		t.Fatalf("stats = %+v, want total %d recorded %d dropped %d",
			st, capacity, added, added-capacity)
	}
	got := s.Query(Filter{})
	if len(got) != capacity {
		t.Fatalf("query returned %d, want %d", len(got), capacity)
	}
	for i, e := range got {
		if want := fmt.Sprint(added - capacity + i); e.RequestID != want {
			t.Fatalf("got[%d].RequestID = %s, want %s (most recent, in order)", i, e.RequestID, want)
		}
	}

	// Capacity 1 keeps only the newest event.
	one := NewMemoryStore(1)
	for i := 0; i < 3; i++ {
		one.Add(Event{RequestID: fmt.Sprint(i), Action: core.ActionAllow})
	}
	if got := one.Query(Filter{}); len(got) != 1 || got[0].RequestID != "2" {
		t.Fatalf("capacity-1 ring = %+v, want only id 2", got)
	}
	if st := one.Stats(); st.Recorded != 3 || st.Dropped != 2 || st.Total != 1 {
		t.Fatalf("capacity-1 stats = %+v, want recorded 3 dropped 2 total 1", st)
	}

	// Non-positive capacities fall back to the default, never to
	// zero/unbounded.
	for _, c := range []int{0, -1, -1 << 30} {
		if got := NewMemoryStore(c).Capacity(); got != DefaultCapacity {
			t.Fatalf("NewMemoryStore(%d).Capacity() = %d, want %d", c, got, DefaultCapacity)
		}
	}
}

func boundsFilterDataset(t *testing.T) (*MemoryStore, time.Time) {
	t.Helper()
	base := time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)
	rows := []Event{
		{Zone: "example.com", Host: "api.example.com", IP: "203.0.113.7", Module: "rules", Rule: "r1", Action: core.ActionBlock, Score: 0},
		{Zone: "example.com", Host: "api.example.com", IP: "203.0.113.7", Module: "rules", Rule: "r1", Action: core.ActionAllow, Score: 10},
		{Zone: "example.com", Host: "www.example.com", IP: "203.0.113.8", Module: "detect", Rule: "r2", Action: core.ActionBlock, Score: 20},
		{Zone: "example.com", Host: "www.example.com", IP: "203.0.113.8", Module: "detect", Rule: "r2", Action: core.ActionChallenge, Score: 30},
		{Zone: "example.com", Host: "api.example.com", IP: "203.0.113.7", Module: "rules", Rule: "r2", Action: core.ActionBlock, Score: 40},
		{Zone: "other.com", Host: "www.other.com", IP: "203.0.113.9", Module: "rules", Rule: "r1", Action: core.ActionBlock, Score: 50},
		{Zone: "other.com", Host: "api.other.com", IP: "203.0.113.7", Module: "detect", Rule: "r1", Action: core.ActionAllow, Score: 60},
		{Zone: "other.com", Host: "api.other.com", IP: "203.0.113.7", Module: "detect", Rule: "r1", Action: core.ActionBlock, Score: 70},
	}
	s := NewMemoryStore(100)
	for i, e := range rows {
		e.RequestID = fmt.Sprint(i)
		e.Time = base.Add(time.Duration(i) * time.Minute)
		s.Add(e)
	}
	return s, base
}

func boundsIDs(evts []Event) string {
	ids := make([]string, len(evts))
	for i, e := range evts {
		ids[i] = e.RequestID
	}
	return strings.Join(ids, ",")
}

// Filters combine with AND, match exactly (no substring/case
// folding), honour inclusive-Since/exclusive-Until and inclusive
// MinScore boundaries, and Limit keeps the most recent matches.
func TestBoundsQueryFilteringCombinations(t *testing.T) {
	s, base := boundsFilterDataset(t)
	cases := []struct {
		name string
		f    Filter
		want string
	}{
		{"zone+block", Filter{Zone: "example.com", Action: core.ActionBlock, HasAction: true}, "0,2,4"},
		{"host+ip+module", Filter{Host: "api.other.com", IP: "203.0.113.7", Module: "detect"}, "6,7"},
		{"rule+minscore-inclusive", Filter{Rule: "r1", MinScore: 50}, "5,6,7"},
		{"since-inclusive-until-exclusive", Filter{Since: base.Add(2 * time.Minute), Until: base.Add(5 * time.Minute)}, "2,3,4"},
		{"action-ignored-without-flag", Filter{Zone: "other.com", Action: core.ActionBlock}, "5,6,7"},
		{"allow-is-filterable", Filter{Action: core.ActionAllow, HasAction: true}, "1,6"},
		{"host-substring-no-match", Filter{Host: "api.example"}, ""},
		{"zone-case-sensitive", Filter{Zone: "EXAMPLE.COM"}, ""},
		{"ip-exact", Filter{IP: "203.0.113.70"}, ""},
		{"limit-most-recent", Filter{Zone: "example.com", Limit: 2}, "3,4"},
		{"limit-one", Filter{Limit: 1}, "7"},
		{"limit-zero-unlimited", Filter{Limit: 0}, "0,1,2,3,4,5,6,7"},
		{"limit-negative-unlimited", Filter{Limit: -5}, "0,1,2,3,4,5,6,7"},
		{"limit-over-matches", Filter{Limit: 100}, "0,1,2,3,4,5,6,7"},
		{"limit-with-sparse-filter", Filter{Module: "detect", Limit: 2}, "6,7"},
		{"empty-window", Filter{Since: base.Add(time.Hour), Until: base.Add(time.Hour)}, ""},
	}
	for _, c := range cases {
		if got := boundsIDs(s.Query(c.f)); got != c.want {
			t.Errorf("%s: ids = %q, want %q", c.name, got, c.want)
		}
	}

	// Query results are copies: mutating one must not corrupt the
	// store (panel code holding a result across polls).
	got := s.Query(Filter{Limit: 1})
	got[0].Host = "mutated.example.com"
	if again := s.Query(Filter{Limit: 1}); again[0].Host != "api.other.com" {
		t.Fatalf("store corrupted via query result: host = %q", again[0].Host)
	}

	// Empty store: non-nil empty results and non-nil stat maps, so
	// panel/JSON callers need no null checks.
	empty := NewMemoryStore(10)
	if q := empty.Query(Filter{}); q == nil || len(q) != 0 {
		t.Fatalf("empty query = %#v, want non-nil empty", q)
	}
	if q := empty.Query(Filter{Limit: 5}); q == nil || len(q) != 0 {
		t.Fatalf("empty limited query = %#v, want non-nil empty", q)
	}
	if st := empty.Stats(); st.ByAction == nil || st.ByModule == nil || st.ByHost == nil {
		t.Fatalf("empty stats maps must be non-nil: %+v", st)
	}
}

// Writers (pipeline) and readers (panel) run concurrently; every
// snapshot a reader observes must satisfy the ring invariants, and
// final counters must be exact. Run under -race to prove the locking.
func TestBoundsConcurrentReadWrite(t *testing.T) {
	const capacity, writers, perWriter, readers, perReader = 256, 8, 2000, 4, 500
	s := NewMemoryStore(capacity)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var once sync.Once
	fail := func(format string, args ...any) {
		once.Do(func() { t.Errorf(format, args...) })
	}

	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			<-start
			for i := 0; i < perWriter; i++ {
				if i%2 == 0 {
					s.Add(Event{RequestID: fmt.Sprintf("%d-%d", g, i),
						Host: "api.example.com", Action: core.ActionBlock, Module: "rules", Score: i % 100})
				} else {
					s.Record(rc(fmt.Sprintf("%d-%d", g, i), "api.example.com", "203.0.113.7", "/x"),
						core.Decision{Action: core.ActionLog, Module: "detect", Score: i % 100})
				}
			}
		}(g)
	}
	for g := 0; g < readers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < perReader; i++ {
				if n := s.Len(); n > capacity {
					fail("Len = %d exceeds capacity %d", n, capacity)
					return
				}
				if q := s.Query(Filter{Limit: 32}); len(q) > 32 {
					fail("limited query returned %d > 32", len(q))
					return
				}
				st := s.Stats()
				if st.Total > capacity {
					fail("stats total %d exceeds capacity %d", st.Total, capacity)
					return
				}
				if st.Recorded != uint64(st.Total)+st.Dropped {
					fail("counter invariant broken: recorded %d != total %d + dropped %d",
						st.Recorded, st.Total, st.Dropped)
					return
				}
				byAction := 0
				for _, n := range st.ByAction {
					byAction += n
				}
				if byAction != st.Total {
					fail("by_action sum %d != total %d", byAction, st.Total)
					return
				}
				_ = s.Capacity()
			}
		}()
	}
	close(start)
	wg.Wait()

	st := s.Stats()
	if want := uint64(writers * perWriter); st.Recorded != want ||
		st.Total != capacity || st.Dropped != want-capacity {
		t.Fatalf("final stats = %+v, want recorded %d total %d dropped %d",
			st, want, capacity, want-capacity)
	}

	// Concurrent first use of the zero value: lazy ring allocation
	// happens under the lock, so no writer is lost or double-counted.
	var zero MemoryStore
	var zwg sync.WaitGroup
	for g := 0; g < 8; g++ {
		zwg.Add(1)
		go func() {
			defer zwg.Done()
			for i := 0; i < 100; i++ {
				zero.Add(Event{Action: core.ActionAllow, Path: "/"})
			}
		}()
	}
	zwg.Wait()
	if zero.Len() != 800 || zero.Capacity() != DefaultCapacity {
		t.Fatalf("zero-value concurrent use: len %d capacity %d, want 800/%d",
			zero.Len(), zero.Capacity(), DefaultCapacity)
	}
}

// Sensitive request data — query string (tokens), Authorization /
// Cookie headers, body (passwords), user agent — must never enter a
// stored event or its JSON encoding, the Event type must not grow a
// field that could carry it, and recording must not touch the disk:
// the store is memory-only.
func TestBoundsSensitiveFieldsNeverStoredOrPersisted(t *testing.T) {
	secrets := []string{
		"SECRET-QUERY-TOKEN", "SECRET-BEARER", "SECRET-COOKIE",
		"SECRET-PASSWORD", "SECRET-AGENT",
	}
	dir := t.TempDir()
	t.Chdir(dir)

	ctx := rc("req-secret", "api.example.com", "203.0.113.7", "/login")
	ctx.Query = "token=" + secrets[0]
	ctx.UserAgent = "agent/" + secrets[4]
	ctx.Headers = http.Header{
		"Authorization": {"Bearer " + secrets[1]},
		"Cookie":        {"session=" + secrets[2]},
	}
	ctx.Body = []byte(`{"password":"` + secrets[3] + `"}`)
	ctx.ContentType = "application/json"

	s := NewMemoryStore(10)
	s.Record(ctx, core.Decision{Action: core.ActionBlock, Module: "rules", RuleID: "r1", Reason: "probe", Score: 10})

	stored := s.Query(Filter{})
	if len(stored) != 1 {
		t.Fatalf("stored %d events, want 1", len(stored))
	}
	// No string field of the stored event carries any secret.
	v := reflect.ValueOf(stored[0])
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() != reflect.String {
			continue
		}
		for _, secret := range secrets {
			if strings.Contains(v.Field(i).String(), secret) {
				t.Fatalf("field %s leaked %s", v.Type().Field(i).Name, secret)
			}
		}
	}
	// Nor does any encoding of it.
	encoded, err := MarshalEvents(stored)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := EncodeJSON(&buf, stored); err != nil {
		t.Fatal(err)
	}
	statsJSON, err := json.Marshal(s.Stats())
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range [][]byte{encoded, buf.Bytes(), statsJSON} {
		for _, secret := range secrets {
			if bytes.Contains(blob, []byte(secret)) {
				t.Fatalf("encoding leaked %s: %s", secret, blob)
			}
		}
	}

	// The Event struct is an allowlist: adding a field that could
	// carry headers/body/query must fail here first.
	var fields []string
	et := reflect.TypeOf(Event{})
	for i := 0; i < et.NumField(); i++ {
		fields = append(fields, et.Field(i).Name)
	}
	wantFields := []string{"Time", "RequestID", "Zone", "Host", "IP", "Method",
		"Path", "Action", "Module", "Rule", "Reason", "Score"}
	if !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("Event fields = %v, want allowlist %v", fields, wantFields)
	}

	// JSON keys are the same allowlist in wire form.
	var wire map[string]json.RawMessage
	one, err := json.Marshal(stored[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(one, &wire); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(wire))
	for k := range wire {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	wantKeys := []string{"action", "host", "ip", "method", "module", "path",
		"reason", "request_id", "rule", "score", "time", "zone"}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("event JSON keys = %v, want %v", keys, wantKeys)
	}

	// Memory-only: recording/querying/encoding created no files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("event store wrote to disk: %v", names)
	}
}
