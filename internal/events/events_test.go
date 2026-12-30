package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func rc(id, host, ip, path string) *core.RequestContext {
	return &core.RequestContext{
		ID:        id,
		StartedAt: time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC),
		Zone:      "example.com",
		Host:      host,
		ClientIP:  ip,
		Method:    "GET",
		Path:      path,
	}
}

func TestRecordBuildsEvent(t *testing.T) {
	s := NewMemoryStore(10)
	e := s.Record(rc("req-1", "api.example.com", "203.0.113.7", "/wp-login.php"),
		core.Decision{Action: core.ActionBlock, Module: "rules", RuleID: "wp-probe", Reason: "probe", Score: 40})

	if e.RequestID != "req-1" || e.Zone != "example.com" || e.Host != "api.example.com" ||
		e.IP != "203.0.113.7" || e.Method != "GET" || e.Path != "/wp-login.php" ||
		e.Action != core.ActionBlock || e.Module != "rules" || e.Rule != "wp-probe" || e.Score != 40 {
		t.Fatalf("unexpected event: %+v", e)
	}
	if !e.Time.Equal(rc("", "", "", "").StartedAt) {
		t.Fatalf("event time = %v, want request start", e.Time)
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}
	// Nil request context records the decision alone.
	s.Record(nil, core.Decision{Action: core.ActionLog, Module: "detect"})
	if s.Len() != 2 {
		t.Fatalf("Len after nil rc = %d, want 2", s.Len())
	}
}

func TestRingBufferOverwritesOldest(t *testing.T) {
	s := NewMemoryStore(3)
	for i := 0; i < 5; i++ {
		s.Add(Event{RequestID: fmt.Sprint(i), Host: "a.example.com"})
	}
	got := s.Query(Filter{})
	if len(got) != 3 || got[0].RequestID != "2" || got[1].RequestID != "3" || got[2].RequestID != "4" {
		t.Fatalf("ring contents = %+v, want ids 2,3,4 in order", got)
	}
	st := s.Stats()
	if st.Total != 3 || st.Recorded != 5 || st.Dropped != 2 {
		t.Fatalf("stats = %+v, want total 3 recorded 5 dropped 2", st)
	}
}

func TestQueryFiltersAndLimit(t *testing.T) {
	s := NewMemoryStore(100)
	base := time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		action := core.ActionAllow
		if i%2 == 0 {
			action = core.ActionBlock
		}
		s.Add(Event{
			Time: base.Add(time.Duration(i) * time.Minute), RequestID: fmt.Sprint(i),
			Zone: "example.com", Host: "api.example.com", IP: "203.0.113.7",
			Action: action, Module: "rules", Rule: "r1", Score: i * 10,
		})
	}
	s.Add(Event{Time: base, RequestID: "other", Zone: "other.com", Host: "www.other.com",
		IP: "198.51.100.2", Action: core.ActionBlock, Module: "detect", Score: 90})

	cases := []struct {
		name string
		f    Filter
		want int
	}{
		{"all", Filter{}, 7},
		{"zone", Filter{Zone: "example.com"}, 6},
		{"host", Filter{Host: "www.other.com"}, 1},
		{"ip", Filter{IP: "203.0.113.7"}, 6},
		{"module", Filter{Module: "detect"}, 1},
		{"rule", Filter{Rule: "r1"}, 6},
		{"block", Filter{Action: core.ActionBlock, HasAction: true}, 4},
		{"allow", Filter{Action: core.ActionAllow, HasAction: true}, 3},
		{"minscore", Filter{MinScore: 50}, 2},
		{"since", Filter{Since: base.Add(3 * time.Minute)}, 3},
		{"until", Filter{Until: base.Add(3 * time.Minute)}, 4},
		{"nomatch", Filter{Host: "nope.example.com"}, 0},
	}
	for _, c := range cases {
		if got := s.Query(c.f); len(got) != c.want {
			t.Errorf("%s: got %d events, want %d", c.name, len(got), c.want)
		}
	}

	// Limit keeps the most recent matches, chronological.
	got := s.Query(Filter{Zone: "example.com", Limit: 2})
	if len(got) != 2 || got[0].RequestID != "4" || got[1].RequestID != "5" {
		t.Fatalf("limit result = %+v, want ids 4,5", got)
	}
}

func TestStats(t *testing.T) {
	s := NewMemoryStore(100)
	s.Record(rc("1", "api.example.com", "203.0.113.7", "/a"),
		core.Decision{Action: core.ActionBlock, Module: "rules"})
	s.Record(rc("2", "api.example.com", "203.0.113.7", "/b"),
		core.Decision{Action: core.ActionBlock, Module: "detect"})
	s.Record(rc("3", "www.example.com", "203.0.113.8", "/c"),
		core.Decision{Action: core.ActionAllow, Module: "rules"})

	st := s.Stats()
	if st.Total != 3 || st.ByAction["block"] != 2 || st.ByAction["allow"] != 1 ||
		st.ByModule["rules"] != 2 || st.ByModule["detect"] != 1 ||
		st.ByHost["api.example.com"] != 2 || st.ByHost["www.example.com"] != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	e := Event{
		Time: time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC), RequestID: "req-9",
		Zone: "example.com", Host: "api.example.com", IP: "203.0.113.7",
		Method: "POST", Path: "/login", Action: core.ActionChallenge,
		Module: "challenge", Rule: "pow", Reason: "suspicious", Score: 55,
	}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"action":"challenge"`) {
		t.Fatalf("action not encoded as string: %s", data)
	}
	var back Event
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back != e {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", back, e)
	}
	if err := json.Unmarshal([]byte(`{"action":"bogus"}`), &back); err == nil {
		t.Fatal("unknown action should error")
	}

	var buf bytes.Buffer
	if err := EncodeJSON(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(buf.String()) != "[]" {
		t.Fatalf("nil events encoded as %q, want []", buf.String())
	}
}

func TestConcurrentUse(t *testing.T) {
	s := NewMemoryStore(500)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				s.Record(rc(fmt.Sprintf("%d-%d", g, i), "api.example.com", "203.0.113.7", "/x"),
					core.Decision{Action: core.ActionLog, Module: "detect", Score: i})
				_ = s.Query(Filter{Limit: 10})
				_ = s.Stats()
			}
		}(g)
	}
	wg.Wait()
	st := s.Stats()
	if st.Recorded != 800 || st.Total != 500 || st.Dropped != 300 {
		t.Fatalf("stats after concurrency = %+v, want recorded 800 total 500 dropped 300", st)
	}
}

func TestDefaultCapacity(t *testing.T) {
	if got := NewMemoryStore(0).Capacity(); got != DefaultCapacity {
		t.Fatalf("capacity = %d, want %d", got, DefaultCapacity)
	}
	var _ Store = NewMemoryStore(1) // interface compliance
}
