package events

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestAddTruncatesAttackerControlledFields(t *testing.T) {
	s := NewMemoryStore(10)
	s.Add(Event{
		Host: strings.Repeat("h", 100000), Path: strings.Repeat("/a", 500000),
		Reason: strings.Repeat("r", 100000), Method: strings.Repeat("M", 1000),
		Action: core.ActionBlock, Score: 999999,
	})
	got := s.Query(Filter{})[0]
	if len(got.Host) > 255 || len(got.Path) > 512 || len(got.Reason) > 512 || len(got.Method) > 16 {
		t.Fatalf("fields not truncated: host=%d path=%d reason=%d method=%d",
			len(got.Host), len(got.Path), len(got.Reason), len(got.Method))
	}
	if got.Score != 1000 {
		t.Fatalf("score = %d, want clamped 1000", got.Score)
	}
}

func TestCapacityClampedAndZeroValueUsable(t *testing.T) {
	if got := NewMemoryStore(1 << 40).Capacity(); got != MaxCapacity {
		t.Fatalf("capacity = %d, want clamp %d", got, MaxCapacity)
	}
	var zero MemoryStore
	zero.Add(Event{Action: core.ActionAllow, Path: "/"})
	if zero.Len() != 1 || len(zero.Query(Filter{})) != 1 || zero.Stats().Total != 1 {
		t.Fatalf("zero value store broken: len=%d", zero.Len())
	}
	var nilStore *MemoryStore
	nilStore.Add(Event{}) // must not panic
	if nilStore.Len() != 0 || nilStore.Capacity() != 0 || len(nilStore.Query(Filter{})) != 0 {
		t.Fatal("nil store guards broken")
	}
	_ = nilStore.Stats()
}

func TestUnknownActionSanitizedAndMarshalRefuses(t *testing.T) {
	s := NewMemoryStore(10)
	s.Add(Event{Action: core.Action(42), Path: "/"})
	got := s.Query(Filter{})[0]
	if got.Action != core.ActionBlock {
		t.Fatalf("stored action = %v, want block", got.Action)
	}
	if _, err := json.Marshal(got); err != nil {
		t.Fatalf("stored event must marshal: %v", err)
	}
	if _, err := json.Marshal(Event{Action: core.Action(42)}); err == nil {
		t.Fatal("marshaling unknown action must error, not emit unparseable JSON")
	}
}

func TestQueryLimitReturnsMostRecentInOrder(t *testing.T) {
	s := NewMemoryStore(100)
	for i := 0; i < 50; i++ {
		s.Add(Event{Action: core.ActionAllow, Score: i})
	}
	got := s.Query(Filter{Limit: 3})
	if len(got) != 3 || got[0].Score != 47 || got[1].Score != 48 || got[2].Score != 49 {
		t.Fatalf("limit query = %+v, want scores 47,48,49", got)
	}
	// Limit larger than matches, and filtered limit.
	if got := s.Query(Filter{Limit: 1000, MinScore: 48}); len(got) != 2 || got[0].Score != 48 {
		t.Fatalf("filtered limit = %+v", got)
	}
}
