// Package events records WAF decisions for the panel and statistics.
//
// The Community Edition ships a bounded in-memory store: a ring buffer
// that keeps the most recent events and drops (overwrites) the oldest
// once full, so a busy or attacked site can never grow memory without
// bound. Longer retention and export are commercial features; they can
// implement the same Store interface from the private repository.
package events

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// DefaultCapacity is the number of events a MemoryStore retains when
// constructed with a non-positive capacity.
const DefaultCapacity = 10000

// Event is one recorded decision about one request.
type Event struct {
	Time      time.Time
	RequestID string
	Zone      string
	Host      string
	IP        string
	Method    string
	Path      string
	Action    core.Action
	Module    string
	Rule      string
	Reason    string
	Score     int
}

// eventJSON is the wire form of Event: Action travels as its string
// name ("allow", "block", ...) rather than an opaque integer.
type eventJSON struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	Zone      string    `json:"zone"`
	Host      string    `json:"host"`
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Action    string    `json:"action"`
	Module    string    `json:"module"`
	Rule      string    `json:"rule,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Score     int       `json:"score"`
}

// MarshalJSON encodes the event with Action as its string name.
func (e Event) MarshalJSON() ([]byte, error) {
	return json.Marshal(eventJSON{
		Time:      e.Time,
		RequestID: e.RequestID,
		Zone:      e.Zone,
		Host:      e.Host,
		IP:        e.IP,
		Method:    e.Method,
		Path:      e.Path,
		Action:    e.Action.String(),
		Module:    e.Module,
		Rule:      e.Rule,
		Reason:    e.Reason,
		Score:     e.Score,
	})
}

// UnmarshalJSON decodes an event, parsing Action from its string name.
func (e *Event) UnmarshalJSON(data []byte) error {
	var w eventJSON
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	action, err := ParseAction(w.Action)
	if err != nil {
		return err
	}
	*e = Event{
		Time:      w.Time,
		RequestID: w.RequestID,
		Zone:      w.Zone,
		Host:      w.Host,
		IP:        w.IP,
		Method:    w.Method,
		Path:      w.Path,
		Action:    action,
		Module:    w.Module,
		Rule:      w.Rule,
		Reason:    w.Reason,
		Score:     w.Score,
	}
	return nil
}

// ParseAction converts an action name back to a core.Action.
func ParseAction(s string) (core.Action, error) {
	switch s {
	case "allow":
		return core.ActionAllow, nil
	case "block":
		return core.ActionBlock, nil
	case "challenge":
		return core.ActionChallenge, nil
	case "rate_limit":
		return core.ActionRateLimit, nil
	case "log":
		return core.ActionLog, nil
	default:
		return core.ActionAllow, fmt.Errorf("events: unknown action %q", s)
	}
}

// Filter selects events in Query. Zero fields match everything.
type Filter struct {
	Zone   string
	Host   string
	IP     string
	Module string
	Rule   string
	// Action filters by verdict when HasAction is true (ActionAllow is
	// the zero value, so it needs the explicit flag).
	Action    core.Action
	HasAction bool
	// Since and Until bound event time; Since is inclusive, Until
	// exclusive. Zero means unbounded.
	Since time.Time
	Until time.Time
	// MinScore keeps only events with Score >= MinScore.
	MinScore int
	// Limit caps the result to the most recent Limit matches, still in
	// chronological order. Zero or negative means no limit.
	Limit int
}

func (f Filter) matches(e Event) bool {
	switch {
	case f.Zone != "" && e.Zone != f.Zone:
		return false
	case f.Host != "" && e.Host != f.Host:
		return false
	case f.IP != "" && e.IP != f.IP:
		return false
	case f.Module != "" && e.Module != f.Module:
		return false
	case f.Rule != "" && e.Rule != f.Rule:
		return false
	case f.HasAction && e.Action != f.Action:
		return false
	case !f.Since.IsZero() && e.Time.Before(f.Since):
		return false
	case !f.Until.IsZero() && !e.Time.Before(f.Until):
		return false
	case e.Score < f.MinScore:
		return false
	}
	return true
}

// Stats aggregates the events currently retained by a store.
// Recorded and Dropped are lifetime counters: Recorded counts every
// event ever accepted, Dropped those overwritten in a full ring.
type Stats struct {
	Total    int            `json:"total"` // events currently retained
	Recorded uint64         `json:"recorded"`
	Dropped  uint64         `json:"dropped"`
	ByAction map[string]int `json:"by_action"`
	ByModule map[string]int `json:"by_module"`
	ByHost   map[string]int `json:"by_host"`
}

// Store is the event-log contract used by the pipeline and panel.
// Implementations must be safe for concurrent use.
type Store interface {
	// Record builds an Event from a request and a module decision,
	// stores it, and returns it. A nil rc records the decision alone.
	Record(rc *core.RequestContext, d core.Decision) Event
	// Add stores a fully built event.
	Add(e Event)
	// Query returns matching events in chronological order.
	Query(f Filter) []Event
	// Stats aggregates the retained events.
	Stats() Stats
	// Len returns the number of events currently retained.
	Len() int
}

// MemoryStore is a bounded ring buffer Store. Once full, each new
// event overwrites the oldest one.
type MemoryStore struct {
	mu       sync.RWMutex
	buf      []Event
	head     int // next write position
	count    int // events currently retained, <= len(buf)
	recorded uint64
	dropped  uint64
}

// NewMemoryStore returns a store retaining at most capacity events.
// A non-positive capacity uses DefaultCapacity.
func NewMemoryStore(capacity int) *MemoryStore {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &MemoryStore{buf: make([]Event, capacity)}
}

// Capacity returns the maximum number of retained events.
func (s *MemoryStore) Capacity() int { return len(s.buf) }

// Record implements Store.
func (s *MemoryStore) Record(rc *core.RequestContext, d core.Decision) Event {
	e := Event{
		Time:   time.Now(),
		Action: d.Action,
		Module: d.Module,
		Rule:   d.RuleID,
		Reason: d.Reason,
		Score:  d.Score,
	}
	if rc != nil {
		if !rc.StartedAt.IsZero() {
			e.Time = rc.StartedAt
		}
		e.RequestID = rc.ID
		e.Zone = rc.Zone
		e.Host = rc.Host
		e.IP = rc.ClientIP
		e.Method = rc.Method
		e.Path = rc.Path
	}
	s.Add(e)
	return e
}

// Add implements Store.
func (s *MemoryStore) Add(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	s.mu.Lock()
	if s.count == len(s.buf) {
		s.dropped++
	} else {
		s.count++
	}
	s.buf[s.head] = e
	s.head = (s.head + 1) % len(s.buf)
	s.recorded++
	s.mu.Unlock()
}

// snapshot copies retained events in chronological order. Caller must
// hold at least a read lock.
func (s *MemoryStore) snapshot() []Event {
	out := make([]Event, 0, s.count)
	if s.count < len(s.buf) {
		return append(out, s.buf[:s.count]...)
	}
	out = append(out, s.buf[s.head:]...)
	return append(out, s.buf[:s.head]...)
}

// Query implements Store.
func (s *MemoryStore) Query(f Filter) []Event {
	s.mu.RLock()
	all := s.snapshot()
	s.mu.RUnlock()

	out := make([]Event, 0, len(all))
	for _, e := range all {
		if f.matches(e) {
			out = append(out, e)
		}
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out
}

// Stats implements Store.
func (s *MemoryStore) Stats() Stats {
	s.mu.RLock()
	all := s.snapshot()
	st := Stats{
		Total:    len(all),
		Recorded: s.recorded,
		Dropped:  s.dropped,
		ByAction: make(map[string]int),
		ByModule: make(map[string]int),
		ByHost:   make(map[string]int),
	}
	s.mu.RUnlock()

	for _, e := range all {
		st.ByAction[e.Action.String()]++
		st.ByModule[e.Module]++
		st.ByHost[e.Host]++
	}
	return st
}

// Len implements Store.
func (s *MemoryStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// EncodeJSON writes events as a JSON array to w. A nil slice encodes
// as an empty array, never null, so panel clients need no null check.
func EncodeJSON(w io.Writer, evts []Event) error {
	if evts == nil {
		evts = []Event{}
	}
	return json.NewEncoder(w).Encode(evts)
}

// MarshalEvents returns events as a JSON array (empty array for nil).
func MarshalEvents(evts []Event) ([]byte, error) {
	if evts == nil {
		evts = []Event{}
	}
	return json.Marshal(evts)
}
