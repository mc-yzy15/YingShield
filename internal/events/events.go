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
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

// DefaultCapacity is the number of events a MemoryStore retains when
// constructed with a non-positive capacity.
const DefaultCapacity = 10000

// MaxCapacity caps NewMemoryStore so a bad config value cannot make
// the process allocate an unbounded ring up front.
const MaxCapacity = 1000000

// Field length caps applied on Add. The ring bounds event count, but
// Path/Host/Reason are attacker-influenced: without byte caps, a
// flood of megabyte-long URLs would turn 10000 retained events into
// gigabytes. Truncation keeps the identifying prefix.
const (
	maxRequestIDLen = 64
	maxZoneLen      = 255
	maxHostLen      = 255
	maxIPLen        = 64
	maxMethodLen    = 16
	maxPathLen      = 512
	maxModuleLen    = 64
	maxRuleLen      = 64
	maxReasonLen    = 512
	maxEventScore   = 1000
)

func truncate(s string, max int) string {
	if len(s) > max {
		// Clone so the retained prefix does not pin the (possibly
		// megabyte-long, attacker-controlled) backing array.
		return strings.Clone(s[:max])
	}
	return s
}

// sanitize bounds an event before storage: field lengths, score
// range, and a known action (unknown actions record as Block, the
// fail-closed verdict, so stored events always round-trip as JSON).
func sanitize(e Event) Event {
	e.RequestID = truncate(e.RequestID, maxRequestIDLen)
	e.Zone = truncate(e.Zone, maxZoneLen)
	e.Host = sanitizedText(e.Host, maxHostLen)
	e.IP = truncate(e.IP, maxIPLen)
	e.Method = sanitizedText(e.Method, maxMethodLen)
	e.Path = sanitizedText(e.Path, maxPathLen)
	e.Module = truncate(e.Module, maxModuleLen)
	e.Rule = truncate(e.Rule, maxRuleLen)
	e.Reason = sanitizedText(e.Reason, maxReasonLen)
	if e.Score < 0 {
		e.Score = 0
	}
	if e.Score > maxEventScore {
		e.Score = maxEventScore
	}
	switch e.Action {
	case core.ActionAllow, core.ActionBlock, core.ActionChallenge, core.ActionRateLimit, core.ActionLog:
	default:
		e.Action = core.ActionBlock
	}
	return e
}

func sanitizedText(value string, size int) string {
	return truncate(decoy.RedactCanaries(truncate(value, size)), size)
}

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
	switch e.Action {
	case core.ActionAllow, core.ActionBlock, core.ActionChallenge, core.ActionRateLimit, core.ActionLog:
	default:
		return nil, fmt.Errorf("events: cannot marshal unknown action %d", int(e.Action))
	}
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
	journal  *journal
}

// NewMemoryStore returns a store retaining at most capacity events.
// A non-positive capacity uses DefaultCapacity; anything above
// MaxCapacity is clamped to MaxCapacity.
func NewMemoryStore(capacity int) *MemoryStore {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	if capacity > MaxCapacity {
		capacity = MaxCapacity
	}
	return &MemoryStore{buf: make([]Event, capacity)}
}

// Capacity returns the maximum number of retained events.
func (s *MemoryStore) Capacity() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.buf)
}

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
	if d.Source != "" {
		e.Reason = "source=" + d.Source + "; " + e.Reason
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
	// Sanitize before Add so the returned copy is exactly what is
	// stored (truncated/clamped), not the raw untruncated input.
	// Add re-sanitizes, which is a no-op on already-bounded fields.
	e = sanitize(e)
	s.Add(e)
	return e
}

// Add implements Store. The zero-value MemoryStore is usable: its
// ring is allocated lazily at DefaultCapacity on first Add.
func (s *MemoryStore) Add(e Event) {
	if s == nil {
		return
	}
	e = sanitize(e)
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	s.mu.Lock()
	if len(s.buf) == 0 {
		s.buf = make([]Event, DefaultCapacity)
	}
	if s.count == len(s.buf) {
		s.dropped++
	} else {
		s.count++
	}
	s.buf[s.head] = e
	s.head = (s.head + 1) % len(s.buf)
	s.recorded++
	if s.journal != nil {
		s.journal.append(journalRecord{Event: e, Recorded: s.recorded, Dropped: s.dropped})
	}
	s.mu.Unlock()
}

// forEach calls fn for each retained event in chronological order.
// Caller must hold at least a read lock. Iterating in place avoids
// copying the whole ring on every panel poll.
func (s *MemoryStore) forEach(fn func(Event)) {
	if s.count == 0 || len(s.buf) == 0 {
		return
	}
	start := (s.head + len(s.buf) - s.count) % len(s.buf)
	for i := 0; i < s.count; i++ {
		fn(s.buf[(start+i)%len(s.buf)])
	}
}

// Query implements Store.
func (s *MemoryStore) Query(f Filter) []Event {
	if s == nil {
		return []Event{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if f.Limit > 0 {
		// Keep only the most recent Limit matches in a small ring,
		// so a broad filter cannot allocate for every retained event.
		ring := make([]Event, 0, min(f.Limit, s.count))
		next := 0
		s.forEach(func(e Event) {
			if !f.matches(e) {
				return
			}
			if len(ring) < f.Limit {
				ring = append(ring, e)
			} else {
				ring[next] = e
				next = (next + 1) % f.Limit
			}
		})
		if len(ring) < f.Limit || next == 0 {
			return ring
		}
		out := make([]Event, 0, len(ring))
		out = append(out, ring[next:]...)
		return append(out, ring[:next]...)
	}
	out := []Event{}
	s.forEach(func(e Event) {
		if f.matches(e) {
			out = append(out, e)
		}
	})
	return out
}

// Stats implements Store.
func (s *MemoryStore) Stats() Stats {
	st := Stats{
		ByAction: make(map[string]int),
		ByModule: make(map[string]int),
		ByHost:   make(map[string]int),
	}
	if s == nil {
		return st
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st.Total = s.count
	st.Recorded = s.recorded
	st.Dropped = s.dropped
	s.forEach(func(e Event) {
		st.ByAction[e.Action.String()]++
		st.ByModule[e.Module]++
		st.ByHost[e.Host]++
	})
	return st
}

// Len implements Store.
func (s *MemoryStore) Len() int {
	if s == nil {
		return 0
	}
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
