package events

import (
	"encoding/hex"
	"slices"
	"sync"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

const (
	decoyCapacity     = 4096
	decoyHighCapacity = 512
)

type DecoyEvent struct {
	Event             Event  `json:"event"`
	Template          string `json:"template"`
	Source            string `json:"source"`
	ShadowScore       int    `json:"shadow_score"`
	Batch             string `json:"batch,omitempty"`
	Fingerprint       string `json:"fingerprint,omitempty"`
	Priority          string `json:"priority,omitempty"`
	PersistenceFailed bool   `json:"persistence_failed,omitempty"`
}

type DecoyStore struct {
	mu      sync.RWMutex
	regular decoyRing
	high    decoyRing
}

type decoyRing struct {
	buf  []DecoyEvent
	next int
}

func (store *DecoyStore) Add(event DecoyEvent) {
	event.Event.IP, event.Event.Score = "", 0
	event.Event.Action, event.Event.Module = core.ActionLog, "decoy"
	event.Event = sanitize(event.Event)
	event.Template = truncate(event.Template, maxRuleLen)
	event.Source = truncate(event.Source, 16)
	event.ShadowScore = min(max(event.ShadowScore, 0), decoy.MaxAlertScore)
	event.Batch = decoyHex(event.Batch, 16)
	event.Fingerprint = decoyHex(event.Fingerprint, 8)
	store.mu.Lock()
	defer store.mu.Unlock()
	if event.Event.Rule == "canary_first_use" && event.Batch != "" && event.Fingerprint != "" {
		event.Priority = "high"
		store.high.add(event, decoyHighCapacity)
		return
	}
	event.Priority = ""
	store.regular.add(event, decoyCapacity-decoyHighCapacity)
}

func decoyHex(value string, size int) string {
	if len(value) == hex.EncodedLen(size) {
		if _, err := hex.DecodeString(value); err == nil {
			return value
		}
	}
	return ""
}

func (ring *decoyRing) add(event DecoyEvent, capacity int) {
	if ring.buf == nil {
		ring.buf = make([]DecoyEvent, 0, capacity)
	}
	if ring.next == len(ring.buf) {
		ring.buf = append(ring.buf, event)
	} else {
		ring.buf[ring.next] = event
	}
	ring.next = (ring.next + 1) % capacity
}

func (store *DecoyStore) Query(limit int) []DecoyEvent {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	count := len(store.regular.buf) + len(store.high.buf)
	if count == 0 {
		return nil
	}
	if limit <= 0 || limit > count {
		limit = count
	}
	result := store.regular.recent(make([]DecoyEvent, 0, min(count, 2*limit)), limit)
	result = store.high.recent(result, limit)
	if len(store.regular.buf) != 0 && len(store.high.buf) != 0 {
		slices.SortStableFunc(result, func(first, second DecoyEvent) int { return first.Event.Time.Compare(second.Event.Time) })
	}
	return result[len(result)-limit:]
}

func (ring *decoyRing) recent(result []DecoyEvent, limit int) []DecoyEvent {
	count := len(ring.buf)
	if count == 0 {
		return result
	}
	limit = min(limit, count)
	start := (ring.next + count - limit) % count
	end := min(start+limit, count)
	result = append(result, ring.buf[start:end]...)
	return append(result, ring.buf[:limit-(end-start)]...)
}
