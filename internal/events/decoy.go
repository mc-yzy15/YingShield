package events

import (
	"sync"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

const decoyCapacity = 4096

type DecoyEvent struct {
	Event       Event  `json:"event"`
	Template    string `json:"template"`
	Source      string `json:"source"`
	ShadowScore int    `json:"shadow_score"`
}

type DecoyStore struct {
	mu   sync.RWMutex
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
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.buf == nil {
		store.buf = make([]DecoyEvent, 0, decoyCapacity)
	}
	if store.next == len(store.buf) {
		store.buf = append(store.buf, event)
	} else {
		store.buf[store.next] = event
	}
	store.next = (store.next + 1) % decoyCapacity
}

func (store *DecoyStore) Query(limit int) []DecoyEvent {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	count := len(store.buf)
	if count == 0 {
		return nil
	}
	if limit <= 0 || limit > count {
		limit = count
	}
	start := (store.next + count - limit) % count
	end := min(start+limit, count)
	result := make([]DecoyEvent, 0, limit)
	result = append(result, store.buf[start:end]...)
	return append(result, store.buf[:limit-(end-start)]...)
}
