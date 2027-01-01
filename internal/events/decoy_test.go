package events_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/events"
)

func TestCanaryPriorityAndEventRedaction(test *testing.T) {
	state, err := decoy.OpenCanaries(test.TempDir(), true)
	if err != nil {
		test.Fatal(err)
	}
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	scope := decoy.Scope{Zone: "example.com", Host: "example.com", Template: "ai-tools-v1"}
	credential, err := state.Issue(scope, now)
	if err != nil {
		test.Fatal(err)
	}
	attribution, ok := state.Use(credential, now, func(decoy.Scope) bool { return true })
	if !ok {
		test.Fatal("cannot authenticate issued Canary")
	}
	decoys := &events.DecoyStore{}
	decoys.Add(events.DecoyEvent{
		Event: events.Event{Time: now, Rule: "canary_first_use"}, Batch: attribution.Batch, Fingerprint: attribution.Fingerprint,
	})
	for index := range 4500 {
		decoys.Add(events.DecoyEvent{Event: events.Event{Time: now.Add(time.Duration(index) * time.Millisecond), Rule: "presented"}})
	}
	retained := decoys.Query(0)
	if len(retained) > 4096 || retained[0].Priority != "high" || retained[0].Batch != attribution.Batch {
		test.Fatal("ordinary decoy events evicted first-use evidence or violated capacity")
	}
	ordinary := events.NewMemoryStore(10)
	ordinary.Record(&core.RequestContext{Path: "/unrelated/" + credential}, core.Decision{Reason: "submitted " + credential})
	serialized, err := json.Marshal(ordinary.Query(events.Filter{Limit: 1}))
	if err != nil || strings.Contains(string(serialized), credential) || strings.Count(string(serialized), "[redacted-canary]") != 2 {
		test.Fatal("normal event storage exposed Canary text submitted outside the receiver path")
	}
}
