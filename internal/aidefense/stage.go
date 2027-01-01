package aidefense

// Narrow AI-check stage: it consumes the classification Assessment's
// signals, owns the model call (via aicheck) and the post-response
// pentest chain score. It has no endpoint-inventory policy of its
// own; endpoint learning lives in Inventory.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/aicheck"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/detect"
)

type aiStage struct {
	check   *aicheck.Module
	tracker *detect.PentestTracker
	pentest *pentestState
}

func newAIStage(check *aicheck.Module) *aiStage {
	return &aiStage{
		check:   check,
		tracker: detect.NewPentestTracker(detect.PentestConfig{}),
		pentest: newPentestState(),
	}
}

func (s *aiStage) inspect(ctx context.Context, rc *core.RequestContext, signals []string) core.Decision {
	return s.check.InspectWithSignals(ctx, rc, signals)
}

func (s *aiStage) observe(rc *core.RequestContext, status int, responseBytes int64, knowledge detect.EndpointKnowledge, now time.Time) {
	if s == nil || s.tracker == nil {
		return
	}
	delta, reasons := s.tracker.Observe(rc, detect.PentestSignals{
		Status:        status,
		ResponseBytes: responseBytes,
		Endpoint:      knowledge,
	})
	if delta > 0 {
		s.pentest.add(clientKey(rc.ClientIP), delta, reasons, now)
	}
}

func (s *aiStage) score(clientIP string, now time.Time) int {
	if s == nil || s.pentest == nil {
		return 0
	}
	score, _ := s.pentest.score(clientKey(clientIP), now)
	return score
}

func (s *aiStage) contribution(rc *core.RequestContext, now time.Time) (int, string) {
	if s == nil || s.pentest == nil || rc == nil {
		return 0, ""
	}
	score, reasons := s.pentest.score(clientKey(rc.ClientIP), now)
	if score <= 0 {
		return 0, ""
	}
	reason := fmt.Sprintf("[pentest-chain] accumulated post-response chain score %d", score)
	if len(reasons) > 0 {
		reason += ": " + strings.Join(reasons, "; ")
	}
	return score, reason
}

func (s *aiStage) stats() aicheck.Stats {
	if s == nil || s.check == nil {
		return aicheck.Stats{}
	}
	return s.check.Stats()
}
