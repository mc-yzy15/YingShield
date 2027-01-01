package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/webhook"
)

type observability struct {
	store                     *events.MemoryStore
	decisions                 [core.ActionLog + 1]atomic.Uint64
	denied                    atomic.Uint64
	alerts                    atomic.Uint64
	canaryAlerts              atomic.Uint64
	canaryPersistenceFailures atomic.Uint64
	failures                  atomic.Uint64
}

func (obs *observability) record(rc *core.RequestContext, decision core.Decision) {
	for _, signal := range rc.Decisions {
		if signal.Source != "" {
			obs.store.Record(rc, signal)
		}
	}
	obs.store.Record(rc, decision)
	if decision.Action.Valid() {
		obs.decisions[decision.Action].Add(1)
	}
	switch decision.Action {
	case core.ActionBlock, core.ActionChallenge, core.ActionRateLimit:
		obs.denied.Add(1)
	}
}

func (obs *observability) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprint(w, "# HELP yingshield_decisions_total WAF inspection decisions since process start.\n# TYPE yingshield_decisions_total counter\n")
	for action := core.ActionAllow; action <= core.ActionLog; action++ {
		fmt.Fprintf(w, "yingshield_decisions_total{action=%q} %d\n", action.String(), obs.decisions[action].Load())
	}
	fmt.Fprintf(w, "# HELP yingshield_decisions_retained Decisions currently available for export.\n# TYPE yingshield_decisions_retained gauge\nyingshield_decisions_retained %d\n", obs.store.Len())
	fmt.Fprintf(w, "# HELP yingshield_alerts_total Windows meeting the configured alert threshold.\n# TYPE yingshield_alerts_total counter\nyingshield_alerts_total %d\n", obs.alerts.Load())
	fmt.Fprintf(w, "# HELP yingshield_canary_alerts_total First-use Canary alerts.\n# TYPE yingshield_canary_alerts_total counter\nyingshield_canary_alerts_total %d\n", obs.canaryAlerts.Load())
	fmt.Fprintf(w, "# HELP yingshield_canary_persistence_failures_total Canary first-use alerts not confirmed on disk.\n# TYPE yingshield_canary_persistence_failures_total counter\nyingshield_canary_persistence_failures_total %d\n", obs.canaryPersistenceFailures.Load())
	fmt.Fprintf(w, "# HELP yingshield_alert_webhook_failures_total Failed alert deliveries.\n# TYPE yingshield_alert_webhook_failures_total counter\nyingshield_alert_webhook_failures_total %d\n", obs.failures.Load())
}

func (obs *observability) alertCanary(event events.DecoyEvent) {
	obs.canaryAlerts.Add(1)
	if event.PersistenceFailed {
		obs.canaryPersistenceFailures.Add(1)
	}
	slog.Warn("high-priority Canary first use",
		"zone", event.Event.Zone, "host", event.Event.Host, "template", event.Template,
		"batch", event.Batch, "fingerprint", event.Fingerprint, "persistence_failed", event.PersistenceFailed,
	)
}

type decisionAlert struct {
	WindowEnd     time.Time `json:"window_end"`
	WindowSeconds int       `json:"window_seconds"`
	Threshold     int       `json:"threshold"`
	Decisions     uint64    `json:"decisions"`
}

func (obs *observability) runAlerts(ctx context.Context, cfg config.AlertConfig) {
	if cfg.Threshold <= 0 {
		return
	}
	ticker := time.NewTicker(time.Duration(cfg.WindowSeconds) * time.Second)
	defer ticker.Stop()
	var previous uint64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			current := obs.denied.Load()
			obs.checkAlert(ctx, cfg, now, current-previous)
			previous = current
		}
	}
}

func (obs *observability) checkAlert(ctx context.Context, cfg config.AlertConfig, end time.Time, count uint64) {
	if cfg.Threshold <= 0 || count < uint64(cfg.Threshold) {
		return
	}
	obs.alerts.Add(1)
	alert := decisionAlert{WindowEnd: end.UTC(), WindowSeconds: cfg.WindowSeconds, Threshold: cfg.Threshold, Decisions: count}
	slog.Warn("WAF decision alert threshold reached", "decisions", count, "threshold", cfg.Threshold, "window_seconds", cfg.WindowSeconds)
	if cfg.WebhookURL == "" {
		return
	}
	timeout := min(5*time.Second, time.Duration(cfg.WindowSeconds)*time.Second/2)
	delivery, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := webhook.Post(delivery, cfg.WebhookURL, cfg.WebhookToken, alert); err != nil {
		obs.failures.Add(1)
		slog.Warn("WAF alert webhook failed", "error", err)
	}
}
