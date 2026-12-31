package proxy

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type UpstreamHealth struct {
	Host         string `json:"host"`
	Location     string `json:"location,omitempty"`
	Origin       string `json:"origin"`
	Backup       bool   `json:"backup"`
	ActiveStatus string `json:"active_status"`
	PassiveDown  bool   `json:"passive_down"`
	Available    bool   `json:"available"`
}

type healthTarget struct {
	host, location string
	pool           *upstreamPool
	server         *poolServer
	transport      http.RoundTripper
	check          *core.UpstreamHealthCheck
}

func (h *Handler) healthTargets() []healthTarget {
	var hosts []string
	for host := range h.routes {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	var targets []healthTarget
	for _, host := range hosts {
		site := h.routes[host].site
		if !site.valid {
			continue
		}
		add := func(location string, eff *compiledOptions, check *core.UpstreamHealthCheck) {
			if eff.pool == nil {
				return
			}
			for _, tier := range [][]*poolServer{eff.pool.primaries, eff.pool.backups} {
				for _, server := range tier {
					targets = append(targets, healthTarget{host, location, eff.pool, server, eff.transport, check})
				}
			}
		}
		add("", site.eff, site.site.HealthCheck)
		for _, location := range site.locations {
			if location.eff.pool != site.eff.pool {
				add(location.loc.Modifier+" "+location.loc.Path, location.eff, location.loc.HealthCheck)
			}
		}
	}
	return targets
}

func (h *Handler) UpstreamHealth() []UpstreamHealth {
	var status []UpstreamHealth
	now := time.Now()
	for _, target := range h.healthTargets() {
		server := target.server
		target.pool.mu.Lock()
		active := "off"
		if target.check != nil {
			switch {
			case server.probeDown:
				active = "down"
			case server.probeFailures != 0:
				active = "failing"
			case server.probePasses != 0:
				active = "up"
			default:
				active = "pending"
			}
		}
		passive := now.Before(server.downUntil)
		status = append(status, UpstreamHealth{target.host, target.location, server.target.Scheme + "://" + server.target.Host,
			server.cfg.Backup, active, passive, !passive && !server.probeDown})
		target.pool.mu.Unlock()
	}
	return status
}

func (h *Handler) RunHealthChecks(ctx context.Context) {
	type job struct {
		target healthTarget
		next   time.Time
		busy   atomic.Bool
	}
	var jobs []*job
	for _, target := range h.healthTargets() {
		if target.check != nil {
			jobs = append(jobs, &job{target: target})
		}
	}
	if len(jobs) == 0 {
		return
	}
	slots := make(chan struct{}, 16)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	cursor := 0
	for now := time.Now(); ctx.Err() == nil; {
		for range jobs {
			if len(slots) == cap(slots) || ctx.Err() != nil {
				break
			}
			probe := jobs[cursor]
			cursor = (cursor + 1) % len(jobs)
			if now.Before(probe.next) || !probe.busy.CompareAndSwap(false, true) {
				continue
			}
			probe.next = now.Add(healthDuration(probe.target.check.IntervalSeconds, 10))
			slots <- struct{}{}
			go func() {
				defer func() { probe.busy.Store(false); <-slots }()
				probe.target.probe(ctx)
			}()
		}
		select {
		case <-ctx.Done():
			return
		case now = <-tick.C:
		}
	}
}

func healthDuration(seconds, fallback int) time.Duration {
	if seconds <= 0 {
		seconds = fallback
	}
	return time.Duration(seconds) * time.Second
}

func (target healthTarget) probe(ctx context.Context) {
	probeCtx, cancel := context.WithTimeout(ctx, healthDuration(target.check.TimeoutSeconds, 2))
	defer cancel()
	path, err := url.ParseRequestURI(target.check.Path)
	if err != nil {
		return
	}
	origin := *target.server.target
	origin.Path, origin.RawPath = path.Path, path.RawPath
	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, origin.String(), nil)
	if err != nil {
		return
	}
	request.Host = target.host
	request.Header.Set("User-Agent", "YingShield-HealthCheck")
	response, err := target.transport.RoundTrip(request)
	success := false
	if err == nil {
		success = response.StatusCode >= 200 && response.StatusCode < 300
		_ = response.Body.Close()
	}
	if ctx.Err() == nil {
		target.record(success)
	}
}

func (target healthTarget) record(success bool) {
	target.pool.mu.Lock()
	defer target.pool.mu.Unlock()
	server := target.server
	if success {
		server.probeFailures = 0
		threshold := max(1, target.check.SuccessThreshold)
		server.probePasses = min(threshold, server.probePasses+1)
		if server.probeDown && server.probePasses == threshold {
			server.probeDown = false
			server.recoveredAt = maxTime(server.downUntil, time.Now())
		}
		return
	}
	server.probePasses = 0
	threshold := target.check.FailureThreshold
	if threshold <= 0 {
		threshold = 2
	}
	server.probeFailures = min(threshold, server.probeFailures+1)
	server.probeDown = server.probeDown || server.probeFailures == threshold
}

func maxTime(first, second time.Time) time.Time {
	if first.After(second) {
		return first
	}
	return second
}
