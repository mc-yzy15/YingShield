package panel

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Derived overview view models. Everything here is computed from
// real provider data (stats counters and the recent-events sample);
// when a dedicated provider is not wired the derivation scope is
// labelled in the UI instead of presenting sample numbers as totals.

type barRow struct {
	Label string
	Count int64
	Pct   int // 0..100, relative to the largest row
	Share string
}

type overviewView struct {
	UniqueIPs     int64
	UniqueIPScope string // "全部" from provider, or sample scope label
	SampleSize    int
	TrendPoints   string // SVG polyline points, total requests
	TrendBlocked  string // SVG polyline points, blocked
	TrendMax      int64
	TrendScope    string
	TrendBuckets  int
	ActionBars    []barRow
	StatusBars    []barRow // only when events carry status codes
	HasStatus     bool
	AttackTop     []barRow
}

const (
	trendW = 720.0
	trendH = 180.0
)

// series returns trend buckets: the wired provider's, or hourly
// buckets derived from the events sample over the last 24h.
func (h *handler) series(sample []Event) ([]SeriesBucket, string) {
	if h.deps.Series != nil {
		buckets := h.deps.Series.Series()
		if len(buckets) > 96 {
			buckets = buckets[len(buckets)-96:]
		}
		out := make([]SeriesBucket, len(buckets))
		for i, b := range buckets {
			b.Total = max(b.Total, 0)
			b.Allowed = max(b.Allowed, 0)
			b.Blocked = max(b.Blocked, 0)
			b.Challenged = max(b.Challenged, 0)
			b.RateLimited = max(b.RateLimited, 0)
			out[i] = b
		}
		return out, "全部流量"
	}
	now := time.Now().UTC().Truncate(time.Hour)
	buckets := make([]SeriesBucket, 24)
	for i := range buckets {
		buckets[i].Time = now.Add(time.Duration(i-23) * time.Hour)
	}
	for _, e := range sample {
		if e.Time.IsZero() {
			continue
		}
		idx := 23 - int(now.Sub(e.Time.Truncate(time.Hour))/time.Hour)
		if idx < 0 || idx >= 24 {
			continue
		}
		buckets[idx].Total++
		switch e.Action {
		case "allow":
			buckets[idx].Allowed++
		case "block":
			buckets[idx].Blocked++
		case "challenge":
			buckets[idx].Challenged++
		case "rate_limit":
			buckets[idx].RateLimited++
		}
	}
	return buckets, fmt.Sprintf("最近 %d 条事件样本（24 小时）", len(sample))
}

func trendPoints(buckets []SeriesBucket, pick func(SeriesBucket) int64, maxV int64) string {
	if len(buckets) == 0 || maxV <= 0 {
		return ""
	}
	var b strings.Builder
	for i, bk := range buckets {
		x := 0.0
		if len(buckets) > 1 {
			x = float64(i) / float64(len(buckets)-1) * trendW
		}
		y := trendH - float64(pick(bk))/float64(maxV)*(trendH-12) - 6
		fmt.Fprintf(&b, "%.1f,%.1f ", x, y)
	}
	return strings.TrimSpace(b.String())
}

func makeBars(rows []barRow) []barRow {
	var maxC, total int64
	for _, r := range rows {
		maxC = max(maxC, r.Count)
		total += r.Count
	}
	for i := range rows {
		if maxC > 0 {
			rows[i].Pct = int(rows[i].Count * 100 / maxC)
		}
		if total > 0 {
			rows[i].Share = fmt.Sprintf("%.1f%%", float64(rows[i].Count)*100/float64(total))
		}
	}
	return rows
}

func (h *handler) overview(sample []Event) overviewView {
	stats := h.stats()
	buckets, scope := h.series(sample)
	var trendMax int64
	for _, b := range buckets {
		trendMax = max(trendMax, b.Total)
	}

	// Unique IPs: provider total when supplied, else distinct IPs
	// in the sample, labelled with the sample scope.
	unique := stats.UniqueIPs
	uniqueScope := "累计"
	if unique <= 0 {
		seen := map[string]bool{}
		for _, e := range sample {
			if e.ClientIP != "" {
				seen[e.ClientIP] = true
			}
		}
		unique = int64(len(seen))
		uniqueScope = fmt.Sprintf("最近 %d 条事件内", len(sample))
	}

	actionBars := makeBars([]barRow{
		{Label: "放行 allow", Count: stats.Allowed},
		{Label: "拦截 block", Count: stats.Blocked},
		{Label: "人机验证 challenge", Count: stats.Challenged},
		{Label: "限流 rate_limit", Count: stats.RateLimited},
		{Label: "仅记录 log", Count: stats.Logged},
	})

	// Upstream response-status distribution, only from events that
	// actually carry a status code; otherwise the UI shows the
	// action distribution and says status is not recorded yet.
	statusCounts := map[string]int64{}
	for _, e := range sample {
		if e.StatusCode >= 100 && e.StatusCode <= 599 {
			statusCounts[fmt.Sprintf("%dxx", e.StatusCode/100)]++
		}
	}
	var statusBars []barRow
	for _, k := range []string{"2xx", "3xx", "4xx", "5xx"} {
		if c := statusCounts[k]; c > 0 {
			statusBars = append(statusBars, barRow{Label: k, Count: c})
		}
	}
	statusBars = makeBars(statusBars)

	// Attack types: non-allow events grouped by module/rule.
	attackCounts := map[string]int64{}
	for _, e := range sample {
		if e.Action == "allow" || e.Action == "" {
			continue
		}
		key := e.Module
		if e.RuleID != "" {
			if key != "" {
				key += " / "
			}
			key += e.RuleID
		}
		if key == "" {
			key = e.Action
		}
		attackCounts[key]++
	}
	attackTop := make([]barRow, 0, len(attackCounts))
	for k, c := range attackCounts {
		attackTop = append(attackTop, barRow{Label: k, Count: c})
	}
	sort.Slice(attackTop, func(i, j int) bool {
		if attackTop[i].Count != attackTop[j].Count {
			return attackTop[i].Count > attackTop[j].Count
		}
		return attackTop[i].Label < attackTop[j].Label
	})
	if len(attackTop) > 8 {
		attackTop = attackTop[:8]
	}
	attackTop = makeBars(attackTop)

	return overviewView{
		UniqueIPs:     unique,
		UniqueIPScope: uniqueScope,
		SampleSize:    len(sample),
		TrendPoints:   trendPoints(buckets, func(b SeriesBucket) int64 { return b.Total }, trendMax),
		TrendBlocked:  trendPoints(buckets, func(b SeriesBucket) int64 { return b.Blocked }, trendMax),
		TrendMax:      trendMax,
		TrendScope:    scope,
		TrendBuckets:  len(buckets),
		ActionBars:    actionBars,
		StatusBars:    statusBars,
		HasStatus:     len(statusBars) > 0,
		AttackTop:     attackTop,
	}
}
