// Package core defines the shared contracts every YingShield module
// builds against. Community Edition code lives in this repository
// (AGPL-3.0); commercial modules implement these same interfaces from
// a separate private repository and are never copied in here.
package core

import (
	"context"
	"net/http"
	"time"
)

// Action is the verdict a module returns for a request.
type Action int

const (
	// ActionAllow passes the request to the next module / upstream.
	ActionAllow Action = iota
	// ActionBlock rejects the request outright.
	ActionBlock
	// ActionChallenge requires human verification (ALTCHA PoW).
	ActionChallenge
	// ActionRateLimit rejects the request as over quota (HTTP 429).
	ActionRateLimit
	// ActionLog only records the match, never blocks (observation mode).
	ActionLog
)

func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "allow"
	case ActionBlock:
		return "block"
	case ActionChallenge:
		return "challenge"
	case ActionRateLimit:
		return "rate_limit"
	case ActionLog:
		return "log"
	default:
		return "unknown"
	}
}

// Decision is one module's verdict plus the reason, for logs and panel.
type Decision struct {
	Action Action
	Module string
	RuleID string
	Reason string
	Score  int // risk score contribution, 0 = none
}

// RequestContext carries everything modules need about one request.
// It is built once per request by the proxy and shared read-only,
// except Scores/Decisions which modules append to via the pipeline.
type RequestContext struct {
	ID        string
	StartedAt time.Time
	Zone      string // registrable domain, e.g. example.com.cn
	Host      string // full hostname, e.g. api.example.com
	ClientIP  string
	Method    string
	Path      string
	Query     string
	UserAgent string
	Headers   http.Header
	// Verified is true when the client holds a valid challenge cookie.
	Verified bool
	// Decisions accumulated by earlier modules in the pipeline.
	Decisions []Decision
}

// TotalScore sums risk score contributions so far.
func (rc *RequestContext) TotalScore() int {
	total := 0
	for _, d := range rc.Decisions {
		total += d.Score
	}
	return total
}

// Module is one stage of the detection pipeline. Implementations must
// be safe for concurrent use and must not retain the RequestContext.
type Module interface {
	Name() string
	Inspect(ctx context.Context, rc *RequestContext) Decision
}

// ProtectionLevel is the only coarse knob Community Edition exposes.
// Fine-grained settings are a commercial feature.
type ProtectionLevel string

const (
	LevelLow         ProtectionLevel = "low"
	LevelMedium      ProtectionLevel = "medium"
	LevelHigh        ProtectionLevel = "high"
	LevelUnderAttack ProtectionLevel = "under_attack"
)

// Site is one protected hostname inside a zone.
type Site struct {
	Host     string `json:"host"`
	Upstream string `json:"upstream"` // e.g. http://127.0.0.1:8080
}

// ZoneConfig is one Cloudflare-style zone: a registrable domain and
// the hostnames under it. Community Edition allows exactly one zone
// with at most ten hostnames.
type ZoneConfig struct {
	Zone  string `json:"zone"`
	Sites []Site `json:"sites"`
}
