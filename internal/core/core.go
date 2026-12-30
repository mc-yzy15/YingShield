// Package core defines the shared contracts every YingShield module
// builds against. Community Edition code lives in this repository
// (AGPL-3.0); commercial modules implement these same interfaces from
// a separate private repository and are never copied in here.
//
// Contract invariants (pinned by core_test.go):
//
//   - Action values are a closed set. Anything outside it is invalid:
//     String reports "unknown", Valid reports false, and consumers
//     must fail closed rather than proxy the request.
//   - The zero Decision is ActionAllow with no module attribution.
//     That makes a forgotten return value indistinguishable from an
//     explicit allow, so modules must always construct decisions
//     explicitly, with Module set; Decision.Valid rejects the zero
//     value for exactly this reason.
//   - Decision.Score is a non-negative risk contribution. Negative
//     scores never subtract risk (see TotalScore).
//   - A RequestContext belongs to exactly one request, is not safe
//     for concurrent use, and must not be retained by modules.
//     Modules treat it as read-only; only the pipeline appends to
//     Decisions, and only the proxy/challenge layer sets Verified.
package core

import (
	"context"
	"fmt"
	"math"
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
	// ActionChallenge requires human verification (YingShield's
	// original proof-of-work challenge; see internal/challenge).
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

// Valid reports whether a is one of the defined actions. Consumers
// must treat an invalid action as a module bug and fail closed.
func (a Action) Valid() bool {
	switch a {
	case ActionAllow, ActionBlock, ActionChallenge, ActionRateLimit, ActionLog:
		return true
	default:
		return false
	}
}

// Terminal reports whether a ends pipeline evaluation: the request is
// rejected or challenged and later modules do not run. Allow and Log
// are non-terminal; invalid actions are not terminal either, so
// callers must check Valid separately and fail closed on invalid.
func (a Action) Terminal() bool {
	switch a {
	case ActionBlock, ActionChallenge, ActionRateLimit:
		return true
	default:
		return false
	}
}

// ParseAction converts an action name (as produced by String) back to
// an Action. Unknown names, including "unknown", are an error: there
// is no valid Action for them.
func ParseAction(s string) (Action, error) {
	switch s {
	case "allow":
		return ActionAllow, nil
	case "block":
		return ActionBlock, nil
	case "challenge":
		return ActionChallenge, nil
	case "rate_limit":
		return ActionRateLimit, nil
	case "log":
		return ActionLog, nil
	default:
		return ActionAllow, fmt.Errorf("core: unknown action %q", s)
	}
}

// Decision is one module's verdict plus the reason, for logs and panel.
//
// The zero value is ActionAllow with empty Module/RuleID/Reason and
// Score 0. Modules must not return it implicitly: always set Action
// and Module explicitly so an allow is a deliberate, attributable
// verdict. RuleID and Reason are for logs/panel only and must never
// be reflected to the client (they would teach attackers the rules).
type Decision struct {
	Action Action
	Module string
	RuleID string
	Reason string
	// Score is the risk contribution, >= 0; 0 means none. Negative
	// values are invalid and are ignored by TotalScore rather than
	// subtracting risk accumulated by earlier modules.
	Score int
}

// Valid reports whether d is a well-formed decision: a defined
// action, module attribution, and a non-negative score. In
// particular the zero Decision is invalid.
func (d Decision) Valid() bool {
	return d.Action.Valid() && d.Module != "" && d.Score >= 0
}

// RequestContext carries everything modules need about one request.
// It is built once per request by the proxy. Modules treat it as
// read-only and must not retain it past Inspect; the pipeline alone
// appends to Decisions. It is not safe for concurrent use: one
// goroutine evaluates one request at a time.
//
// The zero value is usable (empty strings, nil Headers — Header.Get
// on a nil map is safe, Header.Set is not, so modules must never
// write to Headers). Verified defaults to false, which is the safe
// direction: an unbuilt context is an unverified client.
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
	// Body holds up to the inspection limit of the request body
	// (proxy-populated, restored for upstream). Empty for GET/no body.
	Body []byte
	// BodyTruncated is true when the body exceeded the inspection
	// limit; modules must not assume Body is complete.
	BodyTruncated bool
	// ContentType is the request Content-Type header value.
	ContentType string
	// Verified is true when the client holds a valid challenge cookie.
	Verified bool
	// Decisions accumulated by earlier modules in the pipeline.
	Decisions []Decision
}

// TotalScore sums the risk score contributions accumulated so far.
//
// It is nil-safe (a nil context scores 0). Negative contributions
// are ignored: a buggy or hostile module must not be able to cancel
// risk recorded by earlier modules. The sum saturates at math.MaxInt
// instead of overflowing, so a huge score can never wrap around to
// a small or negative total and slip under a threshold.
func (rc *RequestContext) TotalScore() int {
	if rc == nil {
		return 0
	}
	total := 0
	for _, d := range rc.Decisions {
		if d.Score <= 0 {
			continue
		}
		if total > math.MaxInt-d.Score {
			return math.MaxInt
		}
		total += d.Score
	}
	return total
}

// Module is one stage of the detection pipeline. Implementations must
// be safe for concurrent use (one instance serves all requests), must
// not retain or mutate the RequestContext, must return a Valid
// decision (explicit Action, Module set to Name()), and should honour
// ctx cancellation. Name must be stable and unique within a pipeline:
// it is the attribution key in logs, events and the panel.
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

// Valid reports whether l is one of the defined levels. The zero
// value ("") is invalid: configuration loading must substitute a
// default explicitly instead of letting "" flow into preset lookup,
// where an unrecognised level could silently mean the weakest preset.
func (l ProtectionLevel) Valid() bool {
	switch l {
	case LevelLow, LevelMedium, LevelHigh, LevelUnderAttack:
		return true
	default:
		return false
	}
}

func (l ProtectionLevel) String() string {
	if l.Valid() {
		return string(l)
	}
	return "unknown"
}

// ParseProtectionLevel converts a level name back to a
// ProtectionLevel, rejecting anything undefined (including "").
func ParseProtectionLevel(s string) (ProtectionLevel, error) {
	l := ProtectionLevel(s)
	if !l.Valid() {
		return "", fmt.Errorf("core: unknown protection level %q", s)
	}
	return l, nil
}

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
