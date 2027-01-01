package modstate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/ruleupdate"
)

type Binding struct {
	Zone string
	Host string
}

type compiledRules struct {
	engine   *crsengine.Engine
	manifest modpkg.Manifest
	until    time.Time
	scores   map[string]int
}

var ruleID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func versionParts(version string) []uint64 {
	var result []uint64
	for _, part := range strings.Split(version, ".") {
		number, err := strconv.ParseUint(part, 10, 53)
		if err != nil || strconv.FormatUint(number, 10) != part {
			return nil
		}
		result = append(result, number)
	}
	return result
}

func inRange(version string, limits modpkg.VersionRange) bool {
	parts := versionParts(version)
	return len(parts) == 3 && slices.Compare(parts, versionParts(limits.Min)) >= 0 && slices.Compare(parts, versionParts(limits.Max)) < 0
}

func (store Store) compile(verified *modpkg.Verified) (compiledRules, error) {
	manifest := verified.Manifest
	if manifest.Edition != "community" {
		return compiledRules{}, reject(modtrust.EntitlementRequired, "only community rules are supported")
	}
	compat := manifest.Compatibility
	if !inRange(store.HostVersion, compat.Host) || compat.API.Min > 1 || compat.API.Max <= 1 || compat.ABI.Min > 1 || compat.ABI.Max <= 1 ||
		(!slices.Contains(compat.Platforms, "any") && !slices.Contains(compat.Platforms, runtime.GOOS+"/"+runtime.GOARCH)) {
		return compiledRules{}, reject(modtrust.Incompatible, "rules do not support this host version, interface or platform")
	}
	if len(manifest.Permissions) != 1 {
		return compiledRules{}, reject(modtrust.Incompatible, "rules require a bounded rules.read-input permission")
	}
	data := verified.Files[manifest.Entrypoints.Rules]
	if len(data) > 256<<10 {
		return compiledRules{}, reject(modtrust.PackageLimitExceeded, "rules payload exceeds its size limit")
	}
	var rules []crsengine.Rule
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&rules) != nil || decoder.Decode(new(any)) != io.EOF || len(rules) == 0 {
		return compiledRules{}, reject(modtrust.ContentMismatch, "invalid CRS rules JSON")
	}
	remaining := 64
	seen := make(map[string]bool)
	if err := checkRules(rules, 1, &remaining, seen); err != nil {
		return compiledRules{}, err
	}
	engine, err := ruleupdate.CompileRules(rules)
	if err != nil {
		return compiledRules{}, reject(modtrust.Incompatible, "CRS compiler rejected module rules")
	}
	scores := make(map[string]int, len(rules))
	for _, rule := range rules {
		scores[rule.ID] = rule.Score
	}
	return compiledRules{engine, manifest, verified.PublisherNotAfter, scores}, nil
}

func checkRules(rules []crsengine.Rule, depth int, remaining *int, seen map[string]bool) error {
	if len(rules) == 0 {
		return nil
	}
	*remaining -= len(rules)
	if depth > 4 || *remaining < 0 {
		return reject(modtrust.PackageLimitExceeded, "module rule count or chain depth exceeded")
	}
	for _, rule := range rules {
		if (depth == 1 || rule.ID != "") && (!ruleID.MatchString(rule.ID) || seen[rule.ID] ||
			rule.ID == crsengine.BudgetExhaustedRuleID || rule.ID == crsengine.TruncationRuleID || rule.ID == crsengine.TransformTruncationRuleID) {
			return reject(modtrust.ContentMismatch, "invalid or duplicate module rule identifier")
		}
		if rule.ID != "" {
			seen[rule.ID] = true
		}
		if len(rule.Operator.Argument) > 1024 || len(rule.Transformations) > 4 || len(rule.Variables) > 4 {
			return reject(modtrust.PackageLimitExceeded, "module rule expression exceeds its budget")
		}
		if strings.EqualFold(strings.TrimSpace(rule.Operator.Type), "rx") {
			expression, err := syntax.Parse(rule.Operator.Argument, syntax.Perl)
			if err != nil {
				return reject(modtrust.Incompatible, "invalid module regular expression")
			}
			if regexCost(expression) > 1024 {
				return reject(modtrust.PackageLimitExceeded, "module regular expression exceeds its complexity budget")
			}
		}
		for _, variable := range rule.Variables {
			name := strings.ToUpper(variable.Name)
			if (name != "REQUEST_METHOD" && name != "REQUEST_FILENAME") || variable.Key != "" || len(variable.Exclude) != 0 || variable.Count {
				return reject(modtrust.Incompatible, "module rules can inspect only the request method and path")
			}
		}
		if err := checkRules(rule.Children, depth+1, remaining, seen); err != nil {
			return err
		}
	}
	return nil
}

func regexCost(expression *syntax.Regexp) int {
	cost := 1 + len(expression.Rune)
	for _, child := range expression.Sub {
		cost += regexCost(child)
		if cost > 1024 {
			return 1025
		}
	}
	if expression.Op == syntax.OpRepeat {
		cost *= max(1, expression.Min+1, expression.Max)
	}
	return min(cost, 1025)
}

type runtimeGuard struct {
	verifier     *modtrust.Verifier
	policy       *modtrust.Snapshot
	clock        func() modtrust.Clock
	lower, until time.Time
	started      time.Time
	disabled     atomic.Bool
	report       func(error)
}

func (guard *runtimeGuard) ready() bool {
	if guard.disabled.Load() {
		return false
	}
	clock := guard.clock()
	if clock.LowerBound.Before(guard.lower) {
		clock.LowerBound = guard.lower
	}
	elapsed := clock.Now.Sub(guard.started)
	wallElapsed := clock.Now.Round(0).Sub(guard.started.Round(0))
	drift := elapsed - wallElapsed
	var err error
	if elapsed < 0 || drift > 5*time.Second || drift < -5*time.Second {
		err = reject(modtrust.ClockUntrusted, "system clock jumped during the module runtime generation")
	} else {
		monotonicNow := guard.started.Round(0).Add(elapsed)
		if clock.Now.Before(monotonicNow) {
			clock.Now = monotonicNow
		}
		err = guard.verifier.CheckPolicy(guard.policy, clock)
	}
	if err == nil && clock.Now.After(guard.until) {
		err = reject(modtrust.CertExpired, "active module publisher certificate expired")
	}
	if err != nil && guard.disabled.CompareAndSwap(false, true) && guard.report != nil {
		guard.report(err)
	}
	return err == nil && !guard.disabled.Load()
}

type ruleModule struct {
	compiledRules
	guard    *runtimeGuard
	bindings []Binding
	source   string
}

func (module ruleModule) Name() string { return module.manifest.Name }

func (module ruleModule) Inspect(ctx context.Context, request *core.RequestContext) core.Decision {
	clean := core.Decision{Action: core.ActionAllow, Module: module.Name()}
	if request == nil || (ctx != nil && ctx.Err() != nil) || !module.guard.ready() {
		return clean
	}
	permission := module.manifest.Permissions[0]
	binding := Binding{Zone: request.Zone}
	if permission.Scope == "hostname" {
		binding.Host = request.Host
	}
	if !slices.Contains(module.bindings, binding) {
		return clean
	}
	budget := min(8192, int(permission.Constraints.MaxBytes))
	method := request.Method[:min(len(request.Method), budget)]
	path := request.Path[:min(len(request.Path), budget-len(method))]
	result := module.engine.Evaluate(&core.RequestContext{Method: method, Path: path,
		RuleExcepted: func(_, rule string) bool {
			return request.RuleExcepted != nil && request.RuleExcepted(module.Name(), rule)
		}})
	var matches []string
	score := 0
	for _, id := range result.MatchedRules {
		if points := module.scores[id]; points > 0 {
			matches = append(matches, id)
			score += points
		}
	}
	if score == 0 {
		return clean
	}
	return core.Decision{Action: core.ActionLog, Module: module.Name(), Source: module.source,
		RuleID: strings.Join(matches, ","), Score: 10 * min(score, 4), Reason: "signed module rule score"}
}
