package config

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

type RuleException struct {
	RuleID      string `json:"rule_id"`
	PathPattern string `json:"path_pattern"`
}

var exceptionRuleID = regexp.MustCompile(`^(YS-R-[0-9]{3}|[0-9]{6})$`)
var exceptionPath = regexp.MustCompile(`^/[A-Za-z0-9_./~-]*$`)

func validateRuleExceptions(exceptions []RuleException) error {
	if len(exceptions) > 128 {
		return fmt.Errorf("config: rule_exceptions is limited to 128 entries")
	}
	for index, exception := range exceptions {
		pattern := exception.PathPattern
		base := strings.TrimSuffix(pattern, "/*")
		if !exceptionRuleID.MatchString(exception.RuleID) || len(pattern) > 256 ||
			!exceptionPath.MatchString(base) || path.Clean(base) != base {
			return fmt.Errorf("config: invalid rule_exceptions[%d]: use a single rule ID and a canonical literal path or a non-root path ending in /*", index)
		}
	}
	return nil
}

func (e RuleException) MatchesPath(requestPath string) bool {
	if !strings.HasSuffix(e.PathPattern, "/*") {
		return requestPath == e.PathPattern
	}
	name, ok := strings.CutPrefix(requestPath, strings.TrimSuffix(e.PathPattern, "*"))
	return ok && name != "" && name != "." && name != ".." && exceptionPath.MatchString("/"+name) && !strings.Contains(name, "/")
}
