package core

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/decoy"
)

func (site Site) ValidateDecoy() error {
	if site.Decoy == nil {
		return nil
	}
	if err := site.Decoy.Validate(); err != nil {
		return fmt.Errorf("site %q: %w", site.Host, err)
	}
	if site.Decoy.Mode != decoy.Active {
		return nil
	}
	for _, entry := range site.Decoy.Entries {
		if site.DecoyPathOwned(entry.Path, true) {
			return fmt.Errorf("site %q, path %q: %w", site.Host, entry.Path, decoy.ErrConflict)
		}
	}
	return nil
}

func (site Site) DecoyPathOwned(path string, active bool) bool {
	if strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		return true
	}
	if site.Root != "" || site.Return != nil || len(site.Rewrites) > 0 {
		return true
	}
	catchAll := site.Upstream != "" || len(site.Upstreams) > 0
	serverAccess := site.AuthBasic != nil || len(site.AccessRules) > 0
	serverLimits := site.LimitReq != nil || site.LimitConn != nil
	serverPolicy := serverAccess || serverLimits || len(site.ErrorPages) > 0
	if active && (catchAll || serverPolicy) {
		return true
	}
	for _, location := range site.Locations {
		switch location.Modifier {
		case "=":
			if path == location.Path {
				return true
			}
		case "", "^~":
			if strings.HasPrefix(path, location.Path) {
				return true
			}
		case "~", "~*":
			pattern := location.Path
			if location.Modifier == "~*" {
				pattern = "(?i)" + pattern
			}
			expression, err := regexp.Compile(pattern)
			if err != nil || expression.MatchString(path) {
				return true
			}
		default:
			return true
		}
	}
	return false
}
