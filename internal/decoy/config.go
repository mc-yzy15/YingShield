package decoy

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

type Mode string

const (
	Off     Mode = "off"
	Observe Mode = "observe"
	Active  Mode = "active"
)

var ErrConflict = errors.New("decoy path conflicts with real routing")

type Config struct {
	Mode      Mode    `json:"mode,omitempty"`
	Confirmed bool    `json:"confirmed,omitempty"`
	Entries   []Entry `json:"entries,omitempty"`
}

type Entry struct {
	Path       string `json:"path"`
	TemplateID string `json:"template_id"`
}

func (cfg Config) Enabled() bool { return cfg.Mode == Observe || cfg.Mode == Active }

func (cfg Config) Validate() error {
	switch cfg.Mode {
	case "", Off, Observe, Active:
	default:
		return errors.New("invalid decoy mode: expected off, observe or active")
	}
	if cfg.Mode == Active && !cfg.Confirmed {
		return errors.New("active decoy requires confirmed route ownership")
	}
	if len(cfg.Entries) > 8 || (cfg.Enabled() && len(cfg.Entries) == 0) {
		return errors.New("decoy allows at most 8 entries and requires at least one when enabled")
	}
	seen := make(map[string]bool, len(cfg.Entries))
	for index, entry := range cfg.Entries {
		if !exactPath(entry.Path) {
			return fmt.Errorf("decoy entries[%d]: expected an unambiguous exact path (max 256 bytes)", index)
		}
		if seen[entry.Path] {
			return fmt.Errorf("decoy entries[%d]: duplicate path", index)
		}
		seen[entry.Path] = true
		if _, ok := Builtin(entry.TemplateID); !ok {
			return fmt.Errorf("decoy entries[%d]: unknown template_id", index)
		}
	}
	return nil
}

func exactPath(value string) bool {
	if len(value) < 2 || len(value) > 256 || value[0] != '/' {
		return false
	}
	for _, char := range value {
		letter := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
		digit := char >= '0' && char <= '9'
		if !letter && !digit && !strings.ContainsRune("/._~-", char) {
			return false
		}
	}
	return path.Clean(value) == strings.TrimSuffix(value, "/")
}
