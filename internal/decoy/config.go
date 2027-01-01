package decoy

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/mc-yzy15/YingShield/decoyplugin"
)

type Mode string

const (
	Off     Mode = "off"
	Observe Mode = "observe"
	Active  Mode = "active"
)

var ErrConflict = errors.New("decoy path conflicts with real routing")

type Preset string

const (
	StandardPreset Preset = "standard"
	CanaryPreset   Preset = "canary"
)

func (preset Preset) Entries() []Entry {
	switch preset {
	case "", StandardPreset:
		return []Entry{{Path: "/api/ai-tools", TemplateID: "ai-tools-v1"}}
	case CanaryPreset:
		return []Entry{{Path: "/catalog", TemplateID: "ai-tools-v1", Kind: CanaryKind}}
	default:
		return nil
	}
}

type Config struct {
	Mode      Mode   `json:"mode,omitempty"`
	Preset    Preset `json:"preset,omitempty"`
	Confirmed bool   `json:"confirmed,omitempty"`
	decoyplugin.SiteFields
	Entries []Entry `json:"-"`
}

type Entry = decoyplugin.Route

const (
	CanaryKind     = decoyplugin.CanaryKind
	ReceiverPrefix = "/_ys/canary/"
)

type InstanceConfig struct {
	SchemaVersion int            `json:"schema_version"`
	Receiver      ReceiverConfig `json:"receiver,omitempty"`
}

type ReceiverConfig struct {
	Enabled   bool   `json:"enabled,omitempty"`
	Confirmed bool   `json:"confirmed,omitempty"`
	Host      string `json:"host,omitempty"`
	decoyplugin.ReceiverFields
	Plan decoyplugin.ReceiverPlan `json:"-"`
}

func (cfg InstanceConfig) Validate() error {
	if cfg.SchemaVersion != 1 {
		return errors.New("decoy schema_version must be 1")
	}
	return cfg.Receiver.Validate()
}

func (cfg ReceiverConfig) Validate() error {
	if cfg.Plan.Path != "" && !exactPath(cfg.Plan.Path) {
		return errors.New("resolved decoy receiver requires an exact path")
	}
	if cfg.Enabled && (!cfg.Confirmed || cfg.Host == "") {
		return errors.New("enabled decoy receiver requires a host and confirmed route ownership")
	}
	return nil
}

func (cfg ReceiverConfig) URL(receiverPath string) string {
	if cfg.Plan.Endpoint != nil {
		return cfg.Plan.Endpoint(receiverPath)
	}
	return (&url.URL{Scheme: "https", Host: cfg.Host, Path: receiverPath}).String()
}

func (cfg ReceiverConfig) RoutePath(store *Canaries) string {
	if cfg.Plan.Path != "" {
		return cfg.Plan.Path
	}
	return store.ReceiverPath()
}

func (cfg Config) Enabled() bool { return cfg.Mode == Observe || cfg.Mode == Active }

func (cfg Config) Validate() error {
	if cfg.Preset != "" && cfg.Preset != StandardPreset && cfg.Preset != CanaryPreset {
		return errors.New("invalid decoy preset")
	}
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
		if entry.Kind != "" && entry.Kind != "endpoint" && entry.Kind != CanaryKind {
			return fmt.Errorf("decoy entries[%d]: unknown kind", index)
		}
		if !exactPath(entry.Path) {
			return fmt.Errorf("decoy entries[%d]: expected an unambiguous exact path (max 256 bytes)", index)
		}
		if seen[entry.Path] {
			return fmt.Errorf("decoy entries[%d]: duplicate path", index)
		}
		seen[entry.Path] = true
		if _, err := RouteTemplate(entry); err != nil {
			return fmt.Errorf("decoy route %d: %w", index, err)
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
