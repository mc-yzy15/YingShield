package decoy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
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
	Mode      Mode    `json:"mode,omitempty"`
	Preset    Preset  `json:"preset,omitempty"`
	Confirmed bool    `json:"confirmed,omitempty"`
	Entries   []Entry `json:"entries,omitempty"`
}

type Entry struct {
	Path       string `json:"path"`
	TemplateID string `json:"template_id"`
	Kind       string `json:"kind,omitempty"`
}

const (
	CanaryKind     = "canary"
	ReceiverPrefix = "/_ys/canary/"
)

type InstanceConfig struct {
	SchemaVersion int            `json:"schema_version"`
	Receiver      ReceiverConfig `json:"receiver,omitempty"`
}

type ReceiverConfig struct {
	Enabled       bool   `json:"enabled,omitempty"`
	Confirmed     bool   `json:"confirmed,omitempty"`
	Host          string `json:"host,omitempty"`
	Path          string `json:"path,omitempty"`
	Port          int    `json:"port,omitempty"`
	Exposure      string `json:"exposure,omitempty"`
	TLSTerminated bool   `json:"tls_terminated,omitempty"`
}

func (cfg InstanceConfig) Validate() error {
	if cfg.SchemaVersion != 1 {
		return errors.New("decoy schema_version must be 1")
	}
	return cfg.Receiver.Validate()
}

func (cfg ReceiverConfig) Validate() error {
	if cfg.Path != "" && !exactPath(cfg.Path) {
		return errors.New("decoy receiver requires an exact path")
	}
	if cfg.Port < 0 || cfg.Port > 65535 || (cfg.Exposure != "" && cfg.Exposure != "private" && cfg.Exposure != "public") {
		return errors.New("invalid decoy receiver port or exposure")
	}
	if cfg.Enabled && (!cfg.Confirmed || cfg.Host == "") {
		return errors.New("enabled decoy receiver requires a host and confirmed route ownership")
	}
	return nil
}

func (cfg ReceiverConfig) URL(receiverPath string) string {
	host := cfg.Host
	if cfg.Port != 0 && cfg.Port != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	}
	return (&url.URL{Scheme: "https", Host: host, Path: receiverPath}).String()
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
