package examples

import (
	"path/filepath"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
)

// TestExampleConfigsLoad loads every shipped example through the real
// config loader, so schema or validation changes that would break an
// example fail CI instead of surprising a new operator.
func TestExampleConfigsLoad(t *testing.T) {
	cases := []struct {
		file      string
		wantLevel core.ProtectionLevel
		wantSites int
	}{
		{"minimal.json", core.LevelMedium, 2},
		{"behind-nginx.json", core.LevelHigh, 3},
		{"under-attack.json", core.LevelUnderAttack, 2},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			cfg, err := config.Load(filepath.Join(".", tc.file))
			if err != nil {
				t.Fatalf("config.Load(%s): %v", tc.file, err)
			}
			if cfg.Level != tc.wantLevel {
				t.Errorf("level = %q, want %q", cfg.Level, tc.wantLevel)
			}
			if len(cfg.Zones) != 1 {
				t.Fatalf("zones = %d, want 1", len(cfg.Zones))
			}
			if got := len(cfg.Zones[0].Sites); got != tc.wantSites {
				t.Errorf("sites = %d, want %d", got, tc.wantSites)
			}
			if cfg.Listen == "" || cfg.PanelListen == "" || cfg.Listen == cfg.PanelListen {
				t.Errorf("listen=%q panel_listen=%q must be set and differ", cfg.Listen, cfg.PanelListen)
			}
		})
	}
}
