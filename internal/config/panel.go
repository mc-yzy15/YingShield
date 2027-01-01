package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// PanelSite is one protected hostname as shown in the panel.
type PanelSite struct {
	Host     string `json:"host"`
	Upstream string `json:"upstream"`
}

// PanelSnapshot is the Community Edition coarse configuration as
// shown and edited in the panel. It deliberately carries no secrets
// (challenge secret, panel token and cloud API key stay in the
// config file and are never rendered or accepted here) and no
// fine-grained knobs: only the presets Community Edition exposes.
type PanelSnapshot struct {
	// Configured reports whether a config store is wired. When
	// false the panel is read-only and says so.
	Configured bool `json:"configured"`
	// Level is the coarse protection level:
	// low / medium / high / under_attack.
	Level string `json:"level"`
	// Ruleset is the coarse ruleset preset: filtered / off.
	Ruleset string `json:"ruleset"`
	// Zone is the single Community Edition zone.
	Zone string `json:"zone"`
	// Sites are the protected hostnames (at most MaxSites).
	Sites []PanelSite `json:"sites"`
	// MaxSites is the Community Edition hostname cap (10).
	MaxSites int `json:"max_sites"`
	// AI coarse preset.
	AIEnabled         bool   `json:"ai_enabled"`
	AIMode            string `json:"ai_mode"` // off / local / cloud
	AIModelTier       string `json:"ai_model_tier"`
	EndpointDiscovery bool   `json:"endpoint_discovery"`
	UnknownAPIPolicy  string `json:"unknown_api_policy"`
	// BodyInspectLimitKB bounds inspected request-body size.
	BodyInspectLimitKB   int  `json:"body_inspect_limit_kb"`
	StrictBodyInspection bool `json:"strict_body_inspection"`
	// TrustProxy / TrustedProxyHops: X-Forwarded-For handling.
	// GeoProvider is the attack-map data source preset:
	// offline / off / ipinfo / freeipapi / dkly. The API key
	// itself never reaches the panel.
	GeoProvider      string `json:"geo_provider"`
	TrustProxy       bool   `json:"trust_proxy"`
	TrustedProxyHops int    `json:"trusted_proxy_hops"`
	// Warnings are Community-limit rejections from config load
	// (over-limit entries dropped individually; existing
	// protection kept running).
	Warnings []string `json:"warnings,omitempty"`
}

// PanelPatch is one coarse configuration change from the panel.
// Pointer fields distinguish "leave unchanged" from a zero value.
// Only the fields Community Edition exposes exist here; anything
// else in a request body is rejected as an unknown field.
type PanelPatch struct {
	Level                *string      `json:"level,omitempty"`
	Ruleset              *string      `json:"ruleset,omitempty"`
	Zone                 *string      `json:"zone,omitempty"`
	Sites                *[]PanelSite `json:"sites,omitempty"`
	AIEnabled            *bool        `json:"ai_enabled,omitempty"`
	AIMode               *string      `json:"ai_mode,omitempty"`
	AIModelTier          *string      `json:"ai_model_tier,omitempty"`
	EndpointDiscovery    *bool        `json:"endpoint_discovery,omitempty"`
	UnknownAPIPolicy     *string      `json:"unknown_api_policy,omitempty"`
	BodyInspectLimitKB   *int         `json:"body_inspect_limit_kb,omitempty"`
	StrictBodyInspection *bool        `json:"strict_body_inspection,omitempty"`
	TrustProxy           *bool        `json:"trust_proxy,omitempty"`
	TrustedProxyHops     *int         `json:"trusted_proxy_hops,omitempty"`
}

// PanelView renders the coarse, secret-free panel view of cfg from
// the config schema, filling the same defaults normalize would
// without mutating cfg, so an unvalidated zero field never displays
// as a plausible preset.
func PanelView(cfg *Config) PanelSnapshot {
	if cfg == nil {
		cfg = Defaults()
	}
	copyCfg := *cfg
	schemaNormalizeFields(reflect.ValueOf(&copyCfg).Elem(), configSchema, false)
	if copyCfg.TrustProxy && copyCfg.TrustedProxyHops == 0 {
		copyCfg.TrustedProxyHops = DefaultTrustedProxyHops
	}
	snap := PanelSnapshot{
		Configured: true,
		Sites:      []PanelSite{},
		MaxSites:   MaxSites,
		Warnings:   append([]string(nil), copyCfg.Warnings...),
	}
	fillPanelSnapshot(reflect.ValueOf(copyCfg), &snap)
	if len(copyCfg.Zones) > 0 {
		snap.Zone = copyCfg.Zones[0].Zone
		for _, site := range copyCfg.Zones[0].Sites {
			snap.Sites = append(snap.Sites, PanelSite{Host: site.Host, Upstream: site.Upstream})
		}
	}
	return snap
}

// fillPanelSnapshot copies every schema field tagged with a panel key
// into the matching PanelSnapshot field (by JSON name), including the
// clamp rule for bounded display values.
func fillPanelSnapshot(root reflect.Value, snap *PanelSnapshot) {
	pv := reflect.ValueOf(snap).Elem()
	pt := pv.Type()
	for i := 0; i < pt.NumField(); i++ {
		key, _, _ := strings.Cut(pt.Field(i).Tag.Get("json"), ",")
		sf := schemaPanels[key]
		if sf == nil {
			continue
		}
		src := schemaValue(fieldByIndex(root, sf.fullIndex, false))
		if !src.IsValid() {
			continue
		}
		dst := pv.Field(i)
		switch dst.Kind() {
		case reflect.String:
			if src.Kind() == reflect.String {
				dst.SetString(src.String())
			}
		case reflect.Bool:
			if src.Kind() == reflect.Bool {
				dst.SetBool(src.Bool())
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if src.Kind() >= reflect.Int && src.Kind() <= reflect.Int64 {
				n := src.Int()
				if sf.meta.clamp {
					n = clampPanelInt(n, sf.meta)
				}
				dst.SetInt(n)
			}
		}
	}
}

func clampPanelInt(n int64, meta fieldMeta) int64 {
	if meta.max != nil && n > *meta.max {
		return *meta.max
	}
	if meta.min != nil && n < *meta.min {
		if meta.hasDefault {
			if d, err := strconv.ParseInt(meta.defaultVal, 10, 64); err == nil {
				return d
			}
		}
		return *meta.min
	}
	return n
}

// ValidatePatch allowlists the coarse Community Edition presets
// using the config schema. Fine-grained values are not merely hidden
// in the UI; they cannot be expressed in a patch at all. The patch is
// normalized in place (lowercase/trimmed enums, canonical zone/site
// spellings).
func ValidatePatch(p *PanelPatch) error {
	if p == nil {
		return nil
	}
	pv := reflect.ValueOf(p).Elem()
	pt := pv.Type()
	for i := 0; i < pt.NumField(); i++ {
		pf := pt.Field(i)
		key, _, _ := strings.Cut(pf.Tag.Get("json"), ",")
		if key == "zone" || key == "sites" {
			continue
		}
		field := pv.Field(i)
		if field.IsNil() {
			continue
		}
		sf := schemaPanels[key]
		if sf == nil {
			return fmt.Errorf("config: unknown panel patch field %q", key)
		}
		elem := field.Elem()
		normalizePatchScalar(elem, sf.meta)
		if err := validateSchemaScalar(key, elem, sf.meta); err != nil {
			return err
		}
	}
	if p.Zone != nil {
		*p.Zone = strings.ToLower(strings.TrimSpace(*p.Zone))
		if strings.Contains(*p.Zone, "*") {
			return fmt.Errorf("wildcard zone requires a commercial edition")
		}
		if len(*p.Zone) > 255 {
			return fmt.Errorf("zone name too long")
		}
	}
	if p.Sites != nil {
		if len(*p.Sites) > MaxSites {
			// Over-limit creation is rejected as a whole patch;
			// the existing sites keep working untouched.
			return fmt.Errorf("community edition allows at most %d hostnames; the new site was not added and existing sites are unchanged (more hostnames require a commercial edition)", MaxSites)
		}
		for i, s := range *p.Sites {
			host := strings.ToLower(strings.TrimSpace(s.Host))
			upstream := strings.TrimSpace(s.Upstream)
			if strings.Contains(host, "*") {
				return fmt.Errorf("wildcard site %q requires a commercial edition", host)
			}
			if host == "" || len(host) > 255 {
				return fmt.Errorf("site %d: invalid host", i+1)
			}
			if upstream == "" || len(upstream) > 512 {
				return fmt.Errorf("site %d: invalid upstream", i+1)
			}
			(*p.Sites)[i] = PanelSite{Host: host, Upstream: upstream}
		}
	}
	return nil
}

// ApplyPatch merges a validated panel patch into a copy of base,
// runs the full config validation (Community Edition limits
// included), and returns the merged config. base is never mutated.
func ApplyPatch(base *Config, patch PanelPatch) (*Config, error) {
	if base == nil {
		return nil, fmt.Errorf("config: nil base config")
	}
	if err := ValidatePatch(&patch); err != nil {
		return nil, err
	}
	merged, err := base.CopyForEdit()
	if err != nil {
		return nil, err
	}
	// Load-time warnings described entries dropped from the old
	// file; the written file contains only the merged config, so
	// they do not carry over.
	merged.Warnings = nil
	applyPanelPatch(reflect.ValueOf(merged).Elem(), patch)
	if patch.Zone != nil || patch.Sites != nil {
		if err := mergeZoneSites(merged, patch); err != nil {
			return nil, err
		}
	}
	if patch.TrustProxy != nil && !*patch.TrustProxy {
		// Turning trust off is the operator's explicit intent; a
		// hop count carried along by the form is stale, and
		// config.Validate would reject hops>0 with trust off as a
		// silently ignored setting. Zero it so the saved file says
		// exactly what will run. (A hops-only patch while trust is
		// already off still fails Validate, honestly.)
		merged.TrustProxy = false
		merged.TrustedProxyHops = 0
	}
	if err := merged.Validate(); err != nil {
		return nil, err
	}
	return merged, nil
}

func (base *Config) CopyForEdit() (*Config, error) {
	copy := *base
	zones, err := json.Marshal(base.Zones)
	if err != nil {
		return nil, fmt.Errorf("cannot copy configured zones")
	}
	copy.Zones = nil
	if err := json.Unmarshal(zones, &copy.Zones); err != nil {
		return nil, fmt.Errorf("cannot copy configured zones")
	}
	return &copy, nil
}

// applyPanelPatch copies every non-nil scalar patch field into the
// matching schema field of root (Config). Zone/sites are handled
// separately because they translate into Zones[0].
func applyPanelPatch(root reflect.Value, patch PanelPatch) {
	pv := reflect.ValueOf(patch)
	pt := pv.Type()
	for i := 0; i < pt.NumField(); i++ {
		pf := pt.Field(i)
		key, _, _ := strings.Cut(pf.Tag.Get("json"), ",")
		if key == "zone" || key == "sites" {
			continue
		}
		sf := schemaPanels[key]
		if sf == nil {
			continue
		}
		src := pv.Field(i)
		if src.IsNil() {
			continue
		}
		dst := fieldByIndex(root, sf.fullIndex, false)
		if !dst.IsValid() {
			continue
		}
		sv := schemaValue(src)
		switch dst.Kind() {
		case reflect.String:
			dst.SetString(sv.String())
		case reflect.Bool:
			dst.SetBool(sv.Bool())
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			dst.SetInt(sv.Int())
		}
	}
}

// mergeZoneSites handles the zone/hostname part of a patch.
// Community Edition has exactly one zone, so the patch addresses
// that zone: renaming it keeps its sites (Validate then rejects
// hosts that fall outside the new zone), a sites list replaces the
// zone's hostnames wholesale (the panel always sends the full
// list), and clearing the zone together with an empty sites list
// removes protection for the zone entirely.
func mergeZoneSites(cfg *Config, patch PanelPatch) error {
	zone := ""
	if len(cfg.Zones) > 0 {
		zone = cfg.Zones[0].Zone
	}
	if patch.Zone != nil {
		zone = strings.TrimSpace(*patch.Zone)
	}
	var sites []core.Site
	if patch.Sites != nil {
		existing := make(map[string]core.Site)
		if len(cfg.Zones) > 0 {
			for _, site := range cfg.Zones[0].Sites {
				existing[site.Host] = site
			}
		}
		sites = make([]core.Site, 0, len(*patch.Sites))
		for _, s := range *patch.Sites {
			site := existing[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Host)), ".")]
			site.Host, site.Upstream = s.Host, s.Upstream
			sites = append(sites, site)
		}
	} else if len(cfg.Zones) > 0 {
		sites = cfg.Zones[0].Sites
	}
	if zone == "" {
		if len(sites) > 0 {
			return fmt.Errorf("set a zone before adding sites: hostnames must belong to the protected zone")
		}
		cfg.Zones = nil
		return nil
	}
	cfg.Zones = []core.ZoneConfig{{Zone: zone, Sites: sites}}
	return nil
}
