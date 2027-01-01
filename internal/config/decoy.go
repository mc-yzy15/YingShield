package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/decoy"
)

func isDecoyTuningField(node *schemaNode, key string) bool {
	if node == nil {
		return false
	}
	switch node.typ {
	case reflect.TypeFor[decoy.Config]():
		return key == "entries"
	case reflect.TypeFor[decoy.ReceiverConfig]():
		return key == "path" || key == "port" || key == "exposure" || key == "tls_terminated"
	}
	return false
}

func (c *Config) DecoyTuning() decoyplugin.DecoyTuningProvider { return c.decoyTuning }

func (c *Config) resolveDecoys() error {
	if c.Decoy != nil {
		c.Decoy.Receiver.Plan = decoyplugin.ReceiverPlan{}
		if c.Decoy.Receiver.ReceiverFields.Present() {
			if c.decoyTuning == nil {
				return fmt.Errorf("decoy.receiver: %w", decoyplugin.ErrCommercialRequired)
			}
			input := c.DecoyReceiverInput()
			for _, field := range []struct {
				name string
				data json.RawMessage
			}{
				{"path", input.Path}, {"port", input.Port}, {"exposure", input.Exposure}, {"tls_terminated", input.TLSTerminated},
			} {
				if err := checkTuningValue("$.decoy.receiver."+field.name, field.data, 4); err != nil {
					return err
				}
			}
			plan, err := c.decoyTuning.ResolveReceiver(input)
			if err != nil {
				return fmt.Errorf("decoy.receiver: %w", err)
			}
			c.Decoy.Receiver.Plan = plan
		}
	}
	for zoneIndex := range c.Zones {
		for siteIndex := range c.Zones[zoneIndex].Sites {
			site := &c.Zones[zoneIndex].Sites[siteIndex]
			if site.Decoy == nil {
				continue
			}
			settings := *site.Decoy
			if settings.EntryList == nil && settings.Preset == "" {
				settings.Preset = decoy.StandardPreset
			}
			var routes []decoy.Entry
			if settings.EntryList != nil {
				if c.decoyTuning == nil {
					return fmt.Errorf("site %q decoy.entries: %w", site.Host, decoyplugin.ErrCommercialRequired)
				}
				field := fmt.Sprintf("$.zones[%d].sites[%d].decoy.entries", zoneIndex, siteIndex)
				if err := checkTuningValue(field, settings.EntryList, 7); err != nil {
					return err
				}
				var err error
				routes, err = c.decoyTuning.ResolveSite(decoyplugin.SiteInput{
					Zone: c.Zones[zoneIndex].Zone, Host: site.Host, Mode: string(settings.Mode),
					Preset: string(settings.Preset), Confirmed: settings.Confirmed,
					SiteFields: decoyplugin.SiteFields{EntryList: slices.Clone(settings.EntryList)},
				})
				if err != nil {
					return fmt.Errorf("site %q decoy.entries: %w", site.Host, err)
				}
			}
			settings.Entries = nil
			if settings.Enabled() {
				if routes == nil {
					routes = settings.Preset.Entries()
				}
				settings.Entries = slices.Clone(routes)
			}
			site.Decoy = &settings
		}
	}
	return nil
}

func (c *Config) DecoyReceiver() decoy.ReceiverConfig {
	if c.Decoy == nil {
		return decoy.ReceiverConfig{}
	}
	return c.Decoy.Receiver
}

func (c *Config) DecoyReceiverInput() decoyplugin.ReceiverInput {
	receiver := c.DecoyReceiver()
	return decoyplugin.ReceiverInput{Host: receiver.Host, Listen: c.Listen, TLSListen: c.TLSListen,
		Enabled: receiver.Enabled, Confirmed: receiver.Confirmed,
		ReceiverFields: decoyplugin.ReceiverFields{
			Path: slices.Clone(receiver.Path), Port: slices.Clone(receiver.Port),
			Exposure: slices.Clone(receiver.Exposure), TLSTerminated: slices.Clone(receiver.TLSTerminated),
		}}
}

func (c *Config) validateDecoyReceiver() error {
	if c.Decoy != nil {
		if err := c.Decoy.Validate(); err != nil {
			return err
		}
	}
	receiver := c.DecoyReceiver()
	if receiver.Enabled {
		_, ipErr := netip.ParseAddr(receiver.Host)
		if c.StateDir == "-" || ipErr == nil || !strings.Contains(receiver.Host, ".") {
			return errors.New("decoy receiver requires persistent state_dir and a configured site FQDN")
		}
		if receiver.Plan.AcceptTransport == nil && c.TLSListen == "" {
			return errors.New("decoy receiver requires HTTPS")
		}
	}
	found := false
	for _, zone := range c.Zones {
		for _, site := range zone.Sites {
			ownsReceiver := receiver.Enabled && site.Host == receiver.Host
			if ownsReceiver {
				found = true
				if receiver.Plan.Path != "" && site.DecoyPathOwned(receiver.Plan.Path, true) {
					return decoy.ErrConflict
				}
			}
			if site.Decoy == nil || !site.Decoy.Enabled() {
				continue
			}
			for _, entry := range site.Decoy.Entries {
				if ownsReceiver && entry.Path == receiver.Plan.Path {
					return decoy.ErrConflict
				}
				if site.Decoy.Mode == decoy.Active && entry.Kind == decoy.CanaryKind && !receiver.Enabled {
					return errors.New("active Canary template requires an enabled decoy receiver")
				}
			}
		}
	}
	if receiver.Enabled && !found {
		return errors.New("decoy receiver host must be a configured site")
	}
	return nil
}
