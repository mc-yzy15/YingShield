package config

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/decoy"
)

func ignoreDecoyField(node *schemaNode, key string) bool {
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

func (c *Config) DecoyOverrides() bool { return c.decoyOverrides }

func (c *Config) applyDecoyPresets() {
	if c.Decoy != nil && !c.decoyOverrides {
		c.Decoy.Receiver = presetReceiver(c.Decoy.Receiver)
	}
	for zoneIndex := range c.Zones {
		for siteIndex := range c.Zones[zoneIndex].Sites {
			site := &c.Zones[zoneIndex].Sites[siteIndex]
			if site.Decoy == nil || (c.decoyOverrides && site.Decoy.Preset == "") {
				continue
			}
			settings := *site.Decoy
			if settings.Preset == "" {
				settings.Preset = decoy.StandardPreset
			}
			settings.Entries = nil
			if settings.Enabled() {
				settings.Entries = settings.Preset.Entries()
			}
			site.Decoy = &settings
		}
	}
}

func presetReceiver(receiver decoy.ReceiverConfig) decoy.ReceiverConfig {
	return decoy.ReceiverConfig{Enabled: receiver.Enabled, Confirmed: receiver.Confirmed, Host: receiver.Host}
}

func (c *Config) storeDecoyPresets() {
	if c.decoyOverrides {
		return
	}
	if c.Decoy != nil {
		settings := *c.Decoy
		settings.Receiver = presetReceiver(settings.Receiver)
		c.Decoy = &settings
	}
	c.Zones = slices.Clone(c.Zones)
	for zoneIndex := range c.Zones {
		zone := &c.Zones[zoneIndex]
		zone.Sites = slices.Clone(zone.Sites)
		for siteIndex := range zone.Sites {
			site := &zone.Sites[siteIndex]
			if site.Decoy != nil {
				settings := *site.Decoy
				settings.Entries = nil
				site.Decoy = &settings
			}
		}
	}
}

func (c *Config) DecoyReceiver() decoy.ReceiverConfig {
	if c.Decoy == nil {
		return decoy.ReceiverConfig{}
	}
	return c.Decoy.Receiver
}

func (c *Config) validateDecoyReceiver(listenHost string) error {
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
		if receiver.TLSTerminated && !isLoopbackListenHost(listenHost) {
			return errors.New("decoy receiver external TLS termination requires a loopback listen address")
		}
		if !receiver.TLSTerminated && c.TLSListen == "" {
			return errors.New("decoy receiver requires HTTPS")
		}
	}
	found := false
	for _, zone := range c.Zones {
		for _, site := range zone.Sites {
			ownsReceiver := receiver.Enabled && site.Host == receiver.Host
			if ownsReceiver {
				found = true
				if receiver.Path != "" && site.DecoyPathOwned(receiver.Path, true) {
					return decoy.ErrConflict
				}
			}
			if site.Decoy == nil || !site.Decoy.Enabled() {
				continue
			}
			for _, entry := range site.Decoy.Entries {
				if ownsReceiver && entry.Path == receiver.Path {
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
