package main

import (
	"errors"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/proxy"
)

type securityPanel struct {
	runtime  *runtime
	config   *configStore
	cfg      *config.Config
	health   *proxy.Handler
	canaries *decoy.Canaries
	modules  modstate.Store
	running  modstate.Runtime
}

func (adapter securityPanel) ModuleStatus() panel.SignedModulesView {
	loaded, err := adapter.modules.Load()
	var running []modstate.Release
	if adapter.running.Enabled() {
		running = adapter.running.Status.Active
	}
	problem := panel.FeatureProblem(err)
	if problem == "" && len(loaded.Status.Active) != 0 && len(running) == 0 {
		problem = panel.FeatureProblem(panel.FeaturePending)
	}
	return panel.SignedModulesView{Status: loaded.Status, Running: running,
		Writable: adapter.config != nil && adapter.runtime.state.lease != nil && loaded.Status.Trust == modtrust.Wired,
		Problem:  problem}
}

func (adapter securityPanel) ImportModule(pack, policy io.Reader) error {
	return adapter.mutateModules("import", func(store modstate.Store) error {
		_, err := store.Import(pack, policy)
		return err
	})
}

func (adapter securityPanel) ImportRevocation(bundle io.Reader) error {
	return adapter.mutateModules("revoke-import", func(store modstate.Store) error {
		return store.ImportRevocation(bundle)
	})
}

func (adapter securityPanel) ChangeModule(action, target string) error {
	return adapter.mutateModules(action, func(store modstate.Store) error {
		switch action {
		case "activate":
			return store.Activate(target)
		case "rollback":
			return store.Rollback()
		case "remove":
			return store.Remove(target)
		default:
			return modtrust.Incompatible
		}
	})
}

func (adapter securityPanel) mutateModules(action string, operation func(modstate.Store) error) error {
	if adapter.config == nil || adapter.runtime.state.lease == nil {
		return panel.FeatureReadOnly
	}
	adapter.config.mu.Lock()
	defer adapter.config.mu.Unlock()
	previous := adapter.runtime.current.Load()
	if adapter.health != previous.health {
		return panel.FeatureStale
	}
	cfg := adapter.config.cfg
	store := adapter.modules
	store.PanelLease = adapter.runtime.state.lease
	err := operation(store)
	if action == "revoke-import" && errors.Is(err, modtrust.Incompatible) {
		loaded, loadErr := store.Load()
		if loadErr != nil || loaded.Status.RevocationEpoch != previous.modules.Status.RevocationEpoch {
			previous.modules.Disable()
		}
	}
	if err != nil && action != "rollback" {
		return err
	}
	if action == "revoke-import" {
		previous.modules.Disable()
	}
	commit, reloadErr := adapter.runtime.reload(cfg)
	if reloadErr != nil {
		previous.modules.Disable()
		slog.Warn("cannot activate module state in running instance", "error", reloadErr)
		return panel.FeaturePending
	}
	commit()
	previous.modules.Disable()
	return err
}

func (adapter securityPanel) DecoyStatus() panel.DecoysView {
	canaryWritable := adapter.canaries.Writable()
	view := panel.DecoysView{Wired: true, Writable: adapter.config != nil,
		ReceiverWritable: adapter.config != nil && adapter.runtime.state.lease != nil,
		CanaryReady:      adapter.config != nil && canaryWritable && adapter.runtime.state.lease != nil}
	receiver := adapter.cfg.DecoyReceiver()
	if receiver.Enabled {
		view.ReceiverHost = receiver.Host
	}
	receiverPath, conflict := adapter.health.DecoyReceiverStatus()
	var batches []decoy.BatchStatus
	if adapter.canaries != nil {
		batches = adapter.canaries.Status(time.Now())
	}
	events := adapter.runtime.state.decoyEvents.Query(0)
	for _, zone := range adapter.cfg.Zones {
		for _, site := range zone.Sites {
			row := panel.DecoyHostView{Zone: zone.Zone, Host: site.Host, Mode: decoy.Off, Preset: decoy.StandardPreset, RouteStatus: "未启用", ReceiverStatus: "off（未开启）"}
			if site.Decoy != nil {
				row.Entries = site.Decoy.Entries
				if site.Decoy.Preset != "" {
					row.Preset = site.Decoy.Preset
				}
				if site.Decoy.Mode != "" {
					row.Mode = site.Decoy.Mode
				}
			}
			switch row.Mode {
			case decoy.Observe:
				row.RouteStatus = "仅观察，不接管路径"
			case decoy.Active:
				row.RouteStatus = "真实路由与端点清单冲突校验通过"
				if adapter.health.DecoyConflicted(site.Host) {
					row.RouteStatus = "ROUTE_CONFLICT：路径已被端点清单占用或本运行代已停用该路径"
				}
			}
			if receiver.Host == site.Host {
				row.ReceiverEnabled = receiver.Enabled
				if receiver.Enabled {
					row.ReceiverPath = receiverPath
					row.ReceiverStatus = "enabled（本机已绑定；未探测外部可达性）"
					if conflict {
						row.ReceiverStatus = "ROUTE_CONFLICT：端点清单占用接收路径，停止签发与接收"
					}
					if !canaryWritable {
						row.ReceiverStatus += " · degraded：Canary 状态不可写，停止签发与验证"
					}
				}
			}
			if controls, ok := adapter.cfg.DecoyTuning().(decoyplugin.PanelProvider); ok && view.Writable {
				input := decoyplugin.SiteInput{Zone: zone.Zone, Host: site.Host, Mode: string(row.Mode), Preset: string(row.Preset)}
				if site.Decoy != nil {
					input.Confirmed = site.Decoy.Confirmed
					input.EntryList = slices.Clone(site.Decoy.EntryList)
				}
				row.Controls = controls.DecoyControls(decoyplugin.PanelInput{SiteInput: input, Receiver: adapter.cfg.DecoyReceiverInput()})
			}
			for _, batch := range batches {
				if batch.Scope.Zone == zone.Zone && batch.Scope.Host == site.Host {
					row.Batches = append(row.Batches, batch)
				}
			}
			for index := len(events) - 1; index >= 0 && len(row.Events) < 10; index-- {
				event := events[index]
				if event.Event.Zone != zone.Zone || event.Event.Host != site.Host {
					continue
				}
				item := panelEvent(event.Event)
				item.Template, item.Source, item.ShadowScore = event.Template, event.Source, event.ShadowScore
				item.Batch, item.Fingerprint = event.Batch, event.Fingerprint
				item.Priority, item.PersistenceFailed = event.Priority, event.PersistenceFailed
				row.Events = append(row.Events, item)
			}
			view.Hosts = append(view.Hosts, row)
		}
	}
	return view
}

func (adapter securityPanel) ChangeDecoy(change panel.DecoyChange) error {
	if adapter.config == nil || adapter.config.prepare == nil {
		return panel.FeatureReadOnly
	}
	store := adapter.config
	store.mu.Lock()
	defer store.mu.Unlock()
	if adapter.health != adapter.runtime.current.Load().health {
		return panel.FeatureStale
	}
	if decoySite(store.cfg, change.Zone, change.Host) == nil {
		return panel.FeatureNotFound
	}
	if change.EntryList != nil || change.ReceiverFields.Present() {
		if store.cfg.DecoyTuning() == nil {
			return decoyplugin.ErrCommercialRequired
		}
		if (change.EntryList != nil && change.Action != "configure") || (change.ReceiverFields.Present() && change.Action != "receiver") {
			return panel.FeatureInvalid
		}
	}
	if change.Action == "rotate" || change.Action == "revoke" {
		return adapter.changeCanary(change)
	}
	next, err := store.cfg.CopyForEdit()
	if err != nil {
		return panel.FeatureUnavailable
	}
	switch change.Action {
	case "configure":
		site := decoySite(next, change.Zone, change.Host)
		settings := decoy.Config{Mode: change.Mode, Preset: change.Preset, Confirmed: change.Mode == decoy.Active && change.Confirmed}
		if site.Decoy != nil {
			settings.SiteFields = site.Decoy.SiteFields
		}
		if change.EntryList != nil {
			settings.SiteFields = change.SiteFields
		}
		site.Decoy = &settings
	case "receiver":
		receiver := next.DecoyReceiver()
		if receiver.Enabled && receiver.Host != change.Host {
			return panel.FeatureInvalid
		}
		if change.Enabled && adapter.runtime.state.lease == nil {
			return panel.FeatureReadOnly
		}
		receiver.Enabled, receiver.Confirmed, receiver.Host = change.Enabled, change.Enabled && change.Confirmed, change.Host
		receiver.ReceiverFields = receiver.ReceiverFields.Overlay(change.ReceiverFields)
		next.Decoy = &decoy.InstanceConfig{SchemaVersion: 1, Receiver: receiver}
	default:
		return panel.FeatureInvalid
	}
	if err := next.Validate(); err != nil {
		if errors.Is(err, decoy.ErrConflict) {
			return decoy.ErrConflict
		}
		return panel.FeatureInvalid
	}
	commit, err := store.prepareConfig(next)
	if err != nil {
		if errors.Is(err, decoy.ErrConflict) {
			return decoy.ErrConflict
		}
		slog.Warn("cannot prepare decoy change", "error", err)
		return panel.FeatureUnavailable
	}
	if err := writeConfigAtomic(store.path, next); err != nil {
		slog.Warn("cannot save decoy configuration", "error", err)
		return panel.FeatureUnavailable
	}
	store.cfg = next
	commit()
	return nil
}

func decoySite(cfg *config.Config, zone, host string) *core.Site {
	for _, group := range cfg.Zones {
		if group.Zone != zone {
			continue
		}
		for index := range group.Sites {
			if group.Sites[index].Host == host {
				return &group.Sites[index]
			}
		}
	}
	return nil
}

func (adapter securityPanel) changeCanary(change panel.DecoyChange) error {
	state := adapter.runtime.state
	if state.canaries == nil || state.lease == nil {
		return panel.FeatureReadOnly
	}
	if err := state.lease.With(state.dir, func() error {
		now := time.Now()
		if change.Action == "rotate" {
			scope, found := configuredCanaryScope(adapter.config.cfg, change.Host, change.Template)
			if !found || scope.Zone != change.Zone {
				return panel.FeatureNotFound
			}
			if !adapter.runtime.current.Load().health.CanaryAvailable(scope) {
				return decoy.ErrConflict
			}
			_, err := state.canaries.Rotate(scope, now)
			return err
		}
		for _, batch := range state.canaries.Status(now) {
			if batch.Batch == change.Batch && batch.Scope.Zone == change.Zone && batch.Scope.Host == change.Host {
				_, err := state.canaries.Revoke(change.Batch, now)
				return err
			}
		}
		return panel.FeatureNotFound
	}); err != nil {
		if errors.Is(err, decoy.ErrConflict) || errors.Is(err, panel.FeatureNotFound) || errors.Is(err, decoy.ErrCanaryCapacity) {
			return err
		}
		return panel.FeatureUnavailable
	}
	return nil
}
