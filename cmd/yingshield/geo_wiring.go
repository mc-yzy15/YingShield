package main

// Attack-map geo wiring. Offline first: the default provider
// resolves geography from an operator-supplied DB-IP Lite CSV and
// no IP leaves the machine. Online providers (ipinfo Lite,
// freeipapi, dkly) are explicit opt-ins with the operator's own
// key where one is needed; YingShield ships no built-in key.

import (
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/geo"
	"github.com/mc-yzy15/YingShield/internal/panel"
)

// geoSource is the local seam the panel wiring consumes for the
// attack-map snapshot. cmd adapters implement it, and the panel's
// RuntimeProvider is assembled from it.
type geoSource interface {
	GeoSnapshot() panel.GeoSnapshot
}

type geoAdapter struct{ agg *geo.Aggregator }

func (a geoAdapter) GeoSnapshot() panel.GeoSnapshot {
	s := a.agg.Snapshot()
	out := panel.GeoSnapshot{
		Configured:     s.Configured,
		Source:         s.Source,
		Attribution:    s.Attribution,
		AttributionURL: s.AttributionURL,
		OnlineLookup:   s.OnlineLookup,
		ServerKnown:    s.ServerKnown,
		ServerLabel:    s.ServerLabel,
		ServerLat:      s.ServerLat,
		ServerLon:      s.ServerLon,
		Origins:        []panel.GeoOrigin{},
		UnknownCount:   s.UnknownCount,
		WindowHours:    s.WindowHours,
	}
	for _, o := range s.Origins {
		out.Origins = append(out.Origins, panel.GeoOrigin{
			Country: o.Country, CountryCode: o.CountryCode,
			Lat: o.Lat, Lon: o.Lon, Count: o.Count,
		})
	}
	return out
}

// buildGeo constructs the panel geo provider from config. It
// returns nil (panel honestly reports not wired) when the
// provider is off, or offline without a database path. A
// configured-but-unreadable offline database fails startup: the
// operator asked for a map, silently serving without one would
// hide the mistake.
func buildGeo(cfg *config.Config, store *events.MemoryStore) (geoSource, error) {
	var resolver geo.Resolver
	switch cfg.Geo.Provider {
	case config.GeoProviderOff:
		return nil, nil
	case config.GeoProviderOffline, "":
		if cfg.Geo.DatabasePath == "" {
			slog.Info("attack map geo not wired: offline provider without geo.database_path (download DB-IP Lite country CSV from db-ip.com, CC BY 4.0)")
			return nil, nil
		}
		offline, err := geo.LoadOffline(cfg.Geo.DatabasePath)
		if err != nil {
			return nil, err
		}
		slog.Info("attack map geo: offline DB-IP Lite database loaded", "ranges", offline.Rows())
		resolver = offline
	case config.GeoProviderIPinfo:
		resolver = geo.NewIPinfoLite(cfg.Geo.APIKey)
		slog.Info("attack map geo: IPinfo Lite online lookup enabled by operator (attack-source IPs will be sent to ipinfo.io)")
	case config.GeoProviderFreeIPAPI:
		resolver = geo.NewFreeIPAPI()
		slog.Info("attack map geo: FreeIPAPI online lookup enabled by operator (attack-source IPs will be sent to freeipapi.com)")
	case config.GeoProviderDKLY:
		resolver = geo.NewDKLY(cfg.Geo.APIKey)
		slog.Info("attack map geo: dkly online lookup enabled by operator (attack-source IPs will be sent to ipinfo.dkly.net)")
	default:
		return nil, fmt.Errorf("geo: unknown provider %q", cfg.Geo.Provider)
	}
	var serverIP netip.Addr
	if cfg.Geo.ServerIP != "" {
		addr, err := netip.ParseAddr(cfg.Geo.ServerIP)
		if err != nil {
			return nil, fmt.Errorf("geo: server_ip: %w", err)
		}
		serverIP = addr
	}
	return geoAdapter{agg: geo.NewAggregator(resolver, store, serverIP)}, nil
}
