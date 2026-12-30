// Package geo resolves attack-source geography for the panel
// attack map.
//
// Privacy contract: the default provider is offline (a local
// DB-IP Lite CSV the operator downloads; CC BY 4.0 with panel
// attribution). No IP leaves the machine. The dkly provider is an
// optional online channel the operator explicitly enables with
// their own API key; only then are attack-source IPs sent to
// ipinfo.dkly.net, aggregated by country and cached, never one
// lookup per request. YingShield ships no built-in key.
//
// Aggregation: attack events (block / challenge / rate-limit) from
// the last 24 hours are counted per source IP, resolved to a
// country, and summed by country. Unknown geography is counted,
// never guessed onto the map. Snapshots are cached so panel
// refreshes cannot stampede the provider.
package geo

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/events"
)

// Location is a country-level geography for one IP. Lat/Lon is a
// representative point (country centroid offline, provider city
// point online), never a precise location.
type Location struct {
	Country     string
	CountryCode string
	Lat         float64
	Lon         float64
}

// Origin is one attack-source country aggregated over the window.
type Origin struct {
	Country     string
	CountryCode string
	Lat         float64
	Lon         float64
	Count       int64
}

// Snapshot is the attack-map data. It mirrors panel.GeoSnapshot;
// cmd adapts between the two so this package stays panel-free.
type Snapshot struct {
	Configured     bool
	Source         string
	Attribution    string // credit text the data license requires
	AttributionURL string
	OnlineLookup   bool
	ServerKnown    bool
	ServerLabel    string
	ServerLat      float64
	ServerLon      float64
	Origins        []Origin
	UnknownCount   int64
	WindowHours    int
}

// Resolver resolves IPs to locations. Implementations must be safe
// for concurrent use and must bound their own work: LookupMany
// receives IPs sorted by attack count descending and may resolve
// only a prefix (rate budget), leaving the rest absent from the
// result; they are counted unknown this round and retried on a
// later refresh once cached results accumulate.
type Resolver interface {
	LookupMany(ctx context.Context, ips []netip.Addr) map[netip.Addr]Location
	// ServerLocation resolves the server egress location. When
	// serverIP is invalid the implementation may use an origin
	// lookup (online providers) or report unknown (offline).
	ServerLocation(ctx context.Context, serverIP netip.Addr) (Location, bool)
	Source() string
	Online() bool
	Attribution() (text, url string)
}

const (
	windowHours       = 24
	snapshotTTL       = time.Minute
	serverTTL         = 6 * time.Hour
	maxDistinctIPs    = 4096
	maxOrigins        = 64
	defaultLookupWait = 8 * time.Second
)

// Aggregator builds cached attack-map snapshots from the event
// store through a Resolver.
type Aggregator struct {
	resolver Resolver
	store    events.Store
	serverIP netip.Addr // invalid when not pinned in config
	now      func() time.Time

	mu         sync.Mutex
	cached     Snapshot
	cachedAt   time.Time
	serverLoc  Location
	serverOK   bool
	serverAt   time.Time
	serverDone bool
}

// NewAggregator wires a resolver to the event store. serverIP may
// be the zero Addr when the operator did not pin an egress IP.
func NewAggregator(resolver Resolver, store events.Store, serverIP netip.Addr) *Aggregator {
	return &Aggregator{resolver: resolver, store: store, serverIP: serverIP, now: time.Now}
}

// Snapshot returns the cached snapshot, rebuilding it at most once
// per snapshotTTL. It never blocks the panel on provider latency
// beyond one bounded refresh.
func (a *Aggregator) Snapshot() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !a.cachedAt.IsZero() && now.Sub(a.cachedAt) < snapshotTTL {
		return a.cached
	}
	a.cached = a.build(now)
	a.cachedAt = now
	return a.cached
}

func (a *Aggregator) build(now time.Time) Snapshot {
	text, url := a.resolver.Attribution()
	snap := Snapshot{
		Configured:     true,
		Source:         a.resolver.Source(),
		Attribution:    text,
		AttributionURL: url,
		OnlineLookup:   a.resolver.Online(),
		Origins:        []Origin{},
		WindowHours:    windowHours,
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultLookupWait)
	defer cancel()

	if loc, ok := a.serverLocation(ctx, now); ok {
		snap.ServerKnown = true
		snap.ServerLat, snap.ServerLon = loc.Lat, loc.Lon
		snap.ServerLabel = loc.Country
		if loc.CountryCode != "" {
			snap.ServerLabel = loc.Country + "（" + loc.CountryCode + "）"
		}
	}

	if a.store == nil {
		return snap
	}
	since := now.Add(-windowHours * time.Hour)
	perIP := make(map[netip.Addr]int64)
	var unknown int64
	for _, e := range a.store.Query(events.Filter{Since: since}) {
		switch e.Action {
		case core.ActionBlock, core.ActionChallenge, core.ActionRateLimit:
		default:
			continue
		}
		addr, err := netip.ParseAddr(e.IP)
		if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() {
			unknown++
			continue
		}
		addr = addr.Unmap()
		if _, seen := perIP[addr]; !seen && len(perIP) >= maxDistinctIPs {
			unknown++
			continue
		}
		perIP[addr]++
	}
	if len(perIP) == 0 {
		snap.UnknownCount = unknown
		return snap
	}
	ips := make([]netip.Addr, 0, len(perIP))
	for ip := range perIP {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		if perIP[ips[i]] != perIP[ips[j]] {
			return perIP[ips[i]] > perIP[ips[j]]
		}
		return ips[i].Compare(ips[j]) < 0
	})
	resolved := a.resolver.LookupMany(ctx, ips)
	byCountry := make(map[string]*Origin)
	for ip, count := range perIP {
		loc, ok := resolved[ip]
		if !ok || loc.CountryCode == "" {
			unknown += count
			continue
		}
		o, seen := byCountry[loc.CountryCode]
		if !seen {
			o = &Origin{Country: loc.Country, CountryCode: loc.CountryCode, Lat: loc.Lat, Lon: loc.Lon}
			byCountry[loc.CountryCode] = o
		}
		o.Count += count
	}
	origins := make([]Origin, 0, len(byCountry))
	for _, o := range byCountry {
		origins = append(origins, *o)
	}
	sort.Slice(origins, func(i, j int) bool {
		if origins[i].Count != origins[j].Count {
			return origins[i].Count > origins[j].Count
		}
		return origins[i].CountryCode < origins[j].CountryCode
	})
	if len(origins) > maxOrigins {
		for _, o := range origins[maxOrigins:] {
			unknown += o.Count
		}
		origins = origins[:maxOrigins]
	}
	snap.Origins = origins
	snap.UnknownCount = unknown
	return snap
}

func (a *Aggregator) serverLocation(ctx context.Context, now time.Time) (Location, bool) {
	if a.serverDone && now.Sub(a.serverAt) < serverTTL {
		return a.serverLoc, a.serverOK
	}
	loc, ok := a.resolver.ServerLocation(ctx, a.serverIP)
	a.serverLoc, a.serverOK, a.serverAt, a.serverDone = loc, ok, now, true
	return loc, ok
}
