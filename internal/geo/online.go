package geo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Optional online providers. All three are explicit operator
// opt-ins; the default deployment never sends an IP anywhere.
//
//   - IPinfo Lite (api.ipinfo.io/lite): country-level, unlimited
//     requests, CC BY-SA 4.0 with attribution, commercial use
//     allowed, operator's own free token required. Preferred
//     online channel: country granularity is all the attack map
//     aggregates anyway.
//   - FreeIPAPI (free.freeipapi.com): city-level, no account,
//     60 requests/minute, commercial use allowed on the free plan.
//   - dkly (ipinfo.dkly.net): city-level plus VPN/proxy flags,
//     operator's own key, 60/minute, bulk endpoint.
//
// Shared discipline: results cached 24h (bounded), a per-minute
// lookup budget strictly inside each provider's published limit,
// response size capped, keys sent as headers where the API allows
// it and never logged or returned in errors, base URLs fixed in
// code (config cannot point a key at an arbitrary host).

const (
	onlineCacheTTL     = 24 * time.Hour
	onlineCacheMax     = 16384
	onlineResponseMax  = 1 << 20
	onlineBatchPerCall = 50 // uncached IPs resolved per snapshot refresh
)

// lookupCache is a bounded TTL cache shared by online providers.
type lookupCache struct {
	mu sync.Mutex
	m  map[netip.Addr]cacheEntry
}

type cacheEntry struct {
	loc Location
	ok  bool
	at  time.Time
}

func newLookupCache() *lookupCache { return &lookupCache{m: make(map[netip.Addr]cacheEntry)} }

func (c *lookupCache) get(ip netip.Addr, now time.Time) (Location, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, seen := c.m[ip]
	if !seen || now.Sub(e.at) > onlineCacheTTL {
		return Location{}, false, false
	}
	return e.loc, e.ok, true
}

func (c *lookupCache) put(ip netip.Addr, loc Location, ok bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= onlineCacheMax {
		// Drop expired first; if still full, clear wholesale —
		// geography re-resolves cheaply and memory stays bounded
		// under an attacker spraying unique source IPs.
		for k, e := range c.m {
			if now.Sub(e.at) > onlineCacheTTL {
				delete(c.m, k)
			}
		}
		if len(c.m) >= onlineCacheMax {
			c.m = make(map[netip.Addr]cacheEntry)
		}
	}
	c.m[ip] = cacheEntry{loc: loc, ok: ok, at: now}
}

// minuteBudget is a fixed-window lookup budget. take reports how
// many of n lookups may proceed now.
type minuteBudget struct {
	mu     sync.Mutex
	limit  int
	window time.Time
	used   int
}

func (b *minuteBudget) take(n int, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.window) >= time.Minute {
		b.window = now
		b.used = 0
	}
	allow := b.limit - b.used
	if allow > n {
		allow = n
	}
	if allow < 0 {
		allow = 0
	}
	b.used += allow
	return allow
}

// onlineBase carries the shared cache/budget/client machinery.
// fetch resolves one batch (already budget-trimmed) and returns
// per-IP results; missing entries are treated as unknown and are
// negatively cached only when fetch reports success.
type onlineBase struct {
	client *http.Client
	cache  *lookupCache
	budget *minuteBudget
	now    func() time.Time
	fetch  func(ctx context.Context, ips []netip.Addr) (map[netip.Addr]Location, error)
	origin func(ctx context.Context) (Location, bool)
}

func newOnlineBase(limitPerMinute int) onlineBase {
	return onlineBase{
		client: &http.Client{
			Timeout: 6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache:  newLookupCache(),
		budget: &minuteBudget{limit: limitPerMinute},
		now:    time.Now,
	}
}

func (b *onlineBase) lookupMany(ctx context.Context, ips []netip.Addr) map[netip.Addr]Location {
	now := b.now()
	out := make(map[netip.Addr]Location, len(ips))
	var miss []netip.Addr
	for _, ip := range ips {
		if loc, ok, seen := b.cache.get(ip, now); seen {
			if ok {
				out[ip] = loc
			}
			continue
		}
		miss = append(miss, ip)
	}
	if len(miss) > onlineBatchPerCall {
		miss = miss[:onlineBatchPerCall]
	}
	miss = miss[:b.budget.take(len(miss), now)]
	if len(miss) == 0 {
		return out
	}
	got, err := b.fetch(ctx, miss)
	if err != nil {
		return out // transient failure: retry next refresh, no negative cache
	}
	for _, ip := range miss {
		loc, ok := got[ip]
		b.cache.put(ip, loc, ok, now)
		if ok {
			out[ip] = loc
		}
	}
	return out
}

func (b *onlineBase) serverLocation(ctx context.Context, serverIP netip.Addr) (Location, bool) {
	if serverIP.IsValid() {
		got := b.lookupMany(ctx, []netip.Addr{serverIP.Unmap()})
		loc, ok := got[serverIP.Unmap()]
		return loc, ok
	}
	if b.origin != nil {
		return b.origin(ctx)
	}
	return Location{}, false
}

// getJSON performs a bounded GET and decodes JSON into v. Errors
// never include the request URL (it may carry a token) or headers.
func (b *onlineBase) getJSON(ctx context.Context, url string, headers map[string]string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("geo: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "YingShield")
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("geo: provider request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("geo: provider returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, onlineResponseMax+1))
	if err != nil || len(body) > onlineResponseMax {
		return fmt.Errorf("geo: provider response unreadable or too large")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("geo: provider response is not valid JSON")
	}
	return nil
}

// validLocation sanity-checks provider output before it reaches
// the map: a real alpha-2 code and in-range coordinates (centroid
// substituted when the provider is country-level only).
func validLocation(country, code string, lat, lon float64, hasCoords bool) (Location, bool) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 {
		return Location{}, false
	}
	if !hasCoords || lat < -90 || lat > 90 || lon < -180 || lon > 180 || (lat == 0 && lon == 0) {
		var ok bool
		lat, lon, ok = centroid(code)
		if !ok {
			return Location{}, false
		}
	}
	country = strings.TrimSpace(country)
	if country == "" {
		country = code
	}
	if len(country) > 64 {
		country = country[:64]
	}
	return Location{Country: country, CountryCode: code, Lat: lat, Lon: lon}, true
}

// ---- IPinfo Lite ----

// IPinfoLite resolves through api.ipinfo.io/lite with the
// operator's own token. The token travels in the Authorization
// header, never in the URL.
type IPinfoLite struct {
	onlineBase
	token   string
	baseURL string // test seam; production is the fixed default
}

// NewIPinfoLite builds the provider. Requests are unlimited on
// the Lite plan; the budget here is self-discipline so a panel
// refresh cannot fan out into hundreds of calls.
func NewIPinfoLite(token string) *IPinfoLite {
	p := &IPinfoLite{onlineBase: newOnlineBase(120), token: token, baseURL: "https://api.ipinfo.io/lite"}
	p.fetch = p.fetchBatch
	p.origin = func(ctx context.Context) (Location, bool) { return p.fetchOne(ctx, "me") }
	return p
}

type ipinfoLiteResponse struct {
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
}

func (p *IPinfoLite) fetchOne(ctx context.Context, target string) (Location, bool) {
	var r ipinfoLiteResponse
	err := p.getJSON(ctx, p.baseURL+"/"+target, map[string]string{
		"Authorization": "Bearer " + p.token,
	}, &r)
	if err != nil {
		return Location{}, false
	}
	return validLocation(r.Country, r.CountryCode, 0, 0, false)
}

func (p *IPinfoLite) fetchBatch(ctx context.Context, ips []netip.Addr) (map[netip.Addr]Location, error) {
	out := make(map[netip.Addr]Location, len(ips))
	for _, ip := range ips {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if loc, ok := p.fetchOne(ctx, ip.String()); ok {
			out[ip] = loc
		}
	}
	if len(out) == 0 {
		// Total failure is more likely a provider outage than
		// every IP being unlocatable; report an error so results
		// are not negatively cached for a day.
		return out, fmt.Errorf("geo: provider resolved no addresses")
	}
	return out, nil
}

// LookupMany implements Resolver.
func (p *IPinfoLite) LookupMany(ctx context.Context, ips []netip.Addr) map[netip.Addr]Location {
	return p.lookupMany(ctx, ips)
}

// ServerLocation implements Resolver.
func (p *IPinfoLite) ServerLocation(ctx context.Context, serverIP netip.Addr) (Location, bool) {
	return p.serverLocation(ctx, serverIP)
}

// Source implements Resolver.
func (p *IPinfoLite) Source() string {
	return "联网查询 IPinfo Lite（攻击来源 IP 发送至 ipinfo.io）"
}

// Online implements Resolver.
func (p *IPinfoLite) Online() bool { return true }

// Attribution implements Resolver: CC BY-SA 4.0 credit for IPinfo.
func (p *IPinfoLite) Attribution() (string, string) {
	return "IP Geolocation by IPinfo", "https://ipinfo.io"
}

// ---- FreeIPAPI ----

// FreeIPAPI resolves through free.freeipapi.com, no account or
// key, inside its 60/minute free limit (budget 50).
type FreeIPAPI struct {
	onlineBase
	baseURL string
}

// NewFreeIPAPI builds the provider.
func NewFreeIPAPI() *FreeIPAPI {
	p := &FreeIPAPI{onlineBase: newOnlineBase(50), baseURL: "https://free.freeipapi.com/api/v1/json"}
	p.fetch = p.fetchBatch
	p.origin = func(ctx context.Context) (Location, bool) { return p.fetchOne(ctx, "") }
	return p
}

type freeIPAPIResponse struct {
	CountryName string  `json:"countryName"`
	CountryCode string  `json:"countryCode"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
}

func (p *FreeIPAPI) fetchOne(ctx context.Context, target string) (Location, bool) {
	u := p.baseURL + "/"
	if target != "" {
		u += url.PathEscape(target)
	}
	var r freeIPAPIResponse
	if err := p.getJSON(ctx, u, nil, &r); err != nil {
		return Location{}, false
	}
	return validLocation(r.CountryName, r.CountryCode, r.Latitude, r.Longitude, true)
}

func (p *FreeIPAPI) fetchBatch(ctx context.Context, ips []netip.Addr) (map[netip.Addr]Location, error) {
	out := make(map[netip.Addr]Location, len(ips))
	for _, ip := range ips {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if loc, ok := p.fetchOne(ctx, ip.String()); ok {
			out[ip] = loc
		}
	}
	if len(out) == 0 {
		// Total failure is more likely a provider outage than
		// every IP being unlocatable; report an error so results
		// are not negatively cached for a day.
		return out, fmt.Errorf("geo: provider resolved no addresses")
	}
	return out, nil
}

// LookupMany implements Resolver.
func (p *FreeIPAPI) LookupMany(ctx context.Context, ips []netip.Addr) map[netip.Addr]Location {
	return p.lookupMany(ctx, ips)
}

// ServerLocation implements Resolver.
func (p *FreeIPAPI) ServerLocation(ctx context.Context, serverIP netip.Addr) (Location, bool) {
	return p.serverLocation(ctx, serverIP)
}

// Source implements Resolver.
func (p *FreeIPAPI) Source() string {
	return "联网查询 FreeIPAPI（攻击来源 IP 发送至 freeipapi.com）"
}

// Online implements Resolver.
func (p *FreeIPAPI) Online() bool { return true }

// Attribution implements Resolver.
func (p *FreeIPAPI) Attribution() (string, string) {
	return "IP Geolocation by FreeIPAPI", "https://freeipapi.com"
}

// ---- dkly ----

// DKLY resolves through ipinfo.dkly.net with the operator's own
// key, sent as the X-API-Key header. Bulk lookups (10 per call)
// keep request count low; the budget counts IPs, matching how
// dkly meters quota and its 60/minute limit.
type DKLY struct {
	onlineBase
	key     string
	baseURL string
}

// NewDKLY builds the provider.
func NewDKLY(key string) *DKLY {
	p := &DKLY{onlineBase: newOnlineBase(50), key: key, baseURL: "https://ipinfo.dkly.net/api"}
	p.fetch = p.fetchBatch
	p.origin = func(ctx context.Context) (Location, bool) { return p.fetchOne(ctx, "") }
	return p
}

type dklyLocation struct {
	Country struct {
		Code string `json:"code"`
		Name string `json:"name"`
	} `json:"country"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

type dklyResponse struct {
	Location dklyLocation `json:"location"`
	Error    *struct {
		Code string `json:"code"`
	} `json:"error"`
}

func (p *DKLY) headers() map[string]string {
	return map[string]string{"X-API-Key": p.key}
}

func (p *DKLY) fetchOne(ctx context.Context, target string) (Location, bool) {
	u := p.baseURL + "/"
	if target != "" {
		u += "?ip=" + url.QueryEscape(target)
	}
	var r dklyResponse
	if err := p.getJSON(ctx, u, p.headers(), &r); err != nil || r.Error != nil {
		return Location{}, false
	}
	return validLocation(r.Location.Country.Name, r.Location.Country.Code,
		r.Location.Latitude, r.Location.Longitude, true)
}

func (p *DKLY) fetchBatch(ctx context.Context, ips []netip.Addr) (map[netip.Addr]Location, error) {
	out := make(map[netip.Addr]Location, len(ips))
	for start := 0; start < len(ips); start += 10 {
		end := min(start+10, len(ips))
		parts := make([]string, 0, end-start)
		for _, ip := range ips[start:end] {
			parts = append(parts, ip.String())
		}
		var r struct {
			Results map[string]dklyResponse `json:"results"`
		}
		u := p.baseURL + "/bulk?ips=" + url.QueryEscape(strings.Join(parts, ","))
		if err := p.getJSON(ctx, u, p.headers(), &r); err != nil {
			return out, err
		}
		for _, ip := range ips[start:end] {
			item, seen := r.Results[ip.String()]
			if !seen || item.Error != nil {
				continue
			}
			if loc, ok := validLocation(item.Location.Country.Name, item.Location.Country.Code,
				item.Location.Latitude, item.Location.Longitude, true); ok {
				out[ip] = loc
			}
		}
	}
	return out, nil
}

// LookupMany implements Resolver.
func (p *DKLY) LookupMany(ctx context.Context, ips []netip.Addr) map[netip.Addr]Location {
	return p.lookupMany(ctx, ips)
}

// ServerLocation implements Resolver.
func (p *DKLY) ServerLocation(ctx context.Context, serverIP netip.Addr) (Location, bool) {
	return p.serverLocation(ctx, serverIP)
}

// Source implements Resolver.
func (p *DKLY) Source() string {
	return "联网查询 dkly IPinfo（攻击来源 IP 发送至 ipinfo.dkly.net）"
}

// Online implements Resolver.
func (p *DKLY) Online() bool { return true }

// Attribution implements Resolver.
func (p *DKLY) Attribution() (string, string) {
	return "IP Geolocation by dklyIPdatabase", "https://ipinfo.dkly.net"
}
