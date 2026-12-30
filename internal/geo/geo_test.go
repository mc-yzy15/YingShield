package geo

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/events"
)

const testCSV = `1.0.0.0,1.0.0.255,OC,Oceania,AU,0,Australia
8.8.8.0,8.8.8.255,NA,North America,US,0,United States
8.8.4.0,8.8.4.255,NA,North America,US,0,United States
203.0.113.0,203.0.113.255,AS,Asia,JP,0,Japan
2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,EU,Europe,DE,1,Germany
`

func TestOfflineLookup(t *testing.T) {
	o, err := parseOffline(strings.NewReader(testCSV))
	if err != nil {
		t.Fatal(err)
	}
	if o.Rows() != 5 {
		t.Fatalf("rows = %d", o.Rows())
	}
	loc, ok := o.lookup(netip.MustParseAddr("8.8.8.8"))
	if !ok || loc.CountryCode != "US" || loc.Country != "United States" {
		t.Fatalf("8.8.8.8 -> %+v ok=%v", loc, ok)
	}
	if _, ok := o.lookup(netip.MustParseAddr("9.9.9.9")); ok {
		t.Fatal("uncovered IP resolved")
	}
	loc, ok = o.lookup(netip.MustParseAddr("2001:db8::1"))
	if !ok || loc.CountryCode != "DE" {
		t.Fatalf("v6 -> %+v ok=%v", loc, ok)
	}
	if o.Online() {
		t.Fatal("offline provider reports online")
	}
	if text, url := o.Attribution(); text == "" || url != "https://db-ip.com" {
		t.Fatalf("attribution = %q %q", text, url)
	}
	// Server dot only with a pinned IP.
	if _, ok := o.ServerLocation(context.Background(), netip.Addr{}); ok {
		t.Fatal("server location without pinned IP")
	}
	if loc, ok := o.ServerLocation(context.Background(), netip.MustParseAddr("203.0.113.9")); !ok || loc.CountryCode != "JP" {
		t.Fatalf("server -> %+v ok=%v", loc, ok)
	}
}

func TestOfflineThreeColumnAndHeader(t *testing.T) {
	o, err := parseOffline(strings.NewReader("ip_range_start,ip_range_end,country_code\n1.2.3.0,1.2.3.255,CN\n"))
	if err != nil {
		t.Fatal(err)
	}
	loc, ok := o.lookup(netip.MustParseAddr("1.2.3.4"))
	if !ok || loc.CountryCode != "CN" {
		t.Fatalf("-> %+v ok=%v", loc, ok)
	}
	if _, err := parseOffline(strings.NewReader("junk\n")); err == nil {
		t.Fatal("empty database accepted")
	}
}

func TestAggregator(t *testing.T) {
	o, err := parseOffline(strings.NewReader(testCSV))
	if err != nil {
		t.Fatal(err)
	}
	store := events.NewMemoryStore(100)
	now := time.Now()
	add := func(ip string, action core.Action, ago time.Duration) {
		store.Add(events.Event{Time: now.Add(-ago), IP: ip, Action: action, Host: "example.com"})
	}
	add("8.8.8.8", core.ActionBlock, time.Hour)
	add("8.8.8.9", core.ActionChallenge, time.Hour)
	add("8.8.4.4", core.ActionRateLimit, 2*time.Hour)
	add("203.0.113.7", core.ActionBlock, time.Hour)
	add("9.9.9.9", core.ActionBlock, time.Hour)        // unknown geography
	add("192.168.1.1", core.ActionBlock, time.Hour)    // private: unknown
	add("8.8.8.8", core.ActionAllow, time.Hour)        // not an attack
	add("203.0.113.7", core.ActionBlock, 25*time.Hour) // outside window
	agg := NewAggregator(o, store, netip.MustParseAddr("203.0.113.1"))
	snap := agg.Snapshot()
	if !snap.Configured || snap.OnlineLookup {
		t.Fatalf("snap = %+v", snap)
	}
	if !snap.ServerKnown || snap.ServerLabel == "" {
		t.Fatalf("server dot missing: %+v", snap)
	}
	if len(snap.Origins) != 2 || snap.Origins[0].CountryCode != "US" || snap.Origins[0].Count != 3 ||
		snap.Origins[1].CountryCode != "JP" || snap.Origins[1].Count != 1 {
		t.Fatalf("origins = %+v", snap.Origins)
	}
	if snap.UnknownCount != 2 {
		t.Fatalf("unknown = %d", snap.UnknownCount)
	}
	// Cached: a second snapshot inside the TTL is identical even
	// after new events arrive.
	add("203.0.113.8", core.ActionBlock, 0)
	if again := agg.Snapshot(); again.Origins[1].Count != 1 {
		t.Fatalf("snapshot not cached: %+v", again.Origins)
	}
}

func TestDKLYMock(t *testing.T) {
	var gotKey, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-API-Key")
		gotPath = r.URL.Path + "?" + r.URL.RawQuery
		if strings.Contains(r.URL.RawQuery, "key=") {
			t.Error("api key leaked into URL query")
		}
		switch r.URL.Path {
		case "/api/bulk":
			fmt.Fprint(w, `{"count":2,"results":{
				"8.8.8.8":{"ip":"8.8.8.8","location":{"country":{"code":"US","name":"United States"},"latitude":37.4,"longitude":-122.1}},
				"203.0.113.7":{"ip":"203.0.113.7","error":{"code":"BOGON_IP","message":"x"}}}}`)
		case "/api/":
			fmt.Fprint(w, `{"ip":"198.51.100.1","location":{"country":{"code":"JP","name":"Japan"},"latitude":35.7,"longitude":139.7}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p := NewDKLY("test-key-not-real")
	p.baseURL = srv.URL + "/api"
	got := p.LookupMany(context.Background(), []netip.Addr{
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("203.0.113.7"),
	})
	if gotKey != "test-key-not-real" {
		t.Fatalf("header key = %q", gotKey)
	}
	if !strings.HasPrefix(gotPath, "/api/bulk?ips=") {
		t.Fatalf("path = %q", gotPath)
	}
	loc, ok := got[netip.MustParseAddr("8.8.8.8")]
	if !ok || loc.CountryCode != "US" || loc.Lat != 37.4 {
		t.Fatalf("bulk -> %+v", got)
	}
	if _, ok := got[netip.MustParseAddr("203.0.113.7")]; ok {
		t.Fatal("error item resolved")
	}
	// Second call is served from cache: no new request.
	gotPath = ""
	p.LookupMany(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if gotPath != "" {
		t.Fatalf("cache miss, requested %q", gotPath)
	}
	// Origin lookup for the server dot.
	loc, ok = p.ServerLocation(context.Background(), netip.Addr{})
	if !ok || loc.CountryCode != "JP" {
		t.Fatalf("origin -> %+v ok=%v", loc, ok)
	}
	if !p.Online() {
		t.Fatal("dkly must report online")
	}
}

func TestIPinfoLiteMock(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if strings.Contains(r.URL.RawQuery, "token") {
			t.Error("token leaked into URL query")
		}
		fmt.Fprint(w, `{"ip":"8.8.8.8","country_code":"US","country":"United States","continent_code":"NA","continent":"North America"}`)
	}))
	defer srv.Close()
	p := NewIPinfoLite("test-token")
	p.baseURL = srv.URL + "/lite"
	got := p.LookupMany(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	loc, ok := got[netip.MustParseAddr("8.8.8.8")]
	if !ok || loc.CountryCode != "US" {
		t.Fatalf("-> %+v", got)
	}
	if gotAuth != "Bearer test-token" {
		t.Fatalf("auth = %q", gotAuth)
	}
	// Country-level data gets the centroid point.
	if lat, lon, _ := centroid("US"); loc.Lat != lat || loc.Lon != lon {
		t.Fatalf("centroid not applied: %+v", loc)
	}
	if text, _ := p.Attribution(); text == "" {
		t.Fatal("ipinfo attribution missing")
	}
}

func TestFreeIPAPIMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ipVersion":4,"ipAddress":"8.8.8.8","latitude":37.4,"longitude":-122.1,"countryName":"United States","countryCode":"US","cityName":"Mountain View"}`)
	}))
	defer srv.Close()
	p := NewFreeIPAPI()
	p.baseURL = srv.URL + "/api/v1/json"
	got := p.LookupMany(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	loc, ok := got[netip.MustParseAddr("8.8.8.8")]
	if !ok || loc.CountryCode != "US" || loc.Lat != 37.4 {
		t.Fatalf("-> %+v", got)
	}
}

func TestOnlineBudget(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `{"countryName":"United States","countryCode":"US","latitude":1,"longitude":2}`)
	}))
	defer srv.Close()
	p := NewFreeIPAPI()
	p.baseURL = srv.URL
	p.budget.limit = 2
	ips := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4"),
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9"),
	}
	got := p.LookupMany(context.Background(), ips)
	if len(got) != 2 || calls != 2 {
		t.Fatalf("budget not enforced: got=%d calls=%d", len(got), calls)
	}
}

func TestOnlineFailureNotCached(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"countryName":"Japan","countryCode":"JP","latitude":35,"longitude":139}`)
	}))
	defer srv.Close()
	p := NewFreeIPAPI()
	p.baseURL = srv.URL
	ip := netip.MustParseAddr("203.0.113.7")
	if got := p.LookupMany(context.Background(), []netip.Addr{ip}); len(got) != 0 {
		t.Fatalf("failure resolved: %+v", got)
	}
	if got := p.LookupMany(context.Background(), []netip.Addr{ip}); len(got) != 1 {
		t.Fatalf("retry after failure did not resolve: %+v", got)
	}
}
