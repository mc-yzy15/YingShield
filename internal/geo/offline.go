package geo

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Offline DB-IP Lite country database.
//
// The operator downloads the free monthly CSV from db-ip.com (no
// account, CC BY 4.0) and points geo.database_path at it. The
// database is deliberately not bundled or auto-downloaded: it is
// ~30 MB, updates monthly, and its license requires attribution
// wherever results are shown — the panel renders the DB-IP credit
// link on the attack map. GeoLite2 was rejected as the default
// because it needs a MaxMind account and its license restricts
// redistribution; DB-IP Lite is a plain download anyone can use,
// including commercially, with attribution.
//
// Accepted CSV shapes (header optional, .gz optional):
//   - DB-IP country lite: start,end,continent_code,continent_name,
//     country_code,eu_member,country_name
//   - ip-location-db country: start,end,country_code
//
// Ranges are kept sorted and binary-searched; 711k ranges load in
// well under a second and stay resident (~50 MB worst case with
// country names interned by code).

const (
	// maxOfflineRows bounds a hostile or corrupt database file.
	maxOfflineRows = 4_000_000
	// maxOfflineBytes bounds the decompressed CSV size.
	maxOfflineBytes = 512 << 20
)

type ipRange struct {
	start, end netip.Addr
	code       string
	name       string
}

// Offline is a Resolver backed by a local DB-IP Lite CSV.
type Offline struct {
	v4, v6 []ipRange
	rows   int
}

// LoadOffline reads and indexes the database at path.
func LoadOffline(path string) (*Offline, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geo: open offline database: %w", err)
	}
	defer f.Close()
	var r io.Reader = bufio.NewReader(f)
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("geo: read offline database %s: %w", path, err)
		}
		defer gz.Close()
		r = gz
	}
	return parseOffline(io.LimitReader(r, maxOfflineBytes+1))
}

func parseOffline(r io.Reader) (*Offline, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	cr.TrimLeadingSpace = true
	o := &Offline{}
	var read int64
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("geo: parse offline database: %w", err)
		}
		for _, f := range rec {
			read += int64(len(f)) + 1
		}
		if read > maxOfflineBytes {
			return nil, fmt.Errorf("geo: offline database exceeds %d bytes", maxOfflineBytes)
		}
		if len(rec) < 3 {
			continue
		}
		start, err1 := netip.ParseAddr(strings.TrimSpace(rec[0]))
		end, err2 := netip.ParseAddr(strings.TrimSpace(rec[1]))
		if err1 != nil || err2 != nil {
			continue // header row or junk line
		}
		code, name := countryFields(rec)
		if len(code) != 2 {
			continue
		}
		rng := ipRange{start: start.Unmap(), end: end.Unmap(), code: code, name: name}
		if rng.start.Is4() {
			o.v4 = append(o.v4, rng)
		} else {
			o.v6 = append(o.v6, rng)
		}
		o.rows++
		if o.rows > maxOfflineRows {
			return nil, fmt.Errorf("geo: offline database exceeds %d rows", maxOfflineRows)
		}
	}
	if o.rows == 0 {
		return nil, fmt.Errorf("geo: offline database contains no usable ranges (want DB-IP Lite country CSV)")
	}
	sortRanges(o.v4)
	sortRanges(o.v6)
	return o, nil
}

// countryFields extracts the country code/name from either CSV
// shape. The 7-column DB-IP shape carries the code at index 4 and
// the name last; the 3-column shape carries only the code.
func countryFields(rec []string) (code, name string) {
	if len(rec) >= 7 {
		code = strings.ToUpper(strings.TrimSpace(rec[4]))
		name = strings.TrimSpace(rec[6])
	} else {
		code = strings.ToUpper(strings.TrimSpace(rec[2]))
	}
	if name == "" {
		name = code
	}
	return code, name
}

func sortRanges(rs []ipRange) {
	sort.Slice(rs, func(i, j int) bool { return rs[i].start.Compare(rs[j].start) < 0 })
}

// Rows reports how many ranges were loaded (startup logging/tests).
func (o *Offline) Rows() int { return o.rows }

func (o *Offline) lookup(ip netip.Addr) (Location, bool) {
	ip = ip.Unmap()
	rs := o.v6
	if ip.Is4() {
		rs = o.v4
	}
	i := sort.Search(len(rs), func(i int) bool { return rs[i].start.Compare(ip) > 0 }) - 1
	if i < 0 || ip.Compare(rs[i].end) > 0 {
		return Location{}, false
	}
	lat, lon, ok := centroid(rs[i].code)
	if !ok {
		return Location{}, false
	}
	return Location{Country: rs[i].name, CountryCode: rs[i].code, Lat: lat, Lon: lon}, true
}

// LookupMany implements Resolver. Offline lookups are local and
// unbounded.
func (o *Offline) LookupMany(_ context.Context, ips []netip.Addr) map[netip.Addr]Location {
	out := make(map[netip.Addr]Location, len(ips))
	for _, ip := range ips {
		if loc, ok := o.lookup(ip); ok {
			out[ip] = loc
		}
	}
	return out
}

// ServerLocation implements Resolver: offline mode can only place
// the green dot when the operator pinned geo.server_ip.
func (o *Offline) ServerLocation(_ context.Context, serverIP netip.Addr) (Location, bool) {
	if !serverIP.IsValid() {
		return Location{}, false
	}
	return o.lookup(serverIP)
}

// Source implements Resolver.
func (o *Offline) Source() string { return "离线数据库 DB-IP Lite（本地解析）" }

// Online implements Resolver.
func (o *Offline) Online() bool { return false }

// Attribution implements Resolver: CC BY 4.0 credit for DB-IP.
func (o *Offline) Attribution() (string, string) {
	return "IP Geolocation by DB-IP", "https://db-ip.com"
}
