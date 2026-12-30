// Package zone implements Cloudflare-style zone logic for YingShield:
// a zone is a registrable domain (eTLD+1, e.g. example.com.cn) and
// every hostname under it belongs to that zone.
//
// The public-suffix knowledge here is deliberately a small built-in
// table of common multi-level suffixes (com.cn, co.uk, ...), not the
// full Public Suffix List, so the Community Edition stays stdlib-only
// with no third-party dependency. The table is extensible: add entries
// to multiLevelSuffixes as needed. Hosts under a multi-level suffix
// that is not in the table fall back to treating the last two labels
// as the registrable domain, which can group sibling subdomains of
// an unlisted suffix into one zone; that is the accepted trade-off
// until a full PSL dependency is adopted (license-checked first).
package zone

import (
	"net"
	"strconv"
	"strings"
)

// multiLevelSuffixes are public suffixes made of two labels, where the
// registrable domain is three labels (api.example.com.cn belongs to
// zone example.com.cn, not com.cn). Keys are lowercase, no trailing dot.
var multiLevelSuffixes = map[string]bool{
	// China
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
	"edu.cn": true, "ac.cn": true, "mil.cn": true,
	// Hong Kong / Taiwan / Singapore / Malaysia
	"com.hk": true, "org.hk": true, "net.hk": true, "edu.hk": true,
	"gov.hk": true, "idv.hk": true,
	"com.tw": true, "org.tw": true, "net.tw": true, "edu.tw": true,
	"gov.tw": true, "idv.tw": true,
	"com.sg": true, "net.sg": true, "org.sg": true, "edu.sg": true,
	"gov.sg": true,
	"com.my": true, "net.my": true, "org.my": true, "edu.my": true,
	"gov.my": true,
	// Japan / Korea
	"co.jp": true, "or.jp": true, "ne.jp": true, "ac.jp": true,
	"go.jp": true, "ad.jp": true, "ed.jp": true, "gr.jp": true,
	"lg.jp": true,
	"co.kr": true, "or.kr": true, "ne.kr": true, "ac.kr": true,
	"go.kr": true, "re.kr": true, "pe.kr": true,
	// India / Indonesia / Thailand / Vietnam / Philippines / Pakistan
	"co.in": true, "com.in": true, "net.in": true, "org.in": true,
	"ac.in": true, "edu.in": true, "gov.in": true, "firm.in": true,
	"ind.in": true, "gen.in": true,
	"co.id": true, "or.id": true, "ac.id": true, "go.id": true,
	"sch.id": true, "web.id": true, "my.id": true, "biz.id": true,
	"co.th": true, "ac.th": true, "go.th": true, "or.th": true,
	"net.th": true, "in.th": true,
	"com.vn": true, "net.vn": true, "org.vn": true, "edu.vn": true,
	"gov.vn": true, "info.vn": true,
	"com.ph": true, "net.ph": true, "org.ph": true, "gov.ph": true,
	"edu.ph": true,
	"com.pk": true, "org.pk": true, "net.pk": true, "gov.pk": true,
	"edu.pk": true,
	// United Kingdom / Ireland
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"me.uk": true, "net.uk": true, "sch.uk": true, "police.uk": true,
	"mod.uk": true, "nhs.uk": true, "ltd.uk": true, "plc.uk": true,
	// Australia / New Zealand
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true,
	"gov.au": true, "asn.au": true, "id.au": true,
	"co.nz": true, "org.nz": true, "net.nz": true, "ac.nz": true,
	"govt.nz": true, "school.nz": true, "geek.nz": true,
	// Brazil / Mexico / Argentina / Colombia / Peru / Chile
	"com.br": true, "net.br": true, "org.br": true, "gov.br": true,
	"edu.br": true, "mil.br": true, "art.br": true,
	"com.mx": true, "org.mx": true, "gob.mx": true, "edu.mx": true,
	"com.ar": true, "net.ar": true, "org.ar": true, "gob.ar": true,
	"edu.ar": true, "int.ar": true, "tur.ar": true,
	"com.co": true, "net.co": true, "org.co": true, "gov.co": true,
	"edu.co": true, "mil.co": true,
	"com.pe": true, "net.pe": true, "org.pe": true, "gob.pe": true,
	"edu.pe": true,
	"gob.cl": true, "gov.cl": true, "co.cl": true,
	// South Africa / Israel / Turkey / Egypt / Kenya / Nigeria
	"co.za": true, "org.za": true, "net.za": true, "gov.za": true,
	"ac.za": true, "edu.za": true, "web.za": true,
	"co.il": true, "org.il": true, "ac.il": true, "gov.il": true,
	"net.il": true, "muni.il": true,
	"com.tr": true, "gov.tr": true, "edu.tr": true, "org.tr": true,
	"net.tr": true, "mil.tr": true, "bel.tr": true,
	"com.eg": true, "net.eg": true, "org.eg": true, "gov.eg": true,
	"edu.eg": true,
	"co.ke":  true, "or.ke": true, "ac.ke": true, "go.ke": true,
	"ne.ke": true, "me.ke": true,
	"com.ng": true, "org.ng": true, "gov.ng": true, "edu.ng": true,
	"net.ng": true,
	// Ukraine / Poland / Russia
	"com.ua": true, "net.ua": true, "org.ua": true, "edu.ua": true,
	"gov.ua": true, "in.ua": true,
	"com.pl": true, "net.pl": true, "org.pl": true, "edu.pl": true,
	"gov.pl": true, "biz.pl": true, "info.pl": true,
	"net.ru": true, "org.ru": true, "pp.ru": true, "ac.ru": true,
	"int.ru": true,
	// Private suffixes in common use: each tenant is its own zone,
	// matching how Cloudflare treats them as separate sites.
	"github.io": true, "gitlab.io": true, "herokuapp.com": true,
	"appspot.com": true,
	"pages.dev":   true, "workers.dev": true, "vercel.app": true,
	"netlify.app": true, "fly.dev": true, "onrender.com": true,
	"azurewebsites.net": true, "cloudfront.net": true,
	"blogspot.com": true, "wordpress.com": true, "tumblr.com": true,
	"firebaseapp.com": true, "web.app": true,
}

// NormalizeHost canonicalises a hostname as it may arrive in a Host
// header, config file or URL: it strips any scheme, userinfo, path,
// port, wildcard prefix and trailing dot, and lowercases the result.
// IP addresses are returned in canonical form (IPv6 without brackets).
// It returns "" for empty or syntactically invalid input.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	// Backslashes and embedded whitespace/control characters are
	// never valid in a host; some parsers reinterpret them as
	// separators (example.com\@evil.com), so reject rather than
	// guess which side was meant.
	if strings.ContainsAny(h, "\\ \t\r\n") {
		return ""
	}
	for _, c := range h {
		if c < 0x20 || c == 0x7f {
			return ""
		}
	}
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	h = strings.TrimSpace(h)

	// Bracketed IPv6, optionally with port: [::1]:8080
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return ""
		}
		rest := h[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
				return ""
			}
		}
		ip := net.ParseIP(h[1:end])
		if ip == nil {
			return ""
		}
		return ip.String()
	}

	// Strip a single :port suffix. Multiple colons mean a bare IPv6
	// address without brackets, which carries no port.
	if strings.Count(h, ":") == 1 {
		name, port, _ := strings.Cut(h, ":")
		if port != "" && !validPort(port) {
			return ""
		}
		h = name
	}

	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "*.")

	if h == "" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if !validHostname(h) {
		return ""
	}
	return h
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return false // no sign, no spaces: "+80" is not a port
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 0 && n <= 65535
}

// isIPLike reports whether h is an inet_aton-style numeric address
// form (127.1, 0177.0.0.1, 0x7f000001, 2130706433) rather than a DNS
// name. Go's net.ParseIP rejects these, but other resolvers and
// HTTP clients accept them as loopback, so they must never be
// treated as ordinary hostnames or zones.
func isIPLike(h string) bool {
	labels := strings.Split(h, ".")
	if len(labels) > 4 {
		return false
	}
	for _, l := range labels {
		if l == "" {
			return false
		}
		if strings.HasPrefix(l, "0x") {
			if len(l) == 2 {
				return false
			}
			for _, c := range l[2:] {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
					return false
				}
			}
			continue
		}
		for _, c := range l {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// validHostname checks DNS label syntax. Underscores are tolerated
// because they occur in real-world internal hostnames.
func validHostname(h string) bool {
	if len(h) > 253 || isIPLike(h) {
		return false
	}
	// A numeric final label is not a TLD (example.123, 1.2.3.4.5);
	// it is either a malformed IP or an inet_aton form.
	labels := strings.Split(h, ".")
	last := labels[len(labels)-1]
	numeric := last != ""
	for _, c := range last {
		if c < '0' || c > '9' {
			numeric = false
		}
	}
	if numeric {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// RegistrableDomain returns the zone a host belongs to: its
// registrable domain (eTLD+1). Examples: api.example.com ->
// example.com, api.example.com.cn -> example.com.cn,
// a.b.example.co.uk -> example.co.uk.
//
// Special cases: a bare IP is its own zone, localhost and any
// *.localhost resolve to "localhost", and a single-label intranet
// name is its own zone. It returns "" for invalid input and for a
// bare public suffix (com, com.cn), which is not a registrable zone.
func RegistrableDomain(host string) string {
	h := NormalizeHost(host)
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "localhost"
	}
	labels := strings.Split(h, ".")
	if len(labels) == 1 {
		if isBareTLD(h) {
			return ""
		}
		return h
	}
	// All-numeric dotted quads that failed IP parsing are not hosts.
	if allNumeric(labels) {
		return ""
	}
	if len(labels) == 2 {
		if multiLevelSuffixes[h] {
			return ""
		}
		return h
	}
	suffix := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if multiLevelSuffixes[suffix] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// commonTLDs distinguishes a bare public suffix ("com") from a
// single-label intranet name ("nas"). Any two-letter label is a
// country-code TLD. The list is extensible like the suffix table.
var commonTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true,
	"mil": true, "int": true, "io": true, "co": true, "ai": true,
	"app": true, "dev": true, "me": true, "tv": true, "cc": true,
	"biz": true, "info": true, "name": true, "pro": true, "xyz": true,
	"top": true, "site": true, "online": true, "tech": true,
	"store": true, "blog": true, "news": true, "art": true,
	"club": true, "vip": true, "work": true, "live": true,
	"life": true, "world": true, "today": true, "company": true,
	"network": true, "systems": true, "solutions": true,
	"services": true, "digital": true, "agency": true, "media": true,
	"group": true, "global": true, "cloud": true, "host": true,
	"website": true, "space": true, "fun": true, "icu": true,
	"buzz": true, "mobi": true, "asia": true, "tel": true,
	"travel": true, "museum": true, "aero": true, "jobs": true,
	"cat": true, "post": true, "geo": true, "kid": true,
	"xxx": true, "adult": true, "porn": true, "sex": true,
	"local": true, "onion": true, "test": true,
	"example": true, "invalid": true,
}

func isBareTLD(label string) bool {
	if len(label) == 2 {
		return true // country-code TLD
	}
	return commonTLDs[label]
}

func allNumeric(labels []string) bool {
	for _, l := range labels {
		for _, c := range l {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// IsSubdomainOf reports whether host belongs to zone. The zone apex
// itself counts as belonging (example.com is in zone example.com),
// as do wildcards (*.example.com). The zone argument must be a
// registrable domain, a bare IP, or localhost; a subdomain or a
// public suffix passed as zone never matches.
func IsSubdomainOf(host, zone string) bool {
	h := NormalizeHost(host)
	z := NormalizeHost(zone)
	if h == "" || z == "" {
		return false
	}
	if RegistrableDomain(z) != z {
		return false
	}
	if h == z {
		return true
	}
	return strings.HasSuffix(h, "."+z)
}
