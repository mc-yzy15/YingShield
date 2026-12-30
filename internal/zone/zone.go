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
// an unlisted suffix into one zone. That grouping can let one
// Community zone slot cover several unrelated registrable domains
// under an unlisted public/private suffix, so the table is only a
// mitigation: closing the hole needs the full PSL (ICANN + private,
// wildcard and exception rules), adopted after a license check.
package zone

import (
	"net"
	"strconv"
	"strings"
	"unicode"
)

// multiLevelSuffixes are public suffixes made of two or three labels,
// where the registrable domain has one more label (api.example.com.cn
// belongs to zone example.com.cn, not com.cn; a.s3.amazonaws.com is
// its own zone). Keys are lowercase, no trailing dot. This is a
// hand-maintained subset of the Public Suffix List, not the full PSL:
// see the package comment.
var multiLevelSuffixes = map[string]bool{
	// China, including the provincial-level suffixes (bj.cn, sh.cn,
	// ...): each registrant under them is a separate zone.
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
	"edu.cn": true, "ac.cn": true, "mil.cn": true,
	"ah.cn": true, "bj.cn": true, "cq.cn": true, "fj.cn": true,
	"gd.cn": true, "gs.cn": true, "gx.cn": true, "gz.cn": true,
	"ha.cn": true, "hb.cn": true, "he.cn": true, "hi.cn": true,
	"hk.cn": true, "hl.cn": true, "hn.cn": true, "jl.cn": true,
	"js.cn": true, "jx.cn": true, "ln.cn": true, "mo.cn": true,
	"nm.cn": true, "nx.cn": true, "qh.cn": true, "sc.cn": true,
	"sd.cn": true, "sh.cn": true, "sn.cn": true, "sx.cn": true,
	"tj.cn": true, "tw.cn": true, "xj.cn": true, "xz.cn": true,
	"yn.cn": true, "zj.cn": true,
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
	// Spain / Austria / Canada provincial and similar ICANN
	// second-level suffixes.
	"com.es": true, "nom.es": true, "org.es": true, "gob.es": true,
	"edu.es": true,
	"co.at":  true, "or.at": true, "ac.at": true, "gv.at": true,
	"ab.ca": true, "bc.ca": true, "mb.ca": true, "nb.ca": true,
	"nf.ca": true, "nl.ca": true, "ns.ca": true, "nt.ca": true,
	"nu.ca": true, "on.ca": true, "pe.ca": true, "qc.ca": true,
	"sk.ca": true, "yt.ca": true, "gc.ca": true,
	// US locality suffixes (three-label school suffix included).
	"ca.us": true, "k12.ca.us": true,
	// Private suffixes in common use: each tenant is its own zone,
	// matching how Cloudflare treats them as separate sites. Without
	// these, the suffix itself would pass as a zone and one Community
	// slot could hold up to ten unrelated tenant domains.
	"github.io": true, "gitlab.io": true, "herokuapp.com": true,
	"appspot.com": true,
	"pages.dev":   true, "workers.dev": true, "vercel.app": true,
	"netlify.app": true, "fly.dev": true, "onrender.com": true,
	"azurewebsites.net": true, "cloudfront.net": true,
	"blogspot.com": true, "wordpress.com": true, "tumblr.com": true,
	"firebaseapp.com": true, "web.app": true,
	"duckdns.org": true, "ddns.net": true, "run.app": true,
	"trycloudflare.com": true, "ngrok-free.app": true,
	"ngrok.app": true, "r2.dev": true, "gitbook.io": true,
	"readthedocs.io": true, "s3.amazonaws.com": true,
	"up.railway.app": true, "deno.dev": true, "supabase.co": true,
	// CentralNic-style private second-level suffixes.
	"co.com": true, "eu.com": true, "uk.com": true, "us.com": true,
	"cn.com": true, "de.com": true, "br.com": true, "ru.com": true,
	"za.com": true, "se.com": true, "no.com": true, "qc.com": true,
	"kr.com": true, "jpn.com": true, "mx.com": true, "hu.com": true,
	"gr.com": true, "sa.com": true, "uy.com": true, "ar.com": true,
	"gb.com": true, "gb.net": true, "uk.net": true, "se.net": true,
}

// NormalizeHost canonicalises a hostname as it may arrive in a Host
// header, config file or URL: it strips any scheme, userinfo, path,
// port, wildcard prefix and trailing dot, and lowercases the result.
// IP addresses are returned in canonical form (IPv6 without brackets).
// It returns "" for empty or syntactically invalid input.
//
// This is a lenient extraction helper, not an ownership check: it
// happily extracts example.com from "https://evil.com@example.com"
// and from "*.example.com". Code deciding whether a host belongs to
// a zone must use ParseHostStrict / IsSubdomainOf, which accept bare
// hostnames only, so a scheme, userinfo, port or wildcard spelling
// can never be silently reinterpreted as the bare host.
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

// ParseHostStrict parses a bare hostname or IP literal and returns
// its canonical form (lowercase, single trailing dot removed, IPs in
// canonical spelling, IPv6 without brackets). It returns "" for
// anything that is not exactly a bare host: scheme, userinfo, path,
// query, port, wildcard, brackets, whitespace and non-ASCII (IDN
// must be written as a punycode A-label) are all rejected rather
// than stripped. Use it wherever the parsed value feeds a security
// decision such as zone ownership; use NormalizeHost only to extract
// a host from a URL or Host header before such a decision.
func ParseHostStrict(host string) string {
	if host == "" {
		return ""
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return "" // IDN must arrive as punycode, never raw UTF-8
		}
	}
	// A colon is only legitimate inside a bare IPv6 literal; any
	// other colon means a port or scheme snuck in. Bracketed forms
	// fail net.ParseIP and are rejected: brackets are Host-header
	// syntax, not a bare host.
	if strings.Contains(host, ":") {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return ""
	}
	h := strings.ToLower(host)
	h = strings.TrimSuffix(h, ".") // one trailing dot; ".." leaves an empty label below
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
		// An A-label must be well-formed punycode for a label that
		// actually contains non-ASCII; "xn--a" or "xn--abc-" would
		// otherwise create a zone/site that can never match a real
		// IDN host, silently wasting the slot.
		if strings.HasPrefix(label, "xn--") && !validALabel(label) {
			return false
		}
	}
	return true
}

// validALabel reports whether label (lowercase, "xn--" prefixed) is a
// basically well-formed IDNA A-label: its punycode decodes, the
// decoded label contains at least one non-ASCII code point and no
// controls, separators or other code points that can never appear in
// a hostname label, its ASCII code points are LDH, and re-encoding
// the decoded label reproduces the A-label exactly (canonical form,
// no overlong or otherwise non-minimal encodings). This is a basic
// sanity check, not full IDNA2008/UTS-46 validation (no script,
// bidi or contextual rules); the standard library has no IDNA.
func validALabel(label string) bool {
	rest := label[len("xn--"):]
	if rest == "" {
		return false
	}
	decoded, ok := punycodeDecode(rest)
	if !ok || len(decoded) == 0 || len(decoded) > 63 {
		return false
	}
	nonASCII := false
	for i, r := range decoded {
		switch {
		case r < 0x80:
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false // ASCII part of an A-label is LDH only
			}
		default:
			nonASCII = true
			if unicode.IsControl(r) || !unicode.IsPrint(r) {
				return false
			}
			// Label separators, zero-width/bidi controls and
			// noncharacters can never appear in a real label.
			switch r {
			case 0x3002, 0xff0e, 0xff61, // ideographic/fullwidth dots
				0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
				0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
				0x2060, 0xfeff:
				return false
			}
			if r >= 0xfdd0 && r <= 0xfdef || r&0xfffe == 0xfffe {
				return false // noncharacters
			}
			if unicode.Is(unicode.Co, r) {
				return false // private use: DISALLOWED in IDNA2008
			}
		}
		if i == 0 && unicode.Is(unicode.Mn, r) {
			return false // label must not start with a combining mark
		}
	}
	if !nonASCII {
		return false // pure-ASCII label must not wear an A-label prefix
	}
	encoded, ok := punycodeEncode(decoded)
	return ok && encoded == rest
}

// Punycode (RFC 3492) parameters.
const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialBias = 72
	punyInitialN    = 128
)

func punyAdapt(delta, numPoints int, first bool) int {
	if first {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > (punyBase-punyTMin)*punyTMax/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (punyBase-punyTMin+1)*delta/(delta+punySkew)
}

func punyDigitValue(c byte) (int, bool) {
	switch {
	case c >= 'a' && c <= 'z':
		return int(c - 'a'), true
	case c >= '0' && c <= '9':
		return int(c-'0') + 26, true
	}
	return 0, false
}

func punyDigitChar(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

// punycodeDecode decodes the part after "xn--". It rejects overflow,
// out-of-range code points and truncated sequences.
func punycodeDecode(s string) ([]rune, bool) {
	var out []rune
	rest := s
	if i := strings.LastIndex(s, "-"); i >= 0 {
		for j := 0; j < i; j++ {
			if s[j] >= 0x80 {
				return nil, false
			}
			out = append(out, rune(s[j]))
		}
		rest = s[i+1:]
	}
	n, idx, bias := punyInitialN, 0, punyInitialBias
	pos := 0
	for pos < len(rest) {
		oldIdx := idx
		w := 1
		for k := punyBase; ; k += punyBase {
			if pos >= len(rest) {
				return nil, false
			}
			digit, ok := punyDigitValue(rest[pos])
			pos++
			if !ok {
				return nil, false
			}
			if digit > (1<<31-idx)/w {
				return nil, false // overflow
			}
			idx += digit * w
			var t int
			switch {
			case k <= bias:
				t = punyTMin
			case k >= bias+punyTMax:
				t = punyTMax
			default:
				t = k - bias
			}
			if digit < t {
				break
			}
			if w > (1<<31)/(punyBase-t) {
				return nil, false
			}
			w *= punyBase - t
		}
		outLen := len(out) + 1
		bias = punyAdapt(idx-oldIdx, outLen, oldIdx == 0)
		if idx/outLen > 0x10ffff-n {
			return nil, false
		}
		n += idx / outLen
		idx %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff {
			return nil, false
		}
		out = append(out, 0)
		copy(out[idx+1:], out[idx:])
		out[idx] = rune(n)
		idx++
		if len(out) > 63 {
			return nil, false
		}
	}
	return out, true
}

// punycodeEncode encodes a decoded label back to the part after
// "xn--", for the canonical-form comparison in validALabel.
func punycodeEncode(in []rune) (string, bool) {
	var b strings.Builder
	basic := 0
	for _, r := range in {
		if r < 0x80 {
			b.WriteByte(byte(r))
			basic++
		}
	}
	handled := basic
	if basic > 0 {
		b.WriteByte('-')
	}
	n, delta, bias := punyInitialN, 0, punyInitialBias
	for handled < len(in) {
		m := rune(0x10ffff)
		for _, r := range in {
			if r >= rune(n) && r < m {
				m = r
			}
		}
		if int(m)-n > (1<<31-delta)/(handled+1) {
			return "", false
		}
		delta += (int(m) - n) * (handled + 1)
		n = int(m)
		for _, r := range in {
			switch {
			case r < rune(n):
				delta++
				if delta < 0 {
					return "", false
				}
			case r == rune(n):
				q := delta
				for k := punyBase; ; k += punyBase {
					var t int
					switch {
					case k <= bias:
						t = punyTMin
					case k >= bias+punyTMax:
						t = punyTMax
					default:
						t = k - bias
					}
					if q < t {
						break
					}
					b.WriteByte(punyDigitChar(t + (q-t)%(punyBase-t)))
					q = (q - t) / (punyBase - t)
				}
				b.WriteByte(punyDigitChar(q))
				bias = punyAdapt(delta, handled+1, handled == basic)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return b.String(), true
}

// RegistrableDomain returns the zone a host belongs to: its
// registrable domain (eTLD+1). Examples: api.example.com ->
// example.com, api.example.com.cn -> example.com.cn,
// a.b.example.co.uk -> example.co.uk.
//
// Special cases: a bare IP is its own zone, localhost and any
// *.localhost resolve to "localhost", and a single-label intranet
// name is its own zone. It returns "" for invalid input, for a bare
// public suffix (com, com.cn), which is not a registrable zone, and
// for unspecified/multicast/broadcast IPs (0.0.0.0, ::, 224.0.0.1,
// 255.255.255.255), which can never be a site's host and must not
// occupy a zone slot.
//
// Like NormalizeHost this extracts leniently (scheme/port/wildcard
// spellings are stripped); ownership decisions belong to
// IsSubdomainOf, which parses strictly.
func RegistrableDomain(host string) string {
	h := NormalizeHost(host)
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() || h == "255.255.255.255" {
			return ""
		}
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
	// Longest table suffix wins: three-label suffixes
	// (s3.amazonaws.com) before two-label ones (com.cn). A host
	// that is exactly a table suffix is not registrable.
	for _, n := range []int{3, 2} {
		if len(labels) < n {
			continue
		}
		if multiLevelSuffixes[strings.Join(labels[len(labels)-n:], ".")] {
			if len(labels) == n {
				return ""
			}
			return strings.Join(labels[len(labels)-n-1:], ".")
		}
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
	"example": true, "invalid": true, "internal": true,
	"arpa": true, "alt": true,
	"zip": true, "mov": true, "page": true, "foo": true,
	"ing": true, "meme": true, "dad": true, "phd": true,
	"prof": true, "esq": true, "boo": true, "rsvp": true,
	"channel": true, "day": true, "soy": true, "new": true,
	"how": true, "llc": true, "inc": true, "ltd": true,
	"gmbh": true, "fyi": true, "lol": true, "guru": true,
	"ninja": true, "rocks": true, "social": true,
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
// itself counts as belonging (example.com is in zone example.com).
// Both arguments must be bare hostnames/IPs as accepted by
// ParseHostStrict (case and one trailing dot aside): a scheme,
// userinfo, path, port or wildcard spelling on either side never
// matches, so "https://evil.com@example.com" is not in zone
// example.com and "*.example.com" is neither a host in the zone nor
// the zone itself. Callers holding a URL or Host header must extract
// the host first (NormalizeHost) and pass the bare result. The zone
// argument must be a registrable domain, a bare IP, or localhost; a
// subdomain or a public suffix passed as zone never matches.
func IsSubdomainOf(host, zone string) bool {
	h := ParseHostStrict(host)
	z := ParseHostStrict(zone)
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
