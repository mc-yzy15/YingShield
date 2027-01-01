package panel

import (
	_ "embed"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The panel frontend lives in web/ as separate HTML/CSS/JS files,
// embedded into the binary with go:embed so deployment stays a
// single file. No HTML/CSS/JS string literals in Go source.
//
//go:embed web/dashboard.html
var dashboardHTML string

//go:embed web/security-features.html
var securityFeaturesHTML string

//go:embed web/credits.html
var creditsHTML string

//go:embed web/panel.css
var panelCSS []byte

//go:embed web/panel.js
var panelJS []byte

//go:embed web/security.txt
var securityText []byte

// Vendored attack-map libraries and basemap, served same-origin so
// the panel works fully offline (no CDN, no map tiles) under the
// existing script-src 'self' CSP. Licenses: d3-geo, d3-array and
// topojson-client are ISC; the world-atlas land-110m basemap
// redistributes Natural Earth public-domain data (packaging ISC).
// Full texts ship in web/vendor/LICENSE-*.txt and are credited on
// the credits page.
//
//go:embed web/vendor/d3-array.min.js
var vendorD3Array []byte

//go:embed web/vendor/d3-geo.min.js
var vendorD3Geo []byte

//go:embed web/vendor/topojson-client.min.js
var vendorTopoJSON []byte

//go:embed web/vendor/land-110m.js
var vendorLand []byte

//go:embed web/vendor/LICENSE-d3-geo.txt
var vendorLicenseD3Geo []byte

//go:embed web/vendor/LICENSE-d3-array.txt
var vendorLicenseD3Array []byte

//go:embed web/vendor/LICENSE-topojson-client.txt
var vendorLicenseTopoJSON []byte

//go:embed web/vendor/LICENSE-world-atlas.txt
var vendorLicenseWorldAtlas []byte

var vendorAssets = map[string][]byte{
	"d3-array.min.js":             vendorD3Array,
	"d3-geo.min.js":               vendorD3Geo,
	"topojson-client.min.js":      vendorTopoJSON,
	"land-110m.js":                vendorLand,
	"LICENSE-d3-geo.txt":          vendorLicenseD3Geo,
	"LICENSE-d3-array.txt":        vendorLicenseD3Array,
	"LICENSE-topojson-client.txt": vendorLicenseTopoJSON,
	"LICENSE-world-atlas.txt":     vendorLicenseWorldAtlas,
}

func vendorContentType(name string) string {
	if strings.HasSuffix(name, ".js") {
		return "text/javascript; charset=utf-8"
	}
	return "text/plain; charset=utf-8"
}

var templateFuncs = template.FuncMap{
	// num groups digits: 128430 -> 128,430.
	"num": func(v int64) string {
		s := strconv.FormatInt(v, 10)
		neg := strings.HasPrefix(s, "-")
		s = strings.TrimPrefix(s, "-")
		var parts []string
		for len(s) > 3 {
			parts = append([]string{s[len(s)-3:]}, parts...)
			s = s[:len(s)-3]
		}
		parts = append([]string{s}, parts...)
		out := strings.Join(parts, ",")
		if neg {
			return "-" + out
		}
		return out
	},
	"levelLabel": func(level string) string {
		switch level {
		case "low":
			return "低 low"
		case "medium":
			return "中 medium"
		case "high":
			return "高 high"
		case "under_attack":
			return "攻击中 under_attack"
		case "":
			return "未设置"
		default:
			return level
		}
	},
	"uptime": func(seconds int64) string {
		if seconds <= 0 {
			return "—"
		}
		d := time.Duration(seconds) * time.Second
		days := int(d.Hours()) / 24
		hours := int(d.Hours()) % 24
		mins := int(d.Minutes()) % 60
		if days > 0 {
			return fmt.Sprintf("%d 天 %d 小时", days, hours)
		}
		if hours > 0 {
			return fmt.Sprintf("%d 小时 %d 分钟", hours, mins)
		}
		return fmt.Sprintf("%d 分钟", mins)
	},
	"eq":  func(a, b string) bool { return a == b },
	"i64": func(v int) int64 { return int64(v) },
	// pct is a quota usage percentage for usage bars, clamped.
	"pct": func(used, max int) int {
		if max <= 0 {
			return 0
		}
		p := used * 100 / max
		if p > 100 {
			p = 100
		}
		if p < 0 {
			p = 0
		}
		return p
	},
}

var dashboardTemplate = template.Must(template.Must(
	template.New("dashboard").Funcs(templateFuncs).Parse(dashboardHTML)).Parse(securityFeaturesHTML))
var creditsTemplate = template.Must(
	template.New("credits").Funcs(templateFuncs).Parse(creditsHTML))

// staticAsset serves one embedded frontend asset. Assets are routed
// explicitly (no file server, no directory listing, no path
// traversal surface) and pass through the same guard as every other
// panel route: token auth when configured, loopback-only otherwise.
func staticAsset(contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}
}
