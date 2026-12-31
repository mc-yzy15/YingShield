package proxy

// nginx $variable expansion. One requestOutcome is owned by
// siteHandler.serve per request and mutated as dispatch progresses
// (rewritten URI, upstream result, final status); varContext is the
// read-only view over request, route and outcome used by expansion.

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// requestOutcome is the mutable scratchpad and outcome report for
// one request. siteHandler.serve owns it, passes it to the phases
// that write it, and finalises status/bodyBytes after the response
// pipeline finishes. A read-only consumer sees it through varContext.
type requestOutcome struct {
	uri            string // current (possibly rewritten) path
	root           string
	status         int
	bodyBytes      int64
	upstreamAddr   string
	upstreamStatus int
	cacheStatus    string // HIT, MISS, BYPASS, EXPIRED, STALE, UPDATING, REVALIDATED, -
	upstreamTime   time.Duration
	gzipRatio      string
	remoteUser     string
	fromUpstream   bool
	origMethod     string
	headConvert    bool
	cacheRefresh   bool
	internalDepth  int
}

// varContext is the read-only $variable view over one request, its
// route and the outcome owned by serve. It has no setters: phases
// that change routing or the response report write to the
// requestOutcome directly. Templates expanded late — add_header,
// add_trailer, access log — see the final values, exactly like
// nginx evaluates them at log/header time.
type varContext struct {
	req      *http.Request // sanitised inbound request
	rc       *core.RequestContext
	siteHost string
	started  time.Time
	out      *requestOutcome
}

func (v *varContext) scheme() string {
	if v.req.TLS != nil {
		return "https"
	}
	// sanitiseInbound records the trusted outer scheme here.
	if p := v.req.Header.Get("X-Forwarded-Proto"); p == "https" || p == "http" {
		return p
	}
	return "http"
}

// get returns one variable's value. Unknown names expand to ""
// (config validation rejects them at load; this is the
// programmatic-config backstop).
func (v *varContext) get(name string) string {
	r := v.req
	switch name {
	case "host":
		return v.rc.Host
	case "server_name":
		return v.siteHost
	case "server_port":
		if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
			return port
		}
		if v.scheme() == "https" {
			return "443"
		}
		return "80"
	case "remote_addr", "binary_remote_addr":
		return v.rc.ClientIP
	case "remote_port":
		if _, port, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			return port
		}
		return ""
	case "remote_user":
		return v.out.remoteUser
	case "proxy_add_x_forwarded_for":
		// nginx semantics: the client's X-Forwarded-For as sent,
		// with the observed client address appended. rc.Headers
		// holds the original headers (sanitiseInbound stripped
		// them from the outbound request). An operator who
		// configures this variable explicitly opts into nginx
		// behaviour; the default sanitised chain is unaffected.
		orig := strings.Join(rcHeaderValues(v.rc, "X-Forwarded-For"), ", ")
		if orig == "" {
			return v.rc.ClientIP
		}
		return orig + ", " + v.rc.ClientIP
	case "scheme":
		return v.scheme()
	case "request_uri":
		return requestURIOf(r)
	case "uri":
		return v.out.uri
	case "request_method":
		if v.out.origMethod != "" {
			return v.out.origMethod
		}
		return r.Method
	case "request":
		return r.Method + " " + requestURIOf(r) + " " + r.Proto
	case "server_protocol":
		return r.Proto
	case "args", "query_string":
		return r.URL.RawQuery
	case "content_type":
		return r.Header.Get("Content-Type")
	case "content_length":
		if r.ContentLength < 0 {
			return ""
		}
		return strconv.FormatInt(r.ContentLength, 10)
	case "document_root":
		return v.out.root
	case "request_filename":
		if v.out.root == "" {
			return ""
		}
		return strings.TrimSuffix(v.out.root, "/") + v.out.uri
	case "upstream_addr":
		return v.out.upstreamAddr
	case "upstream_status":
		if v.out.upstreamStatus == 0 {
			return ""
		}
		return strconv.Itoa(v.out.upstreamStatus)
	case "upstream_cache_status":
		if v.out.cacheStatus == "" {
			return "-"
		}
		return v.out.cacheStatus
	case "upstream_response_time":
		if v.out.upstreamTime == 0 {
			return ""
		}
		return strconv.FormatFloat(v.out.upstreamTime.Seconds(), 'f', 3, 64)
	case "status":
		if v.out.status == 0 {
			return ""
		}
		return strconv.Itoa(v.out.status)
	case "body_bytes_sent", "bytes_sent":
		return strconv.FormatInt(v.out.bodyBytes, 10)
	case "request_time":
		return strconv.FormatFloat(time.Since(v.started).Seconds(), 'f', 3, 64)
	case "msec":
		return strconv.FormatFloat(float64(time.Now().UnixMilli())/1000, 'f', 3, 64)
	case "time_local":
		return time.Now().Format("02/Jan/2006:15:04:05 -0700")
	case "time_iso8601":
		return time.Now().Format("2006-01-02T15:04:05-07:00")
	case "ssl_protocol":
		if r.TLS != nil {
			return tlsVersionName(r.TLS.Version)
		}
		return ""
	case "ssl_cipher":
		if r.TLS != nil {
			return tlsCipherName(r.TLS.CipherSuite)
		}
		return ""
	case "gzip_ratio":
		if v.out.gzipRatio == "" {
			return "-"
		}
		return v.out.gzipRatio
	case "connection":
		return ""
	case "request_id":
		return v.rc.ID
	case "limit_rate":
		return "0"
	}
	if strings.HasPrefix(name, "http_") {
		header := strings.ReplaceAll(name[len("http_"):], "_", "-")
		return strings.Join(rcHeaderValues(v.rc, http.CanonicalHeaderKey(header)), ", ")
	}
	return ""
}

func rcHeaderValues(rc *core.RequestContext, name string) []string {
	if rc == nil || rc.Headers == nil {
		return nil
	}
	return rc.Headers.Values(name)
}

// expand replaces $name and ${name} in s. A $ not starting a valid
// variable name is literal.
func (v *varContext) expand(s string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		if s[i+1] == '{' {
			end := strings.IndexByte(s[i:], '}')
			if end > 2 {
				b.WriteString(v.get(s[i+2 : i+end]))
				i += end
				continue
			}
			b.WriteByte(s[i])
			continue
		}
		if !isVarStartByte(s[i+1]) {
			b.WriteByte(s[i])
			continue
		}
		end := i + 1
		for end < len(s) && isVarCharByte(s[end]) {
			end++
		}
		b.WriteString(v.get(s[i+1 : end]))
		i = end - 1
	}
	return b.String()
}

// truthy evaluates a cache_bypass/cache_no_cache template the nginx
// way: empty or "0" is false, anything else is true.
func (v *varContext) truthy(template string) bool {
	val := v.expand(template)
	return val != "" && val != "0"
}

func isVarStartByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isVarCharByte(c byte) bool {
	return isVarStartByte(c) || (c >= '0' && c <= '9')
}

// requestURIOf returns the original request URI in origin form.
// Server requests carry it in RequestURI; absolute-form (proxies,
// httptest) is normalised to path?query like nginx $request_uri.
func requestURIOf(r *http.Request) string {
	uri := r.RequestURI
	if uri == "" {
		return r.URL.RequestURI()
	}
	if strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://") {
		return r.URL.RequestURI()
	}
	return uri
}
