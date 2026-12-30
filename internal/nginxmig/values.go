package nginxmig

import (
	"fmt"

	"github.com/mc-yzy15/YingShield/internal/core"
	"net"
	"strconv"
	"strings"
	"time"
)

// parseSize parses an nginx size: plain bytes or k/K, m/M, g/G
// suffix (powers of 1024). Negative and overflowing values error.
func parseSize(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 'k', 'K':
		mult, s = 1<<10, s[:len(s)-1]
	case 'm', 'M':
		mult, s = 1<<20, s[:len(s)-1]
	case 'g', 'G':
		mult, s = 1<<30, s[:len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if n > (1<<62)/mult {
		return 0, fmt.Errorf("size %q overflows", s)
	}
	return n * mult, nil
}

// parseNginxTime parses an nginx time interval: a plain number is
// seconds; suffixes ms, s, m, h, d, w, M (30d), y (365d) may
// compound ("1m30s"). Returns whole seconds, rounding sub-second
// values up so a 500ms timeout does not become "unset".
func parseNginxTime(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty time interval")
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("negative time interval %q", s)
		}
		return n, nil
	}
	units := []struct {
		suffix string
		d      time.Duration
	}{
		{"ms", time.Millisecond}, {"s", time.Second}, {"m", time.Minute},
		{"h", time.Hour}, {"d", 24 * time.Hour}, {"w", 7 * 24 * time.Hour},
		{"M", 30 * 24 * time.Hour}, {"y", 365 * 24 * time.Hour},
	}
	var total time.Duration
	rest := s
	for rest != "" {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 {
			return 0, fmt.Errorf("invalid time interval %q", s)
		}
		num, err := strconv.Atoi(rest[:i])
		if err != nil {
			return 0, fmt.Errorf("invalid time interval %q", s)
		}
		rest = rest[i:]
		matched := false
		for _, u := range units {
			if strings.HasPrefix(rest, u.suffix) {
				total += time.Duration(num) * u.d
				rest = rest[len(u.suffix):]
				matched = true
				break
			}
		}
		if !matched {
			return 0, fmt.Errorf("invalid time interval %q", s)
		}
		if total > 100*365*24*time.Hour {
			return 0, fmt.Errorf("time interval %q too large", s)
		}
	}
	secs := int(total / time.Second)
	if total%time.Second != 0 {
		secs++
	}
	return secs, nil
}

// parseOnOff parses nginx on/off (also accepting true/false/1/0 as
// found in some generated configs).
func parseOnOff(s string) (bool, bool) {
	switch strings.ToLower(s) {
	case "on", "true", "1", "yes":
		return true, true
	case "off", "false", "0", "no":
		return false, true
	}
	return false, false
}

func boolPtr(b bool) *bool { return &b }

// parseListen parses one listen directive's arguments. The second
// return value lists parameters that could not be represented.
func parseListen(args []string) (Listen, []string, error) {
	if len(args) == 0 {
		return Listen{}, nil, fmt.Errorf("listen with no address")
	}
	l := Listen{Raw: strings.Join(args, " ")}
	addr := args[0]
	if strings.HasPrefix(addr, "unix:") {
		return l, nil, fmt.Errorf("unix socket listen %q", addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		// Bare port, or bare address without port (nginx: port 80,
		// or 8000 for a bare IPv6? no — bare means port).
		if _, perr := strconv.Atoi(addr); perr == nil {
			host, portStr = "", addr
		} else if ip := net.ParseIP(strings.Trim(addr, "[]")); ip != nil {
			host, portStr = ip.String(), "80"
		} else {
			return l, nil, fmt.Errorf("cannot parse listen address %q", addr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return l, nil, fmt.Errorf("invalid listen port %q", portStr)
	}
	l.Port = port
	if host != "*" {
		l.Addr = host
	}
	var unrepresented []string
	for _, param := range args[1:] {
		switch {
		case param == "ssl":
			l.SSL = true
		case param == "http2":
			l.HTTP2 = true
		case param == "default_server":
			l.DefaultServer = true
		case param == "proxy_protocol":
			l.ProxyProtocol = true
		case param == "http3" || param == "quic":
			unrepresented = append(unrepresented, param+" (HTTP/3 not auto-migrated)")
		case strings.HasPrefix(param, "backlog="), strings.HasPrefix(param, "rcvbuf="),
			strings.HasPrefix(param, "sndbuf="), param == "reuseport",
			param == "deferred", param == "bind", param == "ipv6only=on",
			param == "ipv6only=off", param == "so_keepalive=on", param == "so_keepalive=off",
			strings.HasPrefix(param, "so_keepalive="), param == "setfib=",
			strings.HasPrefix(param, "fastopen="), param == "ssl_early_data":
			// Socket tuning with no YingShield equivalent; harmless
			// to drop, but listed so it is not silent.
			unrepresented = append(unrepresented, param+" (socket tuning, no equivalent)")
		default:
			unrepresented = append(unrepresented, param)
		}
	}
	return l, unrepresented, nil
}

// nameInfo is one server_name entry, classified.
type nameInfo struct {
	raw      string
	host     string // normalized host ("" when unusable)
	wildcard bool
	isIP     bool
	regex    bool
	catchAll bool // "_" or empty
}

func classifyName(raw string) nameInfo {
	n := nameInfo{raw: raw}
	switch {
	case raw == "_" || raw == "":
		n.catchAll = true
		return n
	case strings.HasPrefix(raw, "~"):
		n.regex = true
		return n
	case strings.HasPrefix(raw, "*."):
		n.wildcard = true
		n.host = strings.ToLower(raw)
		return n
	case strings.HasSuffix(raw, ".*"):
		n.wildcard = true
		n.host = strings.ToLower(raw)
		return n
	case strings.HasPrefix(raw, "."):
		// nginx ".example.com" means example.com plus
		// *.example.com; the caller emits both.
		n.wildcard = true
		n.host = "*" + strings.ToLower(raw)
		return n
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	// server_name may carry a port in some generated configs.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	n.host = host
	if net.ParseIP(host) != nil {
		n.isIP = true
	}
	return n
}

// unknownVariables returns $variables in s that YingShield does not
// expand, so the report can flag them instead of letting them expand
// to empty strings at request time.
func unknownVariables(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range core.ScanVariables(s) {
		if !core.KnownVariable(v) && !seen[v] {
			seen[v] = true
			out = append(out, "$"+v)
		}
	}
	return out
}
