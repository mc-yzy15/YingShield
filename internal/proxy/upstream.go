package proxy

// Upstream pools and per-site reverse proxies: nginx upstream {}
// semantics (weighted round-robin, least_conn, ip_hash, random,
// hash; backup; max_fails/fail_timeout passive health; slow_start;
// max_conns), proxy_next_upstream retries, and the proxy_*
// transport knobs (timeouts, TLS verification/SNI, bind, PROXY
// protocol, keepalive, HTTP version).

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type poolServer struct {
	cfg    core.UpstreamServer
	target *url.URL
	weight int

	// Guarded by pool.mu.
	currentWeight float64
	fails         int
	downUntil     time.Time
	recoveredAt   time.Time
	active        int
	probeFailures int
	probePasses   int
	probeDown     bool
}

func (s *poolServer) addr() string { return s.target.Host }

type upstreamPool struct {
	primaries []*poolServer
	backups   []*poolServer
	mu        sync.Mutex
}

// compilePool builds a pool from a single upstream plus an
// upstreams list (combined: the single upstream is a weight-1
// primary). Returns (nil, true) when no upstream is configured and
// (nil, false) when one is unusable — the site then answers 502,
// fail-closed and visible, matching the historical behaviour for a
// bad upstream URL.
func compilePool(single string, servers []core.UpstreamServer) (*upstreamPool, bool) {
	var all []core.UpstreamServer
	if strings.TrimSpace(single) != "" {
		all = append(all, core.UpstreamServer{URL: single})
	}
	all = append(all, servers...)
	if len(all) == 0 {
		return nil, true
	}
	pool := &upstreamPool{}
	for _, cfg := range all {
		target, ok := parseUpstreamTarget(cfg.URL)
		if !ok {
			return nil, false
		}
		weight := cfg.Weight
		if weight == 0 {
			weight = 1
		}
		if weight < 0 || weight > 100 {
			return nil, false
		}
		srv := &poolServer{cfg: cfg, target: target, weight: weight}
		if cfg.Backup {
			pool.backups = append(pool.backups, srv)
		} else {
			pool.primaries = append(pool.primaries, srv)
		}
	}
	if len(pool.primaries) == 0 {
		// All-backup pool: backups become the primaries, otherwise
		// the site could never be served.
		pool.primaries, pool.backups = pool.backups, nil
	}
	return pool, true
}

func parseUpstreamTarget(raw string) (*url.URL, bool) {
	target, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || target.Host == "" ||
		(target.Scheme != "http" && target.Scheme != "https") {
		return nil, false
	}
	// Credentials would become an Authorization header and a query
	// would merge into every request; neither is a legitimate way
	// to configure an origin. A path prefix is kept (mounting an
	// upstream under a prefix is legitimate).
	target.User = nil
	target.RawQuery = ""
	target.ForceQuery = false
	target.Fragment = ""
	target.RawFragment = ""
	return target, true
}

func (p *upstreamPool) size() int { return len(p.primaries) + len(p.backups) }

// pick chooses the next server for one attempt. Primaries first;
// backups only when no primary is available (all excluded by
// earlier attempts, marked down, or at max_conns). A non-nil
// result reserves an active slot until end is called.
func (p *upstreamPool) pick(lb, key string, exclude map[*poolServer]bool) *poolServer {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	reserve := func(ignoreMaxConns bool) *poolServer {
		srv := p.pickFrom(p.primaries, lb, key, exclude, now, ignoreMaxConns)
		if srv == nil {
			srv = p.pickFrom(p.backups, lb, key, exclude, now, ignoreMaxConns)
		}
		if srv != nil {
			srv.active++
		}
		return srv
	}
	if srv := reserve(false); srv != nil {
		return srv
	}
	// Everything is down or at max_conns. nginx answers 502 while
	// servers are marked down; but if the only reason is max_conns
	// (a soft cap), serving from the least loaded beats failing.
	return reserve(true)
}

// pickFrom implements the balancing methods over one tier.
// ignoreMaxConns is the soft-cap fallback pass.
func (p *upstreamPool) pickFrom(tier []*poolServer, lb, key string, exclude map[*poolServer]bool, now time.Time, ignoreMaxConns bool) *poolServer {
	var candidates []*poolServer
	for _, srv := range tier {
		if exclude[srv] {
			continue
		}
		if srv.probeDown || now.Before(srv.downUntil) {
			continue
		}
		if !ignoreMaxConns && srv.cfg.MaxConns > 0 && srv.active >= srv.cfg.MaxConns {
			continue
		}
		candidates = append(candidates, srv)
	}
	if len(candidates) == 0 {
		return nil
	}
	switch lb {
	case "least_conn":
		best := candidates[0]
		bestScore := float64(best.active) / float64(effectiveWeight(best, now))
		for _, srv := range candidates[1:] {
			score := float64(srv.active) / float64(effectiveWeight(srv, now))
			if score < bestScore {
				best, bestScore = srv, score
			}
		}
		return best
	case "ip_hash", "hash":
		h := fnv.New64a()
		_, _ = h.Write([]byte(key))
		total := 0
		for _, srv := range candidates {
			total += effectiveWeight(srv, now)
		}
		n := int(h.Sum64() % uint64(total))
		for _, srv := range candidates {
			n -= effectiveWeight(srv, now)
			if n < 0 {
				return srv
			}
		}
		return candidates[len(candidates)-1]
	case "random":
		total := 0
		for _, srv := range candidates {
			total += effectiveWeight(srv, now)
		}
		n := rand.IntN(total)
		for _, srv := range candidates {
			n -= effectiveWeight(srv, now)
			if n < 0 {
				return srv
			}
		}
		return candidates[len(candidates)-1]
	default: // weighted round-robin, nginx smooth algorithm
		total := 0
		var best *poolServer
		for _, srv := range candidates {
			w := effectiveWeight(srv, now)
			total += w
			srv.currentWeight += float64(w)
			if best == nil || srv.currentWeight > best.currentWeight {
				best = srv
			}
		}
		best.currentWeight -= float64(total)
		return best
	}
}

// effectiveWeight applies slow_start ramping after recovery.
func effectiveWeight(srv *poolServer, now time.Time) int {
	if srv.cfg.SlowStartSeconds > 0 && !srv.recoveredAt.IsZero() {
		elapsed := now.Sub(srv.recoveredAt).Seconds()
		slow := float64(srv.cfg.SlowStartSeconds)
		if elapsed < slow {
			w := int(float64(srv.weight) * elapsed / slow)
			if w < 1 {
				w = 1
			}
			return w
		}
	}
	return srv.weight
}

func (p *upstreamPool) end(srv *poolServer) {
	p.mu.Lock()
	srv.active--
	p.mu.Unlock()
}

// record feeds passive health checking: MaxFails consecutive
// failures mark the server down for FailTimeoutSeconds (default
// 10s, nginx's fail_timeout default).
func (p *upstreamPool) record(srv *poolServer, success bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if success {
		if srv.fails > 0 && srv.cfg.SlowStartSeconds > 0 {
			srv.recoveredAt = time.Now()
		}
		srv.fails = 0
		return
	}
	srv.fails++
	if srv.cfg.MaxFails > 0 && srv.fails >= srv.cfg.MaxFails {
		timeout := srv.cfg.FailTimeoutSeconds
		if timeout <= 0 {
			timeout = 10
		}
		srv.downUntil = time.Now().Add(time.Duration(timeout) * time.Second)
		srv.fails = 0
		srv.recoveredAt = srv.downUntil
	}
}

// probeRecord applies one active health-check result to srv. Probe
// thresholds and their effect on availability live beside the passive
// health state so all transitions of a server's availability are
// owned by the pool.
func (p *upstreamPool) probeRecord(srv *poolServer, success bool, check *core.UpstreamHealthCheck) {
	if srv == nil || check == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if success {
		srv.probeFailures = 0
		threshold := max(1, check.SuccessThreshold)
		srv.probePasses = min(threshold, srv.probePasses+1)
		if srv.probeDown && srv.probePasses == threshold {
			srv.probeDown = false
			srv.recoveredAt = maxTime(srv.downUntil, time.Now())
		}
		return
	}
	srv.probePasses = 0
	threshold := check.FailureThreshold
	if threshold <= 0 {
		threshold = 2
	}
	srv.probeFailures = min(threshold, srv.probeFailures+1)
	srv.probeDown = srv.probeDown || srv.probeFailures == threshold
}

// serverHealth reports the active status, passive down state and
// overall availability of one server. Callers never take pool.mu or
// touch a poolServer field themselves.
func (p *upstreamPool) serverHealth(srv *poolServer, check *core.UpstreamHealthCheck, now time.Time) (active string, passiveDown, available bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	active = "off"
	if check != nil {
		switch {
		case srv.probeDown:
			active = "down"
		case srv.probeFailures != 0:
			active = "failing"
		case srv.probePasses != 0:
			active = "up"
		default:
			active = "pending"
		}
	}
	passiveDown = now.Before(srv.downUntil)
	return active, passiveDown, !passiveDown && !srv.probeDown
}

// servers returns every server in the pool, primaries first.
func (p *upstreamPool) servers() []*poolServer {
	out := make([]*poolServer, 0, len(p.primaries)+len(p.backups))
	out = append(out, p.primaries...)
	out = append(out, p.backups...)
	return out
}

// clearPassiveDown clears a server's passive down window. Used by
// tests that need to observe slow-start recovery.
func (p *upstreamPool) clearPassiveDown(srv *poolServer) {
	p.mu.Lock()
	srv.downUntil = time.Time{}
	p.mu.Unlock()
}

func maxTime(first, second time.Time) time.Time {
	if first.After(second) {
		return first
	}
	return second
}

// --- per-attempt state ---

type attemptContextKey struct{}

// attemptState carries one upstream attempt's outcome from the
// ReverseProxy hooks back to the dispatch loop, which decides
// whether proxy_next_upstream retries another server.
type attemptState struct {
	vars   *varContext
	eff    *compiledOptions
	server *poolServer

	allowRetry    bool // another attempt may follow; suppress the error response
	failed        bool
	err           error
	status        int
	accelRedirect string
	revalidated   bool

	cacheKey        string
	revalidate      *cacheEntry
	staleEntry      *cacheEntry
	useStale        bool
	noStore         bool
	cacheUses       int
	headConvert     bool
	errorSuppressed bool
	bodyTracker     *bodyLimitTracker
	cacheCapturing  bool
	started         time.Time
}

var (
	errNextUpstream    = errors.New("proxy: next upstream")
	errAccelRedirect   = errors.New("proxy: X-Accel-Redirect")
	errCacheRevalidate = errors.New("proxy: cache revalidated")
)

func attemptFromContext(ctx context.Context) *attemptState {
	if ctx == nil {
		return nil
	}
	a, _ := ctx.Value(attemptContextKey{}).(*attemptState)
	return a
}

// nextUpstreamAllows reports whether the configured
// proxy_next_upstream list permits a retry for this outcome.
// Default (empty list) is nginx's default: error timeout.
func nextUpstreamAllows(list []string, transportErr error, status int) bool {
	if len(list) == 0 {
		list = []string{"error", "timeout"}
	}
	for _, v := range list {
		switch v {
		case "off":
			return false
		case "error":
			if transportErr != nil && !isTimeoutErr(transportErr) {
				return true
			}
		case "timeout", "invalid_header":
			if transportErr != nil && isTimeoutErr(transportErr) {
				return true
			}
			if v == "invalid_header" && transportErr != nil {
				return true
			}
		default:
			if strings.HasPrefix(v, "http_") && status != 0 {
				if code, err := strconv.Atoi(v[len("http_"):]); err == nil && code == status {
					return true
				}
			}
		}
	}
	return false
}

func nextUpstreamNonIdempotent(list []string) bool {
	for _, v := range list {
		if v == "non_idempotent" {
			return true
		}
	}
	return false
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// --- transport ---

// buildTransport clones the shared upstream transport when the
// site/location overrides timeouts or proxy_* transport knobs;
// otherwise the shared transport is returned so connection pooling
// is not fragmented for the common case. A dial guard also forces
// a clone: the guard is per-Handler and must not leak into the
// shared transport other handlers dial through. ok=false means
// the configuration is unusable (e.g. unreadable CA bundle) and
// the site must fail closed with 502.
func buildTransport(eff *compiledOptions, guard UpstreamDialGuard) (http.RoundTripper, bool) {
	o := &eff.opts
	p := o.Proxy
	overrides := o.ProxyTimeouts != (core.ProxyTimeouts{}) ||
		(p != nil && (p.SSLVerify != nil || p.SSLTrustedCertificate != "" ||
			p.SSLName != "" || p.SSLServerName != nil || len(p.SSLProtocols) > 0 ||
			len(p.SSLCiphers) > 0 || p.SSLSessionReuse != nil || p.Bind != "" ||
			boolVal(p.Protocol, false) || p.SocketKeepalive != nil || p.Keepalive > 0 ||
			p.KeepaliveTimeoutSecs > 0 || p.HTTPVersion != ""))
	if !overrides && guard == nil {
		return upstreamTransport, true
	}
	if !overrides {
		tr := upstreamTransport.Clone()
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = guardedDialContext(dialer, guard)
		return tr, true
	}
	tr := upstreamTransport.Clone()
	connect := time.Duration(o.ProxyTimeouts.ConnectSeconds) * time.Second
	if connect <= 0 {
		connect = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: connect, KeepAlive: 30 * time.Second}
	if p != nil {
		if p.Bind != "" {
			ip := net.ParseIP(p.Bind)
			if ip == nil {
				return nil, false
			}
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
		if p.SocketKeepalive != nil {
			if *p.SocketKeepalive {
				dialer.KeepAlive = 30 * time.Second
			} else {
				dialer.KeepAlive = -1
			}
		}
	}
	sendTimeout := time.Duration(o.ProxyTimeouts.SendSeconds) * time.Second
	protocol := p != nil && boolVal(p.Protocol, false)
	// The guard wraps the innermost dial: it resolves, checks
	// every candidate IP, and dials the checked IP itself, so
	// no second resolution can rebind past the check. PROXY
	// protocol and send-deadline wrapping stay outside it.
	dial := dialer.DialContext
	if guard != nil {
		dial = guardedDialContext(dialer, guard)
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if protocol {
			if err := writeProxyProtocolHeader(ctx, conn); err != nil {
				_ = conn.Close()
				return nil, err
			}
		}
		if sendTimeout > 0 {
			conn = &writeDeadlineConn{Conn: conn, timeout: sendTimeout}
		}
		return conn, nil
	}
	tr.TLSHandshakeTimeout = connect
	if o.ProxyTimeouts.ReadSeconds > 0 {
		tr.ResponseHeaderTimeout = time.Duration(o.ProxyTimeouts.ReadSeconds) * time.Second
	}
	if p != nil {
		if p.Keepalive > 0 {
			tr.MaxIdleConnsPerHost = p.Keepalive
		}
		if p.KeepaliveTimeoutSecs > 0 {
			tr.IdleConnTimeout = time.Duration(p.KeepaliveTimeoutSecs) * time.Second
		}
		if boolVal(p.Protocol, false) {
			// A PROXY header names one client; a pooled
			// connection must never be reused for another.
			tr.DisableKeepAlives = true
		}
		switch p.HTTPVersion {
		case "2":
			tr.ForceAttemptHTTP2 = true
		case "1.0", "1.1":
			tr.ForceAttemptHTTP2 = false
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		tlsCfg, ok := buildUpstreamTLSConfig(p)
		if !ok {
			return nil, false
		}
		if tlsCfg != nil {
			tr.TLSClientConfig = tlsCfg
		}
		if p.HTTPVersion == "1.0" {
			// Raw HTTP/1.0 round tripper (see http10Transport).
			// SNI customisation still applies via TLSClientConfig;
			// per-request $variable SNI is not available here.
			return &http10Transport{
				dial:      tr.DialContext,
				tlsConfig: tr.TLSClientConfig,
				timeout:   tr.ResponseHeaderTimeout,
			}, true
		}
		if p.SSLName != "" || (p.SSLServerName != nil && !*p.SSLServerName) {
			// Per-request SNI (or suppressed SNI) needs a custom
			// TLS dial; the attempt state rides the request ctx.
			base := tr.TLSClientConfig
			if base == nil {
				base = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			dial := tr.DialContext
			tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialUpstreamTLS(ctx, dial, base, p, network, addr, connect)
			}
		}
	}
	return tr, true
}

// errUpstreamDialDenied is returned when the dial guard refuses
// every address an upstream hostname resolves to.
var errUpstreamDialDenied = errors.New("proxy: upstream dial denied by guard")

// guardedDialContext returns a DialContext that resolves the
// upstream host itself, asks guard about every candidate IP, and
// dials only an approved IP literal (review 中1). Dialing the
// checked IP — rather than checking and then dialing by name —
// closes the DNS-rebinding window between check and connect.
// The transport still sees the original host:port as the dial
// address, so TLS SNI/verification keep using the configured
// hostname. Candidates are tried in resolver order; a denied or
// unreachable candidate falls through to the next, and the dial
// fails only when no approved candidate connects.
func guardedDialContext(dialer *net.Dialer, guard UpstreamDialGuard) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("proxy: upstream port %q: %w", portStr, err)
		}
		var candidates []net.IPAddr
		if ip := net.ParseIP(host); ip != nil {
			candidates = []net.IPAddr{{IP: ip}}
		} else {
			candidates, err = net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
		}
		var lastErr error
		denied := 0
		for _, candidate := range candidates {
			ip, ok := netip.AddrFromSlice(candidate.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap() // one canonical shape for guard checks
			// Honour tcp4/tcp6 restriction if the transport
			// asked for one family.
			if network == "tcp4" && !ip.Is4() || network == "tcp6" && ip.Is4() {
				continue
			}
			if !guard(ip, port) {
				denied++
				continue
			}
			target := net.JoinHostPort(ip.String(), portStr)
			if candidate.Zone != "" {
				target = net.JoinHostPort(ip.String()+"%"+candidate.Zone, portStr)
			}
			conn, err := dialer.DialContext(ctx, network, target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, err
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		if denied > 0 {
			return nil, fmt.Errorf("%w: %s resolves only to denied addresses", errUpstreamDialDenied, addr)
		}
		return nil, fmt.Errorf("proxy: no addresses for upstream %s", addr)
	}
}

// buildUpstreamTLSConfig returns nil when no TLS knob is set
// (transport default: verify against system roots, SNI = upstream
// host). Verification is on unless explicitly disabled.
func buildUpstreamTLSConfig(p *core.ProxyOptions) (*tls.Config, bool) {
	if p.SSLVerify == nil && p.SSLTrustedCertificate == "" &&
		len(p.SSLProtocols) == 0 && len(p.SSLCiphers) == 0 &&
		p.SSLSessionReuse == nil && p.SSLName == "" && p.SSLServerName == nil {
		return nil, true
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if p.SSLVerify != nil && !*p.SSLVerify {
		// Operator explicitly disabled proxy_ssl_verify.
		cfg.InsecureSkipVerify = true //nolint:gosec // explicit operator opt-out, config-validated
	}
	if p.SSLTrustedCertificate != "" {
		pem, err := os.ReadFile(p.SSLTrustedCertificate)
		if err != nil {
			slog.Warn("yingshield: proxy ssl_trusted_certificate unreadable",
				"file", p.SSLTrustedCertificate, "error", err)
			return nil, false
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			slog.Warn("yingshield: proxy ssl_trusted_certificate has no certificates",
				"file", p.SSLTrustedCertificate)
			return nil, false
		}
		cfg.RootCAs = pool
	}
	applySSLProtocols(cfg, p.SSLProtocols)
	if len(p.SSLCiphers) > 0 {
		ids, ok := cipherSuiteIDs(p.SSLCiphers)
		if !ok {
			return nil, false
		}
		cfg.CipherSuites = ids
	}
	if p.SSLSessionReuse != nil && *p.SSLSessionReuse {
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(64)
	}
	if p.SSLName != "" && !strings.Contains(p.SSLName, "$") {
		cfg.ServerName = p.SSLName
	}
	return cfg, true
}

func applySSLProtocols(cfg *tls.Config, protos []string) {
	if len(protos) == 0 {
		return
	}
	minV, maxV := uint16(tls.VersionTLS13), uint16(0)
	for _, p := range protos {
		var v uint16
		switch p {
		case "TLSv1.2":
			v = tls.VersionTLS12
		case "TLSv1.3":
			v = tls.VersionTLS13
		default:
			continue
		}
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
	}
	cfg.MinVersion = minV
	cfg.MaxVersion = maxV
}

func cipherSuiteIDs(names []string) ([]uint16, bool) {
	byName := make(map[string]uint16)
	for _, cs := range tls.CipherSuites() {
		byName[cs.Name] = cs.ID
	}
	for _, cs := range tls.InsecureCipherSuites() {
		byName[cs.Name] = cs.ID
	}
	ids := make([]uint16, 0, len(names))
	for _, name := range names {
		id, ok := byName[name]
		if !ok {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

// dialUpstreamTLS dials TCP then wraps TLS with per-request SNI
// from proxy_ssl_name (variable-expanded) and proxy_ssl_server_name
// suppression. When SNI is suppressed but verification is on, the
// certificate is verified manually against the expected name —
// crypto/tls cannot separate SNI from the verification name.
func dialUpstreamTLS(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error),
	base *tls.Config, p *core.ProxyOptions, network, addr string, handshakeTimeout time.Duration) (net.Conn, error) {
	raw, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	sni := host
	if p.SSLName != "" {
		sni = p.SSLName
		if strings.Contains(sni, "$") {
			if attempt := attemptFromContext(ctx); attempt != nil && attempt.vars != nil {
				sni = attempt.vars.expand(sni)
			} else {
				sni = host
			}
		}
	}
	verifyName := sni
	if p.SSLServerName != nil && !*p.SSLServerName {
		sni = ""
	}
	cfg := base.Clone()
	cfg.ServerName = sni
	if !cfg.InsecureSkipVerify && sni == "" {
		// Suppress SNI, verify manually against verifyName.
		roots := cfg.RootCAs
		cfg.InsecureSkipVerify = true //nolint:gosec // manual verification below replaces it
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPeerManually(rawCerts, roots, verifyName)
		}
	}
	tlsConn := tls.Client(raw, cfg)
	handshakeCtx := ctx
	if handshakeTimeout > 0 {
		var cancel context.CancelFunc
		handshakeCtx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

func verifyPeerManually(rawCerts [][]byte, roots *x509.CertPool, dnsName string) error {
	if len(rawCerts) == 0 {
		return fmt.Errorf("proxy: upstream presented no certificate")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		certs = append(certs, cert)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       dnsName,
		Roots:         roots,
		Intermediates: intermediates,
	})
	return err
}

// writeProxyProtocolHeader writes a PROXY protocol v1 header naming
// the real client (proxy_protocol on).
func writeProxyProtocolHeader(ctx context.Context, conn net.Conn) error {
	attempt := attemptFromContext(ctx)
	clientIP, clientPort := "", ""
	if attempt != nil && attempt.vars != nil {
		clientIP = attempt.vars.rc.ClientIP
		clientPort = attempt.vars.get("remote_port")
	}
	localIP, localPort := "", ""
	if addr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		localIP = addr.IP.String()
		localPort = strconv.Itoa(addr.Port)
	}
	proto := "TCP4"
	if ip := net.ParseIP(clientIP); ip != nil && ip.To4() == nil {
		proto = "TCP6"
	}
	if clientIP == "" || clientPort == "" {
		_, err := io.WriteString(conn, "PROXY UNKNOWN\r\n")
		return err
	}
	_, err := fmt.Fprintf(conn, "PROXY %s %s %s %s %s\r\n", proto, clientIP, localIP, clientPort, localPort)
	return err
}

// writeDeadlineConn bounds idle time between writes to the
// upstream (proxy_send_timeout): each Write arms a fresh deadline.
type writeDeadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c *writeDeadlineConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(b)
}

// tlsVersionName / tlsCipherName back $ssl_protocol / $ssl_cipher.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return ""
	}
}

func tlsCipherName(id uint16) string {
	return tls.CipherSuiteName(id)
}

// http10Transport implements proxy_http_version 1.0. Go's
// http.Transport always speaks HTTP/1.1 (client Request Proto
// fields are ignored), so 1.0 needs a raw round trip: dial (TLS
// when https), write an HTTP/1.0 request, parse the response.
// Connections are never reused, chunked request bodies are
// buffered to learn their length, and close-delimited response
// bodies work via http.ReadResponse.
type http10Transport struct {
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig *tls.Config
	timeout   time.Duration // response header timeout
}

func (t *http10Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	addr := req.URL.Host
	if req.URL.Port() == "" {
		if req.URL.Scheme == "https" {
			addr = net.JoinHostPort(addr, "443")
		} else {
			addr = net.JoinHostPort(addr, "80")
		}
	}
	conn, err := t.dial(req.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	dialed := conn
	stop := context.AfterFunc(req.Context(), func() { _ = dialed.Close() })
	defer stop()
	if req.URL.Scheme == "https" {
		cfg := t.tlsConfig
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		cfg = cfg.Clone()
		if cfg.ServerName == "" {
			host, _, _ := net.SplitHostPort(addr)
			cfg.ServerName = host
		}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(req.Context()); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		body, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	uri := req.URL.RequestURI()
	if uri == "" {
		uri = "/"
	}
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.0\r\n", req.Method, uri)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	fmt.Fprintf(&head, "Host: %s\r\n", host)
	for name, values := range req.Header {
		if strings.EqualFold(name, "Host") ||
			strings.EqualFold(name, "Connection") ||
			strings.EqualFold(name, "Transfer-Encoding") ||
			strings.EqualFold(name, "Content-Length") {
			continue
		}
		for _, v := range values {
			fmt.Fprintf(&head, "%s: %s\r\n", name, v)
		}
	}
	if len(body) > 0 || req.ContentLength > 0 {
		fmt.Fprintf(&head, "Content-Length: %d\r\n", len(body))
	}
	head.WriteString("\r\n")
	if _, err := io.WriteString(conn, head.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if t.timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(t.timeout))
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	resp.Body = &connBody{Reader: resp.Body, conn: conn, br: br}
	return resp, nil
}

type connBody struct {
	io.Reader
	conn net.Conn
	br   *bufio.Reader
}

func (b *connBody) Close() error { return b.conn.Close() }
