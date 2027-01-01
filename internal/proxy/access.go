package proxy

// Access-phase nginx semantics: allow/deny, auth_basic (htpasswd),
// limit_req / limit_conn, and the real_ip_header family.

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/ratelimit"

	"golang.org/x/crypto/bcrypt"
)

// --- allow / deny ---

type accessRule struct {
	allow bool
	all   bool
	net   *net.IPNet
	ip    net.IP
}

func compileAccessRules(rules []core.AccessRule) ([]accessRule, bool) {
	out := make([]accessRule, 0, len(rules))
	for _, r := range rules {
		ar := accessRule{allow: r.Action == "allow"}
		switch {
		case r.CIDR == "all":
			ar.all = true
		case strings.Contains(r.CIDR, "/"):
			_, n, err := net.ParseCIDR(r.CIDR)
			if err != nil {
				return nil, false
			}
			ar.net = n
		default:
			ip := net.ParseIP(r.CIDR)
			if ip == nil {
				return nil, false
			}
			ar.ip = ip
		}
		out = append(out, ar)
	}
	return out, true
}

// accessAllowed evaluates rules in order; first match wins. No
// match means allowed (nginx: end the list with "deny all" to
// invert the default).
func accessAllowed(rules []accessRule, clientIP string) bool {
	ip := net.ParseIP(clientIP)
	for _, r := range rules {
		matched := r.all ||
			(r.ip != nil && ip != nil && r.ip.Equal(ip)) ||
			(r.net != nil && ip != nil && r.net.Contains(ip))
		if matched {
			return r.allow
		}
	}
	return true
}

// --- real_ip_header ---

type realIPConfig struct {
	header    string
	trusted   []*net.IPNet
	recursive bool
}

func compileRealIP(o *core.SiteOptions) (*realIPConfig, bool) {
	if o.RealIPHeader == "" {
		return nil, true
	}
	if len(o.SetRealIPFrom) == 0 {
		return nil, false // trusting the header from anyone: refuse
	}
	cfg := &realIPConfig{header: http.CanonicalHeaderKey(o.RealIPHeader), recursive: boolVal(o.RealIPRecursive, false)}
	for _, from := range o.SetRealIPFrom {
		if strings.Contains(from, "/") {
			_, n, err := net.ParseCIDR(from)
			if err != nil {
				return nil, false
			}
			cfg.trusted = append(cfg.trusted, n)
		} else {
			ip := net.ParseIP(from)
			if ip == nil {
				return nil, false
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			cfg.trusted = append(cfg.trusted, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return cfg, true
}

func (c *realIPConfig) isTrusted(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range c.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP returns the real client IP when the immediate peer is a
// trusted proxy, else "". Non-recursive takes the last header
// entry (the one the nearest trusted proxy appended); recursive
// walks right-to-left skipping trusted addresses, nginx
// real_ip_recursive semantics.
func (c *realIPConfig) clientIP(r *http.Request) string {
	peer := net.ParseIP(peerIP(r.RemoteAddr))
	if !c.isTrusted(peer) {
		return ""
	}
	entries := parseForwardedIPs(r.Header.Values(c.header))
	if len(entries) == 0 {
		return ""
	}
	if !c.recursive {
		return entries[len(entries)-1]
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i] == "" {
			return ""
		}
		if !c.isTrusted(net.ParseIP(entries[i])) {
			return entries[i]
		}
	}
	return entries[0]
}

// --- auth_basic ---

type authChecker struct {
	realm   string
	file    string
	inline  map[string]string
	mu      sync.Mutex
	loaded  map[string]string
	modTime time.Time
	size    int64
}

func compileAuth(a *core.AuthBasicOptions) *authChecker {
	if a == nil {
		return nil
	}
	c := &authChecker{realm: a.Realm, file: a.HtpasswdFile, inline: make(map[string]string)}
	if c.realm == "" {
		c.realm = "Restricted"
	}
	for _, u := range a.Users {
		c.inline[u.Username] = u.PasswordHash
	}
	return c
}

// users returns the merged credential map, reloading the htpasswd
// file when it changes (nginx reads it per request; mtime+size is
// the cheap equivalent). A file that cannot be read yields only
// the inline users — fail closed, never open.
func (c *authChecker) users() map[string]string {
	if c.file == "" {
		return c.inline
	}
	st, err := os.Stat(c.file)
	if err != nil {
		slog.Warn("yingshield: auth_basic htpasswd file unreadable", "file", c.file, "error", err)
		return c.inline
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded == nil || !st.ModTime().Equal(c.modTime) || st.Size() != c.size {
		loaded, err := readHtpasswd(c.file)
		if err != nil {
			slog.Warn("yingshield: auth_basic htpasswd file unreadable", "file", c.file, "error", err)
			return c.inline
		}
		c.loaded = loaded
		c.modTime = st.ModTime()
		c.size = st.Size()
	}
	merged := make(map[string]string, len(c.loaded)+len(c.inline))
	for u, h := range c.loaded {
		merged[u] = h
	}
	for u, h := range c.inline {
		merged[u] = h
	}
	return merged
}

func readHtpasswd(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	users := make(map[string]string)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		user, hash, ok := strings.Cut(line, ":")
		if !ok || user == "" {
			continue
		}
		// htpasswd lines may carry extra colon fields (comment);
		// the hash itself never contains a colon.
		hash, _, _ = strings.Cut(hash, ":")
		users[user] = strings.TrimSpace(hash)
	}
	return users, sc.Err()
}

// check verifies the request's Basic credentials. The returned
// username is set only on success. Unknown users still run a
// dummy verification so response timing does not enumerate users.
func (c *authChecker) check(r *http.Request) (string, bool) {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return "", false
	}
	hash, exists := c.users()[user]
	if !exists {
		// Dummy {SHA} comparison of the same shape.
		_ = verifyPasswordHash("{SHA}"+base64.StdEncoding.EncodeToString(make([]byte, 20)), pass)
		return "", false
	}
	if verifyPasswordHash(hash, pass) {
		return user, true
	}
	return "", false
}

func (c *authChecker) challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q, charset=\"UTF-8\"", c.realm))
	reject(w, "authorization required", http.StatusUnauthorized)
}

// verifyPasswordHash checks pass against an htpasswd hash:
// bcrypt ($2y$/$2a$/$2b$), Apache apr1 ($apr1$) or {SHA}.
func verifyPasswordHash(hash, pass string) bool {
	switch {
	case strings.HasPrefix(hash, "$2y$"), strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"):
		// x/crypto/bcrypt accepts $2a$/$2b$; $2y$ is the same
		// algorithm with a different version marker.
		normalised := "$2a$" + hash[len("$2y$"):]
		return bcrypt.CompareHashAndPassword([]byte(normalised), []byte(pass)) == nil
	case strings.HasPrefix(hash, "$apr1$"):
		computed, ok := apr1Hash(pass, hash)
		return ok && subtle.ConstantTimeCompare([]byte(computed), []byte(hash)) == 1
	case strings.HasPrefix(hash, "{SHA}"):
		sum := sha1.Sum([]byte(pass))
		want := "{SHA}" + base64.StdEncoding.EncodeToString(sum[:])
		return subtle.ConstantTimeCompare([]byte(want), []byte(hash)) == 1
	default:
		return false
	}
}

const apr1Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// apr1Hash computes the Apache MD5-crypt (apr1) hash of pass using
// the salt embedded in stored ("$apr1$<salt>$<hash>"), returning
// the full "$apr1$<salt>$<hash>" string. This is the published
// algorithm Apache htpasswd -m and nginx auth_basic use.
func apr1Hash(pass, stored string) (string, bool) {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[1] != "apr1" {
		return "", false
	}
	salt := parts[2]
	if len(salt) > 8 {
		salt = salt[:8]
	}
	ctx := md5.New()
	ctx.Write([]byte(pass))
	ctx.Write([]byte("$apr1$"))
	ctx.Write([]byte(salt))
	alt := md5.Sum([]byte(pass + salt + pass))
	for i := len(pass); i > 0; i -= 16 {
		n := i
		if n > 16 {
			n = 16
		}
		ctx.Write(alt[:n])
	}
	for i := len(pass); i > 0; i >>= 1 {
		if i&1 == 1 {
			ctx.Write([]byte{0})
		} else {
			ctx.Write([]byte{pass[0]})
		}
	}
	final := ctx.Sum(nil)
	for round := 0; round < 1000; round++ {
		c := md5.New()
		if round&1 == 1 {
			c.Write([]byte(pass))
		} else {
			c.Write(final)
		}
		if round%3 != 0 {
			c.Write([]byte(salt))
		}
		if round%7 != 0 {
			c.Write([]byte(pass))
		}
		if round&1 == 1 {
			c.Write(final)
		} else {
			c.Write([]byte(pass))
		}
		final = c.Sum(nil)
	}
	var out strings.Builder
	out.WriteString("$apr1$")
	out.WriteString(salt)
	out.WriteString("$")
	encode := func(a, b, c byte, n int) {
		v := uint32(a)<<16 | uint32(b)<<8 | uint32(c)
		for i := 0; i < n; i++ {
			out.WriteByte(apr1Alphabet[v&0x3f])
			v >>= 6
		}
	}
	encode(final[0], final[6], final[12], 4)
	encode(final[1], final[7], final[13], 4)
	encode(final[2], final[8], final[14], 4)
	encode(final[3], final[9], final[15], 4)
	encode(final[4], final[10], final[5], 4)
	encode(0, 0, final[11], 2)
	return out.String(), true
}

// --- limit_req / limit_conn ---

// limitReqState maps limit_req onto the existing ratelimit token
// bucket: capacity burst+1, refill rate_per_second. That is the
// nodelay behaviour (excess rejected immediately); nginx's delay
// mode would hold goroutines queueing, so NoDelay is accepted and
// the bucket always behaves as nodelay — documented in the matrix.
type limitReqState struct {
	opts    *core.LimitReqOptions
	limiter *ratelimit.Limiter
}

func newLimitReqState(o *core.LimitReqOptions) *limitReqState {
	if o == nil || o.RatePerSecond <= 0 {
		return nil
	}
	capacity := o.Burst + 1
	window := time.Duration(float64(capacity) / o.RatePerSecond * float64(time.Second))
	if window <= 0 {
		window = time.Millisecond
	}
	return &limitReqState{opts: o, limiter: ratelimit.New(capacity, window)}
}

func (s *limitReqState) allow(vars *varContext) bool {
	key := s.opts.Key
	if key == "" {
		key = "$remote_addr"
	}
	return s.limiter.Allow("limit_req:" + vars.expand(key))
}

func (s *limitReqState) statusCode() int {
	if s.opts.StatusCode != 0 {
		return s.opts.StatusCode
	}
	return http.StatusServiceUnavailable
}

// limitConnState counts concurrent requests per key.
type limitConnState struct {
	opts   *core.LimitConnOptions
	mu     sync.Mutex
	counts map[string]int
}

func newLimitConnState(o *core.LimitConnOptions) *limitConnState {
	if o == nil || o.Max < 1 {
		return nil
	}
	return &limitConnState{opts: o, counts: make(map[string]int)}
}

// acquire takes a connection slot; the returned release must be
// called when the request finishes. ok=false means over the limit
// (and no slot was taken).
func (s *limitConnState) acquire(vars *varContext) (release func(), ok bool) {
	key := s.opts.Key
	if key == "" {
		key = "$remote_addr"
	}
	k := vars.expand(key)
	s.mu.Lock()
	if s.counts[k] >= s.opts.Max {
		s.mu.Unlock()
		return func() {}, false
	}
	s.counts[k]++
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			if s.counts[k] <= 1 {
				delete(s.counts, k)
			} else {
				s.counts[k]--
			}
			s.mu.Unlock()
		})
	}, true
}

func (s *limitConnState) statusCode() int {
	if s.opts.StatusCode != 0 {
		return s.opts.StatusCode
	}
	return http.StatusServiceUnavailable
}

// --- access / error log files ---

// fileLogger appends lines to a log file, reopening on error so
// log rotation (rename + recreate) keeps working. Writes are
// serialised; a failed write is dropped after one reopen attempt —
// logging must never break the data plane.
type fileLogger struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

func newFileLogger(path string) *fileLogger {
	if path == "" || path == "off" {
		return nil
	}
	return &fileLogger{path: path}
}

func (l *fileLogger) log(line string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if l.f == nil {
			f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
			if err != nil {
				slog.Warn("yingshield: cannot open log file", "file", l.path, "error", err)
				return
			}
			l.f = f
		}
		if _, err := l.f.WriteString(logLineEscaper.Replace(decoy.RedactCanaries(line)) + "\n"); err != nil {
			_ = l.f.Close()
			l.f = nil
			continue
		}
		return
	}
}

var logLineEscaper = strings.NewReplacer("\r", "\\r", "\n", "\\n", "\x00", "\\0", "\x1b", "\\x1b")
