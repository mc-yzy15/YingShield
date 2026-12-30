// Package nginxmig parses an existing nginx configuration (nginx.conf
// plus everything it includes) and produces a migration Report: the
// YingShield zones/sites it maps to, a per-directive account of what
// was mapped, transformed, worked around or cannot be supported, and
// warnings for anything an operator must review by hand.
//
// The parser is strictly read-only: it never modifies the nginx
// configuration, never reads private-key material (ssl_certificate_key
// paths are recorded, not opened), and bounds its input (include
// depth, file count, file and total size, statement count) so a
// hostile or accidental config cannot exhaust memory.
//
// Include confinement: Parse and ParseFile confine include (and
// ssl_certificate) reads to the import root — the entry file's
// directory, or Parse's baseDir — by default, which is the mode
// panel/upload import of untrusted trees must use. Absolute paths,
// ".." segments and symlinks that escape the root are refused and
// reported, never followed. A trusted local CLI migration may opt
// out with ParseFileWithOptions/ParseWithOptions and
// ParseOptions{ConfineToRoot: false}; includes that then cross the
// root are still annotated as cross-root in the report.
//
// The certificate named by ssl_certificate (never the key) is read
// and validated per hostname with internal/tlspolicy; a self-signed,
// expired, hostname-mismatched or otherwise untrusted certificate
// is marked rejected-for-enable in the report with the reason.
//
// Every directive encountered is classified into one of four classes
// (see catalog.go for the full core/http module matrix):
//
//   - ClassMapped:      mapped onto YingShield configuration fields.
//   - ClassEquivalent:  transformed into an equivalent YingShield
//     setting (e.g. expires -> Cache-Control).
//   - ClassWorkaround:  not auto-mapped, but a documented equivalent
//     approach exists; the note says what to do instead.
//   - ClassUnsupported: cannot be supported, with an explicit reason
//     (third-party module, Lua/Perl/njs code, stream/mail, ...).
//
// Nothing is silently dropped: Supported and Unsupported list every
// directive occurrence with file and line, and Community Edition quota
// rejections (one zone, ten hosts, no wildcards) are marked on the
// affected site with a reason instead of vanishing.
package nginxmig

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Input bounds. A real-world nginx.conf tree is far below all of
// these; they exist so parsing untrusted input stays cheap.
const (
	maxIncludeDepth = 16
	maxFiles        = 256
	maxFileBytes    = 4 << 20  // per file
	maxTotalBytes   = 16 << 20 // across all included files
	maxStatements   = 200_000
	maxBlockDepth   = 32
	maxTokenBytes   = 64 << 10
	maxCertBytes    = 1 << 20 // ssl_certificate PEM chain
)

// Community Edition quotas, mirroring internal/config. They are
// restated here so the migration report can mark rejections without
// importing the config loader (which would be a cycle in spirit:
// config consumes zones, this package produces them).
const (
	ceMaxZones = 1
	ceMaxHosts = 10
)

// Class is the support classification of a directive.
type Class string

const (
	// ClassMapped: directly mapped to YingShield configuration.
	ClassMapped Class = "mapped"
	// ClassEquivalent: transformed into an equivalent setting.
	ClassEquivalent Class = "equivalent"
	// ClassWorkaround: not auto-mapped; an equivalent approach is
	// documented in the note.
	ClassWorkaround Class = "workaround"
	// ClassUnsupported: not supportable; the note gives the reason.
	ClassUnsupported Class = "unsupported"
)

// DirectiveNote records one directive occurrence and how it was
// handled. Context is the block path, e.g. "http>server>location /api".
type DirectiveNote struct {
	Directive string `json:"directive"`
	Context   string `json:"context"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Class     Class  `json:"class"`
	Note      string `json:"note,omitempty"`
}

// DirectiveSupport is one row of the full support matrix: every
// directive in the bundled nginx core/http catalog, whether or not it
// appeared in the parsed configuration.
type DirectiveSupport struct {
	Directive string `json:"directive"`
	Module    string `json:"module"`
	Class     Class  `json:"class"`
	Note      string `json:"note,omitempty"`
	// Occurrences counts how many times the directive appeared in
	// the parsed configuration (0 when absent).
	Occurrences int `json:"occurrences"`
}

// ParseOptions controls include confinement and certificate
// validation. The zero value is the trusted-local (CLI) mode:
// includes may cross the import root (annotated in the report) and
// self-signed certificates are rejected. Panel/upload import of an
// untrusted tree must set ConfineToRoot — or simply use Parse /
// ParseFile, which default to confined. Never pass a zero
// ParseOptions for untrusted input.
type ParseOptions struct {
	// ConfineToRoot restricts every file the parser opens through
	// the configuration — include targets and the ssl_certificate
	// file — to the import root (Root, else the entry file's
	// directory / Parse's baseDir). Absolute paths, ".." segments
	// and symlinks escaping the root are refused and reported;
	// the files are not read. Reads go through os.OpenRoot, so a
	// symlink swapped in after the check still cannot escape.
	ConfineToRoot bool

	// Root overrides the import root confinement and cross-root
	// annotation are measured against, e.g. the directory an
	// uploaded archive was extracted to when the entry config sits
	// in a subdirectory of it. "" means the entry file's directory
	// (ParseFile) or baseDir (Parse). Relative certificate paths
	// also resolve against Root first. In confined mode the entry
	// file itself must lie inside Root.
	Root string

	// AllowSelfSigned is passed to tlspolicy: it waives the
	// chain-of-trust check for a self-signed leaf certificate
	// during ssl_certificate validation. Default false; expiry
	// and hostname matching are enforced either way.
	AllowSelfSigned bool

	// CertRoots is the trust-anchor pool for ssl_certificate
	// chain validation (a private CA). Nil means the system
	// roots. Prefer this over AllowSelfSigned for private CAs.
	CertRoots *x509.CertPool
}

// CertCheck is the ssl_certificate validation verdict for one
// hostname. Rejected means the imported certificate must not be
// enabled for this site (self-signed, expired, hostname mismatch,
// untrusted chain, unreadable, or outside the import root in
// confined mode); Reason says why. The site itself is not rejected
// for this — it can still be imported and issued a certificate via
// ACME, or the operator can supply a valid certificate.
type CertCheck struct {
	// Checked is true when the certificate file was read and
	// validated. It is false when validation could not run at
	// all (missing/unreadable file, variable path, confinement
	// refusal, no hostname to check against).
	Checked bool `json:"checked"`
	// Valid is true only when Checked and validation passed.
	Valid bool `json:"valid,omitempty"`
	// Rejected marks the certificate refused for enablement.
	Rejected bool   `json:"rejected,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Leaf facts, present when the certificate file parsed.
	Subject    string     `json:"subject,omitempty"`
	Issuer     string     `json:"issuer,omitempty"`
	DNSNames   []string   `json:"dns_names,omitempty"`
	NotAfter   *time.Time `json:"not_after,omitempty"`
	SelfSigned bool       `json:"self_signed,omitempty"`
}

// Listen is one parsed listen directive.
type Listen struct {
	Addr          string `json:"addr,omitempty"` // bind address, "" = wildcard
	Port          int    `json:"port"`
	SSL           bool   `json:"ssl,omitempty"`
	HTTP2         bool   `json:"http2,omitempty"`
	DefaultServer bool   `json:"default_server,omitempty"`
	ProxyProtocol bool   `json:"proxy_protocol,omitempty"`
	Raw           string `json:"raw"`
}

// SiteDetail is the migration view of one server_name: the mapped
// core.Site plus the nginx-side facts (listen sockets, TLS material
// paths, logs) that have no core field, and the quota verdict.
type SiteDetail struct {
	Host          string   `json:"host"` // "" for a nameless default server
	ServerNames   []string `json:"server_names,omitempty"`
	Wildcard      bool     `json:"wildcard,omitempty"`
	IsIP          bool     `json:"is_ip,omitempty"`
	DefaultServer bool     `json:"default_server,omitempty"`
	Listens       []Listen `json:"listens,omitempty"`
	SSL           bool     `json:"ssl,omitempty"`
	// CertFile/KeyFile are paths recorded from ssl_certificate /
	// ssl_certificate_key. The key file is never opened.
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
	// CertCheck is the validation verdict for CertFile against
	// this hostname; nil when no ssl_certificate was set.
	CertCheck    *CertCheck `json:"cert_check,omitempty"`
	SSLProtocols []string   `json:"ssl_protocols,omitempty"`
	WebSocket    bool       `json:"websocket,omitempty"`
	AccessLog    string     `json:"access_log,omitempty"`
	ErrorLog     string     `json:"error_log,omitempty"`
	SourceFile   string     `json:"source_file"`
	SourceLine   int        `json:"source_line"`
	// Rejected marks sites kept out of Report.Zones (quota,
	// wildcard, duplicate, nameless, ...). RejectReason says why;
	// Site still carries the mapped configuration so a commercial
	// import or a manual fix does not lose it.
	Rejected     bool      `json:"rejected,omitempty"`
	RejectReason string    `json:"reject_reason,omitempty"`
	Site         core.Site `json:"site"`
}

// Report is the result of parsing one nginx configuration tree.
type Report struct {
	// SourceFiles lists every file read, in first-read order,
	// starting with the entry file.
	SourceFiles []string `json:"source_files"`
	// Zones holds the accepted sites grouped by registrable domain,
	// ready to import. Community Edition quota overflow is not in
	// here; it is in Sites with Rejected set.
	Zones []core.ZoneConfig `json:"zones"`
	// Sites details every server_name found, accepted or rejected.
	Sites []SiteDetail `json:"sites"`
	// Supported lists every directive occurrence that was mapped,
	// equivalently transformed, or is a recognized no-op.
	Supported []DirectiveNote `json:"supported"`
	// Unsupported lists every directive occurrence that needs a
	// workaround or cannot be supported, with the reason.
	Unsupported []DirectiveNote `json:"unsupported"`
	// Matrix is the complete bundled directive support matrix with
	// occurrence counts for this configuration.
	Matrix   []DirectiveSupport `json:"matrix"`
	Warnings []string           `json:"warnings,omitempty"`
}

// ParseFile parses the nginx configuration rooted at path, following
// include directives (globs and paths relative to the including file,
// falling back to the entry file's directory, as nginx resolves
// relative to its prefix). It only reads; nothing is modified.
//
// Default behaviour: includes and the ssl_certificate file are
// confined to the entry file's directory (the import root) — the
// safe default for panel/upload import. A trusted local migration
// whose tree legitimately includes files elsewhere (e.g. a BaoTa
// vhost directory outside the nginx conf dir) must use
// ParseFileWithOptions with ConfineToRoot false; cross-root includes
// are then followed but annotated in the report.
func ParseFile(path string) (*Report, error) {
	return ParseFileWithOptions(path, ParseOptions{ConfineToRoot: true})
}

// ParseFileWithOptions is ParseFile with explicit ParseOptions. A
// zero ParseOptions is the trusted-local CLI mode (no confinement);
// do not use it for untrusted/uploaded configurations.
func ParseFileWithOptions(path string, opts ParseOptions) (*Report, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("nginxmig: %w", err)
	}
	root := opts.Root
	if root == "" {
		root = filepath.Dir(abs)
	}
	p, err := newParser(filepath.Dir(abs), root, opts)
	if err != nil {
		return nil, err
	}
	defer p.close()
	if opts.ConfineToRoot && !p.withinRoot(abs) {
		return nil, fmt.Errorf("nginxmig: entry file %s is outside import root %s; refusing to read it in confined mode", abs, p.root)
	}
	stmts, err := p.loadFile(abs, 0)
	if err != nil {
		return nil, err
	}
	return p.convert(stmts), nil
}

// Parse parses nginx configuration text held in memory. Relative
// include paths resolve against baseDir ("" means the process working
// directory). The entry text is labelled "<input>" in notes.
//
// Default behaviour: confined to baseDir, exactly like ParseFile —
// the safe default for panel/upload import. Use ParseWithOptions
// with ConfineToRoot false only for trusted local input.
func Parse(data []byte, baseDir string) (*Report, error) {
	return ParseWithOptions(data, baseDir, ParseOptions{ConfineToRoot: true})
}

// ParseWithOptions is Parse with explicit ParseOptions. A zero
// ParseOptions is the trusted-local CLI mode (no confinement); do
// not use it for untrusted/uploaded configurations.
func ParseWithOptions(data []byte, baseDir string, opts ParseOptions) (*Report, error) {
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("nginxmig: input is %d bytes, limit is %d", len(data), maxFileBytes)
	}
	if baseDir == "" {
		baseDir = "."
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("nginxmig: %w", err)
	}
	root := opts.Root
	if root == "" {
		root = abs
	}
	p, err := newParser(abs, root, opts)
	if err != nil {
		return nil, err
	}
	defer p.close()
	p.sourceFiles = append(p.sourceFiles, "<input>")
	p.totalBytes += len(data)
	stmts, err := p.parseText(data, "<input>", abs, 0, nil)
	if err != nil {
		return nil, err
	}
	return p.convert(stmts), nil
}

// readBounded reads at most limit+1 bytes and errors past the limit,
// so a huge file is rejected without being loaded whole.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // path vetted by confinement check or trusted-local mode; read-only by design
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedFile(f, path, limit)
}

// readBoundedFile is readBounded over an already-open file (used for
// os.Root-confined reads).
func readBoundedFile(f *os.File, path string, limit int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s is %d bytes, limit is %d", path, info.Size(), limit)
	}
	buf := make([]byte, 0, info.Size())
	tmp := make([]byte, 32<<10)
	for {
		n, rerr := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if int64(len(buf)) > limit {
			return nil, fmt.Errorf("%s exceeds %d byte limit", path, limit)
		}
		if rerr != nil {
			break
		}
	}
	return buf, nil
}
