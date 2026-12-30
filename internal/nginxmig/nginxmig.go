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
// hostile or accidental config cannot exhaust memory. Include paths
// are followed exactly as nginx would follow them, so callers should
// only point it at configurations they already trust nginx to read.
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
	"fmt"
	"os"
	"path/filepath"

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
	CertFile     string   `json:"cert_file,omitempty"`
	KeyFile      string   `json:"key_file,omitempty"`
	SSLProtocols []string `json:"ssl_protocols,omitempty"`
	WebSocket    bool     `json:"websocket,omitempty"`
	AccessLog    string   `json:"access_log,omitempty"`
	ErrorLog     string   `json:"error_log,omitempty"`
	SourceFile   string   `json:"source_file"`
	SourceLine   int      `json:"source_line"`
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
func ParseFile(path string) (*Report, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("nginxmig: %w", err)
	}
	p := newParser(filepath.Dir(abs))
	stmts, err := p.loadFile(abs, 0)
	if err != nil {
		return nil, err
	}
	return p.convert(stmts), nil
}

// Parse parses nginx configuration text held in memory. Relative
// include paths resolve against baseDir ("" means the process working
// directory). The entry text is labelled "<input>" in notes.
func Parse(data []byte, baseDir string) (*Report, error) {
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
	p := newParser(abs)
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
	f, err := os.Open(path) //nolint:gosec // operator-supplied nginx config path; read-only by design
	if err != nil {
		return nil, err
	}
	defer f.Close()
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
