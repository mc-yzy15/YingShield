package nginxmig

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/tlspolicy"
)

// checkCertificates validates every site's ssl_certificate file
// against its hostname and records the verdict on the SiteDetail.
// Only the certificate file is ever opened — ssl_certificate_key is
// a recorded path and is never read. In confined mode a certificate
// resolving outside the import root is refused unread, exactly like
// an include. A rejected certificate does not reject the site; it
// marks the imported certificate refused for enablement, with the
// reason, so the importer falls back to ACME or a supplied
// certificate instead of silently enabling a bad one.
func (p *parser) checkCertificates(details []SiteDetail) {
	type certBytes struct {
		data []byte
		err  error
	}
	cache := map[string]certBytes{}
	read := func(path string) ([]byte, error) {
		if hit, ok := cache[path]; ok {
			return hit.data, hit.err
		}
		data, err := p.readFile(path, maxCertBytes)
		cache[path] = certBytes{data, err}
		return data, err
	}
	for i := range details {
		d := &details[i]
		if d.CertFile == "" {
			continue
		}
		d.CertCheck = p.checkCertificate(d, read)
		if d.CertCheck.Rejected {
			host := d.Host
			if host == "" {
				host = "(no server_name)"
			}
			p.warnf("%s:%d: ssl_certificate %s for %q rejected for enablement: %s",
				d.SourceFile, d.SourceLine, d.CertFile, host, d.CertCheck.Reason)
		}
	}
}

func (p *parser) checkCertificate(d *SiteDetail, read func(string) ([]byte, error)) *CertCheck {
	reject := func(format string, args ...any) *CertCheck {
		return &CertCheck{Rejected: true, Reason: fmt.Sprintf(format, args...)}
	}
	if strings.Contains(d.CertFile, "$") {
		return reject("ssl_certificate path %q contains a variable and cannot be resolved at import time; refusing to enable it", d.CertFile)
	}
	host := d.Host
	if host == "" || host == "_" || strings.HasPrefix(host, "~") {
		return reject("no hostname to validate the certificate against (nameless, catch-all or regex server_name); refusing to enable it")
	}
	// A wildcard site needs a wildcard certificate: probe with a
	// concrete label so "*.example.com" passes only against a
	// matching wildcard SAN, not a single-host one.
	checkHost := strings.Replace(host, "*", "probe", 1)

	path, reason := p.resolveCertPath(d)
	if path == "" {
		return reject("%s", reason)
	}
	data, err := read(path)
	if err != nil {
		return reject("cannot read certificate file %s: %v; refusing to enable it", path, err)
	}
	check := &CertCheck{Checked: true}
	if leaf := leafCertificate(data); leaf != nil {
		check.Subject = leaf.Subject.String()
		check.Issuer = leaf.Issuer.String()
		check.DNSNames = append([]string(nil), leaf.DNSNames...)
		notAfter := leaf.NotAfter
		check.NotAfter = &notAfter
		check.SelfSigned = tlspolicy.IsSelfSigned(leaf)
	}
	policy := tlspolicy.DefaultPolicy()
	policy.AllowSelfSigned = p.opts.AllowSelfSigned // default false
	policy.Roots = p.opts.CertRoots
	if err := tlspolicy.ValidatePEMChain(data, checkHost, policy); err != nil {
		check.Rejected = true
		check.Reason = fmt.Sprintf("certificate rejected for enablement: %v", err)
		return check
	}
	check.Valid = true
	return check
}

// resolveCertPath locates the ssl_certificate file. Absolute paths
// are taken as written; relative paths resolve against the import
// root first (nginx resolves against its prefix), then the
// directory of the file the server block came from. In confined
// mode a candidate outside the root is refused without touching the
// filesystem, and a symlink escaping the root is refused unread.
// It returns "" plus the rejection reason when no readable
// in-scope file exists.
func (p *parser) resolveCertPath(d *SiteDetail) (string, string) {
	var candidates []string
	if filepath.IsAbs(d.CertFile) {
		candidates = []string{filepath.Clean(d.CertFile)}
	} else {
		candidates = append(candidates, filepath.Join(p.rootAbs, d.CertFile))
		if dir := filepath.Dir(d.SourceFile); dir != "." && dir != "" {
			if alt := filepath.Join(dir, d.CertFile); alt != candidates[0] {
				candidates = append(candidates, alt)
			}
		}
	}
	var refusedOutside string
	for _, cand := range candidates {
		if p.opts.ConfineToRoot && p.lexicallyOutside(cand) {
			refusedOutside = cand
			continue
		}
		info, err := os.Stat(cand)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if p.opts.ConfineToRoot && !p.withinRoot(cand) {
			return "", fmt.Sprintf("certificate file %s resolves outside import root %s; refused unread in confined mode, refusing to enable it", cand, p.root)
		}
		return cand, ""
	}
	if refusedOutside != "" && len(candidates) == 1 {
		return "", fmt.Sprintf("certificate file %s is outside import root %s; refused unread in confined mode, refusing to enable it (upload the certificate inside the import tree, or use ACME)", refusedOutside, p.root)
	}
	return "", fmt.Sprintf("certificate file %q not found (looked for %s); refusing to enable it until it is supplied", d.CertFile, strings.Join(candidates, ", "))
}

// leafCertificate extracts the first CERTIFICATE block for report
// facts. Non-certificate blocks (including any private key sharing
// the file) are skipped, mirroring tlspolicy.ValidatePEMChain.
func leafCertificate(data []byte) *x509.Certificate {
	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		return cert
	}
	return nil
}
