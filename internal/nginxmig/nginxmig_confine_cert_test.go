package nginxmig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTree(t *testing.T, root, rel, content string) string {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func hasSite(rep *Report, host string) bool {
	for _, s := range rep.Sites {
		if s.Host == host {
			return true
		}
	}
	return false
}

const evilServer = `server { listen 80; server_name evil.example.com; return 200 "evil"; }`

// Panel/upload default: ParseFile confines includes to the entry
// directory. An absolute include outside the root is refused unread
// and reported; the inside include still loads.
func TestConfinedAbsoluteIncludeRefused(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "import")
	secret := writeTree(t, outside, "secret.conf", evilServer)
	writeTree(t, root, "ok.conf", `server { listen 80; server_name ok.example.com; return 200 "ok"; }`)
	entry := writeTree(t, root, "nginx.conf",
		"http {\n include ok.conf;\n include "+secret+";\n}\n")

	rep, err := ParseFile(entry)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if hasSite(rep, "evil.example.com") {
		t.Errorf("outside include was followed in confined mode: %+v", rep.Sites)
	}
	if !hasSite(rep, "ok.example.com") {
		t.Errorf("inside include not followed: %+v", rep.Sites)
	}
	for _, f := range rep.SourceFiles {
		if f == secret {
			t.Errorf("refused file listed in SourceFiles: %v", rep.SourceFiles)
		}
	}
	if !warningsContain(rep, "refused outside import root") {
		t.Errorf("refusal not warned: %v", rep.Warnings)
	}
	found := false
	for _, n := range rep.Unsupported {
		if n.Directive == "include" && strings.Contains(n.Note, "refused") &&
			strings.Contains(n.Note, "outside import root") {
			found = true
		}
	}
	if !found {
		t.Errorf("refused include not in unsupported notes: %+v", rep.Unsupported)
	}
}

// A glob anchored outside the root must be refused without
// enumerating the outside directory into the report.
func TestConfinedGlobOutsideNotEnumerated(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "import")
	writeTree(t, outside, "do-not-leak-this-name.conf", evilServer)
	entry := writeTree(t, root, "nginx.conf",
		"http { include "+filepath.Join(outside, "*.conf")+"; }\n")

	rep, err := ParseFile(entry)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if hasSite(rep, "evil.example.com") {
		t.Errorf("outside glob was followed")
	}
	for _, w := range rep.Warnings {
		if strings.Contains(w, "do-not-leak-this-name") {
			t.Errorf("outside directory enumerated into warning: %q", w)
		}
	}
	for _, n := range append(rep.Supported, rep.Unsupported...) {
		if strings.Contains(n.Note, "do-not-leak-this-name") {
			t.Errorf("outside directory enumerated into note: %q", n.Note)
		}
	}
	if !warningsContain(rep, "refused outside import root") {
		t.Errorf("glob refusal not warned: %v", rep.Warnings)
	}
}

// ".." segments, a symlinked file and a symlinked directory all
// escape the root and must be refused in confined mode.
func TestConfinedDotDotAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "import")
	secret := writeTree(t, outside, "secret.conf", evilServer)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "link.conf")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entry := writeTree(t, root, "nginx.conf", `http {
    include ../outside/secret.conf;
    include link.conf;
    include linkdir/*.conf;
}`)

	rep, err := ParseFile(entry)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if hasSite(rep, "evil.example.com") {
		t.Errorf("escape include was followed: %+v", rep.Sites)
	}
	if len(rep.SourceFiles) != 1 {
		t.Errorf("source files = %v, want only the entry file", rep.SourceFiles)
	}
	refusals := 0
	for _, w := range rep.Warnings {
		if strings.Contains(w, "refused outside import root") {
			refusals++
		}
	}
	if refusals != 3 {
		t.Errorf("refusal warnings = %d, want 3: %v", refusals, rep.Warnings)
	}
}

// Trusted local CLI mode: zero ParseOptions follows cross-root
// includes but annotates them as cross-root in note and warning.
func TestUnconfinedCrossRootAnnotated(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "import")
	secret := writeTree(t, outside, "secret.conf", evilServer)
	entry := writeTree(t, root, "nginx.conf",
		"http { include "+secret+"; }\n")

	rep, err := ParseFileWithOptions(entry, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseFileWithOptions: %v", err)
	}
	if !hasSite(rep, "evil.example.com") {
		t.Fatalf("cross-root include not followed in CLI mode: %+v", rep.Sites)
	}
	if !warningsContain(rep, "cross-root include") {
		t.Errorf("cross-root include not warned: %v", rep.Warnings)
	}
	found := false
	for _, n := range rep.Supported {
		if n.Directive == "include" && strings.Contains(n.Note, "cross-root") {
			found = true
		}
	}
	if !found {
		t.Errorf("cross-root include not annotated in notes: %+v", rep.Supported)
	}
}

// Root override: an uploaded tree whose entry config sits in a
// subdirectory may include siblings inside the tree; the same tree
// under the default root (entry directory) is refused, and an entry
// outside an explicit Root is an error in confined mode.
func TestConfineRootOverride(t *testing.T) {
	base := t.TempDir()
	extract := filepath.Join(base, "extract")
	writeTree(t, extract, "shared/site.conf",
		`server { listen 80; server_name shared.example.com; return 200 "ok"; }`)
	entry := writeTree(t, extract, "conf/nginx.conf",
		"http { include ../shared/site.conf; }\n")

	rep, err := ParseFile(entry)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if hasSite(rep, "shared.example.com") {
		t.Errorf("sibling include followed under default root")
	}

	rep, err = ParseFileWithOptions(entry, ParseOptions{ConfineToRoot: true, Root: extract})
	if err != nil {
		t.Fatalf("ParseFileWithOptions Root: %v", err)
	}
	if !hasSite(rep, "shared.example.com") {
		t.Errorf("sibling include refused under Root override: %v", rep.Warnings)
	}

	if _, err := ParseFileWithOptions(entry, ParseOptions{
		ConfineToRoot: true, Root: filepath.Join(base, "elsewhere"),
	}); err == nil || !strings.Contains(err.Error(), "outside import root") {
		t.Errorf("entry outside Root: err = %v, want outside-root error", err)
	}
}

// An entry file that is itself a symlink out of its directory is
// refused in confined mode.
func TestConfinedEntrySymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "import")
	real := writeTree(t, outside, "nginx.conf", "http { }\n")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "nginx.conf")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := ParseFile(link); err == nil ||
		!strings.Contains(err.Error(), "outside import root") {
		t.Errorf("symlinked entry: err = %v, want outside-root error", err)
	}
	// CLI mode reads it.
	if _, err := ParseFileWithOptions(link, ParseOptions{}); err != nil {
		t.Errorf("symlinked entry in CLI mode: %v", err)
	}
}

// In-memory Parse is confined to baseDir by default; ParseWithOptions
// with zero options is the trusted-local mode.
func TestParseInMemoryConfinement(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "import")
	secret := writeTree(t, outside, "secret.conf", evilServer)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := []byte("http { include " + secret + "; }\n")

	rep, err := Parse(conf, root)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if hasSite(rep, "evil.example.com") || !warningsContain(rep, "refused outside import root") {
		t.Errorf("Parse followed outside include: sites=%+v warnings=%v", rep.Sites, rep.Warnings)
	}
	rep, err = ParseWithOptions(conf, root, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseWithOptions: %v", err)
	}
	if !hasSite(rep, "evil.example.com") || !warningsContain(rep, "cross-root include") {
		t.Errorf("CLI Parse did not follow+annotate: sites=%+v warnings=%v", rep.Sites, rep.Warnings)
	}
}

// ---- certificate validation -------------------------------------------

var certSerial int64 = 1000

func makeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// selfSignedPEM returns a self-signed leaf PEM (and its key) for the
// given DNS names and validity window.
func selfSignedPEM(t *testing.T, dns []string, notBefore, notAfter time.Time) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key := makeKey(t)
	certSerial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(certSerial),
		Subject:               pkix.Name{CommonName: dns[0]},
		DNSNames:              dns,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

// caSignedPEM returns a leaf PEM signed by a fresh CA, plus a root
// pool trusting that CA.
func caSignedPEM(t *testing.T, dns []string, notBefore, notAfter time.Time) ([]byte, *x509.CertPool) {
	t.Helper()
	caKey := makeKey(t)
	certSerial++
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(certSerial),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := makeKey(t)
	certSerial++
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(certSerial),
		Subject:               pkix.Name{CommonName: dns[0]},
		DNSNames:              dns,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pool
}

// certSite writes a one-server config in root pointing at certPath
// (as written in the config) with the key path set to a directory —
// proof the key is never opened, since reading it as a file would
// fail — then parses it with opts.
func certSite(t *testing.T, root, certPath string, opts ParseOptions) *Report {
	t.Helper()
	keyDir := filepath.Join(root, "key-is-a-directory")
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	entry := writeTree(t, root, "nginx.conf", `http {
    server {
        listen 443 ssl;
        server_name www.example.com;
        ssl_certificate `+certPath+`;
        ssl_certificate_key `+keyDir+`;
        location / { proxy_pass http://127.0.0.1:9000; }
    }
}`)
	rep, err := ParseFileWithOptions(entry, opts)
	if err != nil {
		t.Fatalf("ParseFileWithOptions: %v", err)
	}
	return rep
}

func TestCertSelfSignedRejectedByDefault(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	pemBytes, _ := selfSignedPEM(t, []string{"www.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	writeTree(t, root, "certs/fullchain.pem", string(pemBytes))

	rep := certSite(t, root, "certs/fullchain.pem", ParseOptions{ConfineToRoot: true})
	site := findSite(t, rep, "www.example.com")
	cc := site.CertCheck
	if cc == nil || !cc.Checked || cc.Valid || !cc.Rejected || !cc.SelfSigned {
		t.Fatalf("cert check = %+v, want checked+rejected self-signed", cc)
	}
	if !strings.Contains(cc.Reason, "self-signed") {
		t.Errorf("reason = %q, want self-signed", cc.Reason)
	}
	if site.Rejected {
		t.Errorf("site rejected for a bad certificate; only enablement should be refused")
	}
	if !warningsContain(rep, "rejected for enablement") {
		t.Errorf("rejection not warned: %v", rep.Warnings)
	}

	// Explicit opt-in waives the chain check for a self-signed leaf.
	rep = certSite(t, root, "certs/fullchain.pem",
		ParseOptions{ConfineToRoot: true, AllowSelfSigned: true})
	if cc := findSite(t, rep, "www.example.com").CertCheck; cc == nil || !cc.Valid || cc.Rejected {
		t.Errorf("AllowSelfSigned cert check = %+v, want valid", cc)
	}
}

func TestCertExpiredAndHostnameMismatchRejected(t *testing.T) {
	now := time.Now()

	root := t.TempDir()
	expired, _ := selfSignedPEM(t, []string{"www.example.com"}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	writeTree(t, root, "certs/fullchain.pem", string(expired))
	// AllowSelfSigned must not waive expiry.
	rep := certSite(t, root, "certs/fullchain.pem",
		ParseOptions{ConfineToRoot: true, AllowSelfSigned: true})
	cc := findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || !cc.Rejected || !strings.Contains(cc.Reason, "expired") {
		t.Errorf("expired cert check = %+v, want rejected expired", cc)
	}

	root = t.TempDir()
	wrongHost, _ := selfSignedPEM(t, []string{"other.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	writeTree(t, root, "certs/fullchain.pem", string(wrongHost))
	rep = certSite(t, root, "certs/fullchain.pem",
		ParseOptions{ConfineToRoot: true, AllowSelfSigned: true})
	cc = findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || !cc.Rejected || !strings.Contains(cc.Reason, "hostname mismatch") {
		t.Errorf("wrong-host cert check = %+v, want rejected hostname mismatch", cc)
	}
}

func TestCertCASignedValidWithRoots(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	pemBytes, pool := caSignedPEM(t, []string{"www.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	writeTree(t, root, "certs/fullchain.pem", string(pemBytes))

	rep := certSite(t, root, "certs/fullchain.pem",
		ParseOptions{ConfineToRoot: true, CertRoots: pool})
	cc := findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || !cc.Checked || !cc.Valid || cc.Rejected || cc.SelfSigned {
		t.Fatalf("CA-signed cert check = %+v, want valid", cc)
	}
	if len(cc.DNSNames) != 1 || cc.DNSNames[0] != "www.example.com" || cc.NotAfter == nil {
		t.Errorf("leaf facts = %+v", cc)
	}

	// Same certificate without the private CA pinned: untrusted.
	rep = certSite(t, root, "certs/fullchain.pem", ParseOptions{ConfineToRoot: true})
	cc = findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || !cc.Rejected || !strings.Contains(cc.Reason, "not trusted") {
		t.Errorf("untrusted cert check = %+v, want rejected untrusted", cc)
	}
}

func TestCertMissingAndOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "import")
	outside := filepath.Join(base, "outside")
	now := time.Now()
	pemBytes, pool := caSignedPEM(t, []string{"www.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	outsideCert := writeTree(t, outside, "fullchain.pem", string(pemBytes))

	// Missing inside the root.
	rep := certSite(t, root, "certs/fullchain.pem", ParseOptions{ConfineToRoot: true})
	cc := findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || cc.Checked || !cc.Rejected || !strings.Contains(cc.Reason, "not found") {
		t.Errorf("missing cert check = %+v, want unchecked rejected not-found", cc)
	}

	// Present but outside the root: refused unread when confined,
	// even though it would validate.
	rep = certSite(t, root, outsideCert,
		ParseOptions{ConfineToRoot: true, CertRoots: pool})
	cc = findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || cc.Checked || !cc.Rejected || !strings.Contains(cc.Reason, "outside import root") {
		t.Errorf("outside cert check = %+v, want unchecked rejected outside-root", cc)
	}

	// Trusted local mode reads and validates it.
	rep = certSite(t, root, outsideCert, ParseOptions{CertRoots: pool})
	cc = findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || !cc.Valid {
		t.Errorf("CLI outside cert check = %+v, want valid", cc)
	}

	// Symlink from inside the root to the outside certificate.
	link := filepath.Join(root, "certs", "fullchain.pem")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideCert, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	rep = certSite(t, root, "certs/fullchain.pem",
		ParseOptions{ConfineToRoot: true, CertRoots: pool})
	cc = findSite(t, rep, "www.example.com").CertCheck
	if cc == nil || cc.Checked || !cc.Rejected || !strings.Contains(cc.Reason, "outside import root") {
		t.Errorf("symlinked cert check = %+v, want unchecked rejected outside-root", cc)
	}
}

// A combined PEM (private key block sharing the certificate file) is
// validated on its certificate block only; the key block is ignored.
func TestCertCombinedPEMKeyBlockIgnored(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	pemBytes, key := selfSignedPEM(t, []string{"www.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	combined := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), pemBytes...)
	writeTree(t, root, "certs/fullchain.pem", string(combined))

	rep := certSite(t, root, "certs/fullchain.pem",
		ParseOptions{ConfineToRoot: true, AllowSelfSigned: true})
	if cc := findSite(t, rep, "www.example.com").CertCheck; cc == nil || !cc.Valid {
		t.Errorf("combined PEM cert check = %+v, want valid", cc)
	}
}

// A wildcard server_name is probed with a concrete label, so only a
// wildcard SAN validates for it.
func TestCertWildcardHostProbe(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	pemBytes, _ := selfSignedPEM(t, []string{"*.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	writeTree(t, root, "certs/fullchain.pem", string(pemBytes))
	entry := writeTree(t, root, "nginx.conf", `http {
    server {
        listen 443 ssl;
        server_name *.example.com;
        ssl_certificate certs/fullchain.pem;
        ssl_certificate_key certs/privkey.pem;
        return 200 "ok";
    }
}`)
	rep, err := ParseFileWithOptions(entry,
		ParseOptions{ConfineToRoot: true, AllowSelfSigned: true})
	if err != nil {
		t.Fatalf("ParseFileWithOptions: %v", err)
	}
	cc := findSite(t, rep, "*.example.com").CertCheck
	if cc == nil || !cc.Valid {
		t.Errorf("wildcard cert check = %+v, want valid", cc)
	}
}
