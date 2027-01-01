package modpkg_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

type identity struct {
	cert *x509.Certificate
	key  crypto.Signer
}

type pki struct {
	clock                        modtrust.Clock
	eku                          asn1.ObjectIdentifier
	root, publishingCA, policyCA identity
	publisher, policySigner      identity
}

func must[Value any](t *testing.T, value Value, err error) Value {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func code(t *testing.T, err error, want modtrust.Code) {
	t.Helper()
	var coded *modtrust.Error
	if !errors.Is(err, want) || !errors.As(err, &coded) || coded.Code != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func issue(t *testing.T, parent identity, template *x509.Certificate, key crypto.Signer) identity {
	t.Helper()
	if parent.cert == nil {
		parent = identity{template, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, key.Public(), parent.key)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	return identity{must(t, cert, err), key}
}

func edKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return must(t, key, err)
}

func newPKI(t *testing.T) pki {
	t.Helper()
	now := time.Date(2040, 1, 1, 12, 0, 0, 0, time.UTC)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ephemeral test root"},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(100, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 1,
	}
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	root := issue(t, identity{}, rootTemplate, must(t, rootKey, err))
	fixture := pki{clock: modtrust.Clock{Now: now, LowerBound: now.Add(-time.Hour)}, eku: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, root: root}
	fixture.publishingCA = fixture.intermediate(t, 2)
	fixture.policyCA = fixture.intermediate(t, 3)
	fixture.publisher = fixture.leaf(t, fixture.publishingCA, 4, nil)
	fixture.policySigner = fixture.leaf(t, fixture.policyCA, 5, func(template *x509.Certificate) {
		template.ExtKeyUsage = nil
		template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{fixture.eku}
	})
	return fixture
}

func (fixture pki) intermediate(t *testing.T, serial int64) identity {
	t.Helper()
	return issue(t, fixture.root, &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprintf("test intermediate %d", serial)},
		NotBefore: fixture.clock.Now.AddDate(0, -2, 0), NotAfter: fixture.clock.Now.AddDate(2, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true,
	}, edKey(t))
}

func (fixture pki) leaf(t *testing.T, parent identity, serial int64, edit func(*x509.Certificate)) identity {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test signer"},
		NotBefore: fixture.clock.Now.AddDate(0, -1, 0), NotAfter: fixture.clock.Now.AddDate(0, 6, 0),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if edit != nil {
		edit(template)
	}
	return issue(t, parent, template, edKey(t))
}

func (fixture pki) anchor() modtrust.Anchor {
	return modtrust.Anchor{
		RootDER: fixture.root.cert.Raw, RootSPKI: modtrust.Sum(fixture.root.cert.RawSubjectPublicKeyInfo),
		Domain: "test-only", MinimumPolicySequence: 4, PolicySigningEKU: fixture.eku,
		PolicySigners: []modtrust.CertificateRef{modtrust.Reference(fixture.policySigner.cert, fixture.policyCA.cert)},
		Intermediates: []modtrust.IntermediateAuthorization{
			{Certificate: modtrust.Reference(fixture.publishingCA.cert, fixture.root.cert), Role: modtrust.PublisherRole},
			{Certificate: modtrust.Reference(fixture.policyCA.cert, fixture.root.cert), Role: modtrust.PolicyRole},
		},
	}
}

func certificateChain(leaf, parent identity) modtrust.Chain {
	return modtrust.Chain{LeafDER: leaf.cert.Raw, IntermediateDER: parent.cert.Raw}
}

func (fixture pki) policy(raw []byte, publisher, parent identity) modtrust.Policy {
	anchor := fixture.anchor()
	ref := modtrust.Reference(publisher.cert, parent.cert)
	return modtrust.Policy{
		Domain: anchor.Domain, Sequence: 5, IssuedAt: fixture.clock.Now.Add(-time.Hour), ExpiresAt: fixture.clock.Now.AddDate(0, 0, 7),
		PolicyIntermediate: anchor.Intermediates[1].Certificate, Intermediates: anchor.Intermediates, PolicySigners: anchor.PolicySigners,
		Publishers: []modtrust.PublisherAuthorization{{Certificate: ref, Scope: modtrust.Scope{Name: "test-module", Kind: "rules", Edition: "community"}}},
		Catalog: []modtrust.Catalog{{Name: "test-module", Head: 1, Minimum: 1, Loadable: []modtrust.Release{
			{Sequence: 1, Manifest: modtrust.Sum(raw), Signer: ref.Identity},
		}}},
	}
}

func (fixture pki) signPolicy(t *testing.T, policy modtrust.Policy) modtrust.SignedPolicy {
	t.Helper()
	data, signature, err := modtrust.SignPolicy(policy, fixture.policySigner.key.(ed25519.PrivateKey))
	check(t, err)
	return modtrust.SignedPolicy{Payload: data, Signature: signature, Chain: certificateChain(fixture.policySigner, fixture.policyCA)}
}

func module(t *testing.T, leaf, parent identity) ([]byte, []byte, map[string][]byte) {
	t.Helper()
	manifest := modpkg.Manifest{
		SchemaVersion: 1, Name: "test-module", Version: "1.0.0", ReleaseSequence: 1, Kind: "rules",
		Entrypoints: modpkg.Entrypoints{Rules: "rules.json"},
		Compatibility: modpkg.Compatibility{
			Host: modpkg.VersionRange{Min: "1.0.0", Max: "2.0.0"}, API: modpkg.InterfaceRange{Min: 1, Max: 2},
			ABI: modpkg.InterfaceRange{Min: 1, Max: 2}, Platforms: []string{"any"},
		},
		Edition: "community", Entitlement: "none", Author: "test fixture",
		Source: modpkg.Source{Location: "private:test", Revision: "0123456789abcdef0123456789abcdef01234567"}, PublishedAt: leaf.cert.NotBefore,
		SBOM: "sbom.json", Provenance: "provenance.json", Licenses: []string{"LICENSE"},
	}
	payload := map[string][]byte{"rules.json": []byte(`[]`), "sbom.json": []byte(`{}`), "provenance.json": []byte(`{}`), "LICENSE": []byte("test license")}
	raw, err := modpkg.PrepareManifest(manifest, certificateChain(leaf, parent), payload)
	check(t, err)
	signature, err := modtrust.SignManifest(raw, leaf.key.(ed25519.PrivateKey))
	return raw, must(t, signature, err), payload
}

type tarEntry struct {
	name string
	data []byte
	kind byte
}

func entries(raw, signature []byte, chain modtrust.Chain, payload map[string][]byte) []tarEntry {
	return []tarEntry{
		{"manifest.json", raw, tar.TypeReg}, {"signature.ed25519", signature, tar.TypeReg},
		{"certs/publisher.der", chain.LeafDER, tar.TypeReg}, {"certs/intermediate.der", chain.IntermediateDER, tar.TypeReg},
		{"LICENSE", payload["LICENSE"], tar.TypeReg}, {"provenance.json", payload["provenance.json"], tar.TypeReg},
		{"rules.json", payload["rules.json"], tar.TypeReg}, {"sbom.json", payload["sbom.json"], tar.TypeReg},
	}
}

func envelope(t *testing.T, entries []tarEntry, extra []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	stream := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(stream)
	for _, entry := range entries {
		format := tar.FormatUSTAR
		if entry.kind == tar.TypeXGlobalHeader {
			check(t, writer.WriteHeader(&tar.Header{Typeflag: entry.kind, PAXRecords: map[string]string{"comment": "invalid"}}))
			continue
		}
		header := &tar.Header{Name: entry.name, Typeflag: entry.kind, Size: int64(len(entry.data)), Mode: 0o644, Format: format}
		if entry.kind == tar.TypeSymlink {
			header.Linkname = "rules.json"
		}
		check(t, writer.WriteHeader(header))
		_, err := writer.Write(entry.data)
		check(t, err)
	}
	check(t, writer.Close())
	_, err := stream.Write(extra)
	check(t, err)
	check(t, stream.Close())
	return buffer.Bytes()
}

func TestPackageAdmission(t *testing.T) {
	fixture := newPKI(t)
	verifier, err := modtrust.NewVerifier(fixture.anchor())
	check(t, err)
	raw, signature, payload := module(t, fixture.publisher, fixture.publishingCA)
	chain := certificateChain(fixture.publisher, fixture.publishingCA)
	policy := fixture.policy(raw, fixture.publisher, fixture.publishingCA)
	snapshot, err := verifier.VerifyPolicy(fixture.signPolicy(t, policy), nil, fixture.clock)
	check(t, err)
	pack, err := modpkg.Pack(raw, signature, chain, payload)
	check(t, err)
	second, err := modpkg.Pack(raw, signature, chain, payload)
	if !bytes.Equal(pack, must(t, second, err)) {
		t.Fatal("pack output was not deterministic")
	}
	verified, err := modpkg.Verify(bytes.NewReader(pack), verifier, snapshot, modtrust.Install, fixture.clock)
	check(t, err)
	if verified.ManifestSHA256 != modtrust.Sum(raw) || !bytes.Equal(verified.Files["rules.json"], payload["rules.json"]) {
		t.Fatal("verification did not return the signed manifest digest and exact payload")
	}
	unwired, err := modtrust.NewVerifier(modtrust.Anchor{})
	check(t, err)
	_, err = modpkg.Verify(bytes.NewReader(pack), unwired, snapshot, modtrust.Load, fixture.clock)
	code(t, err, modtrust.SignerUntrusted)

	for _, test := range []struct {
		name  string
		edit  func([]tarEntry) []tarEntry
		extra []byte
		tail  []byte
		want  modtrust.Code
	}{
		{name: "missing signature", edit: func(files []tarEntry) []tarEntry { return slices.Delete(files, 1, 2) }, want: modtrust.SignatureMissing},
		{name: "incorrect signature", edit: func(files []tarEntry) []tarEntry { files[1].data = make([]byte, 64); return files }, want: modtrust.SignatureInvalid},
		{name: "original JSON bytes signed", edit: func(files []tarEntry) []tarEntry { files[0].data = append([]byte(" "), files[0].data...); return files }, want: modtrust.SignatureInvalid},
		{name: "certificate DER substitution with same key", edit: func(files []tarEntry) []tarEntry {
			alternate := *fixture.publisher.cert
			alternate.SerialNumber = big.NewInt(74)
			files[2].data = issue(t, fixture.publishingCA, &alternate, fixture.publisher.key).cert.Raw
			return files
		}, want: modtrust.ContentMismatch},
		{name: "added file", edit: func(files []tarEntry) []tarEntry { return append(files, tarEntry{"zzz", nil, tar.TypeReg}) }, want: modtrust.ContentMismatch},
		{name: "deleted file", edit: func(files []tarEntry) []tarEntry { return files[:len(files)-1] }, want: modtrust.ContentMismatch},
		{name: "changed file", edit: func(files []tarEntry) []tarEntry { files[6].data = []byte(`{}`); return files }, want: modtrust.ContentMismatch},
		{name: "duplicate file", edit: func(files []tarEntry) []tarEntry { return append(files, files[len(files)-1]) }, want: modtrust.ContentMismatch},
		{name: "path traversal", edit: func(files []tarEntry) []tarEntry { files[4].name = "../LICENSE"; return files }, want: modtrust.ContentMismatch},
		{name: "symlink", edit: func(files []tarEntry) []tarEntry { files[4].kind, files[4].data = tar.TypeSymlink, nil; return files }, want: modtrust.ContentMismatch},
		{name: "directory", edit: func(files []tarEntry) []tarEntry {
			files[4].name, files[4].kind, files[4].data = "LICENSE/", tar.TypeDir, nil
			return files
		}, want: modtrust.ContentMismatch},
		{name: "PAX header", edit: func(files []tarEntry) []tarEntry {
			return slices.Insert(files, 4, tarEntry{kind: tar.TypeXGlobalHeader})
		}, want: modtrust.ContentMismatch},
		{name: "oversize manifest", edit: func(files []tarEntry) []tarEntry { files[0].data = make([]byte, modpkg.MaxManifest+1); return files }, want: modtrust.PackageLimitExceeded},
		{name: "oversize certificate", edit: func(files []tarEntry) []tarEntry {
			files[2].data = make([]byte, modtrust.MaxCertificate+1)
			return files
		}, want: modtrust.PackageLimitExceeded},
		{name: "oversize unpacked", edit: func(files []tarEntry) []tarEntry { files[6].data = make([]byte, modpkg.MaxUnpacked); return files }, want: modtrust.PackageLimitExceeded},
		{name: "oversize compressed", edit: func(files []tarEntry) []tarEntry {
			return append(files, tarEntry{"zzz", noise(t, modpkg.MaxCompressed), tar.TypeReg})
		}, want: modtrust.PackageLimitExceeded},
		{name: "too many files", edit: func(files []tarEntry) []tarEntry {
			for index := 0; index < modpkg.MaxFiles; index++ {
				files = append(files, tarEntry{fmt.Sprintf("z%03d", index), nil, tar.TypeReg})
			}
			return files
		}, want: modtrust.PackageLimitExceeded},
		{name: "trailing TAR data", extra: []byte("nonzero"), want: modtrust.ContentMismatch},
		{name: "trailing gzip data", tail: []byte("trailing"), want: modtrust.ContentMismatch},
		{name: "concatenated gzip", tail: pack, want: modtrust.ContentMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := entries(raw, signature, chain, payload)
			if test.edit != nil {
				files = test.edit(files)
			}
			input := append(envelope(t, files, test.extra), test.tail...)
			_, err := modpkg.Verify(bytes.NewReader(input), verifier, snapshot, modtrust.Load, fixture.clock)
			code(t, err, test.want)
		})
	}
	t.Run("corrupt gzip checksum", func(t *testing.T) {
		corrupt := bytes.Clone(pack)
		corrupt[len(corrupt)-8] ^= 1
		_, err := modpkg.Verify(bytes.NewReader(corrupt), verifier, snapshot, modtrust.Load, fixture.clock)
		code(t, err, modtrust.ContentMismatch)
	})
}

func noise(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	_, err := rand.Read(data)
	check(t, err)
	return data
}

func TestPackageCertificateAndPolicyRejection(t *testing.T) {
	fixture := newPKI(t)
	foreign := newPKI(t)
	unknownCA := fixture.intermediate(t, 99)
	verifier, err := modtrust.NewVerifier(fixture.anchor())
	check(t, err)
	for _, test := range []struct {
		name         string
		leaf, parent identity
		revoke       bool
		want         modtrust.Code
	}{
		{"foreign root", foreign.publisher, foreign.publishingCA, false, modtrust.SignerUntrusted},
		{"root signed leaf", fixture.leaf(t, fixture.root, 89, nil), fixture.publishingCA, false, modtrust.SignerUntrusted},
		{"wrong role EKU", fixture.policySigner, fixture.policyCA, false, modtrust.SignerUntrusted},
		{"unknown critical extension", fixture.leaf(t, fixture.publishingCA, 86, func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 8}, Critical: true, Value: []byte{5, 0}}}
		}), fixture.publishingCA, false, modtrust.SignerUntrusted},
		{"expired leaf", fixture.leaf(t, fixture.publishingCA, 88, func(template *x509.Certificate) {
			template.NotAfter = fixture.clock.Now.Add(-time.Second)
		}), fixture.publishingCA, false, modtrust.CertExpired},
		{"revoked intermediate", fixture.publisher, fixture.publishingCA, true, modtrust.Revoked},
		{"root-signed but unlisted intermediate", fixture.leaf(t, unknownCA, 87, nil), unknownCA, false, modtrust.SignerUntrusted},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, signature, payload := module(t, test.leaf, test.parent)
			policy := fixture.policy(raw, test.leaf, test.parent)
			if test.revoke {
				policy.Revoked.Certificates = []modtrust.Identity{modtrust.Reference(test.parent.cert, fixture.root.cert).Identity}
			}
			snapshot, err := verifier.VerifyPolicy(fixture.signPolicy(t, policy), nil, fixture.clock)
			check(t, err)
			pack, err := modpkg.Pack(raw, signature, certificateChain(test.leaf, test.parent), payload)
			check(t, err)
			_, err = modpkg.Verify(bytes.NewReader(pack), verifier, snapshot, modtrust.Load, fixture.clock)
			code(t, err, test.want)
		})
	}
}

func TestPolicyTransitions(t *testing.T) {
	fixture := newPKI(t)
	verifier, err := modtrust.NewVerifier(fixture.anchor())
	check(t, err)
	raw, _, _ := module(t, fixture.publisher, fixture.publishingCA)
	policy := fixture.policy(raw, fixture.publisher, fixture.publishingCA)
	signed := fixture.signPolicy(t, policy)
	current, err := verifier.VerifyPolicy(signed, nil, fixture.clock)
	check(t, err)
	for _, test := range []struct {
		name string
		edit func(*modtrust.Policy, *modtrust.Clock)
		want modtrust.Code
	}{
		{"sequence rollback", func(policy *modtrust.Policy, _ *modtrust.Clock) { policy.Sequence -= 2 }, modtrust.DowngradeDenied},
		{"equal sequence replay", func(policy *modtrust.Policy, _ *modtrust.Clock) { policy.Sequence-- }, modtrust.DowngradeDenied},
		{"expired snapshot", func(policy *modtrust.Policy, clock *modtrust.Clock) { policy.ExpiresAt = clock.Now }, modtrust.TrustStale},
		{"policy lifetime exceeds thirty days", func(policy *modtrust.Policy, _ *modtrust.Clock) {
			policy.ExpiresAt = policy.IssuedAt.Add(30*24*time.Hour + time.Second)
		}, modtrust.TrustStale},
		{"clock below lower bound", func(_ *modtrust.Policy, clock *modtrust.Clock) { clock.Now = clock.LowerBound.Add(-time.Second) }, modtrust.ClockUntrusted},
		{"different domain", func(policy *modtrust.Policy, _ *modtrust.Clock) { policy.Domain = "other" }, modtrust.SignerUntrusted},
		{"same release different digest", func(policy *modtrust.Policy, _ *modtrust.Clock) {
			policy.Catalog[0].Loadable[0].Manifest = modtrust.Sum([]byte("other release"))
		}, modtrust.DowngradeDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := fixture.policy(raw, fixture.publisher, fixture.publishingCA)
			next.Sequence++
			clock := fixture.clock
			test.edit(&next, &clock)
			_, err := verifier.VerifyPolicy(fixture.signPolicy(t, next), current, clock)
			code(t, err, test.want)
		})
	}
	t.Run("policy signature is domain separated", func(t *testing.T) {
		other := signed
		signature, err := modtrust.SignManifest(signed.Payload, fixture.policySigner.key.(ed25519.PrivateKey))
		other.Signature = must(t, signature, err)
		_, err = verifier.VerifyPolicy(other, nil, fixture.clock)
		code(t, err, modtrust.SignatureInvalid)
	})
	t.Run("revocation is sticky", func(t *testing.T) {
		revoking := fixture.policy(raw, fixture.publisher, fixture.publishingCA)
		revoking.Sequence++
		revoking.Revoked.Artifacts = []modtrust.Digest{modtrust.Sum(raw)}
		next, err := verifier.VerifyPolicy(fixture.signPolicy(t, revoking), current, fixture.clock)
		check(t, err)
		revoking.Sequence++
		revoking.Revoked.Artifacts = nil
		_, err = verifier.VerifyPolicy(fixture.signPolicy(t, revoking), next, fixture.clock)
		code(t, err, modtrust.DowngradeDenied)
	})
	t.Run("policy leaf cannot delegate itself but can rotate after prior authorization", func(t *testing.T) {
		replacement := fixture.leaf(t, fixture.policyCA, 88, func(template *x509.Certificate) {
			template.ExtKeyUsage = nil
			template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{fixture.eku}
		})
		rotated := fixture
		rotated.policySigner = replacement
		next := fixture.policy(raw, fixture.publisher, fixture.publishingCA)
		next.Sequence++
		next.PolicySigners = []modtrust.CertificateRef{modtrust.Reference(replacement.cert, fixture.policyCA.cert)}
		_, err := verifier.VerifyPolicy(rotated.signPolicy(t, next), current, fixture.clock)
		code(t, err, modtrust.SignerUntrusted)
		delegated, err := verifier.VerifyPolicy(fixture.signPolicy(t, next), current, fixture.clock)
		check(t, err)
		next.Sequence++
		accepted, err := verifier.VerifyPolicy(rotated.signPolicy(t, next), delegated, fixture.clock)
		check(t, err)
		if accepted.Sequence() != next.Sequence {
			t.Fatal("rotated signer did not advance policy")
		}
	})
	t.Run("accepted policy expires at load time", func(t *testing.T) {
		clock := fixture.clock
		clock.Now = policy.ExpiresAt
		code(t, verifier.CheckPolicy(current, clock), modtrust.TrustStale)
	})
}
