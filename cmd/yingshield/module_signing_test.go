package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

func requireSigningOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type signingIdentity struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func TestModuleSigningCLIAndLiveRevocation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	eku := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}
	issue := func(serial int64, parent signingIdentity, key crypto.Signer, ca bool) signingIdentity {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), IsCA: ca, BasicConstraintsValid: true,
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
			Subject: pkix.Name{CommonName: big.NewInt(serial).String()}}
		switch {
		case serial == 1:
			template.MaxPathLen, template.KeyUsage, template.NotAfter = 1, x509.KeyUsageCertSign, now.AddDate(100, 0, 0)
			parent = signingIdentity{template, key}
		case ca:
			template.MaxPathLenZero, template.KeyUsage = true, x509.KeyUsageCertSign
		case serial == 5:
			template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{eku}
		default:
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, key.Public(), parent.key)
		requireSigningOK(t, err)
		cert, err := x509.ParseCertificate(der)
		requireSigningOK(t, err)
		return signingIdentity{cert, key}
	}
	edKey := func() ed25519.PrivateKey {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		requireSigningOK(t, err)
		return key
	}
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	requireSigningOK(t, err)
	root := issue(1, signingIdentity{}, rootKey, true)
	publishing, policyCA := issue(2, root, edKey(), true), issue(3, root, edKey(), true)
	publisher, signer := issue(4, publishing, edKey(), false), issue(5, policyCA, edKey(), false)
	publisherRef, signerRef := modtrust.Reference(publisher.cert, publishing.cert), modtrust.Reference(signer.cert, policyCA.cert)
	intermediates := []modtrust.IntermediateAuthorization{
		{Certificate: modtrust.Reference(publishing.cert, root.cert), Role: modtrust.PublisherRole},
		{Certificate: modtrust.Reference(policyCA.cert, root.cert), Role: modtrust.PolicyRole},
	}
	verifier, err := modtrust.NewVerifier(modtrust.Anchor{RootDER: root.cert.Raw, RootSPKI: modtrust.Sum(root.cert.RawSubjectPublicKeyInfo),
		Domain: modtrust.ModuleDomain, PolicySigningEKU: eku, MinimumPolicySequence: 1, Intermediates: intermediates, PolicySigners: []modtrust.CertificateRef{signerRef}})
	requireSigningOK(t, err)
	previous := moduleTrustVerifier
	moduleTrustVerifier = verifier
	t.Cleanup(func() { moduleTrustVerifier = previous })
	dir := t.TempDir()
	write := func(path string, data []byte) string {
		t.Helper()
		path = filepath.Join(dir, path)
		requireSigningOK(t, os.WriteFile(path, data, 0o600))
		return path
	}
	toJSON := func(value any) []byte {
		data, err := json.Marshal(value)
		requireSigningOK(t, err)
		return data
	}
	keyDER := func(key crypto.Signer) []byte {
		data, err := x509.MarshalPKCS8PrivateKey(key)
		requireSigningOK(t, err)
		return data
	}
	var output bytes.Buffer
	command := func(args ...string) {
		t.Helper()
		output.Reset()
		if err := run(append([]string{"module"}, args...), &output); err != nil {
			t.Fatalf("%s: %v (%s)", args[0], err, &output)
		}
	}
	path := writeCanaryConfig(t, `{"listen":"127.0.0.1:8080","ruleset":"off","panel_token":"`+decoyTestToken+`",
		"ai_defense":{"mode":"off","endpoint_discovery":true,"unknown_api_policy":"score"},
		"zones":[{"zone":"example.com","sites":[{"host":"example.com","locations":[{"path":"/business","modifier":"=","return":{"code":200,"text":"origin"}}]}]}]}`)
	configArgs := []string{"--config", path}
	password := write("password", []byte("test passphrase\n"))
	rootPath := write("root-key.pem", encryptModuleTestKey(t, keyDER(root.key), "test passphrase"))
	if _, err := readModuleKey(rootPath, write("wrong-password", []byte("wrong\n"))); err != errModuleKey {
		t.Fatalf("wrong password: %v", err)
	}
	signRevocation := func(epoch uint64, ref modtrust.CertificateRef, name string) string {
		issued := now.Add(-time.Minute)
		input := write(name+"-unsigned.json", toJSON(modtrust.RevocationBundle{SchemaVersion: 1, Domain: modtrust.ModuleDomain,
			Epoch: epoch, IssuedAt: issued, ExpiresAt: issued.Add(modtrust.RevocationValidity), Revoked: []modtrust.CertificateRef{ref}}))
		signed := filepath.Join(dir, name+".json")
		command("sign-revocation", "--key", rootPath, "--passphrase-file", password, "--input", input, "--output", signed)
		return signed
	}
	extra := modtrust.CertificateRef{Identity: modtrust.Identity{IssuerSPKI: modtrust.Sum(root.cert.RawSubjectPublicKeyInfo), Serial: "99"}, DER: modtrust.Sum([]byte("another certificate"))}
	command(append([]string{"revoke-import", signRevocation(1, extra, "initial")}, configArgs...)...)
	command(append([]string{"status"}, configArgs...)...)
	if !strings.Contains(output.String(), "revocation epoch: 1") {
		t.Fatalf("pre-policy status: %s", &output)
	}

	payload := map[string][]byte{
		"rules.json": []byte(`[{"ID":"test-rule","Variables":[{"Name":"REQUEST_FILENAME"}],"Operator":{"Type":"streq","Argument":"/business"},"Score":4}]`),
		"LICENSE":    []byte("test license"), "sbom.json": []byte(`{}`), "provenance.json": []byte(`{}`),
	}
	requireSigningOK(t, os.Mkdir(filepath.Join(dir, "payload"), 0o700))
	for name, data := range payload {
		write(filepath.Join("payload", name), data)
	}
	manifest := modpkg.Manifest{SchemaVersion: 1, Name: "cli-module", Version: "1.0.0", ReleaseSequence: 1, Kind: "rules",
		Entrypoints: modpkg.Entrypoints{Rules: "rules.json"}, Edition: "community", Entitlement: "none", Author: "test fixture", PublishedAt: now,
		Compatibility: modpkg.Compatibility{Host: modpkg.VersionRange{Min: "0.0.0", Max: "99.0.0"}, API: modpkg.InterfaceRange{Min: 1, Max: 2},
			ABI: modpkg.InterfaceRange{Min: 1, Max: 2}, Platforms: []string{"any"}},
		Permissions: []modpkg.Permission{{Capability: "rules.read-input", Scope: "zone", Constraints: modpkg.PermissionConstraints{MaxBytes: 512}}},
		Source:      modpkg.Source{Location: "private:test", Revision: "0123456789abcdef0123456789abcdef01234567"},
		SBOM:        "sbom.json", Provenance: "provenance.json", Licenses: []string{"LICENSE"}}
	manifestRaw, err := modpkg.PrepareManifest(manifest, modtrust.Chain{LeafDER: publisher.cert.Raw, IntermediateDER: publishing.cert.Raw}, payload)
	requireSigningOK(t, err)
	packPath := filepath.Join(dir, "module.ysmod")
	command("pack", "--input", write("manifest.json", manifestRaw), "--payload", filepath.Join(dir, "payload"),
		"--key", write("publisher.key", keyDER(publisher.key)), "--leaf", write("publisher.der", publisher.cert.Raw),
		"--intermediate", write("publishing.der", publishing.cert.Raw), "--output", packPath)
	scope := modtrust.Scope{Name: manifest.Name, Kind: manifest.Kind, Edition: manifest.Edition}
	policy := modtrust.Policy{Domain: modtrust.ModuleDomain, Sequence: 1, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		PolicyIntermediate: intermediates[1].Certificate, Intermediates: intermediates, PolicySigners: []modtrust.CertificateRef{signerRef},
		Publishers: []modtrust.PublisherAuthorization{{Certificate: publisherRef, Scope: scope}},
		Catalog: []modtrust.Catalog{{Name: manifest.Name, Head: 1, Minimum: 1, Loadable: []modtrust.Release{
			{Sequence: 1, Manifest: modtrust.Sum(manifestRaw), Signer: publisherRef.Identity}}}},
		Revoked: modtrust.Revocations{Certificates: []modtrust.Identity{}, Keys: []modtrust.Digest{}, Artifacts: []modtrust.Digest{}}}
	policyPath := filepath.Join(dir, "policy.json")
	command("sign-policy", "--input", write("policy-unsigned.json", toJSON(policy)), "--key", write("signer.key", keyDER(signer.key)),
		"--leaf", write("signer.der", signer.cert.Raw), "--intermediate", write("policy-ca.der", policyCA.cert.Raw), "--output", policyPath)
	command(append([]string{"import", packPath, "--policy", policyPath}, configArgs...)...)
	command(append([]string{"activate", "cli-module@1.0.0"}, configArgs...)...)
	revocation, err := os.ReadFile(signRevocation(2, publisherRef, "publisher-revoked"))
	requireSigningOK(t, err)

	cfg, err := config.Load(path)
	requireSigningOK(t, err)
	stateDir := resolveStateDir(cfg, path)
	lease, err := statefile.Acquire(stateDir)
	requireSigningOK(t, err)
	t.Cleanup(func() { requireSigningOK(t, lease.Close()) })
	secret := []byte("test-challenge-secret-at-least-32-chars")
	state := newRuntimeState(cfg, secret, stateDir)
	state.lease = lease
	proxyHandler, panelHandler, _, _, err := newLiveHandlers(cfg, secret, path, state, nil)
	requireSigningOK(t, err)
	request := func(method, url, csrf string, authorized, confirm bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://localhost"+url, bytes.NewReader(revocation))
		req.RemoteAddr = "127.0.0.1:12345"
		if authorized {
			req.Header.Set("Authorization", "Bearer "+decoyTestToken)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-YingShield-CSRF", csrf)
		if confirm {
			req.Header.Set("X-YingShield-Confirm-Revocation", "yes")
		}
		response := httptest.NewRecorder()
		panelHandler.ServeHTTP(response, req)
		return response
	}
	before := request("GET", "/", "", true, false).Body.String()
	_, token, found := strings.Cut(before, `name="yingshield-csrf" content="`)
	csrf, _, _ := strings.Cut(token, `"`)
	if !found || !strings.Contains(before, "活动集</td>") {
		t.Fatal("active module or CSRF token missing from panel")
	}
	const endpoint = "/api/modules/revoke-import"
	for _, attempt := range []struct {
		status     int
		token      string
		auth, sure bool
	}{{401, csrf, false, true}, {403, "", true, true}, {400, csrf, true, false}, {200, csrf, true, true}} {
		if response := request("POST", endpoint, attempt.token, attempt.auth, attempt.sure); response.Code != attempt.status {
			t.Fatalf("revocation upload status %d, want %d: %s", response.Code, attempt.status, response.Body)
		}
	}
	after := request("GET", "/", "", true, false).Body.String()
	if !strings.Contains(after, "仅核心防护") || !strings.Contains(after, "已吊销</td>") || !strings.Contains(after, "根签吊销 epoch</dt><dd>2") {
		t.Fatal("revoked module was not marked and deactivated on the live panel")
	}
	if response := decoyRequest(proxyHandler, "GET", "/business", "192.0.2.5"); response.Code != http.StatusOK || response.Body.String() != "origin" {
		t.Fatalf("core route not available after revocation: %d %s", response.Code, response.Body)
	}
}

func encryptModuleTestKey(t *testing.T, plain []byte, password string) []byte {
	t.Helper()
	marshal := func(value any) []byte {
		out, err := asn1.Marshal(value)
		requireSigningOK(t, err)
		return out
	}
	algorithm := func(oid asn1.ObjectIdentifier, params []byte) pkix.AlgorithmIdentifier {
		return pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: params}}
	}
	salt, iv := []byte("test salt value!"), bytes.Repeat([]byte{7}, aes.BlockSize)
	derived, err := pbkdf2.Key(sha256.New, password, salt, 2048, 32)
	requireSigningOK(t, err)
	block, err := aes.NewCipher(derived)
	requireSigningOK(t, err)
	padding := aes.BlockSize - len(plain)%aes.BlockSize
	ciphertext := append(bytes.Clone(plain), bytes.Repeat([]byte{byte(padding)}, padding)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, ciphertext)
	params := marshal(struct {
		Salt []byte
		Iter int
		PRF  pkix.AlgorithmIdentifier
	}{salt, 2048, algorithm(oidHMACSHA256, asn1.NullBytes)})
	profile := marshal(struct{ KDF, Cipher pkix.AlgorithmIdentifier }{algorithm(oidPBKDF2, params), algorithm(oidAES256CBC, marshal(iv))})
	der := marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{algorithm(oidPBES2, profile), ciphertext})
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
}
