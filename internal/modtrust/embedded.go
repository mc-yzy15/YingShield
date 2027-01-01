package modtrust

import (
	"bytes"
	"crypto/x509"
	"embed"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

const ModuleDomain = "yingshield.modules"
const embeddedRootSPKI = "65d3843f5544ea03a0c3ee5aff554dbd9d4a285426424b1e9cc2a87752e378ef"

//go:embed pki/*.crt
var certificates embed.FS

func EmbeddedVerifier() (*Verifier, error) {
	verifier, err := embeddedVerifier()
	if err != nil {
		return nil, fmt.Errorf("embedded module trust anchor: %w", err)
	}
	return verifier, nil
}

func embeddedVerifier() (*Verifier, error) {
	certs := make(map[string]*x509.Certificate)
	for _, name := range []string{"root", "publishing-intermediate", "policy-intermediate", "publisher-leaf", "policy-leaf"} {
		data, err := certificates.ReadFile("pki/" + name + ".crt")
		if err != nil {
			return nil, err
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("%s: invalid certificate PEM", name)
		}
		cert, err := parseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		certs[name] = cert
	}
	root, publishing, policy := certs["root"], certs["publishing-intermediate"], certs["policy-intermediate"]
	if root.MaxPathLen != 1 {
		return nil, reject(SignerUntrusted, "embedded root path length is not one")
	}
	verifier, err := NewVerifier(Anchor{
		RootDER: root.Raw, RootSPKI: embeddedRootSPKI, Domain: ModuleDomain,
		PolicySigningEKU: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, MinimumPolicySequence: 1,
		Intermediates: []IntermediateAuthorization{{Reference(publishing, root), PublisherRole}, {Reference(policy, root), PolicyRole}},
		PolicySigners: []CertificateRef{Reference(certs["policy-leaf"], policy)},
	})
	if err != nil {
		return nil, err
	}
	for _, pair := range []struct {
		leaf, issuer *x509.Certificate
		role         Role
	}{{certs["publisher-leaf"], publishing, PublisherRole}, {certs["policy-leaf"], policy, PolicyRole}} {
		if _, err := verifier.verifyChain(Chain{pair.leaf.Raw, pair.issuer.Raw}, pair.role, pair.leaf.NotBefore); err != nil {
			return nil, fmt.Errorf("%s bootstrap chain: %w", pair.role, err)
		}
	}
	return verifier, nil
}
