package modtrust

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestEmbeddedModuleTrust(t *testing.T) {
	verifier, err := EmbeddedVerifier()
	if err != nil {
		t.Fatal(err)
	}
	root, intermediates := verifier.TrustAnchorStatus()
	want := Digest("65d3843f5544ea03a0c3ee5aff554dbd9d4a285426424b1e9cc2a87752e378ef")
	if verifier.Status() != Wired || root != want || root != Sum(verifier.root.RawSubjectPublicKeyInfo) ||
		len(intermediates) != 2 || verifier.anchor.MinimumPolicySequence != 1 || verifier.anchor.Domain != ModuleDomain ||
		verifier.anchor.PolicySigningEKU.String() != "1.3.6.1.4.1.32473.1" {
		t.Fatalf("unexpected embedded anchor: %s %s %+v", verifier.Status(), root, intermediates)
	}
	for index, name := range []string{"publishing-intermediate", "policy-intermediate"} {
		data, err := certificates.ReadFile("pki/" + name + ".crt")
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || intermediates[index].Certificate != Reference(cert, verifier.root) {
			t.Fatalf("incorrect %s identity: %v", name, err)
		}
	}
}
