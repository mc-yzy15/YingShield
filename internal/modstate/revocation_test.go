package modstate_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

func bundleFor(t *testing.T, fixture fixture, key *mldsa.PrivateKey, domain string, epoch uint64, refs ...modtrust.CertificateRef) []byte {
	t.Helper()
	issued := fixture.now.Add(-time.Minute)
	payload, err := json.Marshal(modtrust.RevocationBundle{
		SchemaVersion: 1, Domain: domain, Epoch: epoch, IssuedAt: issued, ExpiresAt: issued.Add(modtrust.RevocationValidity), Revoked: refs,
	})
	requireOK(t, err)
	signature, err := key.Sign(nil, append([]byte("YingShield/revocation-bundle/v1\x00"), payload...), nil)
	requireOK(t, err)
	data, err := json.Marshal(struct {
		Payload   []byte `json:"payload"`
		Signature []byte `json:"signature"`
	}{payload, signature})
	requireOK(t, err)
	return data
}

func TestRootRevocationRetainsUnrelatedModules(t *testing.T) {
	fixture := newFixture(t)
	other := fixture
	_, key, err := ed25519.GenerateKey(rand.Reader)
	requireOK(t, err)
	other.publisher = issue(t, fixture.publisherCA, &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "unaffected publisher"},
		NotBefore: fixture.publisher.cert.NotBefore, NotAfter: fixture.publisher.cert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, key)
	basePack, baseEntry := fixture.pack(t, "base-module", 1, "")
	dependentPack, dependentEntry := other.pack(t, "dependent-module", 2, "base-module")
	independentPack, independentEntry := other.pack(t, "independent-module", 3, "")
	var envelope struct {
		Payload []byte `json:"payload"`
	}
	requireOK(t, json.Unmarshal(fixture.policy(t, 1, fixture.catalog("base-module", baseEntry), fixture.catalog("dependent-module", dependentEntry),
		fixture.catalog("independent-module", independentEntry)), &envelope))
	var policy modtrust.Policy
	requireOK(t, json.Unmarshal(envelope.Payload, &policy))
	for index := 1; index < len(policy.Publishers); index++ {
		policy.Publishers[index].Certificate = modtrust.Reference(other.publisher.cert, fixture.publisherCA.cert)
	}
	payload, signature, err := modtrust.SignPolicy(policy, fixture.signer.key.(ed25519.PrivateKey))
	requireOK(t, err)
	signed, err := modstate.EncodePolicy(modtrust.SignedPolicy{Payload: payload, Signature: signature,
		Chain: modtrust.Chain{LeafDER: fixture.signer.cert.Raw, IntermediateDER: fixture.signerCA.cert.Raw}})
	requireOK(t, err)
	for _, data := range [][]byte{basePack, dependentPack, independentPack} {
		release, err := fixture.store.Import(bytes.NewReader(data), bytes.NewReader(signed))
		requireOK(t, err)
		requireOK(t, fixture.store.Activate(release.Exact()))
	}
	loaded, err := fixture.store.Load()
	requireOK(t, err)
	if len(loaded.Status.Active) != 3 {
		t.Fatalf("missing active modules before revocation: %+v", loaded.Status.Active)
	}
	data := bundleFor(t, fixture, fixture.root.key.(*mldsa.PrivateKey), fixture.anchor.Domain, 1, modtrust.Reference(fixture.publisher.cert, fixture.publisherCA.cert))
	requireOK(t, fixture.store.ImportRevocation(bytes.NewReader(data)))
	loaded, err = fixture.store.Load()
	requireOK(t, err)
	if len(loaded.Status.Active) != 1 || loaded.Status.Active[0].ID != "independent-module" {
		t.Fatalf("revocation did not prune only the affected graph: %+v", loaded.Status.Active)
	}
	assertVerdict(t, loaded, "/core-block", core.ActionBlock, "")
}

func TestRootRevocationValidation(t *testing.T) {
	fixture := newFixture(t)
	key := fixture.root.key.(*mldsa.PrivateKey)
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	requireOK(t, err)
	ref := modtrust.Reference(fixture.publisher.cert, fixture.publisherCA.cert)
	valid := bundleFor(t, fixture, key, fixture.anchor.Domain, 2, ref)
	clock := fixture.store.Clock()
	for _, scenario := range []struct {
		name  string
		data  []byte
		epoch uint64
		clock modtrust.Clock
		want  error
	}{
		{"valid", valid, 1, clock, nil},
		{"forged", bundleFor(t, fixture, other, fixture.anchor.Domain, 2, ref), 1, clock, modtrust.SignatureInvalid},
		{"wrong domain", bundleFor(t, fixture, key, "wrong-domain", 2, ref), 1, clock, modtrust.SignerUntrusted},
		{"replay", valid, 2, clock, modtrust.DowngradeDenied},
		{"rollback", valid, 3, clock, modtrust.DowngradeDenied},
		{"not yet issued", valid, 1, modtrust.Clock{Now: clock.Now.Add(-time.Hour)}, modtrust.ClockUntrusted},
		{"clock below floor", valid, 1, modtrust.Clock{Now: clock.Now, LowerBound: clock.Now.Add(time.Second)}, modtrust.ClockUntrusted},
		{"expired", valid, 1, modtrust.Clock{Now: clock.Now.Add(modtrust.RevocationValidity - time.Minute)}, modtrust.TrustStale},
		{"duplicate field", append([]byte(`{"payload":"",`), valid[1:]...), 1, clock, modtrust.ContentMismatch},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			got, err := fixture.store.Verifier.VerifyRevocation(scenario.data, scenario.epoch, scenario.clock)
			if !errors.Is(err, scenario.want) || err == nil && (got.Epoch != 2 || len(got.Revoked) != 1 || got.Revoked[0] != ref) {
				t.Fatalf("bundle = %+v, error = %v, want %v", got, err, scenario.want)
			}
		})
	}
}

func TestRootRevocationPersistsAndDisablesActiveModules(t *testing.T) {
	for _, target := range []string{"publisher leaf", "publisher intermediate", "policy leaf", "policy intermediate"} {
		t.Run(target, func(t *testing.T) {
			fixture := newFixture(t)
			pack, entry := fixture.pack(t, "revocation-test", 1, "")
			policy := fixture.policy(t, 1, fixture.catalog("revocation-test", entry))
			release, err := fixture.store.Import(bytes.NewReader(pack), bytes.NewReader(policy))
			requireOK(t, err)
			requireOK(t, fixture.store.Activate(release.Exact()))
			live, err := fixture.store.Load()
			requireOK(t, err)
			if !live.Enabled() {
				t.Fatal("test release was not active")
			}
			ref := map[string]modtrust.CertificateRef{
				"publisher leaf":         modtrust.Reference(fixture.publisher.cert, fixture.publisherCA.cert),
				"publisher intermediate": fixture.anchor.Intermediates[0].Certificate,
				"policy leaf":            fixture.anchor.PolicySigners[0],
				"policy intermediate":    fixture.anchor.Intermediates[1].Certificate,
			}[target]
			key := fixture.root.key.(*mldsa.PrivateKey)
			first := bundleFor(t, fixture, key, fixture.anchor.Domain, 1, ref)
			requireOK(t, fixture.store.ImportRevocation(bytes.NewReader(first)))
			extra := modtrust.CertificateRef{Identity: modtrust.Identity{IssuerSPKI: fixture.anchor.RootSPKI, Serial: "99"}, DER: modtrust.Sum([]byte("another certificate"))}
			second := bundleFor(t, fixture, key, fixture.anchor.Domain, 2, extra)
			requireOK(t, fixture.store.ImportRevocation(bytes.NewReader(second)))
			if err := fixture.store.ImportRevocation(bytes.NewReader(first)); !errors.Is(err, modtrust.DowngradeDenied) {
				t.Fatalf("rollback: %v", err)
			}
			restarted := fixture.store
			restarted.Verifier, err = modtrust.NewVerifier(fixture.anchor)
			requireOK(t, err)
			loaded, err := restarted.Load()
			if err != nil && !errors.Is(err, modtrust.Revoked) {
				t.Fatal(err)
			}
			if loaded.Enabled() || len(loaded.Status.Active) != 0 || !loaded.Status.RevokedReleases[release.Exact()] ||
				loaded.Status.RevocationEpoch != 2 || len(loaded.Status.RevokedCertificates) != 2 {
				t.Fatalf("invalid state after restart: %+v", loaded.Status)
			}
			if _, err := restarted.Import(bytes.NewReader(pack), nil); !errors.Is(err, modtrust.Revoked) {
				t.Fatalf("revoked release reimport: %v", err)
			}
			successor := fixture.policy(t, 2, fixture.catalog("revocation-test", entry))
			if _, err := restarted.Import(bytes.NewReader(pack), bytes.NewReader(successor)); !errors.Is(err, modtrust.Revoked) {
				t.Fatalf("revoked successor import: %v", err)
			}
			if err := restarted.Activate(release.Exact()); !errors.Is(err, modtrust.Revoked) {
				t.Fatalf("revoked release activation: %v", err)
			}
			*fixture.now = fixture.now.Add(181 * 24 * time.Hour)
			loaded, _ = restarted.Load()
			if loaded.Enabled() || loaded.Status.RevocationEpoch != 2 || !loaded.Status.RevokedReleases[release.Exact()] {
				t.Fatalf("revocation expiration changed committed status: %+v", loaded.Status)
			}
		})
	}
}
