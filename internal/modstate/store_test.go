package modstate_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/events"
	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/pipeline"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

type identity struct {
	cert *x509.Certificate
	key  crypto.Signer
}

type fixture struct {
	store                                    modstate.Store
	now                                      *time.Time
	publisher, publisherCA, signer, signerCA identity
	root                                     identity
	anchor                                   modtrust.Anchor
}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func issue(t *testing.T, parent identity, template *x509.Certificate, key crypto.Signer) identity {
	t.Helper()
	if parent.cert == nil {
		parent = identity{template, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, key.Public(), parent.key)
	requireOK(t, err)
	cert, err := x509.ParseCertificate(der)
	requireOK(t, err)
	return identity{cert, key}
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	now := time.Date(2040, 1, 1, 12, 0, 0, 0, time.UTC)
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	requireOK(t, err)
	root := issue(t, identity{}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ephemeral test root"},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(100, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 1,
	}, rootKey)
	eku := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}
	makeCert := func(parent identity, serial int64, ca bool) identity {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		requireOK(t, err)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprintf("test %d", serial)},
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 3, 0), BasicConstraintsValid: true,
			IsCA: ca, MaxPathLenZero: ca, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		switch {
		case ca:
			template.KeyUsage = x509.KeyUsageCertSign
		case serial == 5:
			template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{eku}
		default:
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
		}
		return issue(t, parent, template, key)
	}
	publisherCA, signerCA := makeCert(root, 2, true), makeCert(root, 3, true)
	publisher, signer := makeCert(publisherCA, 4, false), makeCert(signerCA, 5, false)
	anchor := modtrust.Anchor{
		RootDER: root.cert.Raw, RootSPKI: modtrust.Sum(root.cert.RawSubjectPublicKeyInfo), Domain: "test-only",
		MinimumPolicySequence: 1, PolicySigningEKU: eku,
		PolicySigners: []modtrust.CertificateRef{modtrust.Reference(signer.cert, signerCA.cert)},
		Intermediates: []modtrust.IntermediateAuthorization{
			{Certificate: modtrust.Reference(publisherCA.cert, root.cert), Role: modtrust.PublisherRole},
			{Certificate: modtrust.Reference(signerCA.cert, root.cert), Role: modtrust.PolicyRole},
		},
	}
	verifier, err := modtrust.NewVerifier(anchor)
	requireOK(t, err)
	dir := t.TempDir()
	requireOK(t, os.Chmod(dir, 0o700))
	store := modstate.Store{Dir: dir, Verifier: verifier, HostVersion: "1.0.0",
		Bindings: []modstate.Binding{{Zone: "example.test"}}, Clock: func() modtrust.Clock { return modtrust.Clock{Now: now} }}
	return fixture{store, &now, publisher, publisherCA, signer, signerCA, root, anchor}
}

func (fixture fixture) pack(t *testing.T, name string, sequence uint64, dependency string) ([]byte, modtrust.Release) {
	t.Helper()
	manifest := modpkg.Manifest{
		SchemaVersion: 1, Name: name, Version: fmt.Sprintf("1.0.%d", sequence), ReleaseSequence: sequence, Kind: "rules",
		Entrypoints: modpkg.Entrypoints{Rules: "rules.json"},
		Compatibility: modpkg.Compatibility{
			Host: modpkg.VersionRange{Min: "1.0.0", Max: "2.0.0"}, API: modpkg.InterfaceRange{Min: 1, Max: 2},
			ABI: modpkg.InterfaceRange{Min: 1, Max: 2}, Platforms: []string{"any"},
		},
		Permissions: []modpkg.Permission{{Capability: "rules.read-input", Scope: "zone", Constraints: modpkg.PermissionConstraints{MaxBytes: 512}}},
		Edition:     "community", Entitlement: "none", Author: "test fixture", PublishedAt: fixture.publisher.cert.NotBefore,
		Source: modpkg.Source{Location: "private:test", Revision: "0123456789abcdef0123456789abcdef01234567"},
		SBOM:   "sbom.json", Provenance: "provenance.json", Licenses: []string{"LICENSE"},
	}
	if dependency != "" {
		manifest.Dependencies = []modpkg.Dependency{{Name: dependency, Version: modpkg.VersionRange{Min: "1.0.0", Max: "2.0.0"}}}
	}
	payload := map[string][]byte{
		"rules.json": fmt.Appendf(nil, `[{"ID":"test-rule","Variables":[{"Name":"REQUEST_FILENAME"}],"Operator":{"Type":"streq","Argument":"/match-%d"},"Score":4}]`, sequence),
		"sbom.json":  []byte(`{}`), "provenance.json": []byte(`{}`), "LICENSE": []byte("test license"),
	}
	chain := modtrust.Chain{LeafDER: fixture.publisher.cert.Raw, IntermediateDER: fixture.publisherCA.cert.Raw}
	raw, err := modpkg.PrepareManifest(manifest, chain, payload)
	requireOK(t, err)
	signature, err := modtrust.SignManifest(raw, fixture.publisher.key.(ed25519.PrivateKey))
	requireOK(t, err)
	pack, err := modpkg.Pack(raw, signature, chain, payload)
	requireOK(t, err)
	return pack, modtrust.Release{Sequence: sequence, Manifest: modtrust.Sum(raw), Signer: modtrust.Reference(fixture.publisher.cert, fixture.publisherCA.cert).Identity}
}

func (fixture fixture) catalog(name string, releases ...modtrust.Release) modtrust.Catalog {
	return modtrust.Catalog{Name: name, Head: releases[len(releases)-1].Sequence, Minimum: 1, Loadable: releases}
}

func (fixture fixture) policy(t *testing.T, sequence uint64, catalogs ...modtrust.Catalog) []byte {
	t.Helper()
	policy := modtrust.Policy{
		Domain: fixture.anchor.Domain, Sequence: sequence, IssuedAt: fixture.now.Add(-time.Minute), ExpiresAt: fixture.now.Add(time.Hour),
		PolicyIntermediate: fixture.anchor.Intermediates[1].Certificate, Intermediates: fixture.anchor.Intermediates,
		PolicySigners: fixture.anchor.PolicySigners, Catalog: catalogs,
	}
	for _, catalog := range catalogs {
		policy.Publishers = append(policy.Publishers, modtrust.PublisherAuthorization{
			Certificate: modtrust.Reference(fixture.publisher.cert, fixture.publisherCA.cert),
			Scope:       modtrust.Scope{Name: catalog.Name, Kind: "rules", Edition: "community"},
		})
	}
	payload, signature, err := modtrust.SignPolicy(policy, fixture.signer.key.(ed25519.PrivateKey))
	requireOK(t, err)
	data, err := json.Marshal(map[string][]byte{"payload": payload, "signature": signature,
		"leaf_der": fixture.signer.cert.Raw, "intermediate_der": fixture.signerCA.cert.Raw})
	requireOK(t, err)
	return data
}

func importPack(t *testing.T, store modstate.Store, pack, policy []byte) modstate.Release {
	t.Helper()
	if policy == nil {
		release, err := store.Import(bytes.NewReader(pack), nil)
		requireOK(t, err)
		return release
	}
	release, err := store.Import(bytes.NewReader(pack), bytes.NewReader(policy))
	requireOK(t, err)
	return release
}

type coreRule struct{}

func (coreRule) Name() string { return "core-test" }

func (rule coreRule) Inspect(_ context.Context, request *core.RequestContext) core.Decision {
	decision := core.Decision{Module: rule.Name()}
	if request.Path == "/core-block" {
		decision.Action = core.ActionBlock
	}
	return decision
}

func assertVerdict(t *testing.T, loaded modstate.Runtime, path string, action core.Action, source string) {
	t.Helper()
	pipeline := pipeline.New(append([]core.Module{coreRule{}}, loaded.Modules...)...).WithOptions(pipeline.WithScoreThreshold(40))
	request := &core.RequestContext{Zone: "example.test", Method: "GET", Path: path}
	decision := pipeline.Inspect(context.Background(), request)
	if decision.Action != action {
		t.Fatalf("%s: got %+v, want %s", path, decision, action)
	}
	for _, signal := range request.Decisions {
		if signal.Source != "" {
			event := events.NewMemoryStore(2).Record(request, signal)
			if signal.Source != source || !strings.Contains(event.Reason, source) {
				t.Fatalf("wrong module attribution: %+v", event)
			}
			return
		}
	}
	if source != "" {
		t.Fatal("missing signed module source")
	}
}

func TestOfflineLifecycleAndExpiry(t *testing.T) {
	fixture := newFixture(t)
	store := fixture.store
	first, approval := fixture.pack(t, "test-module", 1, "")
	oldPolicy := fixture.policy(t, 1, fixture.catalog("test-module", approval))
	old := importPack(t, store, first, oldPolicy)
	loaded, err := store.Load()
	requireOK(t, err)
	assertVerdict(t, loaded, "/match-1", core.ActionAllow, "")
	if err := store.Activate("test-module@latest"); !errors.Is(err, modtrust.Incompatible) {
		t.Fatalf("floating activation: %v", err)
	}
	requireOK(t, store.Activate(old.Exact()))
	loaded, err = store.Load()
	requireOK(t, err)
	assertVerdict(t, loaded, "/match-1", core.ActionChallenge, old.Exact()+"#"+string(old.Manifest))
	assertVerdict(t, loaded, "/core-block", core.ActionBlock, "")
	second, nextApproval := fixture.pack(t, "test-module", 2, "")
	next := importPack(t, store, second, fixture.policy(t, 2, fixture.catalog("test-module", approval, nextApproval)))
	_, err = store.Import(bytes.NewReader(first), bytes.NewReader(oldPolicy))
	if !errors.Is(err, modtrust.DowngradeDenied) {
		t.Fatalf("stale policy: %v", err)
	}
	requireOK(t, store.Activate(next.Exact()))
	loaded, err = store.Load()
	requireOK(t, err)
	assertVerdict(t, loaded, "/match-2", core.ActionChallenge, next.Exact()+"#"+string(next.Manifest))
	requireOK(t, store.Rollback())
	loaded, err = store.Load()
	requireOK(t, err)
	assertVerdict(t, loaded, "/match-1", core.ActionChallenge, old.Exact()+"#"+string(old.Manifest))
	*fixture.now = fixture.now.Add(time.Hour)
	assertVerdict(t, loaded, "/match-1", core.ActionAllow, "")
	assertVerdict(t, loaded, "/core-block", core.ActionBlock, "")
	loaded, err = store.Load()
	if !errors.Is(err, modtrust.TrustStale) || len(loaded.Modules) != 0 {
		t.Fatalf("expired policy loaded: %+v %v", loaded.Status, err)
	}
	requireOK(t, store.Remove("test-module"))
	loaded, err = store.Load()
	if !errors.Is(err, modtrust.TrustStale) || len(loaded.Status.Staged) != 0 || loaded.Status.PolicySequence != 2 {
		t.Fatalf("uninstall lost high-water state: %+v %v", loaded.Status, err)
	}
	if _, err := store.Import(bytes.NewReader(second), bytes.NewReader(oldPolicy)); !errors.Is(err, modtrust.DowngradeDenied) {
		t.Fatalf("replayed stale policy after expiry: %v", err)
	}
	latest := fixture.policy(t, 3, fixture.catalog("test-module", approval, nextApproval))
	_, err = store.Import(bytes.NewReader(second), bytes.NewReader(latest))
	if !errors.Is(err, modtrust.DowngradeDenied) {
		t.Fatalf("replayed removed release: %v", err)
	}
}

func TestRecoveryIgnoresUncommittedFilesAndRechecksPrevious(t *testing.T) {
	fixture := newFixture(t)
	store := fixture.store
	first, approval := fixture.pack(t, "test-module", 1, "")
	old := importPack(t, store, first, fixture.policy(t, 1, fixture.catalog("test-module", approval)))
	requireOK(t, store.Activate(old.Exact()))
	second, nextApproval := fixture.pack(t, "test-module", 2, "")
	next := importPack(t, store, second, fixture.policy(t, 2, fixture.catalog("test-module", approval, nextApproval)))
	requireOK(t, store.Activate(next.Exact()))
	requireOK(t, os.WriteFile(filepath.Join(store.Dir, ".state-interrupted"), []byte(`{"half":`), 0o600))
	loaded, err := store.Load()
	requireOK(t, err)
	assertVerdict(t, loaded, "/match-2", core.ActionChallenge, next.Exact()+"#"+string(next.Manifest))
	requireOK(t, os.WriteFile(filepath.Join(store.Dir, "module-object-"+string(next.Object)), second[:len(second)/2], 0o600))
	loaded, err = store.Load()
	if !errors.Is(err, modtrust.ContentMismatch) || !loaded.Status.Recovered || loaded.Status.PolicySequence != 2 {
		t.Fatalf("previous set not recovered: %+v %v", loaded.Status, err)
	}
	assertVerdict(t, loaded, "/match-1", core.ActionChallenge, old.Exact()+"#"+string(old.Manifest))
	requireOK(t, os.WriteFile(filepath.Join(store.Dir, "modules-v1.json"), []byte(`{"half":`), 0o600))
	loaded, err = store.Load()
	if !errors.Is(err, modtrust.ContentMismatch) || len(loaded.Modules) != 0 {
		t.Fatalf("damaged state did not fail closed: %+v %v", loaded.Status, err)
	}
	assertVerdict(t, loaded, "/core-block", core.ActionBlock, "")
}

func TestConcurrentImportsAndDependencies(t *testing.T) {
	fixture := newFixture(t)
	store := fixture.store
	first, approval := fixture.pack(t, "base-module", 1, "")
	second, nextApproval := fixture.pack(t, "dependent-module", 1, "base-module")
	policy := fixture.policy(t, 1, fixture.catalog("base-module", approval), fixture.catalog("dependent-module", nextApproval))
	lock, err := statefile.Lock(store.Dir)
	requireOK(t, err)
	if _, err := store.Import(bytes.NewReader(first), bytes.NewReader(policy)); !errors.Is(err, modtrust.Incompatible) {
		t.Fatalf("import bypassed runtime state lock: %v", err)
	}
	requireOK(t, lock.Close())
	var workers sync.WaitGroup
	start := make(chan struct{})
	for _, pack := range [][]byte{first, second} {
		workers.Go(func() {
			<-start
			if _, err := store.Import(bytes.NewReader(pack), bytes.NewReader(policy)); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	workers.Wait()
	loaded, err := store.Load()
	requireOK(t, err)
	if len(loaded.Status.Staged) != 2 || loaded.Status.PolicySequence != 1 {
		t.Fatalf("lost concurrent import: %+v", loaded.Status)
	}
	if err := store.Activate("dependent-module@1.0.1"); !errors.Is(err, modtrust.DependencyUnsatisfied) {
		t.Fatalf("missing dependency: %v", err)
	}
	requireOK(t, store.Activate("base-module@1.0.1"))
	requireOK(t, store.Activate("dependent-module@1.0.1"))
	if err := store.Remove("base-module"); !errors.Is(err, modtrust.DependencyUnsatisfied) {
		t.Fatalf("removed dependency: %v", err)
	}
	loaded, err = store.Load()
	requireOK(t, err)
	if len(loaded.Modules) != 2 {
		t.Fatalf("rejected removal changed active set: %+v", loaded.Status)
	}
}
