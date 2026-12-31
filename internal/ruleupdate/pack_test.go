package ruleupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

func makeRulesFixture(t *testing.T, key ed25519.PrivateKey, sequence uint64, alter func(*Manifest, map[string][]byte)) Artifact {
	t.Helper()
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	files := map[string][]byte{
		"corpus.json": []byte(`[{"method":"GET","uri":"/restricted","expect":"block"},{"method":"GET","uri":"/index","expect":"allow"}]`),
		"rules.json": encode([]crsengine.Rule{{ID: "test", Phase: 1, Variables: []crsengine.Variable{{Name: "REQUEST_URI"}},
			Operator: crsengine.Operator{Type: "streq", Argument: "/restricted"}, Score: Threshold}}),
	}
	now := time.Now().UTC()
	manifest := Manifest{Format: 1, Pack: "ce", Channel: "stable", Version: "2026.12.1", Sequence: sequence, CRSVersion: "4.32.0",
		EngineMin: "0.1.0", EngineMax: "1.x", Schema: RuleSchema, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
		Files: map[string]string{}, RuleCount: 1}
	for name, data := range files {
		manifest.Files[name] = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	}
	if alter != nil {
		alter(&manifest, files)
	}
	files["manifest.json"] = encode(manifest)
	publicKeyHash := sha256.Sum256(key.Public().(ed25519.PublicKey))
	signature := encode(map[string]any{"key_id": fmt.Sprintf("%x", publicKeyHash[:8]), "signature": ed25519.Sign(key, files["manifest.json"])})
	var buffer bytes.Buffer
	stream := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(stream)
	for name, data := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	return Artifact{Pack: buffer.Bytes(), Signature: signature}
}

func TestVerifyRulesPackage(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	verify := Verifier{publicKey, "stable", "0.1.0-dev"}
	valid := makeRulesFixture(t, privateKey, 1, nil)
	verified, err := verify.Verify(valid)
	if err != nil || verified.Engine.Rules() != 1 {
		t.Fatalf("valid package: %v", err)
	}
	mutations := map[string]func(*Manifest, map[string][]byte){
		"hash mismatch": func(_ *Manifest, files map[string][]byte) { files["rules.json"] = []byte(`[]`) },
		"unlisted file": func(_ *Manifest, files map[string][]byte) { files["LICENSES/license.txt"] = []byte("text") },
		"bad archive":   func(_ *Manifest, files map[string][]byte) { files["../evil"] = []byte("text") },
		"wrong channel": func(manifest *Manifest, _ map[string][]byte) { manifest.Channel = "fast" },
		"wrong schema":  func(manifest *Manifest, _ map[string][]byte) { manifest.Schema++ },
		"new engine":    func(manifest *Manifest, _ map[string][]byte) { manifest.EngineMin = "0.2.0" },
		"failing corpus": func(manifest *Manifest, files map[string][]byte) {
			files["corpus.json"] = []byte(`[{"method":"GET","uri":"/index","expect":"block"},{"method":"GET","uri":"/index","expect":"allow"}]`)
			manifest.Files["corpus.json"] = fmt.Sprintf("sha256:%x", sha256.Sum256(files["corpus.json"]))
		},
	}
	for name, alter := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := verify.Verify(makeRulesFixture(t, privateKey, 1, alter)); err == nil {
				t.Fatal("accepted invalid package")
			}
		})
	}
	mixed := makeRulesFixture(t, privateKey, 2, nil)
	mixed.Signature = valid.Signature
	if _, err := verify.Verify(mixed); err == nil {
		t.Fatal("accepted valid signature for the wrong manifest")
	}
	verify.Key = nil
	if _, err := verify.Verify(valid); err == nil {
		t.Fatal("accepted package without trusted public key")
	}
}

func TestStoreAtomicImportAndRollbackHighWater(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := Store{t.TempDir(), Verifier{publicKey, "stable", "0.1.0"}}
	first := makeRulesFixture(t, privateKey, 1, nil)
	second := makeRulesFixture(t, privateKey, 2, nil)
	for _, artifact := range []Artifact{first, second} {
		if _, err := store.Import(artifact); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Import(Artifact{Pack: second.Pack, Signature: first.Signature}); err == nil {
		t.Fatal("accepted invalid import")
	}
	current, previous, restored, err := store.Load()
	if err != nil || restored || current.Manifest.Sequence != 2 || previous.Manifest.Sequence != 1 {
		t.Fatalf("unexpected state after invalid import: %v, %v, %v, %v", current, previous, restored, err)
	}
	if sequence, err := store.Rollback(); err != nil || sequence != 1 {
		t.Fatalf("rollback: %d, %v", sequence, err)
	}
	current, previous, restored, err = store.Load()
	if err != nil || !restored || current.Manifest.Sequence != 1 || previous != nil {
		t.Fatalf("unexpected state after rollback: %v, %v, %v, %v", current, previous, restored, err)
	}
	if _, err := store.Import(second); err == nil {
		t.Fatal("rollback sequence replay accepted")
	}
	if _, err := store.Import(makeRulesFixture(t, privateKey, 3, nil)); err != nil {
		t.Fatalf("failed to import sequence above high-water mark: %v", err)
	}
}

type verdictModule core.Action

func (module verdictModule) Name() string { return "test" }
func (module verdictModule) Inspect(_ context.Context, _ *core.RequestContext) core.Decision {
	return core.Decision{Action: core.Action(module)}
}

func TestCanarySelectsStableNestedCohorts(t *testing.T) {
	canary := Canary{Baseline: verdictModule(core.ActionAllow), Candidate: verdictModule(core.ActionBlock)}
	counts := make(map[int]int)
	for index := 0; index < 2048; index++ {
		request := &core.RequestContext{ClientIP: fmt.Sprintf("192.0.%d.%d", index/256, index%256)}
		wasChosen := false
		for _, percent := range []int{0, 10, 50, 100} {
			canary.Percent = percent
			chosen := canary.Inspect(t.Context(), request).Action == core.ActionBlock
			if wasChosen && !chosen {
				t.Fatalf("client %s left the cohort when percentage increased", request.ClientIP)
			}
			if chosen {
				counts[percent]++
			}
			wasChosen = chosen
		}
	}
	if counts[0] != 0 || counts[10] < 130 || counts[10] > 280 || counts[50] < 900 || counts[50] > 1150 || counts[100] != 2048 {
		t.Fatalf("unexpected cohort counts: %v", counts)
	}
}
