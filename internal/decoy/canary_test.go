package decoy_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/decoy"
)

func TestCanaryBatchLifecycleAndRestart(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	scope := decoy.Scope{Zone: "example.com", Host: "preview.example.com", Template: "ai-tools-v1"}
	deployed := func(candidate decoy.Scope) bool { return candidate == scope }
	store, err := decoy.OpenCanaries(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Issue(scope, now)
	if err != nil || !strings.HasPrefix(first, decoy.CanaryPrefix) || len(first) > decoy.MaxCanaryBytes {
		t.Fatal("did not issue a bounded YingShield credential")
	}
	if again, err := store.Issue(scope, now.Add(time.Minute)); err != nil || again != first {
		t.Fatal("batch credential did not remain stable")
	}
	other := scope
	other.Host = "elsewhere.example.com"
	if token, err := store.Issue(other, now); err != nil || token == first {
		t.Fatal("another scope shared the credential")
	} else if _, valid := store.Use(token, now, deployed); valid {
		t.Fatal("unavailable deployment verified")
	}
	var firstUses atomic.Int32
	var requests sync.WaitGroup
	for range 8 {
		requests.Go(func() {
			attribution, valid := store.Use(first, now, deployed)
			if !valid || attribution.Scope != scope || attribution.Grace || len(attribution.Fingerprint) != 16 {
				t.Error("invalid attribution for an active batch")
			}
			if attribution.FirstUse {
				firstUses.Add(1)
			}
		})
	}
	requests.Wait()
	if firstUses.Load() != 1 {
		t.Fatalf("first-use alerts: %d", firstUses.Load())
	}
	path := store.ReceiverPath("")
	firstBatch := store.Status(now)[0].Batch
	rotateAt := now.Add(time.Hour)
	secondBatch, err := store.Rotate(scope, rotateAt)
	if err != nil || secondBatch.Batch == firstBatch || secondBatch.State != "active" {
		t.Fatalf("failed to rotate: %+v, %v", secondBatch, err)
	}
	second, err := store.Issue(scope, rotateAt)
	if err != nil || second == first {
		t.Fatal("rotation did not replace the active credential")
	}
	reopened, err := decoy.OpenCanaries(dir, true)
	if err != nil || reopened.ReceiverPath("") != path {
		t.Fatalf("receiver path did not survive restart: %v", err)
	}
	if restored, err := reopened.Issue(scope, rotateAt); err != nil || restored != second {
		t.Fatal("active batch did not survive restart")
	}
	if result, valid := reopened.Use(first, rotateAt, deployed); !valid || !result.Grace || result.FirstUse || result.Batch != firstBatch {
		t.Fatal("retired batch did not downgrade within grace")
	}
	if result, valid := reopened.Use(first, rotateAt, deployed); !valid || result.Grace || result.FirstUse {
		t.Fatal("retired batch emitted duplicate evidence")
	}
	if _, valid := reopened.Use(first, rotateAt.Add(decoy.CanaryGrace), deployed); valid {
		t.Fatal("retired batch verified at the end of grace")
	}
	if result, valid := reopened.Use(second, rotateAt, deployed); !valid || !result.FirstUse {
		t.Fatal("new batch did not get an independent first use")
	}
	reopened, err = decoy.OpenCanaries(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if result, valid := reopened.Use(second, rotateAt, deployed); !valid || result.FirstUse {
		t.Fatal("first-use deduplication did not survive restart")
	}
	if revoked, err := reopened.Revoke(secondBatch.Batch, rotateAt); err != nil || revoked.State != "revoked" {
		t.Fatalf("revoke failed: %+v, %v", revoked, err)
	}
	reopened, err = decoy.OpenCanaries(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, valid := reopened.Use(second, rotateAt, deployed); valid {
		t.Fatal("revocation did not survive restart")
	}
	checkCanaryStatePermissions(t, dir, first, second)
}

func checkCanaryStatePermissions(t *testing.T, dir string, tokens ...string) {
	t.Helper()
	stateDir := filepath.Join(dir, "decoy")
	file := filepath.Join(stateDir, "canary.json")
	for path, perm := range map[string]os.FileMode{stateDir: 0o700, file: 0o600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != perm {
			t.Fatalf("unsafe state permissions on %s: %v", path, err)
		}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if bytes.Contains(data, []byte(token)) {
			t.Fatal("state contains the credential plaintext")
		}
	}
}

func TestCanaryAutomaticRotationAndWriteFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := decoy.OpenCanaries(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	scope := decoy.Scope{Zone: "example.com", Host: "example.com", Template: "ai-tools-v1"}
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	first, err := store.Issue(scope, now)
	if err != nil {
		t.Fatal(err)
	}
	rotateAt := now.Add(decoy.CanaryLifetime)
	second, err := store.Issue(scope, rotateAt)
	if err != nil || second == first {
		t.Fatal("failed to rotate automatically")
	}
	deployed := func(candidate decoy.Scope) bool { return candidate == scope }
	if result, valid := store.Use(first, rotateAt, deployed); !valid || !result.Grace || result.FirstUse {
		t.Fatal("automatically retired batch did not enter grace")
	}
	if err := os.RemoveAll(filepath.Join(dir, "decoy")); err != nil {
		t.Fatal(err)
	}
	if result, valid := store.Use(second, rotateAt, deployed); !valid || !result.FirstUse || !result.PersistenceFailed {
		t.Fatal("write failure must mark the in-memory first-use alert as unconfirmed")
	}
	if _, valid := store.Use(second, rotateAt, deployed); valid {
		t.Fatal("receiver did not fail closed after an ambiguous state write")
	}
	if token, err := store.Issue(scope, rotateAt); token != "" || err == nil {
		t.Fatal("issuer did not fail closed after an ambiguous state write")
	}
}
