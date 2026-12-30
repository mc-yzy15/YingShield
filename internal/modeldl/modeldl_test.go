package modeldl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// testSpec returns a fully pinned spec pointing at url, serving body.
func testSpec(url string, body []byte) ModelSpec {
	return ModelSpec{
		Name:      "test-model",
		Version:   "v1",
		URL:       url,
		SHA256:    hashOf(body),
		SizeBytes: int64(len(body)),
		License:   "Apache-2.0",
		FileName:  "test-model.bin",
		Resources: ResourceEstimate{
			DownloadMB: 1,
			MemoryMB:   16,
			CPUCores:   1,
			LatencyMS:  "test",
		},
	}
}

func serveBody(t *testing.T, body []byte, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestDownloadSuccess(t *testing.T) {
	body := []byte("fake model weights, definitely not a real BERT")
	var hits atomic.Int32
	srv := serveBody(t, body, &hits)
	spec := testSpec(srv.URL+"/model.bin", body)
	destDir := filepath.Join(t.TempDir(), "nested", "models")

	path, err := Download(context.Background(), spec, destDir)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	if want := filepath.Join(destDir, "test-model.bin"); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("content = %q, want %q", got, body)
	}
	if err := Verify(path, spec); err != nil {
		t.Fatalf("Verify after download: %v", err)
	}
	// Atomic landing: exactly the model file, no temp litter.
	if names := dirEntries(t, destDir); len(names) != 1 || names[0] != "test-model.bin" {
		t.Fatalf("destDir entries = %v, want [test-model.bin]", names)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits = %d, want 1", hits.Load())
	}
}

func TestDownloadHashMismatchDeletesPartial(t *testing.T) {
	body := []byte("bytes the server actually sends")
	srv := serveBody(t, body, nil)
	spec := testSpec(srv.URL+"/model.bin", []byte("different bytes the spec pins"))
	// Same length, so the size check passes and the hash check is
	// the one that must fire. (Lengths: 31 vs 33 — pin size to the
	// served body explicitly.)
	spec.SizeBytes = int64(len(body))
	destDir := t.TempDir()

	_, err := Download(context.Background(), spec, destDir)
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("Download error = %v, want ErrChecksumMismatch", err)
	}
	if names := dirEntries(t, destDir); len(names) != 0 {
		t.Fatalf("destDir entries = %v, want empty (partial deleted, nothing renamed into place)", names)
	}
}

func TestDownloadExistingGoodFileSkipsNetwork(t *testing.T) {
	body := []byte("already on disk and correct")
	var hits atomic.Int32
	srv := serveBody(t, body, &hits)
	spec := testSpec(srv.URL+"/model.bin", body)
	destDir := t.TempDir()
	dest, err := spec.DestPath(destDir)
	if err != nil {
		t.Fatalf("DestPath: %v", err)
	}
	if err := os.WriteFile(dest, body, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	path, err := Download(context.Background(), spec, destDir)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	if path != dest {
		t.Fatalf("path = %q, want %q", path, dest)
	}
	if hits.Load() != 0 {
		t.Fatalf("server hits = %d, want 0 (existing verified file must skip download)", hits.Load())
	}

	// And again after a real download: second call is also a skip.
	destDir2 := t.TempDir()
	if _, err := Download(context.Background(), spec, destDir2); err != nil {
		t.Fatalf("first Download: %v", err)
	}
	if _, err := Download(context.Background(), spec, destDir2); err != nil {
		t.Fatalf("second Download: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits = %d, want 1 total across both directories", hits.Load())
	}
}

func TestDownloadExistingCorruptFileIsReplaced(t *testing.T) {
	body := []byte("the correct model bytes")
	var hits atomic.Int32
	srv := serveBody(t, body, &hits)
	spec := testSpec(srv.URL+"/model.bin", body)
	destDir := t.TempDir()
	dest, _ := spec.DestPath(destDir)
	if err := os.WriteFile(dest, []byte("corrupt!"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	path, err := Download(context.Background(), spec, destDir)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("content = %q, want %q", got, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits = %d, want 1", hits.Load())
	}
}

func TestDownloadTooLarge(t *testing.T) {
	body := []byte(strings.Repeat("x", 4096))
	srv := serveBody(t, body, nil)

	t.Run("pinned size acts as cap", func(t *testing.T) {
		spec := testSpec(srv.URL+"/model.bin", body)
		spec.SizeBytes = 1024 // server sends more than pinned
		destDir := t.TempDir()
		_, err := Download(context.Background(), spec, destDir)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("Download error = %v, want ErrTooLarge", err)
		}
		if names := dirEntries(t, destDir); len(names) != 0 {
			t.Fatalf("destDir entries = %v, want empty", names)
		}
	})

	t.Run("explicit MaxBytes cap without pinned size", func(t *testing.T) {
		spec := testSpec(srv.URL+"/model.bin", body)
		spec.SizeBytes = 0
		destDir := t.TempDir()
		_, err := DownloadWithOptions(context.Background(), spec, destDir, Options{MaxBytes: 1024})
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("Download error = %v, want ErrTooLarge", err)
		}
		if names := dirEntries(t, destDir); len(names) != 0 {
			t.Fatalf("destDir entries = %v, want empty", names)
		}
	})
}

func TestDownloadSizeMismatchShortBody(t *testing.T) {
	body := []byte("short")
	srv := serveBody(t, body, nil)
	spec := testSpec(srv.URL+"/model.bin", body)
	spec.SizeBytes = int64(len(body)) + 100 // pinned larger than served
	destDir := t.TempDir()

	_, err := Download(context.Background(), spec, destDir)
	if !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("Download error = %v, want ErrSizeMismatch", err)
	}
	if names := dirEntries(t, destDir); len(names) != 0 {
		t.Fatalf("destDir entries = %v, want empty", names)
	}
}

func TestDownloadMissingSHA256RefusedUnlessAllowed(t *testing.T) {
	body := []byte("unpinned candidate bytes")
	var hits atomic.Int32
	srv := serveBody(t, body, &hits)
	spec := testSpec(srv.URL+"/model.bin", body)
	spec.SHA256 = "" // like the built-in candidates before pinning
	destDir := t.TempDir()

	_, err := Download(context.Background(), spec, destDir)
	if !errors.Is(err, ErrMissingSHA256) {
		t.Fatalf("Download error = %v, want ErrMissingSHA256", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("server hits = %d, want 0 (refused before any fetch)", hits.Load())
	}

	path, err := DownloadWithOptions(context.Background(), spec, destDir,
		Options{AllowUnverifiedSHA256: true})
	if err != nil {
		t.Fatalf("DownloadWithOptions(allow unverified): %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("content = %q, want %q", got, body)
	}
}

func TestDownloadManuallyPlacedUnpinnedFileIsReused(t *testing.T) {
	body := []byte("operator placed this by hand")
	var hits atomic.Int32
	srv := serveBody(t, body, &hits)
	spec := testSpec(srv.URL+"/model.bin", body)
	spec.SHA256 = ""
	spec.SizeBytes = 0
	destDir := t.TempDir()
	dest, _ := spec.DestPath(destDir)
	if err := os.WriteFile(dest, body, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	path, err := Download(context.Background(), spec, destDir)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	if path != dest || hits.Load() != 0 {
		t.Fatalf("path = %q hits = %d, want %q and 0 hits", path, hits.Load(), dest)
	}
}

func TestDownloadNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no such model", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	spec := testSpec(srv.URL+"/model.bin", []byte("whatever"))
	destDir := t.TempDir()

	_, err := Download(context.Background(), spec, destDir)
	if !errors.Is(err, ErrDownloadFailed) {
		t.Fatalf("Download error = %v, want ErrDownloadFailed", err)
	}
	if names := dirEntries(t, destDir); len(names) != 0 {
		t.Fatalf("destDir entries = %v, want empty (error page must not be saved as a model)", names)
	}
}

func TestDownloadContextCancel(t *testing.T) {
	entered := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	spec := testSpec(srv.URL+"/model.bin", []byte("never arrives"))
	destDir := t.TempDir()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Download(ctx, spec, destDir)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("server never saw the request")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Download succeeded despite cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Download did not return after cancellation")
	}
	if names := dirEntries(t, destDir); len(names) != 0 {
		t.Fatalf("destDir entries = %v, want empty after cancel", names)
	}
}

func TestVerify(t *testing.T) {
	body := []byte("verify me")
	spec := testSpec("https://example.invalid/model.bin", body)
	dir := t.TempDir()
	path := filepath.Join(dir, "test-model.bin")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := Verify(path, spec); err != nil {
		t.Fatalf("Verify good file: %v", err)
	}

	// Uppercase pinned hash is accepted.
	upper := spec
	upper.SHA256 = strings.ToUpper(spec.SHA256)
	if err := Verify(path, upper); err != nil {
		t.Fatalf("Verify uppercase hash: %v", err)
	}

	// Corrupted content, same length: hash must catch it.
	if err := os.WriteFile(path, []byte("verify ME"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := Verify(path, spec); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("Verify corrupted error = %v, want ErrChecksumMismatch", err)
	}

	// Wrong length: size check fires.
	if err := os.WriteFile(path, []byte("tiny"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := Verify(path, spec); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("Verify short error = %v, want ErrSizeMismatch", err)
	}

	// Empty file.
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := Verify(path, spec); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("Verify empty error = %v, want ErrSizeMismatch", err)
	}

	// Missing file.
	if err := Verify(filepath.Join(dir, "absent.bin"), spec); err == nil {
		t.Fatal("Verify missing file succeeded")
	}

	// Unpinned spec: structural checks only.
	unpinned := spec
	unpinned.SHA256 = ""
	unpinned.SizeBytes = 0
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := Verify(path, unpinned); err != nil {
		t.Fatalf("Verify unpinned present file: %v", err)
	}
}

func TestInvalidSpecs(t *testing.T) {
	body := []byte("x")
	base := testSpec("https://example.invalid/model.bin", body)
	cases := map[string]func(*ModelSpec){
		"empty name":       func(s *ModelSpec) { s.Name = "" },
		"name is a path":   func(s *ModelSpec) { s.Name = "../evil" },
		"relative URL":     func(s *ModelSpec) { s.URL = "/model.bin" },
		"non-http URL":     func(s *ModelSpec) { s.URL = "file:///etc/passwd" },
		"malformed SHA256": func(s *ModelSpec) { s.SHA256 = "not-hex" },
		"short SHA256":     func(s *ModelSpec) { s.SHA256 = "abcd" },
		"negative size":    func(s *ModelSpec) { s.SizeBytes = -1 },
		"traversal file":   func(s *ModelSpec) { s.FileName = "../evil.bin" },
		"nested file":      func(s *ModelSpec) { s.FileName = "sub/model.bin" },
		"dotdot file":      func(s *ModelSpec) { s.FileName = ".." },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			spec := base
			mutate(&spec)
			if _, err := Download(context.Background(), spec, t.TempDir()); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("Download error = %v, want ErrInvalidSpec", err)
			}
		})
	}
}

func TestDestPathDerivation(t *testing.T) {
	spec := ModelSpec{Name: "m", Version: "v2", URL: "https://example.invalid/files/model.onnx"}
	p, err := spec.DestPath("/models")
	if err != nil {
		t.Fatalf("DestPath: %v", err)
	}
	if want := filepath.Join("/models", "model.onnx"); p != want {
		t.Fatalf("DestPath = %q, want %q", p, want)
	}

	// Repository-style URL without a file name falls back to
	// name-version.bin.
	spec.URL = "https://huggingface.co/someone/some-model"
	p, err = spec.DestPath("/models")
	if err != nil {
		t.Fatalf("DestPath: %v", err)
	}
	if want := filepath.Join("/models", "m-v2.bin"); p != want {
		t.Fatalf("DestPath = %q, want %q", p, want)
	}
}

func TestBuiltinCandidates(t *testing.T) {
	if len(Candidates) != 2 {
		t.Fatalf("Candidates = %d entries, want 2", len(Candidates))
	}
	if Candidates[0].Name != DefaultClassifier.Name {
		t.Fatalf("Candidates[0] = %q, want the default classifier first", Candidates[0].Name)
	}

	for _, c := range Candidates {
		if c.License != "Apache-2.0" {
			t.Errorf("%s license = %q, want Apache-2.0 (commercial use must be permitted)", c.Name, c.License)
		}
		if c.Name == OptionalSmallLLM.Name && (c.SHA256 != "" || c.SizeBytes != 0) {
			t.Errorf("%s must ship unpinned (empty SHA256, zero SizeBytes), got SHA256=%q SizeBytes=%d",
				c.Name, c.SHA256, c.SizeBytes)
		}
		if c.Resources.CPUCores != 1 {
			t.Errorf("%s CPUCores = %d, want the 1-core cap", c.Name, c.Resources.CPUCores)
		}
		if c.Resources.DownloadMB <= 0 || c.Resources.MemoryMB <= 0 || c.Resources.LatencyMS == "" {
			t.Errorf("%s has incomplete resource estimate: %+v", c.Name, c.Resources)
		}
		if !strings.Contains(c.Resources.LatencyMS, "estimate") {
			t.Errorf("%s LatencyMS %q must be labelled an estimate", c.Name, c.Resources.LatencyMS)
		}
		// Excluded non-commercial models must never sneak back in.
		lower := strings.ToLower(c.Name + " " + c.URL)
		if strings.Contains(lower, "kin") {
			t.Errorf("%s looks like an excluded non-commercial model", c.Name)
		}
		if strings.Contains(lower, "superagent") {
			t.Errorf("%s is an excluded non-commercial model", c.Name)
		}
		if _, ok := Candidate(c.Name); !ok {
			t.Errorf("Candidate(%q) not found", c.Name)
		}
	}

	if DefaultClassifier.URL != "https://github.com/mc-yzy15/YingShield/releases/download/model/bert-base-uncased-webattack.onnx" {
		t.Errorf("DefaultClassifier URL = %q, want the GitHub release asset (tag model)", DefaultClassifier.URL)
	}
	if DefaultClassifierVocab.URL != "https://github.com/mc-yzy15/YingShield/releases/download/model/vocab.txt" ||
		DefaultClassifierVocab.SHA256 != "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3" ||
		DefaultClassifierVocab.SizeBytes != 231508 {
		t.Errorf("DefaultClassifierVocab = %+v, want pinned vocab.txt release asset", DefaultClassifierVocab)
	}
	// Pinned INT8 ONNX artifact exported from the upstream weights
	// 2026-12-31: exact size/hash, measured resource figures.
	if DefaultClassifier.SizeBytes != 181454871 ||
		DefaultClassifier.SHA256 != "0f46ae7f8a9c7cfef113ac46c1aa437558b3b08fd3212657e652968013b8fa04" {
		t.Errorf("DefaultClassifier pin = %d bytes sha256 %q, want the measured INT8 artifact",
			DefaultClassifier.SizeBytes, DefaultClassifier.SHA256)
	}
	if DefaultClassifier.Resources.DownloadMB != 181 || DefaultClassifier.Resources.MemoryMB != 320 {
		t.Errorf("DefaultClassifier resources = %+v, want 181 MB download / 320 MB memory (measured)", DefaultClassifier.Resources)
	}
	if OptionalSmallLLM.Resources.MemoryMB != 1024 {
		t.Errorf("OptionalSmallLLM MemoryMB = %d, want ~1024", OptionalSmallLLM.Resources.MemoryMB)
	}
	if !strings.Contains(OptionalSmallLLM.Resources.LatencyMS, "async") {
		t.Errorf("OptionalSmallLLM LatencyMS %q must say async-only", OptionalSmallLLM.Resources.LatencyMS)
	}
	if _, ok := Candidate("no-such-model"); ok {
		t.Error("Candidate(no-such-model) found, want not found")
	}

	// The unpinned optional LLM is refused by Download without network.
	if _, err := Download(context.Background(), OptionalSmallLLM, t.TempDir()); !errors.Is(err, ErrMissingSHA256) {
		t.Fatalf("Download(OptionalSmallLLM) error = %v, want ErrMissingSHA256 until pinned", err)
	}
}

// TestDefaultClassifierPin guards the pinned upstream snapshot:
// exact revision, license findings, complete manifest with a hash
// source per file, and the crucial negative fact that upstream has
// no ONNX file — DefaultClassifier instead pins our own INT8 ONNX
// export of those weights (asserted in TestBuiltinCandidates).
func TestDefaultClassifierPin(t *testing.T) {
	pin := DefaultClassifierPin
	if pin.Repo != "xxhama/bert-base-uncased-webattack" {
		t.Errorf("pin repo = %q", pin.Repo)
	}
	if pin.Revision != "856ac73d78af600ec8005e5c6e52caedb6379484" {
		t.Errorf("pin revision = %q, want the full commit SHA checked 2026-12-30", pin.Revision)
	}
	if len(pin.Revision) != 40 {
		t.Errorf("pin revision %q is not a full 40-hex commit SHA (branches move, revisions must not)", pin.Revision)
	}
	if pin.License != "Apache-2.0" || pin.BaseLicense != "Apache-2.0" {
		t.Errorf("pin licenses = %q / base %q, want Apache-2.0 for both (commercial use permitted)", pin.License, pin.BaseLicense)
	}
	if pin.BaseModel != "google-bert/bert-base-uncased" {
		t.Errorf("pin base model = %q", pin.BaseModel)
	}
	if pin.CheckedAt == "" {
		t.Error("pin must record when it was verified against upstream")
	}

	if len(pin.Files) != 8 {
		t.Fatalf("pin manifest = %d files, want the complete 8-file snapshot", len(pin.Files))
	}
	seen := map[string]bool{}
	var total int64
	for _, f := range pin.Files {
		if seen[f.Name] {
			t.Errorf("duplicate manifest file %q", f.Name)
		}
		seen[f.Name] = true
		if f.SizeBytes <= 0 {
			t.Errorf("%s size = %d, want exact positive size", f.Name, f.SizeBytes)
		}
		total += f.SizeBytes
		if len(f.SHA256) != 64 {
			t.Errorf("%s SHA256 %q is not 64 hex characters", f.Name, f.SHA256)
		}
		for _, r := range f.SHA256 {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				t.Errorf("%s SHA256 %q is not lowercase hex", f.Name, f.SHA256)
				break
			}
		}
		if f.SHA256Source != "hf-lfs-oid" && f.SHA256Source != "computed" {
			t.Errorf("%s SHA256Source = %q, want hf-lfs-oid or computed (provenance must be recorded)", f.Name, f.SHA256Source)
		}
		if strings.HasSuffix(f.Name, ".onnx") {
			t.Errorf("manifest contains %q: upstream publishes no ONNX file; if that changes, re-pin deliberately", f.Name)
		}
	}
	if total != 438918408 {
		t.Errorf("pin manifest total = %d bytes, want 438918408", total)
	}

	weights, ok := pin.File("model.safetensors")
	if !ok {
		t.Fatal("manifest missing model.safetensors")
	}
	if weights.SizeBytes != 437967876 {
		t.Errorf("model.safetensors size = %d, want 437967876", weights.SizeBytes)
	}
	if weights.SHA256 != "efe43350974101d50868575914055be19e5c8c8a4043bdd3a6d88e9095b860e0" {
		t.Errorf("model.safetensors SHA256 = %q, want the HF LFS oid at the pinned revision", weights.SHA256)
	}
	if weights.SHA256Source != "hf-lfs-oid" {
		t.Errorf("model.safetensors hash source = %q, want hf-lfs-oid (obtained without downloading the weights)", weights.SHA256Source)
	}
	// Companion files the runtime needs must be pinned with the weights.
	for _, name := range []string{"config.json", "tokenizer.json", "tokenizer_config.json", "vocab.txt", "special_tokens_map.json"} {
		if _, ok := pin.File(name); !ok {
			t.Errorf("manifest missing companion file %q", name)
		}
	}
	if _, ok := pin.File("no-such-file"); ok {
		t.Error("File(no-such-file) found, want not found")
	}
	wantURL := "https://huggingface.co/xxhama/bert-base-uncased-webattack/resolve/" +
		"856ac73d78af600ec8005e5c6e52caedb6379484/model.safetensors"
	if got := pin.ResolveURL(weights); got != wantURL {
		t.Errorf("ResolveURL = %q, want %q", got, wantURL)
	}
	// The downloadable spec must not adopt the safetensors hash: it
	// pins our INT8 ONNX export, a different artifact.
	if DefaultClassifier.SHA256 == weights.SHA256 {
		t.Error("DefaultClassifier.SHA256 must not be the safetensors hash")
	}
}
