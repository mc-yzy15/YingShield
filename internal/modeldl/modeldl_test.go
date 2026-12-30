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
		// Unpinned on purpose: no fabricated hash or exact size.
		if c.SHA256 != "" || c.SizeBytes != 0 {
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

	if !strings.HasPrefix(DefaultClassifier.URL, "https://huggingface.co/xxhama/bert-base-uncased-webattack") {
		t.Errorf("DefaultClassifier URL = %q, want the xxhama Hugging Face repo", DefaultClassifier.URL)
	}
	if DefaultClassifier.Resources.DownloadMB != 100 || DefaultClassifier.Resources.MemoryMB != 300 {
		t.Errorf("DefaultClassifier estimate = %+v, want ~100 MB download / ~300 MB memory", DefaultClassifier.Resources)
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

	// Unpinned built-ins are refused by Download without network.
	if _, err := Download(context.Background(), DefaultClassifier, t.TempDir()); !errors.Is(err, ErrMissingSHA256) {
		t.Fatalf("Download(DefaultClassifier) error = %v, want ErrMissingSHA256 until pinned", err)
	}
}
