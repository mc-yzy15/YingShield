// Package modeldl downloads and verifies the local small models used by
// YingShield's AI inspection stage.
//
// Design constraints:
//
//   - Local models only, capped at one CPU core (see ResourceEstimate).
//     The default is a BERT-class classifier (~110M parameters), not a
//     multi-billion-parameter LLM; a small GGUF LLM is an optional,
//     asynchronous-only extra. Cloud models are out of scope here.
//   - Only models whose license permits commercial use may be added to
//     the candidate list. Models under non-commercial licenses are
//     excluded on purpose (see candidates.go).
//   - Downloads are fail-closed: a spec without a pinned SHA256 is
//     refused unless the caller explicitly opts in to an unverified
//     download, a hash mismatch deletes the partial file, and the
//     artifact lands atomically (temp file in the destination directory
//     plus rename), so a crashed or corrupted download never leaves a
//     half-written model where the loader will pick it up.
//   - Resource figures in ResourceEstimate are estimates for capacity
//     planning and for telling the operator what enabling a model will
//     cost. They are labelled as estimates wherever they surface; they
//     are not measurements.
package modeldl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// DefaultMaxDownloadBytes caps a single model download when the spec
// does not pin an exact SizeBytes. It is a safety bound against a
// wrong URL or a hostile/compromised mirror streaming unbounded data
// to disk, not a statement about any particular model's size: the
// built-in candidates are all well under it (see candidates.go).
const DefaultMaxDownloadBytes int64 = 2 << 30 // 2 GiB

// Sentinel errors. Callers should match with errors.Is.
var (
	// ErrInvalidSpec reports a ModelSpec that cannot be acted on
	// (missing name, non-HTTP(S) URL, malformed SHA256, unsafe file
	// name, negative size, ...).
	ErrInvalidSpec = errors.New("modeldl: invalid model spec")
	// ErrMissingSHA256 reports a download refused because the spec has
	// no pinned SHA256 and the caller did not explicitly allow an
	// unverified download. Built-in candidates ship unpinned (TODO:
	// pin revision + hash) and therefore hit this until pinned, unless
	// the operator placed the file manually.
	ErrMissingSHA256 = errors.New("modeldl: spec has no pinned SHA256")
	// ErrChecksumMismatch reports downloaded or on-disk bytes whose
	// SHA256 does not match the spec. The offending download is
	// deleted, never renamed into place.
	ErrChecksumMismatch = errors.New("modeldl: SHA256 mismatch")
	// ErrSizeMismatch reports bytes whose length differs from the
	// spec's pinned SizeBytes.
	ErrSizeMismatch = errors.New("modeldl: size mismatch")
	// ErrTooLarge reports a download that exceeded the size cap
	// (pinned SizeBytes, Options.MaxBytes, or
	// DefaultMaxDownloadBytes, whichever applies).
	ErrTooLarge = errors.New("modeldl: download exceeds size cap")
	// ErrDownloadFailed reports a transport-level failure: non-200
	// status, connection error, context cancellation, and similar.
	ErrDownloadFailed = errors.New("modeldl: download failed")
)

// ResourceEstimate describes what running a model is expected to cost.
// Every figure is an estimate for planning/operator display, not a
// measurement; re-measure on target hardware before quoting numbers
// to customers.
type ResourceEstimate struct {
	// DownloadMB is the approximate download size in megabytes.
	DownloadMB int
	// MemoryMB is the approximate resident memory in megabytes once
	// the model is loaded.
	MemoryMB int
	// CPUCores is the CPU budget the model must be limited to. Local
	// inspection models are capped at 1 core so a WAF box is never
	// starved by its own classifier.
	CPUCores int
	// LatencyMS describes the expected per-inference latency. It is a
	// string because the honest answer is a range with conditions
	// ("tens of milliseconds", "0.5-2s, async only"), not a single
	// number.
	LatencyMS string
}

// ModelSpec identifies one downloadable model artifact.
type ModelSpec struct {
	// Name is the stable identifier, e.g. the upstream repository
	// name. It must be a plain name, not a path.
	Name string
	// Version is the upstream version/revision. Built-in candidates
	// currently carry an explicit "unpinned" marker here: pin the
	// exact upstream revision together with SHA256 before enabling
	// downloads (TODO in candidates.go).
	Version string
	// URL is where the artifact is fetched from. For built-in
	// candidates it currently points at the upstream repository;
	// pinning replaces it with the exact file URL at a fixed
	// revision.
	URL string
	// SHA256 is the expected hex-encoded SHA256 of the artifact.
	// Empty means "not pinned yet": Download then refuses to fetch
	// (ErrMissingSHA256) unless explicitly allowed, and Verify can
	// only do structural checks. Never invent a hash to fill this
	// in; compute it from the pinned artifact.
	SHA256 string
	// SizeBytes is the exact expected artifact size in bytes, or 0
	// when unknown/not yet pinned. When > 0 it is enforced exactly
	// and also acts as the download size cap. Approximate sizes
	// belong in ResourceEstimate.DownloadMB, not here.
	SizeBytes int64
	// License is the model's license identifier (e.g. "Apache-2.0").
	// Only licenses permitting commercial use may be listed as
	// candidates; see candidates.go for the excluded set.
	License string
	// FileName is the local file name inside the destination
	// directory. When empty it is derived from the URL path, falling
	// back to "<name>-<version>.bin". It must be a plain file name,
	// not a path.
	FileName string
	// Resources is the estimated cost of downloading and running the
	// model.
	Resources ResourceEstimate
}

// Options tunes DownloadWithOptions. The zero value is the safe
// default used by Download.
type Options struct {
	// Client is the HTTP client to use; nil means http.DefaultClient.
	// Redirects are followed by the client, which Hugging Face
	// resolve URLs require (they redirect to a CDN).
	Client *http.Client
	// MaxBytes caps the download size. Zero means: the spec's
	// SizeBytes when pinned, otherwise DefaultMaxDownloadBytes.
	MaxBytes int64
	// AllowUnverifiedSHA256 permits downloading a spec whose SHA256
	// is empty. This exists for development against a not-yet-pinned
	// candidate; production paths should pin the hash instead. Size
	// caps still apply, and an already-present file is still reused.
	AllowUnverifiedSHA256 bool
	// UserAgent overrides the User-Agent header when non-empty.
	UserAgent string
}

// DestPath returns the path Download would place (or find) the model
// at inside destDir, without touching the filesystem.
func (s ModelSpec) DestPath(destDir string) (string, error) {
	name, err := s.fileName()
	if err != nil {
		return "", err
	}
	return filepath.Join(destDir, name), nil
}

// fileName resolves and validates the local file name.
func (s ModelSpec) fileName() (string, error) {
	name := s.FileName
	if name == "" {
		if u, err := url.Parse(s.URL); err == nil {
			if base := path.Base(u.Path); strings.Contains(base, ".") {
				name = base
			}
		}
	}
	if name == "" {
		base := s.Name
		if s.Version != "" {
			base += "-" + s.Version
		}
		name = sanitizeFileName(base) + ".bin"
	}
	if name != filepath.Base(name) || name == "." || name == ".." ||
		strings.ContainsAny(name, `/\`) || strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("%w: unsafe file name %q", ErrInvalidSpec, name)
	}
	return name, nil
}

func sanitizeFileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "model"
	}
	return out
}

// validate checks the spec fields Download and Verify rely on.
func (s ModelSpec) validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("%w: empty name", ErrInvalidSpec)
	}
	if strings.ContainsAny(s.Name, `/\`) {
		return fmt.Errorf("%w: name %q must not be a path", ErrInvalidSpec, s.Name)
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%w: URL %q is not an absolute http(s) URL", ErrInvalidSpec, s.URL)
	}
	if s.SHA256 != "" {
		raw, err := hex.DecodeString(s.SHA256)
		if err != nil || len(raw) != sha256.Size {
			return fmt.Errorf("%w: SHA256 %q is not 64 hex characters", ErrInvalidSpec, s.SHA256)
		}
	}
	if s.SizeBytes < 0 {
		return fmt.Errorf("%w: negative SizeBytes %d", ErrInvalidSpec, s.SizeBytes)
	}
	if _, err := s.fileName(); err != nil {
		return err
	}
	return nil
}

// Download fetches spec into destDir (created if needed) and returns
// the local path. It is DownloadWithOptions with default Options:
// pinned SHA256 required, DefaultMaxDownloadBytes cap when the spec
// has no exact size.
//
// If the destination file already exists and verifies against the
// spec, Download returns it without any network traffic. An existing
// file that fails verification is replaced by a fresh download; the
// replacement is atomic, so readers never see a partial model.
func Download(ctx context.Context, spec ModelSpec, destDir string) (string, error) {
	return DownloadWithOptions(ctx, spec, destDir, Options{})
}

// DownloadWithOptions is Download with explicit Options.
//
// The body is streamed to a temp file in destDir while its SHA256 is
// computed; nothing is buffered in memory, so multi-hundred-megabyte
// models are fine. On any failure — transport error, size cap
// exceeded, size or hash mismatch, context cancellation — the temp
// file is deleted and the previous destination (if any) is left
// untouched. Resume of interrupted downloads is deliberately not
// implemented: models are downloaded once at setup time, and a clean
// restart is simpler and safer than trusting a partial file.
func DownloadWithOptions(ctx context.Context, spec ModelSpec, destDir string, opts Options) (string, error) {
	if err := spec.validate(); err != nil {
		return "", err
	}
	if strings.TrimSpace(destDir) == "" {
		return "", fmt.Errorf("%w: empty destination directory", ErrInvalidSpec)
	}
	dest, err := spec.DestPath(destDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("modeldl: create destination directory: %w", err)
	}

	// Already present and good: skip the network entirely. This also
	// covers an operator manually placing a not-yet-pinned model.
	if _, err := os.Stat(dest); err == nil {
		if verr := Verify(dest, spec); verr == nil {
			return dest, nil
		}
		// Present but wrong (corrupt, truncated, stale version):
		// fall through and replace it atomically.
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("modeldl: stat destination: %w", err)
	}

	if spec.SHA256 == "" && !opts.AllowUnverifiedSHA256 {
		return "", fmt.Errorf("%w: %s %s is not pinned yet; pin its revision and SHA256, place the file manually at %s, or explicitly allow an unverified download",
			ErrMissingSHA256, spec.Name, spec.Version, dest)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		if spec.SizeBytes > 0 {
			maxBytes = spec.SizeBytes
		} else {
			maxBytes = DefaultMaxDownloadBytes
		}
	}

	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return "", fmt.Errorf("%w: build request: %v", ErrInvalidSpec, err)
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "YingShield/modeldl"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/octet-stream")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: GET %s: %v", ErrDownloadFailed, spec.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Drain a little so the connection can be reused; the body of
		// an error page is not model data and is never saved.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return "", fmt.Errorf("%w: GET %s: unexpected status %s", ErrDownloadFailed, spec.URL, resp.Status)
	}
	if resp.ContentLength > maxBytes {
		return "", fmt.Errorf("%w: %s declares %d bytes, cap is %d", ErrTooLarge, spec.Name, resp.ContentLength, maxBytes)
	}

	tmp, err := os.CreateTemp(destDir, ".modeldl-download-*")
	if err != nil {
		return "", fmt.Errorf("modeldl: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	// Any path that does not rename the temp file into place removes
	// it, so failures never litter the model directory.
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	// Read at most cap+1 bytes: one byte past the cap proves the
	// stream is too large without writing unbounded data to disk,
	// even when ContentLength lies or is absent.
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("%w: stream %s: %v", ErrDownloadFailed, spec.Name, err)
	}
	if written > maxBytes {
		_ = tmp.Close()
		return "", fmt.Errorf("%w: %s exceeds cap of %d bytes", ErrTooLarge, spec.Name, maxBytes)
	}
	if spec.SizeBytes > 0 && written != spec.SizeBytes {
		_ = tmp.Close()
		return "", fmt.Errorf("%w: %s is %d bytes, spec pins %d", ErrSizeMismatch, spec.Name, written, spec.SizeBytes)
	}
	if spec.SHA256 != "" {
		got := hex.EncodeToString(hasher.Sum(nil))
		if !strings.EqualFold(got, spec.SHA256) {
			_ = tmp.Close()
			return "", fmt.Errorf("%w: %s downloaded SHA256 %s, spec pins %s; partial file deleted",
				ErrChecksumMismatch, spec.Name, got, strings.ToLower(spec.SHA256))
		}
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("modeldl: chmod temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("modeldl: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("modeldl: close temp file: %w", err)
	}
	// Same-directory rename: atomic on POSIX, replaces a stale or
	// corrupt previous model in one step.
	if err := os.Rename(tmpName, dest); err != nil {
		return "", fmt.Errorf("modeldl: move model into place: %w", err)
	}
	committed = true
	return dest, nil
}

// Verify checks the file at path against spec: it must exist, be a
// regular non-empty file, match SizeBytes exactly when pinned, and
// match SHA256 when pinned. The file is streamed, never loaded whole.
//
// When spec.SHA256 is empty (candidate not pinned yet) Verify can
// only perform the structural checks above; a nil result then means
// "a plausible file is present", not "these are the right bytes".
// Callers that need authenticity must pin the hash.
func Verify(path string, spec ModelSpec) error {
	if err := spec.validate(); err != nil {
		return err
	}
	initial, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("modeldl: stat %s: %w", path, err)
	}
	if !initial.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrInvalidSpec, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("modeldl: open %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("modeldl: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrInvalidSpec, path)
	}
	if info.Size() == 0 {
		return fmt.Errorf("%w: %s is empty", ErrSizeMismatch, path)
	}
	if spec.SizeBytes > 0 && info.Size() != spec.SizeBytes {
		return fmt.Errorf("%w: %s is %d bytes, spec pins %d", ErrSizeMismatch, path, info.Size(), spec.SizeBytes)
	}
	if spec.SHA256 == "" {
		return nil
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return fmt.Errorf("modeldl: read %s: %w", path, err)
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(got, spec.SHA256) {
		return fmt.Errorf("%w: %s has SHA256 %s, spec pins %s",
			ErrChecksumMismatch, path, got, strings.ToLower(spec.SHA256))
	}
	return nil
}
