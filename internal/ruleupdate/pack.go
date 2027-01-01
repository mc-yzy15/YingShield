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
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/crsengine"
)

const (
	maxPack      = 8 << 20
	maxUnpacked  = 16 << 20
	maxSignature = 1024
	RuleSchema   = 3
	Threshold    = 10
)

type Manifest struct {
	Format     int               `json:"format"`
	Pack       string            `json:"pack"`
	Channel    string            `json:"channel"`
	Version    string            `json:"version"`
	Sequence   uint64            `json:"sequence"`
	CRSVersion string            `json:"crs_version"`
	EngineMin  string            `json:"engine_min"`
	EngineMax  string            `json:"engine_max"`
	Schema     int               `json:"schema"`
	CreatedAt  time.Time         `json:"created_at"`
	ExpiresAt  time.Time         `json:"expires_at"`
	Files      map[string]string `json:"files"`
	RuleCount  int               `json:"rule_count"`
	NotesURL   string            `json:"notes_url,omitempty"`
	Encrypted  bool              `json:"encrypted,omitempty"`
}

type Artifact struct {
	Pack      []byte `json:"pack"`
	Signature []byte `json:"signature"`
}

type Verified struct {
	Manifest Manifest
	Engine   *crsengine.Engine
}

type Verifier struct {
	Key           ed25519.PublicKey
	Channel       string
	EngineVersion string
}

func ReadArtifact(packPath, signaturePath string) (Artifact, error) {
	pack, err := readFile(packPath, maxPack)
	if err != nil {
		return Artifact{}, err
	}
	signature, err := readFile(signaturePath, maxSignature)
	return Artifact{Pack: pack, Signature: signature}, err
}

func readFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, err
}

func strictDecode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func unpack(data []byte) (map[string][]byte, error) {
	stream, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	bounded := &io.LimitedReader{R: stream, N: maxUnpacked + 1}
	reader := tar.NewReader(bounded)
	files := map[string][]byte{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := header.Name
		if header.Typeflag == tar.TypeDir && (name == "LICENSES" || name == "LICENSES/") {
			continue
		}
		if header.Typeflag != tar.TypeReg || len(files) >= 32 || header.Size <= 0 || header.Size > bounded.N ||
			path.Clean(name) != name || strings.Contains(name, "\\") || files[name] != nil ||
			(name != "manifest.json" && name != "rules.json" && name != "corpus.json" && !strings.HasPrefix(name, "LICENSES/")) {
			return nil, fmt.Errorf("unexpected or oversized archive entry %q", name)
		}
		files[name], err = io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
	}
	if _, err := io.Copy(io.Discard, bounded); err != nil || bounded.N == 0 {
		return nil, fmt.Errorf("corrupt or oversized gzip stream")
	}
	return files, nil
}

func (verify Verifier) Verify(artifact Artifact) (*Verified, error) {
	if len(verify.Key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("rule updates disabled: no Ed25519 public key configured")
	}
	if len(artifact.Pack) > maxPack || len(artifact.Signature) > maxSignature {
		return nil, fmt.Errorf("rule package or signature exceeds size limit")
	}
	var signature struct {
		KeyID     string `json:"key_id"`
		Signature []byte `json:"signature"`
	}
	keyHash := sha256.Sum256(verify.Key)
	if err := strictDecode(artifact.Signature, &signature); err != nil || signature.KeyID != fmt.Sprintf("%x", keyHash[:8]) || len(signature.Signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid signature file or untrusted key id")
	}
	files, err := unpack(artifact.Pack)
	if err != nil {
		return nil, fmt.Errorf("read rule package: %w", err)
	}
	manifestBytes := files["manifest.json"]
	if len(manifestBytes) == 0 || len(manifestBytes) > 64<<10 || !ed25519.Verify(verify.Key, manifestBytes, signature.Signature) {
		return nil, fmt.Errorf("invalid manifest signature")
	}
	var manifest Manifest
	if err := strictDecode(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if err := verify.validateManifest(manifest, files); err != nil {
		return nil, err
	}
	var rules []crsengine.Rule
	if err := strictDecode(files["rules.json"], &rules); err != nil {
		return nil, fmt.Errorf("invalid rules.json: %w", err)
	}
	if len(rules) != manifest.RuleCount {
		return nil, fmt.Errorf("rule count does not match manifest")
	}
	engine, err := CompileRules(rules)
	if err != nil {
		return nil, err
	}
	if err := selfCheck(engine, files["corpus.json"]); err != nil {
		return nil, err
	}
	return &Verified{Manifest: manifest, Engine: engine}, nil
}

func CompileRules(rules []crsengine.Rule) (*crsengine.Engine, error) {
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if rule.ID == "" || seen[rule.ID] || rule.Score <= 0 || rule.Score > Threshold {
			return nil, fmt.Errorf("invalid or duplicate top-level rule id/score: %q", rule.ID)
		}
		seen[rule.ID] = true
	}
	return crsengine.New(rules, crsengine.WithBlockThreshold(Threshold))
}

var releaseVersion = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)

func (verify Verifier) validateManifest(manifest Manifest, files map[string][]byte) error {
	if manifest.Format != 1 || manifest.Schema != RuleSchema || manifest.Pack != "ce" || manifest.Channel != verify.Channel || manifest.Encrypted ||
		manifest.Sequence == 0 || !releaseVersion.MatchString(manifest.Version) || !releaseVersion.MatchString(manifest.CRSVersion) ||
		manifest.RuleCount < 1 || manifest.RuleCount > 5000 || manifest.CreatedAt.IsZero() || !manifest.ExpiresAt.After(manifest.CreatedAt) {
		return fmt.Errorf("invalid or unsupported manifest metadata (expected ce/%s, format 1, schema %d)", verify.Channel, RuleSchema)
	}
	if !compatible(verify.EngineVersion, manifest.EngineMin, manifest.EngineMax) {
		return fmt.Errorf("engine version %s not compatible with package range %s–%s", verify.EngineVersion, manifest.EngineMin, manifest.EngineMax)
	}
	if files["rules.json"] == nil || files["corpus.json"] == nil || len(manifest.Files) != len(files)-1 {
		return fmt.Errorf("missing rules/corpus or incomplete manifest hashes")
	}
	for name, data := range files {
		if name != "manifest.json" && manifest.Files[name] != fmt.Sprintf("sha256:%x", sha256.Sum256(data)) {
			return fmt.Errorf("hash mismatch for %s", name)
		}
	}
	return nil
}

func compatible(version, minimum, maximum string) bool {
	version, _, _ = strings.Cut(strings.TrimPrefix(version, "v"), "-")
	version, _, _ = strings.Cut(version, "+")
	if prefix, wildcard := strings.CutSuffix(maximum, ".x"); wildcard {
		parts := strings.Count(prefix, ".")
		if parts > 1 {
			return false
		}
		maximum = prefix + strings.Repeat(".999999", 2-parts)
	}
	if !releaseVersion.MatchString(version) || !releaseVersion.MatchString(minimum) || !releaseVersion.MatchString(maximum) {
		return false
	}
	numeric := func(value string) uint64 {
		var result uint64
		for _, part := range strings.Split(value, ".") {
			parsed, _ := strconv.ParseUint(part, 10, 64)
			result = result*1_000_000 + parsed
		}
		return result
	}
	return numeric(minimum) <= numeric(version) && numeric(version) <= numeric(maximum)
}

func selfCheck(engine *crsengine.Engine, data []byte) error {
	var corpus []struct {
		Method  string      `json:"method"`
		URI     string      `json:"uri"`
		Headers http.Header `json:"headers,omitempty"`
		Body    string      `json:"body,omitempty"`
		Expect  string      `json:"expect"`
	}
	if err := strictDecode(data, &corpus); err != nil || len(corpus) < 2 || len(corpus) > 256 {
		return fmt.Errorf("corpus.json must contain 2–256 valid requests")
	}
	var block, allow bool
	for index, sample := range corpus {
		uri, err := url.ParseRequestURI(sample.URI)
		if err != nil || !strings.HasPrefix(sample.URI, "/") || sample.Method == "" || len(sample.Body) > 64<<10 ||
			(sample.Expect != "allow" && sample.Expect != "block") {
			return fmt.Errorf("invalid corpus sample %d", index+1)
		}
		headers := make(http.Header, len(sample.Headers))
		for name, values := range sample.Headers {
			headers[http.CanonicalHeaderKey(name)] = values
		}
		request := &core.RequestContext{Host: "self-check.invalid", Method: sample.Method, Path: uri.Path, EscapedPath: uri.EscapedPath(),
			Query: uri.RawQuery, Headers: headers, Body: []byte(sample.Body), ContentType: headers.Get("Content-Type"), UserAgent: headers.Get("User-Agent")}
		decision := engine.Inspect(context.Background(), request)
		if (decision.Action == core.ActionBlock) != (sample.Expect == "block") {
			return fmt.Errorf("corpus self-check failed for sample %d (expected %s)", index+1, sample.Expect)
		}
		block = block || sample.Expect == "block"
		allow = allow || sample.Expect == "allow"
	}
	if !block || !allow {
		return fmt.Errorf("corpus requires both block and allow samples")
	}
	return nil
}
