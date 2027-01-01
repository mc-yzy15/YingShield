// Package modpkg packs and verifies bounded, signed YingShield module artifacts.
package modpkg

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/modwire"
)

const (
	MaxCompressed = 8 << 20
	MaxUnpacked   = 16 << 20
	MaxManifest   = modtrust.MaxManifestBytes
	MaxFiles      = 256
)

type Manifest struct {
	SchemaVersion   int           `json:"schema_version"`
	Name            string        `json:"name"`
	Version         string        `json:"version"`
	ReleaseSequence uint64        `json:"release_sequence"`
	Kind            string        `json:"kind"`
	Entrypoints     Entrypoints   `json:"entrypoints"`
	Compatibility   Compatibility `json:"compatibility"`
	Permissions     []Permission  `json:"permissions"`
	Dependencies    []Dependency  `json:"dependencies"`
	Edition         string        `json:"edition"`
	Entitlement     string        `json:"entitlement"`
	Author          string        `json:"author"`
	Source          Source        `json:"source"`
	PublishedAt     time.Time     `json:"published_at"`
	Signer          Signer        `json:"signer"`
	Files           []File        `json:"files"`
	SBOM            string        `json:"sbom"`
	Provenance      string        `json:"provenance"`
	Licenses        []string      `json:"licenses"`
}

type Entrypoints struct {
	Rules       string `json:"rules,omitempty"`
	Model       string `json:"model,omitempty"`
	Vocabulary  string `json:"vocabulary,omitempty"`
	Labels      string `json:"labels,omitempty"`
	Decoy       string `json:"decoy,omitempty"`
	PanelSchema string `json:"panel_schema,omitempty"`
}

type VersionRange struct {
	Min string `json:"min"`
	Max string `json:"max"`
}

type InterfaceRange struct {
	Min uint64 `json:"min"`
	Max uint64 `json:"max"`
}

type Compatibility struct {
	Host      VersionRange        `json:"host"`
	API       InterfaceRange      `json:"api"`
	ABI       InterfaceRange      `json:"abi"`
	Platforms []string            `json:"platforms"`
	Model     *ModelCompatibility `json:"model,omitempty"`
}

type ModelCompatibility struct {
	Engine        string `json:"engine"`
	FormatVersion uint64 `json:"format_version"`
}

type Permission struct {
	Capability  string                `json:"capability"`
	Scope       string                `json:"scope"`
	Constraints PermissionConstraints `json:"constraints"`
}

type PermissionConstraints struct {
	MaxBytes uint64 `json:"max_bytes"`
}

type Dependency struct {
	Name    string       `json:"name"`
	Version VersionRange `json:"version"`
}

type Source struct {
	Location string `json:"location"`
	Revision string `json:"revision"`
}

type Signer struct {
	Publisher    modtrust.Digest `json:"publisher_der_sha256"`
	Intermediate modtrust.Digest `json:"intermediate_der_sha256"`
}

type File struct {
	Path   string          `json:"path"`
	Size   int64           `json:"size"`
	SHA256 modtrust.Digest `json:"sha256"`
}

var (
	moduleName = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,63}$`)
	segment    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	semver     = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})$`)
	revisionID = regexp.MustCompile(`^([0-9a-f]{40}|(sha256:)?[0-9a-f]{64})$`)
)

func reject(code modtrust.Code, detail string) error {
	return &modtrust.Error{Code: code, Detail: detail}
}

func ParseManifest(raw []byte) (Manifest, error) {
	if len(raw) > MaxManifest {
		return Manifest{}, reject(modtrust.PackageLimitExceeded, "manifest size exceeded")
	}
	var manifest Manifest
	if !modwire.Decode(raw, &manifest) {
		return Manifest{}, reject(modtrust.ContentMismatch, "invalid manifest JSON")
	}
	if err := manifest.validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func (manifest Manifest) validate() error {
	if manifest.SchemaVersion != 1 {
		return reject(modtrust.Incompatible, "unsupported manifest schema")
	}
	if len(manifest.Files) > MaxFiles || len(manifest.Dependencies) > MaxFiles || len(manifest.Licenses) > MaxFiles {
		return reject(modtrust.PackageLimitExceeded, "manifest list limit exceeded")
	}
	if !moduleName.MatchString(manifest.Name) || reservedName(manifest.Name) || !validSequence(manifest.ReleaseSequence) ||
		!displayText(manifest.Author, 128) || !displayText(manifest.Source.Location, 512) || !validRevision(manifest.Source.Revision) ||
		manifest.PublishedAt.IsZero() || !manifest.Signer.Publisher.Valid() || !manifest.Signer.Intermediate.Valid() {
		return reject(modtrust.ContentMismatch, "invalid manifest identity, source, time or signer")
	}
	if _, ok := versionParts(manifest.Version); !ok {
		return reject(modtrust.ContentMismatch, "invalid stable release version")
	}
	if manifest.Edition != "community" && manifest.Edition != "commercial" {
		return reject(modtrust.Incompatible, "unsupported module edition")
	}
	if manifest.Entitlement != "none" && (manifest.Edition != "commercial" || !moduleName.MatchString(manifest.Entitlement)) {
		return reject(modtrust.EntitlementRequired, "invalid entitlement declaration")
	}
	if !manifest.Compatibility.valid(manifest.Kind) {
		return reject(modtrust.Incompatible, "invalid compatibility declaration")
	}
	files := make(map[string]bool, len(manifest.Files))
	folded := make(map[string]bool, len(manifest.Files))
	var total int64
	previous := ""
	for _, file := range manifest.Files {
		if !payloadPath(file.Path) || file.Path <= previous || !file.SHA256.Valid() || file.Size < 0 {
			return reject(modtrust.ContentMismatch, "invalid or unordered payload declaration")
		}
		if file.Size > MaxUnpacked-total {
			return reject(modtrust.PackageLimitExceeded, "declared payload size exceeded")
		}
		total += file.Size
		lower := strings.ToLower(file.Path)
		if folded[lower] {
			return reject(modtrust.ContentMismatch, "case-folding payload path collision")
		}
		previous, folded[lower], files[file.Path] = file.Path, true, true
	}
	directories := make(map[string]string)
	for filename := range files {
		for end := strings.LastIndexByte(filename, '/'); end >= 0; end = strings.LastIndexByte(filename, '/') {
			filename = filename[:end]
			lower := strings.ToLower(filename)
			if other := directories[lower]; folded[lower] || other != "" && other != filename {
				return reject(modtrust.ContentMismatch, "payload directory path collision")
			}
			directories[lower] = filename
		}
	}
	if err := manifest.validateReferences(files); err != nil {
		return err
	}
	seen := make(map[string]bool, len(manifest.Dependencies))
	for _, dependency := range manifest.Dependencies {
		if !moduleName.MatchString(dependency.Name) || dependency.Name == manifest.Name || !dependency.Version.valid() || seen[dependency.Name] {
			return reject(modtrust.DependencyUnsatisfied, "invalid, self-referential or duplicate dependency")
		}
		seen[dependency.Name] = true
	}
	return nil
}

func validRevision(value string) bool {
	if revisionID.MatchString(value) {
		return true
	}
	_, ok := versionParts(strings.TrimPrefix(value, "v"))
	return ok
}

func (manifest Manifest) validateReferences(files map[string]bool) error {
	var entries []string
	var expected Entrypoints
	var capability string
	actual := manifest.Entrypoints
	switch manifest.Kind {
	case "rules":
		entries, expected, capability = []string{actual.Rules}, Entrypoints{Rules: actual.Rules}, "rules.read-input"
	case "model":
		entries = []string{actual.Model, actual.Vocabulary, actual.Labels}
		expected = Entrypoints{Model: actual.Model, Vocabulary: actual.Vocabulary, Labels: actual.Labels}
		capability = "model.score"
	case "decoy":
		entries, expected, capability = []string{actual.Decoy}, Entrypoints{Decoy: actual.Decoy}, "decoy.render"
	case "panel-schema":
		entries, expected, capability = []string{actual.PanelSchema}, Entrypoints{PanelSchema: actual.PanelSchema}, "panel.render-schema"
	default:
		return reject(modtrust.Incompatible, "unsupported module kind")
	}
	if actual != expected || len(manifest.Licenses) == 0 {
		return reject(modtrust.ContentMismatch, "entrypoints or required audit references are invalid")
	}
	seen := make(map[string]bool)
	for _, filename := range append(append(entries, manifest.SBOM, manifest.Provenance), manifest.Licenses...) {
		if !files[filename] || seen[filename] {
			return reject(modtrust.ContentMismatch, "missing or duplicate payload reference")
		}
		seen[filename] = true
	}
	if len(manifest.Permissions) > 1 {
		return reject(modtrust.Incompatible, "duplicate or unsupported permission")
	}
	for _, permission := range manifest.Permissions {
		if permission.Capability != capability || (permission.Scope != "zone" && permission.Scope != "hostname") ||
			permission.Constraints.MaxBytes == 0 || permission.Constraints.MaxBytes > MaxUnpacked {
			return reject(modtrust.Incompatible, "invalid permission declaration")
		}
	}
	return nil
}

func (compatibility Compatibility) valid(kind string) bool {
	if !compatibility.Host.valid() || !compatibility.API.valid() || !compatibility.ABI.valid() || len(compatibility.Platforms) == 0 {
		return false
	}
	if kind == "model" {
		if compatibility.Model == nil || compatibility.Model.Engine != "onnx" || !validSequence(compatibility.Model.FormatVersion) {
			return false
		}
	} else if compatibility.Model != nil {
		return false
	}
	seen := make(map[string]bool)
	for _, platform := range compatibility.Platforms {
		switch platform {
		case "any":
			if len(compatibility.Platforms) != 1 {
				return false
			}
		case "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64":
		default:
			return false
		}
		if seen[platform] {
			return false
		}
		seen[platform] = true
	}
	return true
}

func versionParts(value string) ([]uint64, bool) {
	if !semver.MatchString(value) {
		return nil, false
	}
	parts := make([]uint64, 0, 3)
	for _, part := range strings.Split(value, ".") {
		parsed, err := strconv.ParseUint(part, 10, 53)
		if err != nil {
			return nil, false
		}
		parts = append(parts, parsed)
	}
	return parts, true
}

func (interval VersionRange) valid() bool {
	min, minOK := versionParts(interval.Min)
	max, maxOK := versionParts(interval.Max)
	return minOK && maxOK && slices.Compare(min, max) < 0
}

func (interval InterfaceRange) valid() bool {
	return validSequence(interval.Min) && validSequence(interval.Max) && interval.Min < interval.Max
}

func validSequence(number uint64) bool { return number > 0 && number <= modtrust.MaxSequence }

func displayText(value string, limit int) bool {
	return len(value) <= limit && strings.TrimSpace(value) != "" && !strings.ContainsFunc(value, unicode.IsControl)
}

func reservedName(name string) bool {
	base, _, _ := strings.Cut(name, ".")
	switch base {
	case "yingshield", "builtin", "core", "rules", "crs", "ratelimit", "detect", "aicheck", "aidefense", "cloudmodel", "localmodel":
		return true
	default:
		return false
	}
}

func payloadPath(name string) bool {
	if len(name) == 0 || len(name) > 100 {
		return false
	}
	lower := strings.ToLower(name)
	for _, metadata := range []string{manifestPath, signaturePath, "certs"} {
		if lower == metadata || strings.HasPrefix(lower, metadata+"/") {
			return false
		}
	}
	for part := range strings.SplitSeq(lower, "/") {
		if !segment.MatchString(part) || part == "." || part == ".." || strings.HasSuffix(part, ".") {
			return false
		}
		base, _, _ := strings.Cut(part, ".")
		switch base {
		case "con", "prn", "aux", "nul", "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
			return false
		}
	}
	return true
}
