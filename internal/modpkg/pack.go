package modpkg

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

const (
	manifestPath     = "manifest.json"
	signaturePath    = "signature.ed25519"
	publisherPath    = "certs/publisher.der"
	intermediatePath = "certs/intermediate.der"
	blockSize        = 512
	recordSize       = 20 * blockSize
)

var envelopePaths = [...]string{manifestPath, signaturePath, publisherPath, intermediatePath}

type archive struct {
	raw, signature []byte
	chain          modtrust.Chain
	payload        map[string][]byte
	digests        map[string]modtrust.Digest
}

// Verified owns the exact payload bytes that were checked. Use these bytes, not a reopened package.
type Verified struct {
	Manifest          Manifest
	ManifestSHA256    modtrust.Digest
	Files             map[string][]byte
	PublisherNotAfter time.Time
	PublisherChain    [2]modtrust.CertificateRef
}

func CheckPublisher(reader io.Reader, verifier *modtrust.Verifier, clock modtrust.Clock) error {
	contents, err := unpack(reader)
	if err != nil {
		return err
	}
	_, err = verifier.VerifyManifest(contents.raw, contents.signature, contents.chain, clock)
	return err
}

func Verify(reader io.Reader, verifier *modtrust.Verifier, policy *modtrust.Snapshot, operation modtrust.Operation, clock modtrust.Clock) (*Verified, error) {
	if verifier.Status() == modtrust.Unwired {
		return nil, reject(modtrust.SignerUntrusted, "module trust anchor is unwired")
	}
	contents, err := unpack(reader)
	if err != nil {
		return nil, err
	}
	if err := verifier.CheckPolicy(policy, clock); err != nil {
		return nil, err
	}
	signed, err := verifier.VerifyManifest(contents.raw, contents.signature, contents.chain, clock)
	if err != nil {
		return nil, err
	}
	manifest, err := ParseManifest(contents.raw)
	if err != nil {
		return nil, err
	}
	if err := contents.matches(manifest); err != nil {
		return nil, err
	}
	scope := modtrust.Scope{Name: manifest.Name, Kind: manifest.Kind, Edition: manifest.Edition}
	if err := verifier.Authorize(policy, signed, scope, manifest.ReleaseSequence, operation, clock); err != nil {
		return nil, err
	}
	if manifest.Kind != "rules" {
		return nil, reject(modtrust.Incompatible, "module kind is not enabled in this slice")
	}
	if manifest.Entitlement != "none" {
		return nil, reject(modtrust.EntitlementRequired, "commercial feature is not recognized in this slice")
	}
	return &Verified{manifest, modtrust.Sum(contents.raw), contents.payload, signed.PublisherNotAfter(), signed.Certificates()}, nil
}

// PrepareManifest derives certificate bindings and a sorted inventory before offline signing.
func PrepareManifest(manifest Manifest, chain modtrust.Chain, payload map[string][]byte) ([]byte, error) {
	if err := preflight(chain, payload); err != nil {
		return nil, err
	}
	manifest.Signer = signerBinding(chain)
	manifest.Files = make([]File, 0, len(payload))
	for _, name := range slices.Sorted(maps.Keys(payload)) {
		data := payload[name]
		manifest.Files = append(manifest.Files, File{name, int64(len(data)), modtrust.Sum(data)})
	}
	manifest.PublishedAt = manifest.PublishedAt.UTC()
	if manifest.Permissions == nil {
		manifest.Permissions = []Permission{}
	}
	if manifest.Dependencies == nil {
		manifest.Dependencies = []Dependency{}
	}
	if err := manifest.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return nil, reject(modtrust.ContentMismatch, "invalid manifest encoding")
	}
	if _, err := ParseManifest(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// Pack assembles a deterministic envelope from the original manifest and a detached signature.
// Trust is established only by Verify; Pack does not need or hold a private key.
func Pack(raw, signature []byte, chain modtrust.Chain, payload map[string][]byte) ([]byte, error) {
	if err := preflight(chain, payload); err != nil {
		return nil, err
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, signatureError(int64(len(signature)))
	}
	manifest, err := ParseManifest(raw)
	if err != nil {
		return nil, err
	}
	contents := archive{raw: raw, signature: signature, chain: chain, payload: payload}
	if err := contents.matches(manifest); err != nil {
		return nil, err
	}
	data := [...][]byte{raw, signature, chain.LeafDER, chain.IntermediateDER}
	total := 2 * blockSize
	for _, entry := range data {
		total += blockSize + len(entry) + padding(int64(len(entry)))
	}
	for _, entry := range payload {
		total += blockSize + len(entry) + padding(int64(len(entry)))
	}
	if total > MaxUnpacked {
		return nil, reject(modtrust.PackageLimitExceeded, "unpacked archive size exceeded")
	}
	var output compressedBuffer
	stream, err := gzip.NewWriterLevel(&output, gzip.BestCompression)
	if err != nil {
		return nil, reject(modtrust.ContentMismatch, "could not initialize gzip encoder")
	}
	writer := tar.NewWriter(stream)
	for index, name := range envelopePaths {
		if err := writeFile(writer, name, data[index]); err != nil {
			return nil, err
		}
	}
	for _, file := range manifest.Files {
		if err := writeFile(writer, file.Path, payload[file.Path]); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if err := stream.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

type compressedBuffer struct{ bytes.Buffer }

func (buffer *compressedBuffer) Write(data []byte) (int, error) {
	if len(data) > MaxCompressed-buffer.Len() {
		return 0, reject(modtrust.PackageLimitExceeded, "compressed archive size exceeded")
	}
	return buffer.Buffer.Write(data)
}

func writeFile(writer *tar.Writer, name string, data []byte) error {
	header := &tar.Header{
		Name: name, Typeflag: tar.TypeReg, Size: int64(len(data)), Mode: 0o644,
		ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatUSTAR,
	}
	if err := writer.WriteHeader(header); err != nil {
		return err
	}
	_, err := writer.Write(data)
	return err
}

func preflight(chain modtrust.Chain, payload map[string][]byte) error {
	if len(chain.LeafDER) > modtrust.MaxCertificate || len(chain.IntermediateDER) > modtrust.MaxCertificate || len(payload) > MaxFiles {
		return reject(modtrust.PackageLimitExceeded, "certificate or payload count limit exceeded")
	}
	if len(chain.LeafDER) == 0 || len(chain.IntermediateDER) == 0 {
		return reject(modtrust.SignerUntrusted, "missing publisher or intermediate certificate")
	}
	remaining := MaxUnpacked
	for name, data := range payload {
		if len(data) > remaining {
			return reject(modtrust.PackageLimitExceeded, "payload size exceeded")
		}
		if !payloadPath(name) || nestedArchive(name, data) {
			return reject(modtrust.ContentMismatch, "invalid payload path or nested archive")
		}
		remaining -= len(data)
	}
	return nil
}

func signerBinding(chain modtrust.Chain) Signer {
	return Signer{modtrust.Sum(chain.LeafDER), modtrust.Sum(chain.IntermediateDER)}
}

func (contents archive) matches(manifest Manifest) error {
	if manifest.Signer != signerBinding(contents.chain) || len(contents.payload) != len(manifest.Files) {
		return reject(modtrust.ContentMismatch, "certificate binding or payload inventory mismatch")
	}
	for _, file := range manifest.Files {
		data, exists := contents.payload[file.Path]
		digest := contents.digests[file.Path]
		if contents.digests == nil {
			digest = modtrust.Sum(data)
		}
		if !exists || int64(len(data)) != file.Size || digest != file.SHA256 || nestedArchive(file.Path, data) {
			return reject(modtrust.ContentMismatch, "payload path, size or digest mismatch, or nested archive")
		}
	}
	return nil
}

func nestedArchive(name string, data []byte) bool {
	for _, suffix := range []string{".ysmod", ".yspack", ".tar", ".tgz", ".gz", ".zip", ".bz2", ".xz", ".zst", ".7z", ".rar"} {
		if strings.HasSuffix(strings.ToLower(name), suffix) {
			return true
		}
	}
	for _, magic := range []string{"\x1f\x8b", "PK\x03\x04", "PK\x05\x06", "PK\x07\x08", "BZh", "\xfd7zXZ\x00", "\x28\xb5\x2f\xfd", "7z\xbc\xaf\x27\x1c", "Rar!\x1a\x07"} {
		if bytes.HasPrefix(data, []byte(magic)) {
			return true
		}
	}
	return len(data) >= 262 && bytes.Equal(data[257:262], []byte("ustar"))
}

type archiveReader struct {
	compressed, unpacked *io.LimitedReader
	buffer               *bufio.Reader
}

func unpack(input io.Reader) (archive, error) {
	compressed := &io.LimitedReader{R: input, N: MaxCompressed + 1}
	buffer := bufio.NewReader(compressed)
	stream, err := gzip.NewReader(buffer)
	if err != nil {
		return archive{}, reject(modtrust.ContentMismatch, "invalid gzip header")
	}
	defer stream.Close()
	stream.Multistream(false)
	reader := archiveReader{compressed, &io.LimitedReader{R: stream, N: MaxUnpacked + 1}, buffer}
	return reader.readArchive()
}

func (reader archiveReader) readArchive() (archive, error) {
	contents := archive{payload: make(map[string][]byte), digests: make(map[string]modtrust.Digest)}
	metadata := [...]*[]byte{&contents.raw, &contents.signature, &contents.chain.LeafDER, &contents.chain.IntermediateDER}
	limits := [...]int64{MaxManifest, ed25519.SignatureSize, modtrust.MaxCertificate, modtrust.MaxCertificate}
	lastPath := ""
	for index := 0; ; index++ {
		var block [blockSize]byte
		if err := reader.read(block[:]); err != nil {
			return archive{}, err
		}
		if zero(block[:]) {
			if index == 1 {
				return archive{}, signatureError(0)
			}
			if index < len(metadata) {
				return archive{}, reject(modtrust.ContentMismatch, "incomplete package envelope")
			}
			if err := reader.finish(); err != nil {
				return archive{}, err
			}
			return contents, nil
		}
		header, err := regularHeader(block[:])
		if err != nil {
			return archive{}, err
		}
		if index < len(metadata) {
			if index == 1 && header.Name != signaturePath {
				return archive{}, signatureError(0)
			}
			if header.Name != envelopePaths[index] {
				return archive{}, reject(modtrust.ContentMismatch, "unexpected package envelope entry")
			}
			if index == 1 && header.Size != ed25519.SignatureSize {
				return archive{}, signatureError(header.Size)
			}
			if header.Size > limits[index] {
				return archive{}, reject(modtrust.PackageLimitExceeded, "package envelope entry size exceeded")
			}
			*metadata[index], err = reader.file(header.Size, nil)
		} else {
			if len(contents.payload) >= MaxFiles {
				return archive{}, reject(modtrust.PackageLimitExceeded, "archive file count exceeded")
			}
			if !payloadPath(header.Name) || header.Name <= lastPath {
				return archive{}, reject(modtrust.ContentMismatch, "invalid, duplicate or unordered payload path")
			}
			lastPath = header.Name
			digest := sha256.New()
			contents.payload[header.Name], err = reader.file(header.Size, digest)
			if err == nil {
				contents.digests[header.Name] = modtrust.Digest(hex.EncodeToString(digest.Sum(nil)))
			}
		}
		if err != nil {
			return archive{}, err
		}
	}
}

func regularHeader(block []byte) (*tar.Header, error) {
	if block[156] != tar.TypeReg || !bytes.Equal(block[257:265], []byte("ustar\x0000")) || !zero(block[157:257]) || !zero(block[500:]) {
		return nil, reject(modtrust.ContentMismatch, "archive entry is not a plain USTAR file")
	}
	for _, field := range [][]byte{block[:100], block[265:297], block[297:329], block[345:500]} {
		if end := bytes.IndexByte(field, 0); end >= 0 && !zero(field[end:]) {
			return nil, reject(modtrust.ContentMismatch, "invalid USTAR string padding")
		}
	}
	header, err := tar.NewReader(bytes.NewReader(block)).Next()
	if err != nil || header.Format != tar.FormatUSTAR || header.Size < 0 || header.Mode & ^int64(0o666) != 0 || header.Devmajor != 0 || header.Devminor != 0 {
		return nil, reject(modtrust.ContentMismatch, "invalid USTAR file header")
	}
	return header, nil
}

func signatureError(size int64) error {
	if size == 0 {
		return reject(modtrust.SignatureMissing, "missing detached manifest signature")
	}
	return reject(modtrust.SignatureInvalid, "invalid detached manifest signature size")
}

func padding(size int64) int { return int((blockSize - size%blockSize) % blockSize) }

func zero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func (reader archiveReader) exceeded() bool {
	return reader.compressed.N == 0 || reader.unpacked.N == 0
}

func (reader archiveReader) read(data []byte) error {
	return reader.readFrom(reader.unpacked, data)
}

func (reader archiveReader) readFrom(source io.Reader, data []byte) error {
	_, err := io.ReadFull(source, data)
	if reader.exceeded() {
		return reject(modtrust.PackageLimitExceeded, "archive byte limit exceeded")
	}
	if err != nil {
		return reject(modtrust.ContentMismatch, "truncated or corrupt archive stream")
	}
	return nil
}

func (reader archiveReader) file(size int64, digest hash.Hash) ([]byte, error) {
	pad := padding(size)
	if size+int64(pad) >= reader.unpacked.N {
		return nil, reject(modtrust.PackageLimitExceeded, "unpacked archive size exceeded")
	}
	data := make([]byte, int(size))
	var source io.Reader = reader.unpacked
	if digest != nil {
		source = io.TeeReader(source, digest)
	}
	if err := reader.readFrom(source, data); err != nil {
		return nil, err
	}
	var block [blockSize]byte
	if err := reader.read(block[:pad]); err != nil {
		return nil, err
	}
	if !zero(block[:pad]) {
		return nil, reject(modtrust.ContentMismatch, "nonzero USTAR file padding")
	}
	return data, nil
}

func (reader archiveReader) finish() error {
	var block [blockSize]byte
	if err := reader.read(block[:]); err != nil {
		return err
	}
	if !zero(block[:]) {
		return reject(modtrust.ContentMismatch, "invalid USTAR end marker")
	}
	position := MaxUnpacked + 1 - reader.unpacked.N
	allowed := (recordSize - position%recordSize) % recordSize
	count := int64(0)
	for {
		read, err := reader.unpacked.Read(block[:])
		count += int64(read)
		if reader.exceeded() {
			return reject(modtrust.PackageLimitExceeded, "archive byte limit exceeded")
		}
		if count > allowed || !zero(block[:read]) || err != nil && err != io.EOF {
			return reject(modtrust.ContentMismatch, "unexpected data after USTAR end marker or invalid gzip trailer")
		}
		if err == io.EOF {
			break
		}
	}
	if count != 0 && count != allowed {
		return reject(modtrust.ContentMismatch, "incomplete USTAR record padding")
	}
	_, err := reader.buffer.ReadByte()
	if reader.exceeded() {
		return reject(modtrust.PackageLimitExceeded, "compressed archive size exceeded")
	}
	if err != io.EOF {
		return reject(modtrust.ContentMismatch, "trailing compressed data or concatenated gzip stream")
	}
	return nil
}
