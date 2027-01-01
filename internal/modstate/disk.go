package modstate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/modwire"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const (
	stateName     = "modules-v1.json"
	maxState      = 16 << 20
	MaxPolicyFile = 2 << 20
	maxPolicies   = 128
	maxHistory    = 4096
	maxActive     = 8
)

type policyRef struct {
	Object   modtrust.Digest
	Sequence uint64
	Accepted time.Time
}

type pin struct {
	Release  Release
	Bindings []Binding
}

type diskState struct {
	Format          int
	Policies        []policyRef
	Releases        []Release
	Active          []pin
	Previous        *[]pin
	Audit           []auditEntry
	RevocationEpoch uint64                                         `json:",omitempty"`
	Revoked         []modtrust.CertificateRef                      `json:",omitempty"`
	PublisherChains map[modtrust.Digest][2]modtrust.CertificateRef `json:",omitempty"`
}

type auditEntry struct {
	At                   time.Time
	Actor                string
	Operation            string
	Release              Release
	PolicySequence       uint64
	PolicyObject         modtrust.Digest
	OldActive, NewActive []pin
	PreviousHash         modtrust.Digest
	Hash                 modtrust.Digest
	RevocationEpoch      uint64 `json:",omitempty"`
}

type envelope struct {
	State  []byte
	Digest modtrust.Digest
}

func reject(code modtrust.Code, detail string) error {
	return &modtrust.Error{Code: code, Detail: detail}
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, reject(modtrust.ContentMismatch, "cannot read module input")
	}
	if int64(len(data)) > limit {
		return nil, reject(modtrust.PackageLimitExceeded, "module input exceeds its size limit")
	}
	return data, nil
}

func readFile(path string, limit int64) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !trustedMode(info) {
		return nil, reject(modtrust.ContentMismatch, "module file is not a trusted regular file")
	}
	return readBounded(file, limit)
}

func trustedMode(info os.FileInfo) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && (owner.Uid == 0 || owner.Uid == uint32(os.Geteuid())) && info.Mode().Perm()&0o022 == 0
}

func (store Store) checkDir() error {
	info, err := os.Lstat(filepath.Clean(store.Dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() || !trustedMode(info) {
		return reject(modtrust.ContentMismatch, "module state_dir has an unsafe owner, path or mode")
	}
	return nil
}

type policyEnvelope struct {
	Payload      string `json:"payload"`
	Signature    string `json:"signature"`
	Leaf         string `json:"leaf_der"`
	Intermediate string `json:"intermediate_der"`
}

func EncodePolicy(policy modtrust.SignedPolicy) ([]byte, error) {
	return json.Marshal(policyEnvelope{
		base64.StdEncoding.EncodeToString(policy.Payload), base64.StdEncoding.EncodeToString(policy.Signature),
		base64.StdEncoding.EncodeToString(policy.Chain.LeafDER), base64.StdEncoding.EncodeToString(policy.Chain.IntermediateDER),
	})
}

func decodePolicy(data []byte) (modtrust.SignedPolicy, error) {
	var wire policyEnvelope
	var policy modtrust.SignedPolicy
	if !modwire.Decode(data, &wire) {
		return policy, reject(modtrust.ContentMismatch, "invalid signed policy envelope")
	}
	for _, field := range []struct {
		text string
		dest *[]byte
	}{
		{wire.Payload, &policy.Payload}, {wire.Signature, &policy.Signature},
		{wire.Leaf, &policy.Chain.LeafDER}, {wire.Intermediate, &policy.Chain.IntermediateDER},
	} {
		decoded, err := base64.StdEncoding.Strict().DecodeString(field.text)
		if err != nil {
			return policy, reject(modtrust.ContentMismatch, "invalid base64 in signed policy")
		}
		*field.dest = decoded
	}
	return policy, nil
}

func (store Store) read() (diskState, error) {
	var state diskState
	data, err := readFile(filepath.Join(store.Dir, stateName), maxState)
	if errors.Is(err, os.ErrNotExist) {
		return diskState{Format: 1}, nil
	}
	var wrapped envelope
	if err != nil || json.Unmarshal(data, &wrapped) != nil || modtrust.Sum(wrapped.State) != wrapped.Digest ||
		json.Unmarshal(wrapped.State, &state) != nil || !state.valid() {
		return diskState{}, reject(modtrust.ContentMismatch, "module state or audit is damaged; external modules are disabled")
	}
	canonical, _ := json.Marshal(state)
	wrappedCanonical, _ := json.Marshal(wrapped)
	if !bytes.Equal(canonical, wrapped.State) || !bytes.Equal(wrappedCanonical, data) {
		return diskState{}, reject(modtrust.ContentMismatch, "module state encoding is invalid")
	}
	return state, nil
}

func (state diskState) valid() bool {
	if state.Format != 1 || (len(state.Policies) == 0 && (state.RevocationEpoch == 0 || len(state.Releases) != 0)) || len(state.Audit) == 0 || len(state.Policies) > maxPolicies ||
		len(state.Releases) > maxHistory || len(state.PublisherChains) > len(state.Releases) || len(state.Audit) > maxHistory || len(state.Active) > maxActive ||
		(state.Previous != nil && len(*state.Previous) > maxActive) {
		return false
	}
	if state.RevocationEpoch > modtrust.MaxSequence || (state.RevocationEpoch == 0 && len(state.Revoked) != 0) ||
		(state.RevocationEpoch != 0 && !modtrust.ValidRevokedCertificates(state.Revoked)) {
		return false
	}
	var previous modtrust.Digest
	var epoch uint64
	for _, entry := range state.Audit {
		if entry.PreviousHash != previous || entry.Hash != entry.digest() {
			return false
		}
		previous = entry.Hash
		if entry.RevocationEpoch != 0 {
			if entry.RevocationEpoch <= epoch {
				return false
			}
			epoch = entry.RevocationEpoch
		}
	}
	return epoch == state.RevocationEpoch
}

func (entry auditEntry) digest() modtrust.Digest {
	entry.Hash = ""
	data, _ := json.Marshal(entry)
	return modtrust.Sum(data)
}

func atomicWrite(path string, data []byte) error {
	if err := statefile.Replace(path, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}); err != nil {
		return reject(modtrust.Incompatible, "cannot durably write module state; inspect status before retrying")
	}
	return nil
}

func (store Store) commit(state diskState, entry auditEntry) error {
	if len(state.Audit) >= maxHistory || len(state.Policies) > maxPolicies || len(state.Releases) > maxHistory {
		return reject(modtrust.PackageLimitExceeded, "module state history is full")
	}
	if len(state.Audit) != 0 {
		entry.PreviousHash = state.Audit[len(state.Audit)-1].Hash
	}
	entry.NewActive = state.Active
	if len(state.Policies) != 0 {
		latest := state.Policies[len(state.Policies)-1]
		entry.PolicySequence, entry.PolicyObject = latest.Sequence, latest.Object
	}
	entry.Hash = entry.digest()
	state.Audit = append(state.Audit, entry)
	encoded, err := json.Marshal(state)
	if err != nil {
		return reject(modtrust.ContentMismatch, "cannot encode module state")
	}
	data, err := json.Marshal(envelope{encoded, modtrust.Sum(encoded)})
	if err != nil || len(data) > maxState {
		return reject(modtrust.PackageLimitExceeded, "module state exceeds its size limit")
	}
	return atomicWrite(filepath.Join(store.Dir, stateName), data)
}

func (store Store) objectPath(digest modtrust.Digest) string {
	return filepath.Join(store.Dir, "module-object-"+string(digest))
}

func (store Store) object(digest modtrust.Digest, limit int64) ([]byte, error) {
	if digest.Valid() {
		data, err := readFile(store.objectPath(digest), limit)
		if err == nil && modtrust.Sum(data) == digest {
			return data, nil
		}
	}
	return nil, reject(modtrust.ContentMismatch, "module object missing or damaged")
}

func (store Store) put(data []byte) error {
	digest := modtrust.Sum(data)
	if _, err := store.object(digest, int64(len(data))); err == nil {
		return nil
	}
	return atomicWrite(store.objectPath(digest), data)
}
