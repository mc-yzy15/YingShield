package decoy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const (
	CanaryPrefix   = "ys-canary-v1."
	CanaryLifetime = 24 * time.Hour
	CanaryGrace    = 48 * time.Hour
	MaxCanaryBytes = 256
	maxBatches     = 512
	maxCanaryState = 1 << 20
	claimsBytes    = 40
	canaryBytes    = claimsBytes + sha256.Size
	canaryLength   = len(CanaryPrefix) + canaryBytes/3*4
)

type Scope struct {
	Zone     string `json:"zone"`
	Host     string `json:"host"`
	Template string `json:"template"`
}

func (scope Scope) valid() bool {
	_, known := Builtin(scope.Template)
	return known && validScopeName(scope.Zone) && validScopeName(scope.Host)
}

func validScopeName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if strings.Contains(name, ":") {
		addr, err := netip.ParseAddr(name)
		return err == nil && addr.Zone() == ""
	}
	for _, char := range name {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-", char) {
			return false
		}
	}
	return true
}

type BatchStatus struct {
	Scope     Scope  `json:"scope"`
	Batch     string `json:"batch"`
	State     string `json:"state"`
	FirstUsed int64  `json:"first_used_unix,omitempty"`
	LastSeen  int64  `json:"last_seen_unix,omitempty"`
	Uses      uint64 `json:"uses_since_open,omitempty"`
}

type Attribution struct {
	Scope             Scope
	Batch             string
	Fingerprint       string
	FirstUse          bool
	Grace             bool
	PersistenceFailed bool
}

type batch struct {
	Scope     Scope    `json:"scope"`
	ID        [16]byte `json:"id"`
	Sequence  uint64   `json:"sequence"`
	Issued    int64    `json:"issued"`
	Retired   int64    `json:"retired,omitempty"`
	Revoked   bool     `json:"revoked,omitempty"`
	FirstUsed int64    `json:"first_used,omitempty"`
	graceSeen bool
	lastSeen  int64
	uses      uint64
}

func (entry batch) rotateAt() int64 { return entry.Issued + int64(CanaryLifetime/time.Second) }

func (entry batch) expires() int64 { return entry.rotateAt() + int64(CanaryGrace/time.Second) }

func (entry batch) graceEnd() int64 {
	if entry.Retired != 0 {
		return min(entry.expires(), entry.Retired+int64(CanaryGrace/time.Second))
	}
	return entry.expires()
}

func (entry batch) status(now int64) string {
	switch {
	case entry.Revoked:
		return "revoked"
	case now >= entry.graceEnd():
		return "expired"
	case entry.Retired != 0 || now >= entry.rotateAt():
		return "grace"
	default:
		return "active"
	}
}

type canaryDisk struct {
	Version    int      `json:"version"`
	Key        [32]byte `json:"key"`
	KeyID      [8]byte  `json:"key_id"`
	ReceiverID [16]byte `json:"receiver_id"`
	Sequence   uint64   `json:"sequence"`
	Batches    []batch  `json:"batches"`
}

type Canaries struct {
	mu       sync.Mutex
	path     string
	disk     canaryDisk
	byID     map[[16]byte]int
	active   map[Scope]int
	readOnly bool
	failed   bool
}

var (
	ErrCanaryState    = errors.New("Canary state unavailable or invalid")
	ErrCanaryCapacity = errors.New("Canary batch capacity reached")
)

func OpenCanaries(stateDir string, writable bool) (*Canaries, error) {
	if stateDir == "" {
		return nil, ErrCanaryState
	}
	dir := filepath.Join(stateDir, "decoy")
	store := &Canaries{path: filepath.Join(dir, "canary.json"), readOnly: !writable}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) && !writable {
		return nil, nil
	}
	if errors.Is(err, os.ErrNotExist) && writable {
		if err := store.initialize(dir); err != nil {
			return nil, err
		}
		return store, nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, ErrCanaryState
	}
	info, err = os.Lstat(store.path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > maxCanaryState {
		return nil, ErrCanaryState
	}
	file, err := os.Open(store.path)
	if err != nil {
		return nil, ErrCanaryState
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCanaryState+1))
	if err != nil || len(data) > maxCanaryState {
		return nil, ErrCanaryState
	}
	var disk canaryDisk
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&disk) != nil || decoder.Decode(new(any)) != io.EOF || !disk.valid() {
		return nil, ErrCanaryState
	}
	store.install(disk)
	return store, nil
}

func (store *Canaries) initialize(dir string) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return ErrCanaryState
	}
	staging, err := os.MkdirTemp(parent, ".decoy-")
	if err != nil {
		return ErrCanaryState
	}
	defer os.RemoveAll(staging)
	path := store.path
	store.path = filepath.Join(staging, filepath.Base(path))
	disk := canaryDisk{Version: 1, Batches: []batch{}}
	rand.Read(disk.Key[:])
	rand.Read(disk.KeyID[:])
	rand.Read(disk.ReceiverID[:])
	if err := store.save(disk); err != nil {
		return err
	}
	if err := os.Rename(staging, dir); err != nil {
		return ErrCanaryState
	}
	if err := statefile.SyncDir(parent); err != nil {
		return ErrCanaryState
	}
	store.path = path
	return nil
}

func (disk canaryDisk) valid() bool {
	if disk.Version != 1 || disk.Key == [32]byte{} || disk.KeyID == [8]byte{} ||
		disk.ReceiverID == [16]byte{} || len(disk.Batches) > maxBatches {
		return false
	}
	seen := make(map[[16]byte]bool, len(disk.Batches))
	current := make(map[Scope]bool)
	var previous uint64
	for _, entry := range disk.Batches {
		if !entry.Scope.valid() || entry.ID == [16]byte{} || seen[entry.ID] || entry.Sequence <= previous || entry.Sequence > disk.Sequence ||
			entry.Issued <= 0 || entry.Issued > 1<<62 ||
			(entry.Retired != 0 && (entry.Retired < entry.Issued || entry.Retired > entry.rotateAt())) ||
			(entry.FirstUsed != 0 && (entry.FirstUsed < entry.Issued || entry.FirstUsed >= entry.rotateAt())) {
			return false
		}
		if entry.Retired == 0 && !entry.Revoked {
			if current[entry.Scope] {
				return false
			}
			current[entry.Scope] = true
		}
		seen[entry.ID] = true
		previous = entry.Sequence
	}
	return true
}

func (store *Canaries) install(disk canaryDisk) {
	store.disk = disk
	store.byID = make(map[[16]byte]int, len(disk.Batches))
	store.active = make(map[Scope]int)
	for index, entry := range disk.Batches {
		store.byID[entry.ID] = index
		if !entry.Revoked && entry.Retired == 0 {
			store.active[entry.Scope] = index
		}
	}
}

func (store *Canaries) save(disk canaryDisk) error {
	if store.failed || store.readOnly {
		return ErrCanaryState
	}
	data, err := json.Marshal(disk)
	if err != nil || len(data) > maxCanaryState {
		return ErrCanaryState
	}
	if err := statefile.Replace(store.path, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}); err != nil {
		store.failed = true
		return ErrCanaryState
	}
	store.install(disk)
	return nil
}

func (store *Canaries) ReceiverPath(configured string) string {
	if configured != "" || store == nil {
		return configured
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return ReceiverPrefix + hex.EncodeToString(store.disk.ReceiverID[:])
}

func (store *Canaries) Status(now time.Time) []BatchStatus {
	store.mu.Lock()
	defer store.mu.Unlock()
	result := make([]BatchStatus, 0, len(store.disk.Batches))
	for _, entry := range store.disk.Batches {
		result = append(result, entry.summary(now.Unix()))
	}
	return result
}

func (store *Canaries) Writable() bool {
	if store == nil {
		return false
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return !store.failed && !store.readOnly
}

func (entry batch) summary(now int64) BatchStatus {
	return BatchStatus{
		Scope: entry.Scope, Batch: hex.EncodeToString(entry.ID[:]), State: entry.status(now),
		FirstUsed: entry.FirstUsed, LastSeen: max(entry.FirstUsed, entry.lastSeen), Uses: entry.uses,
	}
}

func (store *Canaries) nextBatch(scope Scope, now int64) (batch, error) {
	if store.failed || store.readOnly || !scope.valid() || now <= 0 || now > 1<<62 || store.disk.Sequence == ^uint64(0) {
		return batch{}, ErrCanaryState
	}
	disk := store.disk
	disk.Batches = make([]batch, 0, len(store.disk.Batches)+1)
	for _, entry := range store.disk.Batches {
		if entry.Scope == scope && entry.Retired == 0 && !entry.Revoked {
			if now < entry.Issued {
				return batch{}, ErrCanaryState
			}
			entry.Retired = min(now, entry.rotateAt())
		}
		if now < entry.graceEnd() {
			disk.Batches = append(disk.Batches, entry)
		}
	}
	if len(disk.Batches) >= maxBatches {
		return batch{}, ErrCanaryCapacity
	}
	disk.Sequence++
	entry := batch{Scope: scope, Issued: now, Sequence: disk.Sequence}
	rand.Read(entry.ID[:])
	if _, exists := store.byID[entry.ID]; exists {
		return batch{}, ErrCanaryState
	}
	disk.Batches = append(disk.Batches, entry)
	return entry, store.save(disk)
}

func (store *Canaries) Rotate(scope Scope, now time.Time) (BatchStatus, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	entry, err := store.nextBatch(scope, now.Unix())
	if err != nil {
		return BatchStatus{}, err
	}
	return entry.summary(now.Unix()), nil
}

func (store *Canaries) Revoke(id string, now time.Time) (BatchStatus, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var batchID [16]byte
	if len(id) != hex.EncodedLen(len(batchID)) {
		return BatchStatus{}, errors.New("unknown Canary batch")
	}
	if _, err := hex.Decode(batchID[:], []byte(id)); err != nil {
		return BatchStatus{}, errors.New("unknown Canary batch")
	}
	index, exists := store.byID[batchID]
	if !exists {
		return BatchStatus{}, errors.New("unknown Canary batch")
	}
	disk := store.disk
	disk.Batches = slices.Clone(disk.Batches)
	disk.Batches[index].Revoked = true
	if err := store.save(disk); err != nil {
		return BatchStatus{}, err
	}
	return disk.Batches[index].summary(now.Unix()), nil
}

func (store *Canaries) Issue(scope Scope, now time.Time) (string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.failed || store.readOnly {
		return "", ErrCanaryState
	}
	var entry batch
	if index, exists := store.active[scope]; exists {
		entry = store.disk.Batches[index]
		if now.Unix() < entry.Issued {
			return "", ErrCanaryState
		}
	}
	if entry.Sequence == 0 || now.Unix() >= entry.rotateAt() {
		var err error
		entry, err = store.nextBatch(scope, now.Unix())
		if err != nil {
			return "", err
		}
	}
	var raw [canaryBytes]byte
	copy(raw[:8], store.disk.KeyID[:])
	copy(raw[8:24], entry.ID[:])
	binary.BigEndian.PutUint64(raw[24:32], entry.Sequence)
	binary.BigEndian.PutUint64(raw[32:40], uint64(entry.expires()))
	copy(raw[claimsBytes:], store.tag(raw[:claimsBytes], entry))
	return CanaryPrefix + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (store *Canaries) tag(claims []byte, entry batch) []byte {
	mac := hmac.New(sha256.New, store.disk.Key[:])
	io.WriteString(mac, "YingShield/canary-attribution/v1\x00")
	mac.Write(claims)
	var issued [8]byte
	binary.BigEndian.PutUint64(issued[:], uint64(entry.Issued))
	mac.Write(issued[:])
	for _, field := range [...]string{entry.Scope.Zone, entry.Scope.Host, entry.Scope.Template} {
		mac.Write([]byte{byte(len(field))})
		io.WriteString(mac, field)
	}
	return mac.Sum(nil)
}

// Use authenticates the submission and atomically claims the first-use alert.
func (store *Canaries) Use(token string, now time.Time, deployed func(Scope) bool) (Attribution, bool) {
	if len(token) != canaryLength || !strings.HasPrefix(token, CanaryPrefix) {
		return Attribution{}, false
	}
	var raw [canaryBytes]byte
	suffix := token[len(CanaryPrefix):]
	if strings.ContainsAny(suffix, "\r\n") {
		return Attribution{}, false
	}
	if count, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(suffix)); err != nil || count != len(raw) {
		return Attribution{}, false
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.failed || store.readOnly || deployed == nil {
		return Attribution{}, false
	}
	index, exists := store.byID[[16]byte(raw[8:24])]
	var entry batch
	if exists {
		entry = store.disk.Batches[index]
	}
	if !hmac.Equal(raw[claimsBytes:], store.tag(raw[:claimsBytes], entry)) || !exists ||
		[8]byte(raw[:8]) != store.disk.KeyID || binary.BigEndian.Uint64(raw[24:32]) != entry.Sequence ||
		binary.BigEndian.Uint64(raw[32:40]) != uint64(entry.expires()) || now.Unix() < entry.Issued || !deployed(entry.Scope) {
		return Attribution{}, false
	}
	status := entry.status(now.Unix())
	if status != "active" && status != "grace" {
		return Attribution{}, false
	}
	digest := sha256.Sum256(raw[:])
	result := Attribution{Scope: entry.Scope, Batch: hex.EncodeToString(entry.ID[:]), Fingerprint: hex.EncodeToString(digest[:8])}
	live := &store.disk.Batches[index]
	live.lastSeen = max(live.lastSeen, now.Unix())
	if live.uses < ^uint64(0) {
		live.uses++
	}
	if status == "grace" {
		result.Grace = !entry.graceSeen
		live.graceSeen = true
	} else if entry.FirstUsed == 0 {
		result.FirstUse = true
		disk := store.disk
		disk.Batches = slices.Clone(disk.Batches)
		disk.Batches[index].FirstUsed = now.Unix()
		if err := store.save(disk); err != nil {
			result.PersistenceFailed = true
		}
	}
	return result, true
}
