package modstate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

type Store struct {
	Dir         string
	Verifier    *modtrust.Verifier
	HostVersion string
	Bindings    []Binding
	Clock       func() modtrust.Clock
	Report      func(error)
	PanelLease  *statefile.Lease
}

type Release struct {
	ID, Version                 string
	Sequence                    uint64
	Object, Manifest, Publisher modtrust.Digest
	Removed                     bool
}

func (release Release) Exact() string { return release.ID + "@" + release.Version }

type Status struct {
	Trust                    modtrust.Status
	RootSPKI                 modtrust.Digest
	Intermediates            []modtrust.IntermediateAuthorization
	PolicySequence           uint64
	RevocationEpoch          uint64
	RevokedCertificates      []modtrust.CertificateRef
	RevokedReleases          map[string]bool
	Staged, Active, Previous []Release
	Recovered                bool
	CanRollback              bool
	Audit                    []AuditRecord
}

type AuditRecord struct {
	At               time.Time
	Operation, Actor string
	Release          Release
	PolicySequence   uint64
	RevocationEpoch  uint64
}

type Runtime struct {
	Status  Status
	Modules []core.Module
	guard   *runtimeGuard
}

func (loaded Runtime) Disable() {
	if loaded.guard != nil {
		loaded.guard.disabled.Store(true)
	}
}

func (loaded Runtime) Enabled() bool {
	return loaded.guard != nil && len(loaded.Modules) != 0 && loaded.guard.ready()
}

var writerMu sync.Mutex

func (store Store) clock() modtrust.Clock {
	if store.Clock != nil {
		return store.Clock()
	}
	return modtrust.Clock{Now: time.Now()}
}

func (store Store) replay(state diskState, clock modtrust.Clock) (*modtrust.Snapshot, error) {
	if len(state.Audit) != 0 && clock.Now.Before(state.Audit[len(state.Audit)-1].At) {
		return nil, reject(modtrust.ClockUntrusted, "clock is below the last module transaction time")
	}
	var current *modtrust.Snapshot
	var previous time.Time
	for _, ref := range state.Policies {
		if ref.Accepted.Before(previous) || ref.Accepted.IsZero() {
			return nil, reject(modtrust.ContentMismatch, "invalid policy acceptance history")
		}
		if clock.Now.Before(ref.Accepted) {
			return nil, reject(modtrust.ClockUntrusted, "clock is below the last policy acceptance time")
		}
		data, err := store.object(ref.Object, MaxPolicyFile)
		if err != nil {
			return nil, err
		}
		signed, err := decodePolicy(data)
		if err != nil {
			return nil, err
		}
		current, err = store.Verifier.VerifyPolicy(signed, current, modtrust.Clock{Now: ref.Accepted})
		if err != nil {
			return nil, err
		}
		if current.Sequence() != ref.Sequence {
			return nil, reject(modtrust.ContentMismatch, "policy sequence does not match committed state")
		}
		previous = ref.Accepted
	}
	return current, nil
}

type mutation func(Store, *diskState, *modtrust.Snapshot, modtrust.Clock, *auditEntry) (bool, error)

func (store Store) mutate(operation string, change mutation) error {
	if store.Verifier.Status() == modtrust.Unwired {
		return reject(modtrust.SignerUntrusted, "module trust anchor is unwired")
	}
	if store.Dir == "" {
		return reject(modtrust.Incompatible, "external modules require a persistent state_dir")
	}
	writerMu.Lock()
	defer writerMu.Unlock()
	if err := store.checkDir(); err != nil {
		return err
	}
	if store.PanelLease != nil {
		return store.PanelLease.With(store.Dir, func() error {
			return store.commitChange(operation, "panel: administrator credentials", change)
		})
	}
	lock, err := statefile.Lock(store.Dir)
	if err != nil {
		return reject(modtrust.Incompatible, "cannot lock state directory; stop the running instance before changing modules")
	}
	defer lock.Close()
	return store.commitChange(operation, fmt.Sprintf("uid:%d", os.Geteuid()), change)
}

func (store Store) commitChange(operation, actor string, change mutation) error {
	if err := store.checkDir(); err != nil {
		return err
	}
	for parent := filepath.Dir(store.Dir); ; parent = filepath.Dir(parent) {
		if err := statefile.SyncDir(parent); err != nil {
			return reject(modtrust.Incompatible, "cannot make the module state directory durable")
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	state, err := store.read()
	if err != nil {
		return err
	}
	clock := store.clock()
	policy, replayErr := store.replay(state, clock)
	if replayErr != nil && (operation != "revoke-import" || errors.Is(replayErr, modtrust.ClockUntrusted)) {
		return replayErr
	}
	store.Verifier = store.Verifier.WithRevocations(state.Revoked)
	entry := auditEntry{At: clock.Now.UTC(), Actor: actor, Operation: operation, OldActive: slices.Clone(state.Active)}
	changed, err := change(store, &state, policy, clock, &entry)
	if changed {
		if writeErr := store.commit(state, entry); writeErr != nil {
			return writeErr
		}
	}
	return err
}

func (store Store) Import(pack, signedPolicy io.Reader) (Release, error) {
	var release Release
	err := store.mutate("import", func(store Store, state *diskState, policy *modtrust.Snapshot, clock modtrust.Clock, entry *auditEntry) (bool, error) {
		var policyData []byte
		if signedPolicy != nil {
			var err error
			policyData, err = readBounded(signedPolicy, MaxPolicyFile)
			if err != nil {
				return false, err
			}
			digest := modtrust.Sum(policyData)
			if len(state.Policies) == 0 || state.Policies[len(state.Policies)-1].Object != digest {
				signed, err := decodePolicy(policyData)
				if err != nil {
					return false, err
				}
				policy, err = store.Verifier.VerifyPolicy(signed, policy, clock)
				if err != nil {
					return false, err
				}
				state.Policies = append(state.Policies, policyRef{digest, policy.Sequence(), clock.Now.UTC()})
			} else {
				policyData = nil
			}
		}
		if err := store.Verifier.CheckPolicy(policy, clock); err != nil {
			return false, err
		}
		if pack == nil {
			return false, reject(modtrust.SignatureMissing, "missing module package")
		}
		data, err := readBounded(pack, modpkg.MaxCompressed)
		if err != nil {
			return false, err
		}
		digest := modtrust.Sum(data)
		index := slices.IndexFunc(state.Releases, func(item Release) bool { return item.Object == digest && !item.Removed })
		operation := modtrust.Install
		if index >= 0 {
			operation = modtrust.Load
		}
		verified, err := modpkg.Verify(bytes.NewReader(data), store.Verifier, policy, operation, clock)
		if err != nil {
			return false, err
		}
		if _, err := store.compile(verified); err != nil {
			return false, err
		}
		manifest := verified.Manifest
		release = Release{manifest.Name, manifest.Version, manifest.ReleaseSequence, digest, verified.ManifestSHA256, manifest.Signer.Publisher, false}
		entry.Release = release
		if index < 0 {
			for _, prior := range state.Releases {
				if prior.ID == release.ID && (prior.Sequence >= release.Sequence || prior.Version == release.Version) {
					return false, reject(modtrust.DowngradeDenied, "release sequence or exact version is already committed")
				}
			}
			state.Releases = append(state.Releases, release)
		} else if state.Releases[index] != release {
			return false, reject(modtrust.ContentMismatch, "installed release does not match verified package")
		} else if _, err := store.object(digest, modpkg.MaxCompressed); err != nil {
			return false, err
		}
		if len(state.Policies) > maxPolicies || len(state.Releases) > maxHistory ||
			((index < 0 || policyData != nil) && len(state.Audit) >= maxHistory) {
			return false, reject(modtrust.PackageLimitExceeded, "module state history is full")
		}
		if index < 0 {
			if err := store.put(data); err != nil {
				return false, err
			}
			if state.PublisherChains == nil {
				state.PublisherChains = make(map[modtrust.Digest][2]modtrust.CertificateRef)
			}
			state.PublisherChains[digest] = verified.PublisherChain
		}
		if policyData != nil {
			if err := store.put(policyData); err != nil {
				return false, err
			}
		}
		return index < 0 || policyData != nil, nil
	})
	if err != nil {
		return Release{}, err
	}
	return release, nil
}

func (store Store) verifyRelease(release Release, policy *modtrust.Snapshot, clock modtrust.Clock) (compiledRules, error) {
	data, err := store.object(release.Object, modpkg.MaxCompressed)
	if err != nil {
		return compiledRules{}, err
	}
	verified, err := modpkg.Verify(bytes.NewReader(data), store.Verifier, policy, modtrust.Load, clock)
	if err != nil {
		return compiledRules{}, err
	}
	manifest := verified.Manifest
	if manifest.Name != release.ID || manifest.Version != release.Version || manifest.ReleaseSequence != release.Sequence ||
		verified.ManifestSHA256 != release.Manifest || manifest.Signer.Publisher != release.Publisher {
		return compiledRules{}, reject(modtrust.ContentMismatch, "module pin does not match verified package")
	}
	return store.compile(verified)
}

func (store Store) verifySet(state diskState, pins []pin, policy *modtrust.Snapshot, clock modtrust.Clock) ([]compiledRules, error) {
	if len(pins) > maxActive {
		return nil, reject(modtrust.PackageLimitExceeded, "too many active rule modules")
	}
	compiled := make([]compiledRules, 0, len(pins))
	byID := make(map[string]modpkg.Manifest)
	for _, selected := range pins {
		release := selected.Release
		if release.Removed || !slices.Contains(state.Releases, release) || byID[release.ID].Name != "" {
			return nil, reject(modtrust.ContentMismatch, "invalid active release pin")
		}
		rules, err := store.verifyRelease(release, policy, clock)
		if err != nil {
			return nil, err
		}
		if len(selected.Bindings) == 0 || len(selected.Bindings) > 64 || !slices.ContainsFunc(selected.Bindings, func(binding Binding) bool {
			return binding.Zone != "" && (rules.manifest.Permissions[0].Scope == "zone") == (binding.Host == "") && slices.Contains(store.Bindings, binding)
		}) {
			return nil, reject(modtrust.Incompatible, "no approved binding remains configured for an active rule module")
		}
		byID[release.ID] = rules.manifest
		compiled = append(compiled, rules)
	}
	visited := make(map[string]bool)
	var visit func(modpkg.Manifest) bool
	visit = func(manifest modpkg.Manifest) bool {
		if done, seen := visited[manifest.Name]; seen {
			return done
		}
		visited[manifest.Name] = false
		for _, dependency := range manifest.Dependencies {
			target := byID[dependency.Name]
			if !inRange(target.Version, dependency.Version) || !visit(target) {
				return false
			}
		}
		visited[manifest.Name] = true
		return true
	}
	for _, rules := range compiled {
		if !visit(rules.manifest) {
			return nil, reject(modtrust.DependencyUnsatisfied, "missing, incompatible or cyclic active dependency")
		}
	}
	return compiled, nil
}

func (store Store) Activate(exact string) error {
	return store.mutate("activate", func(store Store, state *diskState, policy *modtrust.Snapshot, clock modtrust.Clock, entry *auditEntry) (bool, error) {
		index := slices.IndexFunc(state.Releases, func(release Release) bool { return !release.Removed && exact == release.Exact() })
		if index < 0 {
			return false, reject(modtrust.Incompatible, "select an installed module by exact id@version")
		}
		release := state.Releases[index]
		rules, err := store.verifyRelease(release, policy, clock)
		if err != nil {
			return false, err
		}
		scope := rules.manifest.Permissions[0].Scope
		var bindings []Binding
		for _, binding := range store.Bindings {
			if binding.Zone != "" && (scope == "zone") == (binding.Host == "") && !slices.Contains(bindings, binding) {
				bindings = append(bindings, binding)
			}
		}
		if len(bindings) == 0 || len(bindings) > 64 {
			return false, reject(modtrust.Incompatible, "no eligible configured scope, or too many scope bindings")
		}
		base := state.Active
		if _, err := store.verifySet(*state, base, policy, clock); err != nil {
			base = nil
			if state.Previous != nil {
				if _, err := store.verifySet(*state, *state.Previous, policy, clock); err == nil {
					base = *state.Previous
				}
			}
		}
		candidate := without(base, release.ID)
		candidate = append(candidate, pin{release, bindings})
		sort.Slice(candidate, func(first, second int) bool { return candidate[first].Release.ID < candidate[second].Release.ID })
		if _, err := store.verifySet(*state, candidate, policy, clock); err != nil {
			return false, err
		}
		if slices.EqualFunc(state.Active, candidate, func(first, second pin) bool {
			return first.Release == second.Release && slices.Equal(first.Bindings, second.Bindings)
		}) {
			return false, nil
		}
		entry.Release = release
		if base == nil {
			base = []pin{}
		}
		state.Active, state.Previous = candidate, &base
		return true, nil
	})
}

func (store Store) Rollback() error {
	return store.mutate("rollback", func(store Store, state *diskState, policy *modtrust.Snapshot, clock modtrust.Clock, entry *auditEntry) (bool, error) {
		if state.Previous == nil {
			return false, reject(modtrust.Incompatible, "no previous known-good set to restore")
		}
		previous := *state.Previous
		_, err := store.verifySet(*state, previous, policy, clock)
		if err != nil {
			previous = nil
			entry.Operation = "rollback-to-core"
		}
		state.Active, state.Previous = previous, nil
		return true, err
	})
}

func without(pins []pin, id string) []pin {
	return slices.DeleteFunc(slices.Clone(pins), func(item pin) bool { return item.Release.ID == id })
}

func (store Store) Remove(id string) error {
	return store.mutate("remove", func(store Store, state *diskState, policy *modtrust.Snapshot, clock modtrust.Clock, entry *auditEntry) (bool, error) {
		changed := false
		for index, release := range state.Releases {
			if release.ID == id && !release.Removed {
				state.Releases[index].Removed = true
				entry.Release, changed = release, true
			}
		}
		if !changed {
			return false, reject(modtrust.Incompatible, "no installed module with that id")
		}
		candidate := without(state.Active, id)
		if len(candidate) != len(state.Active) {
			if _, err := store.verifySet(*state, candidate, policy, clock); err != nil {
				return false, err
			}
		}
		state.Active = candidate
		if state.Previous != nil && slices.ContainsFunc(*state.Previous, func(item pin) bool { return item.Release.ID == id }) {
			state.Previous = nil
		}
		return true, nil
	})
}

func (store Store) Load() (Runtime, error) {
	result := Runtime{Status: Status{Trust: store.Verifier.Status()}}
	result.Status.RootSPKI, result.Status.Intermediates = store.Verifier.TrustAnchorStatus()
	if result.Status.Trust == modtrust.Unwired || store.Dir == "" {
		return result, nil
	}
	if err := store.checkDir(); err != nil {
		return result, err
	}
	state, err := store.read()
	if err != nil {
		return result, err
	}
	result.Status.RevocationEpoch, result.Status.RevokedCertificates = state.RevocationEpoch, state.Revoked
	if len(state.Policies) != 0 {
		result.Status.PolicySequence = state.Policies[len(state.Policies)-1].Sequence
	}
	for _, release := range state.Releases {
		if !release.Removed {
			result.Status.Staged = append(result.Status.Staged, release)
		}
	}
	if state.Previous != nil {
		result.Status.CanRollback = true
		for _, selected := range *state.Previous {
			result.Status.Previous = append(result.Status.Previous, selected.Release)
		}
	}
	for index := len(state.Audit) - 1; index >= max(0, len(state.Audit)-20); index-- {
		entry := state.Audit[index]
		result.Status.Audit = append(result.Status.Audit, AuditRecord{entry.At, entry.Operation, entry.Actor, entry.Release, entry.PolicySequence, entry.RevocationEpoch})
	}
	clock := store.clock()
	policy, err := store.replay(state, clock)
	if err != nil {
		return result, err
	}
	if policy == nil {
		return result, nil
	}
	store.Verifier = store.Verifier.WithRevocations(state.Revoked)
	if len(state.Revoked) != 0 {
		result.Status.RevokedReleases = make(map[string]bool)
		policyRevoked := errors.Is(store.Verifier.CheckPolicy(policy, clock), modtrust.Revoked)
		for _, release := range result.Status.Staged {
			if policyRevoked || store.releaseRevoked(release, state.PublisherChains, clock) {
				result.Status.RevokedReleases[release.Exact()] = true
			}
		}
	}
	if err := store.Verifier.CheckPolicy(policy, clock); err != nil {
		return result, err
	}
	selected := state.Active
	compiled, activeErr := store.verifySet(state, selected, policy, clock)
	if activeErr != nil {
		if state.Previous == nil {
			return result, activeErr
		}
		selected = *state.Previous
		compiled, err = store.verifySet(state, selected, policy, clock)
		if err != nil {
			return result, activeErr
		}
		result.Status.Recovered = true
	}
	guard := &runtimeGuard{verifier: store.Verifier, policy: policy, clock: store.clock,
		lower: state.Audit[len(state.Audit)-1].At, started: clock.Now, report: store.Report}
	result.guard = guard
	for index, rules := range compiled {
		item := selected[index]
		if guard.until.IsZero() || rules.until.Before(guard.until) {
			guard.until = rules.until
		}
		bindings := slices.DeleteFunc(slices.Clone(item.Bindings), func(binding Binding) bool {
			return !slices.Contains(store.Bindings, binding)
		})
		result.Status.Active = append(result.Status.Active, item.Release)
		source := strings.Join([]string{item.Release.Exact(), string(item.Release.Manifest)}, "#")
		result.Modules = append(result.Modules, ruleModule{rules, guard, bindings, source})
	}
	return result, activeErr
}
