package modstate

import (
	"bytes"
	"errors"
	"io"
	"slices"

	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

func (store Store) ImportRevocation(input io.Reader) error {
	if input == nil {
		return reject(modtrust.ContentMismatch, "missing revocation bundle")
	}
	data, err := readBounded(input, modtrust.MaxRevocationFile)
	if err != nil {
		return err
	}
	return store.mutate("revoke-import", func(store Store, state *diskState, policy *modtrust.Snapshot, clock modtrust.Clock, entry *auditEntry) (bool, error) {
		bundle, err := store.Verifier.VerifyRevocation(data, state.RevocationEpoch, clock)
		if err != nil {
			return false, err
		}
		seen := make(map[modtrust.CertificateRef]bool)
		for _, ref := range state.Revoked {
			seen[ref] = true
		}
		for _, ref := range bundle.Revoked {
			if !seen[ref] {
				state.Revoked = append(state.Revoked, ref)
			}
		}
		if len(state.Revoked) > modtrust.MaxRevokedCerts {
			return false, reject(modtrust.PackageLimitExceeded, "cumulative root revocation limit exceeded")
		}
		state.RevocationEpoch, entry.RevocationEpoch = bundle.Epoch, bundle.Epoch
		store.Verifier = store.Verifier.WithRevocations(state.Revoked)
		state.Active = store.retainVerified(*state, state.Active, policy, clock)
		if state.Previous != nil {
			previous := store.retainVerified(*state, *state.Previous, policy, clock)
			state.Previous = &previous
		}
		return true, nil
	})
}

func (store Store) retainVerified(state diskState, pins []pin, policy *modtrust.Snapshot, clock modtrust.Clock) []pin {
	if _, err := store.verifySet(state, pins, policy, clock); err == nil {
		return pins
	}
	kept := make([]pin, 0, len(pins))
	compiled := make(map[string]modpkg.Manifest)
	for _, pin := range pins {
		rules, err := store.verifyRelease(pin.Release, policy, clock)
		if err == nil {
			compiled[pin.Release.ID] = rules.manifest
			kept = append(kept, pin)
		}
	}
	for {
		before := len(kept)
		kept = slices.DeleteFunc(kept, func(pin pin) bool {
			for _, dependency := range compiled[pin.Release.ID].Dependencies {
				if !inRange(compiled[dependency.Name].Version, dependency.Version) {
					delete(compiled, pin.Release.ID)
					return true
				}
			}
			return false
		})
		if before == len(kept) {
			break
		}
	}
	if _, err := store.verifySet(state, kept, policy, clock); err != nil {
		return nil
	}
	return kept
}

func (store Store) releaseRevoked(release Release, chains map[modtrust.Digest][2]modtrust.CertificateRef, clock modtrust.Clock) bool {
	if refs, ok := chains[release.Object]; ok {
		return store.Verifier.CertificateRevoked(refs[0]) || store.Verifier.CertificateRevoked(refs[1])
	}
	data, err := store.object(release.Object, modpkg.MaxCompressed)
	return err == nil && errors.Is(modpkg.CheckPublisher(bytes.NewReader(data), store.Verifier, clock), modtrust.Revoked)
}
