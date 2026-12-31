package ruleupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

const maxState = 24 << 20

type Store struct {
	Dir string
	Verifier
}

type diskState struct {
	Highest  uint64    `json:"highest"`
	Current  *Artifact `json:"current,omitempty"`
	Previous *Artifact `json:"previous,omitempty"`
	CanUndo  bool      `json:"can_undo"`
}

func (store Store) path() (string, error) {
	if store.Dir == "" {
		return "", fmt.Errorf("rule updates require a persistent state directory")
	}
	switch store.Channel {
	case "stable", "current", "fast":
		return filepath.Join(store.Dir, "rules-ce-"+store.Channel+".json"), nil
	default:
		return "", fmt.Errorf("invalid rules channel")
	}
}

func (store Store) read() (diskState, error) {
	var state diskState
	path, err := store.path()
	if err != nil {
		return state, err
	}
	data, err := readFile(path, maxState)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := strictDecode(data, &state); err != nil {
		return diskState{}, fmt.Errorf("read rules state: %w", err)
	}
	if state.Highest == 0 || (state.CanUndo && state.Current == nil) || (!state.CanUndo && state.Previous != nil) {
		return diskState{}, fmt.Errorf("invalid rules state")
	}
	return state, nil
}

func (store Store) write(state diskState) error {
	path, err := store.path()
	if err != nil {
		return err
	}
	return statefile.Replace(path, func(writer io.Writer) error {
		return json.NewEncoder(writer).Encode(state)
	})
}

func (store Store) Import(artifact Artifact) (Manifest, error) {
	verified, err := store.Verify(artifact)
	if err != nil {
		return Manifest{}, err
	}
	state, err := store.read()
	if err != nil {
		return Manifest{}, err
	}
	if verified.Manifest.Sequence <= state.Highest {
		return Manifest{}, fmt.Errorf("sequence %d must be greater than high-water mark %d", verified.Manifest.Sequence, state.Highest)
	}
	baseline := state.Current
	if _, err := store.check(baseline, state.Highest); err != nil {
		baseline = nil
		if state.CanUndo {
			if _, err := store.check(state.Previous, state.Highest-1); err == nil {
				baseline = state.Previous
			}
		}
	}
	state.Previous, state.Current = baseline, &artifact
	state.Highest, state.CanUndo = verified.Manifest.Sequence, true
	return verified.Manifest, store.write(state)
}

func (store Store) Rollback() (uint64, error) {
	if len(store.Key) == 0 {
		return 0, fmt.Errorf("rule updates disabled: no Ed25519 public key configured")
	}
	state, err := store.read()
	if err != nil {
		return 0, err
	}
	if !state.CanUndo {
		return 0, fmt.Errorf("no previous rules version available for rollback")
	}
	previous, err := store.check(state.Previous, state.Highest-1)
	if err != nil {
		return 0, fmt.Errorf("previous package cannot be activated: %w", err)
	}
	state.Current, state.Previous, state.CanUndo = state.Previous, nil, false
	var sequence uint64
	if previous != nil {
		sequence = previous.Manifest.Sequence
	}
	return sequence, store.write(state)
}

func (store Store) check(artifact *Artifact, highest uint64) (*Verified, error) {
	if artifact == nil {
		return nil, nil
	}
	verified, err := store.Verify(*artifact)
	if err == nil && verified.Manifest.Sequence > highest {
		return nil, fmt.Errorf("package sequence exceeds rules state high-water mark")
	}
	return verified, err
}

func (store Store) Load() (current, previous *Verified, restored bool, err error) {
	if len(store.Key) == 0 {
		return nil, nil, false, nil
	}
	state, err := store.read()
	if err != nil {
		return nil, nil, false, err
	}
	current, currentErr := store.check(state.Current, state.Highest)
	if state.CanUndo && current != nil && current.Manifest.Sequence != state.Highest {
		current, currentErr = nil, fmt.Errorf("current package does not match the high-water mark")
	}
	var previousErr error
	if state.CanUndo {
		previous, previousErr = store.check(state.Previous, state.Highest-1)
	}
	return current, previous, state.Highest > 0 && !state.CanUndo, errors.Join(currentErr, previousErr)
}

type Canary struct {
	Baseline, Candidate core.Module
	Percent             int
}

func (canary Canary) Name() string { return "crs" }

func (canary Canary) Inspect(ctx context.Context, request *core.RequestContext) core.Decision {
	if inCanary(request.ClientIP, canary.Percent) {
		return canary.Candidate.Inspect(ctx, request)
	}
	return canary.Baseline.Inspect(ctx, request)
}

func inCanary(clientIP string, percent int) bool {
	if percent >= 100 {
		return true
	}
	if percent <= 0 || clientIP == "" {
		return false
	}
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(clientIP))
	value := hash.Sum64()
	return (value^(value>>32))%100 < uint64(percent)
}
