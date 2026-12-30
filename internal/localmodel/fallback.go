package localmodel

import (
	"context"
	"fmt"
)

// Classifier is the common shape of Provider (real local model) and
// the labelled heuristic degradation path. It mirrors the
// aicheck.Provider contract (see package comment).
type Classifier interface {
	Classify(ctx context.Context, in Input) (Verdict, error)
	Name() string
}

// degradedProvider wraps HeuristicProvider when no real model can
// run. Every verdict and the provider name carry the degradation
// reason, so logs, panels and reports can never present heuristic
// output as AI-model output.
type degradedProvider struct {
	reason string
	h      *HeuristicProvider
}

func (d *degradedProvider) Name() string {
	return "localmodel:heuristic (not an AI model; degraded: " + d.reason + ")"
}

func (d *degradedProvider) Classify(ctx context.Context, in Input) (Verdict, error) {
	v, err := d.h.Classify(ctx, in)
	if err != nil {
		return v, err
	}
	v.Reason = "heuristic fallback (not an AI model; degraded: " + d.reason + "): " + v.Reason
	return v, nil
}

// NewOrHeuristic returns a real ONNX-backed Provider when one can
// actually run — yingshield_ort build, model file present, vocab
// configured, shared library loadable — and otherwise the
// explicitly labelled heuristic fallback with the reason baked
// into its Name and every Verdict.Reason. It never returns a
// provider that silently pretends to be a model.
//
// Use New directly when a missing engine must be a hard startup
// error instead of a degradation.
func NewOrHeuristic(modelPath string, opts Options) Classifier {
	degrade := func(reason string) Classifier {
		return &degradedProvider{reason: reason, h: NewHeuristicProvider()}
	}
	if modelPath == "" {
		return degrade("no local model configured")
	}
	if opts.VocabPath == "" {
		return degrade("no vocab configured (Options.VocabPath)")
	}
	p, err := New(modelPath, opts)
	if err != nil {
		return degrade(fmt.Sprintf("local model unavailable: %v", err))
	}
	if !p.EngineAvailable() {
		_ = p.Close()
		return degrade("ONNX engine not compiled in (build without -tags yingshield_ort)")
	}
	return p
}
