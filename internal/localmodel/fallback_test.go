package localmodel

import (
	"context"
	"strings"
	"testing"
)

// Every no-engine/no-model path must degrade to the heuristic with
// the degradation labelled in both Name and Verdict.Reason — in
// both the default and the yingshield_ort build.
func TestNewOrHeuristicDegradesLabelled(t *testing.T) {
	model := writeTemp(t, "model.onnx", "not a real model")
	vocab := writeTemp(t, "vocab.txt", testVocab)
	cases := []struct {
		name      string
		modelPath string
		opts      Options
	}{
		{"no model configured", "", Options{VocabPath: vocab}},
		{"no vocab", model, Options{}},
		{"missing model file", model + ".missing", Options{VocabPath: vocab}},
		// Default build: engine not compiled in. Tag build:
		// shared library/model load fails. Either way, labelled
		// heuristic, never a pretend model.
		{"engine unavailable", model, Options{VocabPath: vocab}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := NewOrHeuristic(tc.modelPath, tc.opts)
			if !strings.Contains(c.Name(), "not an AI model") ||
				!strings.Contains(c.Name(), "degraded:") {
				t.Fatalf("Name = %q, want labelled heuristic degradation", c.Name())
			}
			v, err := c.Classify(context.Background(),
				Input{Method: "GET", Path: "/api/users", UserAgent: "Mozilla/5.0"})
			if err != nil {
				t.Fatalf("Classify: %v", err)
			}
			if !strings.Contains(v.Reason, "heuristic fallback (not an AI model; degraded:") {
				t.Fatalf("Reason = %q, want labelled heuristic fallback", v.Reason)
			}
		})
	}
}

func TestEngineCompiledInMatchesBuild(t *testing.T) {
	if EngineCompiledIn() != engineCompiledIn {
		t.Fatal("EngineCompiledIn disagrees with build-tag constant")
	}
}
