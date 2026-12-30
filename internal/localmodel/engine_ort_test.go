//go:build yingshield_ort

package localmodel

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Without a configured shared library, engine creation must fail
// loudly at startup (NewOrHeuristic then degrades, labelled).
// Skipped once the environment has already initialized the
// runtime via another test, since init is process-global.
func TestORTEngineMissingLibraryFailsLoudly(t *testing.T) {
	if os.Getenv(sharedLibraryEnv) != "" {
		t.Skip(sharedLibraryEnv + " set; library-missing path not exercisable")
	}
	model := writeTemp(t, "model.onnx", "not a real model")
	vocab := writeTemp(t, "vocab.txt", testVocab)
	_, err := New(model, Options{VocabPath: vocab})
	if err == nil || !strings.Contains(err.Error(), "shared library") {
		t.Fatalf("New err = %v, want shared-library configuration error", err)
	}
}

// Real inference, exercised only when the operator/test harness
// provides a version-matched libonnxruntime, a BERT-class ONNX
// model and its vocab:
//
//	YINGSHIELD_ORT_TEST_MODEL=/path/model.onnx \
//	YINGSHIELD_ORT_TEST_VOCAB=/path/vocab.txt \
//	ONNXRUNTIME_SHARED_LIBRARY_PATH=/path/libonnxruntime.so.1.x \
//	go test -tags yingshield_ort ./internal/localmodel/
func TestORTRealInference(t *testing.T) {
	model := os.Getenv("YINGSHIELD_ORT_TEST_MODEL")
	vocab := os.Getenv("YINGSHIELD_ORT_TEST_VOCAB")
	if model == "" || vocab == "" || os.Getenv(sharedLibraryEnv) == "" {
		t.Skip("set YINGSHIELD_ORT_TEST_MODEL, YINGSHIELD_ORT_TEST_VOCAB and " + sharedLibraryEnv + " for real ONNX inference")
	}
	p, err := New(model, Options{VocabPath: vocab, Labels: DefaultLabels}) // IntraOpThreads defaults to 1
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer p.Close()
	if !p.EngineAvailable() {
		t.Fatal("EngineAvailable = false in yingshield_ort build with model+vocab+library")
	}
	v, err := p.Classify(context.Background(), Input{
		Method: "GET", Path: "/api/users", Query: "id=1 UNION SELECT password FROM users",
		UserAgent: "sqlmap/1.8",
	})
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	if v.Confidence <= 0 || v.Confidence > 1 || v.Category == "" {
		t.Fatalf("implausible verdict from real model: %+v", v)
	}
	t.Logf("real ONNX verdict: %+v", v)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := p.Classify(context.Background(), Input{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("Classify after Close succeeded, want ErrEngineUnavailable")
	}
}
