package localmodel

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProviderNoEngineIsHonest(t *testing.T) {
	model := writeTemp(t, "model.onnx", "not a real model")
	vocab := writeTemp(t, "vocab.txt", testVocab)
	p, err := New(model, Options{VocabPath: vocab})
	if engineCompiledIn {
		// Tag build: New eagerly loads the shared library +
		// session, so a fake model / missing library must fail
		// at startup instead of pretending to work.
		if err == nil {
			t.Fatal("New(fake model) succeeded in yingshield_ort build, want startup error")
		}
		return
	}
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if p.EngineAvailable() {
		t.Fatal("EngineAvailable = true in default build, want false")
	}
	v, err := p.Classify(context.Background(), Input{Method: "GET", Path: "/api/users"})
	if !errors.Is(err, ErrEngineUnavailable) {
		t.Fatalf("Classify err = %v, want ErrEngineUnavailable", err)
	}
	if v.Malicious || v.Confidence != 0 || v.Category != "" {
		t.Fatalf("Classify fabricated a verdict without engine: %+v", v)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New("", Options{}); err == nil {
		t.Fatal("New(empty) succeeded, want error")
	}
	if _, err := New(filepath.Join(t.TempDir(), "missing.onnx"), Options{}); err == nil {
		t.Fatal("New(missing) succeeded, want error")
	}
	model := writeTemp(t, "model.onnx", "x")
	if _, err := New(model, Options{VocabPath: filepath.Join(t.TempDir(), "missing.txt")}); err == nil {
		t.Fatal("New(missing vocab) succeeded, want error")
	}
}

// fakeEngine stands in for a future ONNX engine to test the
// semaphore, softmax and label mapping around it.
type fakeEngine struct {
	logits   []float32
	delay    time.Duration
	inflight atomic.Int32
	maxSeen  atomic.Int32
}

func (f *fakeEngine) run(ctx context.Context, enc Encoding) ([]float32, error) {
	n := f.inflight.Add(1)
	for {
		old := f.maxSeen.Load()
		if n <= old || f.maxSeen.CompareAndSwap(old, n) {
			break
		}
	}
	defer f.inflight.Add(-1)
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return f.logits, nil
}

func (f *fakeEngine) close() error { return nil }

func providerWithEngine(t *testing.T, eng engine) *Provider {
	t.Helper()
	// Construct directly: in a yingshield_ort build New would try
	// to load a real shared library/session for the fake model.
	vocab := writeTemp(t, "vocab.txt", testVocab)
	tok, err := LoadTokenizer(vocab)
	if err != nil {
		t.Fatalf("LoadTokenizer: %v", err)
	}
	return &Provider{
		modelPath: "fake.onnx",
		opts:      Options{VocabPath: vocab}.withDefaults(),
		tokenizer: tok,
		eng:       eng,
		sem:       make(chan struct{}, 1),
	}
}

func TestProviderClassifyWithEngine(t *testing.T) {
	p := providerWithEngine(t, &fakeEngine{logits: []float32{0, 2}})
	v, err := p.Classify(context.Background(), Input{Method: "GET", Path: "/api/users"})
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	// softmax([0,2])[1] = e^2/(1+e^2) ≈ 0.881
	if !v.Malicious || v.Confidence < 0.87 || v.Confidence > 0.89 {
		t.Fatalf("Verdict = %+v, want malicious confidence ≈0.881", v)
	}
	if v.Category != "malicious" || p.Name() != "localmodel:bert-onnx" {
		t.Fatalf("Verdict = %+v Name = %q", v, p.Name())
	}
}

func TestProviderSemaphoreSerializesInference(t *testing.T) {
	eng := &fakeEngine{logits: []float32{2, 0}, delay: 20 * time.Millisecond}
	p := providerWithEngine(t, eng)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Classify(context.Background(), Input{Method: "GET", Path: "/"}); err != nil {
				t.Errorf("Classify: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := eng.maxSeen.Load(); got != 1 {
		t.Fatalf("max concurrent inferences = %d, want 1 (one-core budget)", got)
	}
}

func TestProviderContextCancelWhileQueued(t *testing.T) {
	eng := &fakeEngine{logits: []float32{2, 0}, delay: 200 * time.Millisecond}
	p := providerWithEngine(t, eng)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = p.Classify(context.Background(), Input{Method: "GET", Path: "/"})
	}()
	// Give the first call time to take the semaphore.
	time.Sleep(30 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := p.Classify(ctx, Input{Method: "GET", Path: "/"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued Classify err = %v, want DeadlineExceeded", err)
	}
	<-done
}

func TestHeuristicBenignVsAttack(t *testing.T) {
	h := NewHeuristicProvider()
	benign, err := h.Classify(context.Background(), Input{
		Method: "GET", Path: "/api/users", Query: "page=2",
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
	})
	if err != nil {
		t.Fatal(err)
	}
	if benign.Malicious || benign.Category != "benign" {
		t.Fatalf("benign verdict = %+v", benign)
	}
	attack, err := h.Classify(context.Background(), Input{
		Method: "GET", Path: "/api/users",
		Query:     "id=1' OR '1'='1 UNION SELECT password FROM users--",
		UserAgent: "sqlmap/1.8",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !attack.Malicious || attack.Confidence < 0.7 || attack.Category != "sqli" {
		t.Fatalf("attack verdict = %+v", attack)
	}
	if !strings.Contains(h.Name(), "not an AI model") {
		t.Fatalf("heuristic provider must label itself, got %q", h.Name())
	}
	if !strings.Contains(attack.Reason, "not an AI model") {
		t.Fatalf("attack reason must label heuristic, got %q", attack.Reason)
	}
}

func TestHeuristicDoubleEncoding(t *testing.T) {
	h := NewHeuristicProvider()
	// %2527 = double-encoded quote; %2520 double-encoded space.
	v, err := h.Classify(context.Background(), Input{
		Method: "GET", Path: "/search", Query: "q=%2527%2520OR%25201=1",
		UserAgent: "Mozilla/5.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Reason, "double percent-encoding") {
		t.Fatalf("reason = %q, want double-encoding signal", v.Reason)
	}
}

// candidateLabels is the pinned candidate classifier's five-class
// head (see internal/modeldl): attack probability must aggregate
// every non-benign class, not just one of them.
var candidateLabels = []string{"benign", "sqli", "xss", "cmdi", "path_traversal"}

func TestAttackProbabilityAggregation(t *testing.T) {
	cases := []struct {
		name         string
		labels       []string
		probs        []float64
		wantScore    float64
		wantCategory string
	}{
		// The regression this guards: a confident sqli verdict
		// must not be read off the last label (path_traversal).
		{"sqli dominant", candidateLabels, []float64{0.02, 0.93, 0.02, 0.01, 0.02}, 0.98, "sqli"},
		{"path traversal dominant", candidateLabels, []float64{0.01, 0.01, 0.01, 0.01, 0.96}, 0.99, "path_traversal"},
		// Aggregate crosses 0.5 while benign is still the single
		// most probable class: a max/top-class rule misses this.
		{"split attack", candidateLabels, []float64{0.4, 0.3, 0.3, 0, 0}, 0.6, "sqli"},
		{"benign dominant", candidateLabels, []float64{0.9, 0.04, 0.03, 0.02, 0.01}, 0.1, "benign"},
		{"binary default malicious", []string{"benign", "malicious"}, []float64{0.12, 0.88}, 0.88, "malicious"},
		{"binary default benign", []string{"benign", "malicious"}, []float64{0.88, 0.12}, 0.12, "benign"},
		// No benign label: malicious carries it alone (legacy).
		{"malicious without benign", []string{"normal", "malicious"}, []float64{0.8, 0.2}, 0.2, "normal"},
		// Neither label: last class carries it (legacy binary).
		{"last label attack", []string{"normal", "attack"}, []float64{0.2, 0.8}, 0.8, "attack"},
		{"last label benign", []string{"normal", "attack"}, []float64{0.8, 0.2}, 0.2, "normal"},
		{"case insensitive benign", []string{"Benign", "SQLI"}, []float64{0.3, 0.7}, 0.7, "SQLI"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, category := attackProbability(tc.labels, tc.probs)
			if math.Abs(score-tc.wantScore) > 1e-9 {
				t.Errorf("score = %v, want %v", score, tc.wantScore)
			}
			if category != tc.wantCategory {
				t.Errorf("category = %q, want %q", category, tc.wantCategory)
			}
		})
	}
}

func TestProviderClassifyMultiLabel(t *testing.T) {
	// softmax([0,3,0,0,0]): P(benign) = 1/(e^3+4) ≈ 0.041, so the
	// aggregated attack probability is ≈ 0.959 with category sqli.
	// Reading only the last label (path_traversal, ≈ 0.041) would
	// have returned a confident benign verdict.
	p := providerWithEngine(t, &fakeEngine{logits: []float32{0, 3, 0, 0, 0}})
	p.opts.Labels = candidateLabels
	v, err := p.Classify(context.Background(), Input{Method: "GET", Path: "/api/users", Query: "id=1 UNION SELECT 1"})
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	if !v.Malicious || v.Category != "sqli" || v.Confidence < 0.95 || v.Confidence > 0.97 {
		t.Fatalf("Verdict = %+v, want malicious sqli confidence ≈0.959", v)
	}

	// Benign-dominant five-label output stays benign:
	// attack = 4/(e^3+4) ≈ 0.166, confidence ≈ 0.834.
	p = providerWithEngine(t, &fakeEngine{logits: []float32{3, 0, 0, 0, 0}})
	p.opts.Labels = candidateLabels
	v, err = p.Classify(context.Background(), Input{Method: "GET", Path: "/api/users"})
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	if v.Malicious || v.Category != "benign" || v.Confidence < 0.82 || v.Confidence > 0.85 {
		t.Fatalf("Verdict = %+v, want benign confidence ≈0.834", v)
	}
}
