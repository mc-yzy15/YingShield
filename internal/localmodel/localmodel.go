// Package localmodel is the local small-model classifier for
// YingShield's AI defense layer: by default a BERT-class (~110M
// parameter) sequence classifier running synchronously on CPU
// capped at one core, with an optional Qwen2.5-0.5B GGUF model
// reserved for asynchronous deep inspection (not implemented here).
// The default classifier artifact is our INT8 ONNX export of the
// pinned upstream FP32 safetensors (upstream publishes no ONNX):
// 181,454,871 bytes, ~320MB resident, ~40ms at seq 64 on one
// thread — measured 2026-12-31, pinned in internal/modeldl.
//
// Engine selection (see ENGINE.md in this directory for the full
// survey, licenses and rationale):
//
//   - github.com/yalue/onnxruntime_go (MIT) over Microsoft ONNX
//     Runtime (MIT) is the recommended engine: fastest CPU inference,
//     but it requires cgo and a version-matched libonnxruntime shared
//     library loaded at runtime, which breaks the current
//     CGO_ENABLED=0 single static binary. It must therefore live
//     behind an opt-in build tag, never in the default build.
//   - Pure-Go options exist but are not yet a free lunch:
//     knights-analytics/hugot + GoMLX (both Apache-2.0) ship a
//     no-cgo backend aimed at smaller/simpler workloads (upstream
//     reports roughly 5x slower than its XLA backend and recommends
//     a C backend when performance matters, at the cost of a large
//     dependency tree); AdvancedClimateSystems/gonnx (Apache-2.0,
//     unmaintained since 2021) and oramasearch/onnx-go (MIT, partial
//     ONNX op coverage, experimental API) are slower still
//     (gonnx measured ~8x slower than ONNX Runtime on a BERT-based
//     sentence encoder by the GoMLX project).
//
// The engine is wired in behind the opt-in build tag
// "yingshield_ort" (engine_ort.go); the default build contains no
// cgo and no ONNX dependency, so Provider.Classify then returns
// ErrEngineUnavailable. It never fabricates a verdict.
// HeuristicProvider is the explicit no-model fallback: a lightweight
// payload-shape scorer that is NOT an AI model and says so in every
// verdict it returns.
//
// Integration with internal/aicheck: this package deliberately does
// not import internal/aicheck (aicheck will import this package, so
// importing it back would be a cycle). Input and Verdict below mirror
// the aicheck.Provider contract field-for-field; the adapter in
// aicheck is a trivial struct copy in each direction:
//
//	func (a adapter) Classify(ctx context.Context, in aicheck.Input) (aicheck.Verdict, error) {
//		v, err := a.p.Classify(ctx, localmodel.Input{Method: in.Method, Path: in.Path, ...})
//		return aicheck.Verdict(v), err // identical field set
//	}
//
// One-core budget: this package never touches runtime.GOMAXPROCS
// (that is process-global and would starve the proxy). Instead a
// semaphore admits exactly one in-flight inference, and the future
// engine session must be configured with intra-op threads = 1 and
// inter-op threads = 1 (see Options.IntraOpThreads) so the single
// admitted inference also stays on one core inside the runtime.
package localmodel

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
)

// ErrEngineUnavailable is returned by Provider.Classify when no
// inference engine is compiled in / configured. Callers must treat
// it as "no AI verdict", never as "benign": fall back to rules,
// HeuristicProvider, or a cloud provider according to policy.
var ErrEngineUnavailable = errors.New("localmodel: inference engine unavailable (build without -tags yingshield_ort, or no model/vocab configured; use the labelled heuristic fallback, see ENGINE.md)")

// Input mirrors aicheck.Input field-for-field (see package comment).
// Body is a copy the provider may retain; Signals are the trigger's
// machine-readable reasons for asking.
type Input struct {
	Method, Path, Query, ContentType, UserAgent string
	Body                                        []byte
	Signals                                     []string
}

// Text renders the input as the single string fed to the tokenizer.
// Field order is fixed so training/serving skew stays visible: the
// model must be trained on exactly this rendering.
func (in Input) Text() string {
	var b strings.Builder
	b.WriteString(in.Method)
	b.WriteByte(' ')
	b.WriteString(in.Path)
	if in.Query != "" {
		b.WriteByte('?')
		b.WriteString(in.Query)
	}
	if in.UserAgent != "" {
		b.WriteString(" ua: ")
		b.WriteString(in.UserAgent)
	}
	if in.ContentType != "" {
		b.WriteString(" ct: ")
		b.WriteString(in.ContentType)
	}
	if len(in.Body) > 0 {
		b.WriteByte(' ')
		b.Write(in.Body)
	}
	return b.String()
}

// Verdict mirrors aicheck.Verdict field-for-field (see package
// comment). Confidence is confidence in the verdict, in [0,1].
type Verdict struct {
	Malicious  bool
	Confidence float64
	Category   string // e.g. "sqli", "xss", "scanner", "benign"
	Reason     string // human-readable, logs/panel only
}

// verdictFromAttackProb converts an attack probability p into the
// aicheck verdict shape: Malicious at p >= 0.5, Confidence = p when
// malicious and 1-p when benign.
func verdictFromAttackProb(p float64, category, reason string) Verdict {
	if p >= 0.5 {
		return Verdict{Malicious: true, Confidence: p, Category: category, Reason: reason}
	}
	if category == "" {
		category = "benign"
	}
	return Verdict{Malicious: false, Confidence: 1 - p, Category: category, Reason: reason}
}

// DefaultLabels are the class names of the default classifier
// (xxhama/bert-base-uncased-webattack, pinned in internal/modeldl)
// in logit order, per its config.json id2label. Callers running the
// default model must pass these as Options.Labels: the generic
// [benign malicious] default does not match its 5 logits and
// Classify refuses the mismatch rather than guessing.
var DefaultLabels = []string{"benign", "sqli", "xss", "cmdi", "path_traversal"}

// Options tunes Provider. The zero value is valid.
type Options struct {
	// VocabPath is the BERT vocab.txt for the model. When set, the
	// tokenizer is loaded eagerly so a bad vocab fails at startup,
	// not on the first request.
	VocabPath string
	// MaxSeqLen caps tokenized sequence length including [CLS]/[SEP].
	// Default 256; BERT hard limit is 512.
	MaxSeqLen int
	// Labels are the model's class names in logit order. Attack
	// probability aggregation (see attackProbability): when a
	// "benign" label is present it is the sum of the softmax
	// probabilities of every non-benign label — the candidate
	// classifier's five labels are benign/sqli/xss/cmdi/
	// path_traversal, so no single attack class carries the whole
	// attack probability. Without "benign", a "malicious" label
	// carries it alone; with neither, the last label does (binary
	// heads conventionally put attack last). Default:
	// [benign malicious].
	Labels []string
	// IntraOpThreads is passed to the engine session
	// (ONNX Runtime intra_op_num_threads). Values < 1 mean 1.
	// The product budget is one core: raising this is a deliberate
	// operator decision, not a default. Inter-op threads are
	// always pinned to 1 and execution mode to sequential.
	IntraOpThreads int
	// SharedLibraryPath is the path to the ONNX Runtime shared
	// library (libonnxruntime.so / .dylib / onnxruntime.dll),
	// version-matched to the onnxruntime_go binding headers
	// (see ENGINE.md). Only used in yingshield_ort builds.
	// Empty falls back to the ONNXRUNTIME_SHARED_LIBRARY_PATH
	// environment variable; if neither is set, engine creation
	// fails loudly instead of guessing a library location.
	SharedLibraryPath string
	// OutputName selects the model output holding class logits.
	// Empty means: "logits" if the model has one, otherwise its
	// first float tensor output.
	OutputName string
}

func (o Options) withDefaults() Options {
	if o.MaxSeqLen <= 0 {
		o.MaxSeqLen = 256
	}
	if o.MaxSeqLen > 512 {
		o.MaxSeqLen = 512
	}
	if len(o.Labels) == 0 {
		o.Labels = []string{"benign", "malicious"}
	}
	if o.IntraOpThreads < 1 {
		o.IntraOpThreads = 1
	}
	return o
}

// engine is the seam where the ONNX runtime plugs in (behind the
// opt-in yingshield_ort build tag; see ENGINE.md). run receives
// the tokenized encoding and returns raw class logits. It is nil
// in the default build, which is exactly why Classify then
// returns ErrEngineUnavailable instead of guessing.
type engine interface {
	run(ctx context.Context, enc Encoding) (logits []float32, err error)
	close() error
}

// EngineCompiledIn reports whether this binary was built with
// -tags yingshield_ort (real ONNX inference available, given a
// model, vocab and shared library). False in the default
// single-static-binary build.
func EngineCompiledIn() bool { return engineCompiledIn }

// Provider is the local-model implementation of the aicheck.Provider
// contract (mirrored types; see package comment). It is safe for
// concurrent use; inference itself is serialized by a semaphore of
// capacity 1 to honour the one-core budget without touching
// runtime.GOMAXPROCS.
type Provider struct {
	modelPath string
	opts      Options
	tokenizer *Tokenizer // nil when Options.VocabPath was empty
	eng       engine     // nil in default build / without vocab
	sem       chan struct{}
}

// New validates the model file (and vocab, when given) and returns a
// Provider. A missing/unreadable model or vocab is a startup error.
// In a yingshield_ort build with a vocab configured, New also loads
// the ONNX Runtime shared library and creates the inference session
// eagerly, so a missing library or unloadable model fails at
// startup, not on the first request. In the default build (or
// without a vocab) a successful New does NOT mean inference works:
// Classify returns ErrEngineUnavailable. Check EngineAvailable to
// decide at startup whether to fall back (see NewOrHeuristic).
func New(modelPath string, opts Options) (*Provider, error) {
	if modelPath == "" {
		return nil, errors.New("localmodel: model path is empty")
	}
	info, err := os.Stat(modelPath)
	if err != nil {
		return nil, fmt.Errorf("localmodel: model file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("localmodel: model path %q is a directory", modelPath)
	}
	p := &Provider{
		modelPath: modelPath,
		opts:      opts.withDefaults(),
		sem:       make(chan struct{}, 1),
	}
	if opts.VocabPath != "" {
		tok, err := LoadTokenizer(opts.VocabPath)
		if err != nil {
			return nil, err
		}
		p.tokenizer = tok
		eng, err := newEngine(modelPath, p.opts)
		if err != nil {
			return nil, err
		}
		p.eng = eng // nil in the default (no-tag) build
	}
	return p, nil
}

// Close releases the inference session, if any. The process-global
// ONNX Runtime environment is intentionally left initialized: other
// providers in the process may still use it, and the runtime is
// reclaimed at process exit. Safe to call more than once; Classify
// after Close returns ErrEngineUnavailable.
func (p *Provider) Close() error {
	if p.eng == nil {
		return nil
	}
	eng := p.eng
	p.eng = nil
	return eng.close()
}

// EngineAvailable reports whether a real inference engine is wired
// in. False in the default build (see ENGINE.md).
func (p *Provider) EngineAvailable() bool { return p.eng != nil }

// Name implements the aicheck.Provider contract (mirrored types).
func (p *Provider) Name() string { return "localmodel:bert-onnx" }

// ModelPath returns the configured model file path.
func (p *Provider) ModelPath() string { return p.modelPath }

// Classify tokenizes the input and runs the local classifier.
//
// Honesty contract: with no engine compiled in it returns
// ErrEngineUnavailable and a zero Verdict — never a fabricated
// benign/malicious judgement. Context cancellation while waiting for
// the one-core semaphore returns ctx.Err().
func (p *Provider) Classify(ctx context.Context, in Input) (Verdict, error) {
	if p.eng == nil {
		return Verdict{}, ErrEngineUnavailable
	}
	if p.tokenizer == nil {
		return Verdict{}, errors.New("localmodel: engine present but no vocab configured (Options.VocabPath)")
	}
	enc := p.tokenizer.Encode(in.Text(), p.opts.MaxSeqLen)

	// One in-flight inference at a time: the one-core budget.
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return Verdict{}, ctx.Err()
	}

	logits, err := p.eng.run(ctx, enc)
	if err != nil {
		return Verdict{}, fmt.Errorf("localmodel: inference: %w", err)
	}
	if len(logits) != len(p.opts.Labels) {
		return Verdict{}, fmt.Errorf("localmodel: model returned %d logits for %d configured labels", len(logits), len(p.opts.Labels))
	}
	probs := softmax(logits)
	score, category := attackProbability(p.opts.Labels, probs)
	top := 0
	for i := range probs {
		if probs[i] > probs[top] {
			top = i
		}
	}
	return verdictFromAttackProb(score, category,
		fmt.Sprintf("localmodel:bert-onnx attack p=%.3f category %q top class %q p=%.3f",
			score, category, p.opts.Labels[top], probs[top])), nil
}

// attackProbability aggregates softmax probabilities into a single
// attack probability plus the category to report.
//
// The candidate classifier is a mutually exclusive five-class head
// (benign/sqli/xss/cmdi/path_traversal): the probability that the
// request is an attack at all is the sum of the non-benign class
// probabilities (= 1 - P(benign)), not any one attack class. Taking
// a single class (e.g. the last label, path_traversal) would call a
// confident sqli verdict benign. The reported category is then the
// most probable attack class when the aggregate reaches the
// malicious threshold, and "benign" below it — note the aggregate
// can cross 0.5 while benign remains the single most probable
// class (benign 0.4, sqli 0.3, xss 0.3), which is exactly the case
// a max/top-class rule would miss.
//
// Fallbacks for label sets without "benign" preserve the earlier
// binary behaviour: a "malicious" label carries the attack
// probability alone, and with neither label the last class does
// (binary heads conventionally put attack last); the category is
// the most probable class. Label matching is case-insensitive.
func attackProbability(labels []string, probs []float64) (score float64, category string) {
	benign, malicious, top := -1, -1, 0
	for i, l := range labels {
		switch {
		case strings.EqualFold(strings.TrimSpace(l), "benign"):
			benign = i
		case strings.EqualFold(strings.TrimSpace(l), "malicious"):
			malicious = i
		}
		if probs[i] > probs[top] {
			top = i
		}
	}
	if benign >= 0 {
		topAttack := -1
		for i := range labels {
			if i == benign {
				continue
			}
			score += probs[i]
			if topAttack < 0 || probs[i] > probs[topAttack] {
				topAttack = i
			}
		}
		if score >= 0.5 && topAttack >= 0 {
			return score, labels[topAttack]
		}
		return score, labels[benign]
	}
	if malicious >= 0 {
		return probs[malicious], labels[top]
	}
	return probs[len(labels)-1], labels[top]
}

func softmax(logits []float32) []float64 {
	out := make([]float64, len(logits))
	max := float64(logits[0])
	for _, l := range logits[1:] {
		if float64(l) > max {
			max = float64(l)
		}
	}
	var sum float64
	for i, l := range logits {
		out[i] = math.Exp(float64(l) - max)
		sum += out[i]
	}
	for i := range out {
		out[i] /= sum
	}
	return out
}
