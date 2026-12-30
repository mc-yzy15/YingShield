// Package localmodel is the local small-model classifier for
// YingShield's AI defense layer: by default a BERT-class (~110M
// parameter, ~100MB ONNX) sequence classifier running synchronously
// on CPU capped at one core, with an optional Qwen2.5-0.5B GGUF model
// reserved for asynchronous deep inspection (not implemented here).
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
// Until an engine is wired in behind that build tag, Provider.Classify
// returns ErrEngineUnavailable. It never fabricates a verdict.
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
var ErrEngineUnavailable = errors.New("localmodel: inference engine unavailable (no ONNX engine compiled in; see ENGINE.md)")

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

// Options tunes Provider. The zero value is valid.
type Options struct {
	// VocabPath is the BERT vocab.txt for the model. When set, the
	// tokenizer is loaded eagerly so a bad vocab fails at startup,
	// not on the first request.
	VocabPath string
	// MaxSeqLen caps tokenized sequence length including [CLS]/[SEP].
	// Default 256; BERT hard limit is 512.
	MaxSeqLen int
	// Labels are the model's class names in logit order. The attack
	// probability is taken from the label named "malicious" if
	// present, otherwise from the last label (binary benign/attack
	// heads conventionally put attack last). Default:
	// [benign malicious].
	Labels []string
	// IntraOpThreads is passed to the future engine session
	// (ONNX Runtime intra_op_num_threads). Values < 1 mean 1.
	// The product budget is one core: raising this is a deliberate
	// operator decision, not a default.
	IntraOpThreads int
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

// engine is the seam where a real ONNX runtime will plug in (behind
// an opt-in build tag; see ENGINE.md). run receives token ids plus
// attention mask and returns raw class logits. It is nil in the
// default build, which is exactly why Classify then returns
// ErrEngineUnavailable instead of guessing.
type engine interface {
	run(ctx context.Context, ids, attentionMask []int64) (logits []float32, err error)
}

// Provider is the local-model implementation of the aicheck.Provider
// contract (mirrored types; see package comment). It is safe for
// concurrent use; inference itself is serialized by a semaphore of
// capacity 1 to honour the one-core budget without touching
// runtime.GOMAXPROCS.
type Provider struct {
	modelPath string
	opts      Options
	tokenizer *Tokenizer // nil when Options.VocabPath was empty
	eng       engine     // nil until an engine build tag wires one in
	sem       chan struct{}
}

// New validates the model file (and vocab, when given) and returns a
// Provider. A missing/unreadable model or vocab is a startup error.
// Note: a successful New does NOT mean inference works — without an
// engine compiled in, Classify returns ErrEngineUnavailable. Check
// EngineAvailable to decide at startup whether to fall back.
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
	}
	return p, nil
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

	logits, err := p.eng.run(ctx, enc.IDs, enc.AttentionMask)
	if err != nil {
		return Verdict{}, fmt.Errorf("localmodel: inference: %w", err)
	}
	if len(logits) != len(p.opts.Labels) {
		return Verdict{}, fmt.Errorf("localmodel: model returned %d logits for %d configured labels", len(logits), len(p.opts.Labels))
	}
	probs := softmax(logits)
	attack := attackIndex(p.opts.Labels)
	score := float64(probs[attack])
	top := 0
	for i := range probs {
		if probs[i] > probs[top] {
			top = i
		}
	}
	return verdictFromAttackProb(score, p.opts.Labels[top],
		fmt.Sprintf("localmodel:bert-onnx top class %q p=%.3f", p.opts.Labels[top], probs[top])), nil
}

// attackIndex picks which logit is the attack probability: the label
// named "malicious" if present, else the last label.
func attackIndex(labels []string) int {
	for i, l := range labels {
		if l == "malicious" {
			return i
		}
	}
	return len(labels) - 1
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
