//go:build yingshield_ort

package localmodel

// Real ONNX inference engine, compiled only with
// -tags yingshield_ort. It wraps github.com/yalue/onnxruntime_go
// (MIT, Nathan Otterness) over Microsoft ONNX Runtime (MIT); see
// ENGINE.md for versions, licensing and packaging. The default
// build never imports this file, so it keeps CGO_ENABLED=0 and a
// single static binary with no ONNX dependency.
//
// One-core budget: session intra-op threads =
// Options.IntraOpThreads (default 1), inter-op threads pinned to
// 1, sequential execution mode, CPU execution provider only (no
// provider is appended, so ONNX Runtime uses its default CPU EP),
// plus Provider's semaphore admitting one in-flight inference.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"

	ort "github.com/yalue/onnxruntime_go"
)

const engineCompiledIn = true

// sharedLibraryEnv is the fallback location of the ONNX Runtime
// shared library when Options.SharedLibraryPath is empty. It is
// the same variable name onnxruntime_go's own tests use.
const sharedLibraryEnv = "ONNXRUNTIME_SHARED_LIBRARY_PATH"

var (
	ortInitOnce sync.Once
	ortInitErr  error
)

// initORT loads the shared library and initializes the
// process-global ONNX Runtime environment exactly once. The
// library path is taken from the first engine created in the
// process; later providers must use the same library (the runtime
// cannot be re-pointed after initialization). The environment is
// deliberately never destroyed: other providers may share it and
// the OS reclaims it at process exit.
func initORT(opts Options) error {
	ortInitOnce.Do(func() {
		lib := opts.SharedLibraryPath
		if lib == "" {
			lib = os.Getenv(sharedLibraryEnv)
		}
		if lib == "" {
			ortInitErr = fmt.Errorf("localmodel: ONNX Runtime shared library not configured: set Options.SharedLibraryPath or %s to a version-matched libonnxruntime (see ENGINE.md)", sharedLibraryEnv)
			return
		}
		if _, err := os.Stat(lib); err != nil {
			ortInitErr = fmt.Errorf("localmodel: ONNX Runtime shared library: %w", err)
			return
		}
		ort.SetSharedLibraryPath(lib)
		if err := ort.InitializeEnvironment(); err != nil {
			ortInitErr = fmt.Errorf("localmodel: initialize ONNX Runtime from %q: %w", lib, err)
		}
	})
	return ortInitErr
}

// ortEngine is one ONNX Runtime session for the BERT classifier.
type ortEngine struct {
	session    *ort.DynamicAdvancedSession
	inputNames []string // subset of input_ids/attention_mask/token_type_ids the model declares, in model order
	outputName string

	mu     sync.Mutex // serializes Run/Destroy on the session
	closed bool
}

func newEngine(modelPath string, opts Options) (engine, error) {
	if err := initORT(opts); err != nil {
		return nil, err
	}

	so, err := ort.NewSessionOptions()
	if err != nil {
		return nil, fmt.Errorf("localmodel: session options: %w", err)
	}
	defer so.Destroy()
	// One-core budget (see file comment). Any failure to pin the
	// thread counts is fatal: silently running multi-core would
	// break the product's resource contract.
	if err := so.SetIntraOpNumThreads(opts.IntraOpThreads); err != nil {
		return nil, fmt.Errorf("localmodel: set intra-op threads=%d: %w", opts.IntraOpThreads, err)
	}
	if err := so.SetInterOpNumThreads(1); err != nil {
		return nil, fmt.Errorf("localmodel: set inter-op threads=1: %w", err)
	}
	if err := so.SetExecutionMode(ort.ExecutionModeSequential); err != nil {
		return nil, fmt.Errorf("localmodel: set sequential execution: %w", err)
	}
	if err := so.SetGraphOptimizationLevel(ort.GraphOptimizationLevelEnableAll); err != nil {
		return nil, fmt.Errorf("localmodel: set graph optimization: %w", err)
	}

	// Discover the model's declared inputs/outputs instead of
	// assuming one export flavour: BERT ONNX exports vary in
	// whether token_type_ids (and occasionally attention_mask)
	// is present. Unknown inputs we cannot feed are a startup
	// error, never a per-request surprise.
	inputs, outputs, err := ort.GetInputOutputInfoWithOptions(modelPath, so)
	if err != nil {
		return nil, fmt.Errorf("localmodel: inspect model %q: %w", modelPath, err)
	}
	var inputNames []string
	var unknown []string
	hasInputIDs := false
	for _, in := range inputs {
		switch in.Name {
		case "input_ids":
			hasInputIDs = true
			inputNames = append(inputNames, in.Name)
		case "attention_mask", "token_type_ids":
			inputNames = append(inputNames, in.Name)
		default:
			unknown = append(unknown, in.Name)
		}
	}
	if !hasInputIDs {
		return nil, fmt.Errorf("localmodel: model %q has no input_ids input (declared: %s)", modelPath, infoNames(inputs))
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("localmodel: model %q declares inputs this engine cannot feed: %s", modelPath, strings.Join(unknown, ", "))
	}
	outputName, err := pickOutput(outputs, opts.OutputName)
	if err != nil {
		return nil, fmt.Errorf("localmodel: model %q: %w", modelPath, err)
	}

	session, err := ort.NewDynamicAdvancedSession(modelPath, inputNames, []string{outputName}, so)
	if err != nil {
		return nil, fmt.Errorf("localmodel: create ONNX session for %q: %w", modelPath, err)
	}
	return &ortEngine{session: session, inputNames: inputNames, outputName: outputName}, nil
}

func infoNames(infos []ort.InputOutputInfo) string {
	names := make([]string, len(infos))
	for i, info := range infos {
		names[i] = info.Name
	}
	return strings.Join(names, ", ")
}

// pickOutput chooses the logits output: the configured name if
// given, else "logits", else the first float tensor output.
func pickOutput(outputs []ort.InputOutputInfo, want string) (string, error) {
	if want != "" {
		for _, out := range outputs {
			if out.Name == want {
				return want, nil
			}
		}
		return "", fmt.Errorf("configured output %q not declared (declared: %s)", want, infoNames(outputs))
	}
	for _, out := range outputs {
		if out.Name == "logits" {
			return "logits", nil
		}
	}
	for _, out := range outputs {
		if out.OrtValueType == ort.ONNXTypeTensor && out.DataType == ort.TensorElementDataTypeFloat {
			return out.Name, nil
		}
	}
	return "", fmt.Errorf("no float logits output declared (declared: %s)", infoNames(outputs))
}

// run executes one batch=1 inference. ONNX Runtime's Run is not
// cancellable, so ctx is honoured before and after the call; the
// one-core semaphore in Provider bounds queueing, and a single
// BERT inference is short (latency budget in ENGINE.md).
func (e *ortEngine) run(ctx context.Context, enc Encoding) ([]float32, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, ErrEngineUnavailable
	}

	seq := int64(len(enc.IDs))
	shape := ort.NewShape(1, seq)
	inputs := make([]ort.Value, 0, len(e.inputNames))
	defer func() {
		for _, v := range inputs {
			_ = v.Destroy()
		}
	}()
	for _, name := range e.inputNames {
		var data []int64
		switch name {
		case "input_ids":
			data = enc.IDs
		case "attention_mask":
			data = enc.AttentionMask
		case "token_type_ids":
			data = enc.TokenTypeIDs
		}
		tensor, err := ort.NewTensor(shape, data)
		if err != nil {
			return nil, fmt.Errorf("create %s tensor: %w", name, err)
		}
		inputs = append(inputs, tensor)
	}

	outputs := []ort.Value{nil} // nil => runtime allocates
	if err := e.session.Run(inputs, outputs); err != nil {
		return nil, fmt.Errorf("onnx run: %w", err)
	}
	defer outputs[0].Destroy()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	logitsTensor, ok := outputs[0].(*ort.Tensor[float32])
	if !ok {
		return nil, fmt.Errorf("output %q is %T, want float32 logits tensor", e.outputName, outputs[0])
	}
	data := logitsTensor.GetData()
	if len(data) == 0 {
		return nil, fmt.Errorf("output %q returned no logits", e.outputName)
	}
	// Copy out before Destroy frees the runtime-owned buffer.
	// Shape is [1, num_labels] for a sequence classifier; the
	// label-count check happens in Provider.Classify.
	logits := make([]float32, len(data))
	copy(logits, data)
	return logits, nil
}

func (e *ortEngine) close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	return e.session.Destroy()
}
