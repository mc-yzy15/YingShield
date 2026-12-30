//go:build !yingshield_ort

package localmodel

// Default build: no cgo, no ONNX dependency, single static binary.
// newEngine returns (nil, nil) so Provider stays constructible for
// configuration validation while Classify honestly returns
// ErrEngineUnavailable and NewOrHeuristic degrades to the labelled
// heuristic. The real engine lives in engine_ort.go behind
// -tags yingshield_ort (see ENGINE.md).

const engineCompiledIn = false

func newEngine(modelPath string, opts Options) (engine, error) {
	return nil, nil
}
