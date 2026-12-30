package modeldl

// Built-in model candidates for the local AI inspection stage.
//
// License policy: only models whose license permits commercial use
// may appear here, because YingShield is sold commercially. The
// following known web-attack / guard models are therefore EXCLUDED
// and must not be added without a fresh license review and a
// commercial license in hand:
//
//   - KIN (non-commercial license terms)
//   - superagent-guard (non-commercial license terms)
//
// Non-commercial-license models are out even when they benchmark
// well; a BERT-class Apache-2.0 classifier is the default instead.
//
// Pinning status: both candidates below are deliberately UNPINNED.
// URL points at the upstream Hugging Face repository, Version says
// so, and SHA256/SizeBytes are empty/zero. Do not invent a hash or
// an exact size to fill them in.
//
// TODO(pin): before either model is enabled for download, pick the
// exact artifact file at a fixed upstream revision, point URL at
// that file (Hugging Face /resolve/<revision>/<file> form), set
// Version to the revision, and fill SHA256 and SizeBytes computed
// from the actual artifact. Until then Download refuses to fetch
// them (ErrMissingSHA256) unless a caller explicitly allows an
// unverified download, and Verify only does structural checks. An
// operator may still place the file manually in the model directory.
//
// All resource figures are estimates (see ResourceEstimate), sized
// for a 1-CPU-core budget on ordinary server hardware.

// DefaultClassifier is the default local inspection model: a
// BERT-base classifier fine-tuned for web-attack detection
// (~110M parameters), run from its ONNX export on CPU.
//
// Estimates: ~100 MB ONNX download, ~300 MB resident memory, capped
// at 1 CPU core, tens of milliseconds per inference. That latency
// class is what makes it usable inline on escalated requests; it is
// still an estimate to re-measure on target hardware, not a promise.
var DefaultClassifier = ModelSpec{
	Name:    "bert-base-uncased-webattack",
	Version: "unpinned", // TODO(pin): fixed Hugging Face revision
	URL:     "https://huggingface.co/xxhama/bert-base-uncased-webattack",
	// TODO(pin): SHA256 of the pinned ONNX artifact. Empty on
	// purpose; never fabricate a hash.
	SHA256: "",
	// TODO(pin): exact byte size of the pinned artifact. Zero means
	// unknown; the ~100 MB figure lives in Resources as an estimate.
	SizeBytes: 0,
	License:   "Apache-2.0",
	// Local destination name; confirm against the actual artifact
	// file name when pinning.
	FileName: "bert-base-uncased-webattack.onnx",
	Resources: ResourceEstimate{
		DownloadMB: 100, // estimate: ONNX export, ~100 MB
		MemoryMB:   300, // estimate: weights + runtime + activations
		CPUCores:   1,   // hard budget: never starve the proxy
		LatencyMS:  "tens of milliseconds per inference (estimate, CPU, 1 core)",
	},
}

// OptionalSmallLLM is an optional, heavier second opinion: a
// Qwen2.5-0.5B-Instruct GGUF build at Q4 quantization. It is NOT the
// default and must only run asynchronously (sampled/escalated
// traffic, offline re-checks), never inline on the request path.
//
// Estimates: ~300-400 MB download at Q4, ~1 GB resident memory,
// capped at 1 CPU core, ~0.5-2 s per inference. All figures are
// estimates to re-measure before quoting.
var OptionalSmallLLM = ModelSpec{
	Name:    "qwen2.5-0.5b-instruct-gguf-q4",
	Version: "unpinned", // TODO(pin): fixed Hugging Face revision + Q4 file
	URL:     "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF",
	// TODO(pin): SHA256 of the pinned GGUF artifact. Empty on
	// purpose; never fabricate a hash.
	SHA256: "",
	// TODO(pin): exact byte size of the pinned artifact. Zero means
	// unknown; the ~300-400 MB range lives in Resources.
	SizeBytes: 0,
	License:   "Apache-2.0",
	FileName:  "qwen2.5-0.5b-instruct-q4.gguf",
	Resources: ResourceEstimate{
		DownloadMB: 350,  // estimate: Q4 GGUF, roughly 300-400 MB
		MemoryMB:   1024, // estimate: ~1 GB resident
		CPUCores:   1,    // hard budget: never starve the proxy
		LatencyMS:  "500-2000 ms per inference (estimate, CPU, 1 core; async only, never inline)",
	},
}

// Candidates lists every built-in candidate, default first. Callers
// presenting a choice to the operator should show each spec's
// License and Resources (labelled as estimates) alongside the name.
var Candidates = []ModelSpec{DefaultClassifier, OptionalSmallLLM}

// Candidate returns the built-in spec with the given Name.
func Candidate(name string) (ModelSpec, bool) {
	for _, c := range Candidates {
		if c.Name == name {
			return c, true
		}
	}
	return ModelSpec{}, false
}
