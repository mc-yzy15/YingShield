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
// Pinning status: the downloadable specs below are deliberately
// UNPINNED (empty SHA256, zero SizeBytes), so Download keeps
// refusing them fail-closed (ErrMissingSHA256) unless a caller
// explicitly allows an unverified download. That is separate from
// pinning the upstream snapshot: DefaultClassifierPin records the
// exact upstream revision and per-file sizes/hashes checked on
// 2026-12-30, but upstream ships only FP32 safetensors weights —
// there is no ONNX file to download — and the single-file
// downloader cannot yet fetch the companion tokenizer/config files
// as one verified set. Filling DefaultClassifier.SHA256 with the
// safetensors hash would enable downloading an artifact the ONNX
// engine cannot run, without its companions, so it stays empty
// until a runnable artifact (e.g. an ONNX export produced from the
// pinned safetensors, hashed as our own artifact) and multi-file
// handling exist. OptionalSmallLLM is not pinned at all yet.
//
// TODO(pin): before either model is enabled for download, point
// URL at the exact runnable artifact file, set Version to its
// revision, and fill SHA256 and SizeBytes from that artifact
// (Hugging Face LFS oid for upstream files; locally computed for
// artifacts we export ourselves). Never invent a hash or size.
//
// All resource figures are estimates (see ResourceEstimate), sized
// for a 1-CPU-core budget on ordinary server hardware.

// PinnedFile is one file in a pinned upstream snapshot. SHA256Source
// records where the digest came from so it can be re-derived without
// downloading the file: "hf-lfs-oid" means the Hugging Face API's
// siblings[].lfs.sha256 at the pinned revision (the LFS pointer oid,
// which is the file's SHA256); "computed" means computed locally
// from the file fetched at the pinned revision and cross-checked
// against the API's git blobId for that file. Small non-LFS files
// have no LFS oid, hence the second route.
type PinnedFile struct {
	Name         string
	SizeBytes    int64
	SHA256       string
	SHA256Source string
}

// PinnedModel is a fixed upstream snapshot: repository, exact
// revision, declared license, and the complete file manifest at
// that revision. It is provenance for producing/verifying a
// runnable artifact, not by itself a downloadable ModelSpec.
type PinnedModel struct {
	Repo        string // Hugging Face repository id
	Revision    string // full commit SHA; never a branch name
	License     string // as declared in the model card metadata
	BaseModel   string // fine-tuning base, as declared upstream
	BaseLicense string // base model's declared license
	CheckedAt   string // date the pin was verified against upstream
	Files       []PinnedFile
}

// File returns the manifest entry with the given name.
func (p PinnedModel) File(name string) (PinnedFile, bool) {
	for _, f := range p.Files {
		if f.Name == name {
			return f, true
		}
	}
	return PinnedFile{}, false
}

// ResolveURL returns the fixed-revision download URL for a manifest
// file (Hugging Face /resolve/<revision>/<file> form). The hash in
// the manifest, not this URL or any HTTP ETag, is the trust root.
func (p PinnedModel) ResolveURL(f PinnedFile) string {
	return "https://huggingface.co/" + p.Repo + "/resolve/" + p.Revision + "/" + f.Name
}

// DefaultClassifierPin is the pinned upstream snapshot of the
// default classifier, verified 2026-12-30 via the Hugging Face API
// (GET /api/models/xxhama/bert-base-uncased-webattack?blobs=true and
// the same query at /revision/<sha>). License findings:
//
//   - xxhama/bert-base-uncased-webattack declares license
//     "apache-2.0" in its model-card metadata (cardData.license and
//     README front matter) and base_model
//     google-bert/bert-base-uncased. The repository contains no
//     LICENSE or NOTICE file of its own, so redistribution must
//     ship the Apache-2.0 text and attribution ourselves.
//   - The base model google-bert/bert-base-uncased likewise
//     declares "apache-2.0" and does carry a LICENSE file (the
//     Apache License 2.0 text) at its current revision
//     86b5e0934494bd15c9632b12f734a8a67f723594. Which base revision
//     the fine-tune started from is not stated upstream.
//   - The card also lists training-data sources under ODC-By,
//     CC-BY-4.0, Apache-2.0 and MIT terms; those attributions
//     belong in THIRD_PARTY_NOTICES.md / docs/CREDITS.md before
//     any distribution (see docs/MODEL-SELECTION.md §6).
//
// The manifest is complete at the pinned revision: the only
// weights file is FP32 model.safetensors (437,967,876 bytes); there
// is no ONNX export upstream. Total snapshot size is 438,918,408
// bytes. The safetensors hash below is the HF LFS oid; the model
// file itself was not downloaded to obtain it.
var DefaultClassifierPin = PinnedModel{
	Repo:        "xxhama/bert-base-uncased-webattack",
	Revision:    "856ac73d78af600ec8005e5c6e52caedb6379484",
	License:     "Apache-2.0",
	BaseModel:   "google-bert/bert-base-uncased",
	BaseLicense: "Apache-2.0",
	CheckedAt:   "2026-12-30",
	Files: []PinnedFile{
		{Name: ".gitattributes", SizeBytes: 1519, SHA256: "11ad7efa24975ee4b0c3c3a38ed18737f0658a5f75a0a96787b576a78a023361", SHA256Source: "computed"},
		{Name: "README.md", SizeBytes: 3762, SHA256: "c98f5c26ef014f7a330bc1948e65840f4a0d06ccdabb07b5b02dec27f53a3f02", SHA256Source: "computed"},
		{Name: "config.json", SizeBytes: 903, SHA256: "a6c6d7b3e800a0a16d5af7df839aee05f88c53ba3fd3be04deb91e8d6059cb01", SHA256Source: "computed"},
		{Name: "model.safetensors", SizeBytes: 437967876, SHA256: "efe43350974101d50868575914055be19e5c8c8a4043bdd3a6d88e9095b860e0", SHA256Source: "hf-lfs-oid"},
		{Name: "special_tokens_map.json", SizeBytes: 125, SHA256: "b6d346be366a7d1d48332dbc9fdf3bf8960b5d879522b7799ddba59e76237ee3", SHA256Source: "computed"},
		{Name: "tokenizer.json", SizeBytes: 711494, SHA256: "8b79639ec74b46604e730f505186eaafb1006d2fd00f2c4930d168bb7f894680", SHA256Source: "computed"},
		{Name: "tokenizer_config.json", SizeBytes: 1221, SHA256: "1f92c93d2e31974acffab86d48e80a9357acb18c68346c5472ef1d12c72d5d77", SHA256Source: "computed"},
		{Name: "vocab.txt", SizeBytes: 231508, SHA256: "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3", SHA256Source: "computed"},
	},
}

// DefaultClassifier is the default local inspection model: a
// BERT-base classifier fine-tuned for web-attack detection
// (~110M parameters, 5 labels: benign/sqli/xss/cmdi/
// path_traversal per the pinned config.json), intended to run on
// CPU via an ONNX export we produce from the pinned upstream
// safetensors — upstream publishes no ONNX file (see
// DefaultClassifierPin).
//
// Estimates: ~439 MB download (the pinned upstream snapshot is
// exactly 438,918,408 bytes; a quantized ONNX export would be
// smaller, but none exists yet, so the estimate tracks the real
// artifact), ~700 MB resident memory (FP32 weights alone are
// ~438 MB, plus runtime and activations), capped at 1 CPU core,
// tens to hundreds of milliseconds per inference. All figures are
// estimates to re-measure on target hardware, not promises; the
// earlier ~100 MB / ~300 MB figures assumed a quantized ONNX
// export that upstream does not provide.
var DefaultClassifier = ModelSpec{
	Name:    "bert-base-uncased-webattack",
	Version: "unpinned", // upstream snapshot pinned in DefaultClassifierPin; no runnable artifact pinned yet
	URL:     "https://huggingface.co/xxhama/bert-base-uncased-webattack",
	// TODO(pin): SHA256 of the runnable (ONNX) artifact once it
	// exists. Empty on purpose so Download fails closed; do not
	// fill in the safetensors hash here — that would fetch an
	// artifact the engine cannot run, without its companions.
	SHA256: "",
	// TODO(pin): exact byte size of the runnable artifact. Zero
	// means not pinned; exact upstream sizes live in
	// DefaultClassifierPin, the estimate in Resources.
	SizeBytes: 0,
	License:   "Apache-2.0",
	// Intended local name of the ONNX artifact. The upstream
	// weights file is model.safetensors; never rename safetensors
	// bytes to this name and call it ONNX.
	FileName: "bert-base-uncased-webattack.onnx",
	Resources: ResourceEstimate{
		DownloadMB: 439, // estimate: pinned upstream snapshot is 438,918,408 bytes
		MemoryMB:   700, // estimate: ~438 MB FP32 weights + runtime + activations
		CPUCores:   1,   // hard budget: never starve the proxy
		LatencyMS:  "tens to hundreds of milliseconds per inference (estimate, CPU, 1 core)",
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
