# Local model engine (internal/localmodel)

Status: **engine wired in behind the opt-in build tag
`yingshield_ort`** (`engine_ort.go`, via
`github.com/yalue/onnxruntime_go`). The default build
(`engine_none.go`) contains no cgo and no ONNX dependency, keeps
the `CGO_ENABLED=0` single static binary, and
`Provider.Classify` returns `ErrEngineUnavailable` there.
`NewOrHeuristic` is the degradation entry point: whenever a real
model cannot run (no tag, no model, no vocab, missing/unloadable
shared library or model), it returns the heuristic provider with
"not an AI model; degraded: <reason>" baked into its `Name()` and
every `Verdict.Reason`. Heuristic output is never presented as
model output.

Verified 2026-12-30: default `go test ./internal/localmodel/`
green (incl. `-race`); tag build compiles/vets/tests green
against onnxruntime_go v1.38.1; real inference end-to-end with
Microsoft ONNX Runtime 1.31.0 `libonnxruntime.so.1.31.0`
(linux/amd64) on a tiny BERT-shaped ONNX graph
(input_ids/attention_mask/token_type_ids -> logits) via
`TestORTRealInference` env-gated test.

Update 2026-12-31: the real default classifier now runs. Upstream
xxhama/bert-base-uncased-webattack (Apache-2.0, pinned revision
856ac73d) ships only FP32 safetensors, so we exported it to ONNX
ourselves (`scripts/export-bert-onnx.py`, hand-built graph, no
torch; FP32 output verified against an independent NumPy BERT
forward, max logits diff 1.4e-6) and applied INT8 dynamic
quantization to the MatMul weights. Pinned artifact
(`internal/modeldl` DefaultClassifier): 181,454,871 bytes, SHA256
0f46ae7f8a9c7cfef113ac46c1aa437558b3b08fd3212657e652968013b8fa04.
Measured on a shared 1.5-CPU VM, 1 inference thread: ~40 ms at
seq 64, ~126 ms at seq 190, ~319 MB peak process RSS including
the runtime. Sample verdicts (benign/sqli/xss/cmdi/path_traversal)
all correct through both Python ORT and the Go engine
(`TestORTRealInference` with the real model: sqli p=1.000).
Remaining gap: the artifact is not hosted at a public URL yet, so
model download stays fail-closed; operators place the artifact +
vocab.txt manually (hash-verified against the pin).

## Build / run (opt-in)

```sh
go get github.com/yalue/onnxruntime_go@v1.38.1   # one-time, adds the require to go.mod
CGO_ENABLED=1 go build -tags yingshield_ort ./...
```

The tag build additionally needs, at runtime: a version-matched
ONNX Runtime shared library (path via `Options.SharedLibraryPath`
or `ONNXRUNTIME_SHARED_LIBRARY_PATH`; engine creation fails
loudly if unset/missing — no guessing), the model `.onnx`, and
its `vocab.txt` (`Options.VocabPath`). `Provider.New` loads the
library and creates the session eagerly so misconfiguration is a
startup error. Session: intra-op threads =
`Options.IntraOpThreads` (default 1, the one-core budget),
inter-op threads pinned to 1, sequential execution mode, graph
optimization EnableAll, CPU execution provider only; plus the
package semaphore admitting exactly one in-flight inference.
Model inputs are discovered from the graph: `input_ids` required,
`attention_mask`/`token_type_ids` fed when declared, any other
declared input is a startup error. Output: `Options.OutputName`,
else `logits`, else first float tensor output. `Provider.Close`
destroys the session; the process-global runtime environment is
left initialized for other providers.

## Tokenizer

Pure Go, own implementation, no third-party code or dependency
(`tokenizer.go`): BERT-uncased basic tokenization (lowercase,
accent strip, CJK isolation, punctuation split) + greedy
longest-match WordPiece with `##` continuations, `[UNK]` for
uncoverable/overlong words, `[CLS] ... [SEP]` wrapping with
truncation. The only artifact is the model's `vocab.txt` (one
token per line, id = line number), shipped/downloaded with the
model, never embedded. Subset limits: no sentence-pair encoding,
no added-token trie beyond the special tokens, accent folding
covers Latin-1/Latin Extended-A (not full Unicode NFD).

## Dependency licenses (checked 2026-12-30)

| Dependency | Version | License | Notes |
|---|---|---|---|
| `github.com/yalue/onnxruntime_go` (Nathan Otterness, https://github.com/yalue/onnxruntime_go) | v1.38.1 | MIT (LICENSE in module: Copyright (c) 2023 Nathan Otterness) | Zero transitive Go dependencies (its go.mod requires nothing). cgo dlopen shim; headers pin ORT C API 1.31.0. Only imported under `yingshield_ort`, so default-build binaries contain none of it. Attribution/credits entry required when shipping tag builds. |
| Microsoft ONNX Runtime (https://github.com/microsoft/onnxruntime) | 1.31.0 (must match binding headers) | MIT (Copyright (c) Microsoft Corporation) | Native shared library shipped beside the binary in tag builds (~29MB linux/amd64 `libonnxruntime.so.1.31.0`, measured); its release `ThirdPartyNotices.txt` must ship with it. Never embedded/downloaded silently. |
| BERT vocab/model checkpoint | xxhama/bert-base-uncased-webattack @ 856ac73d, our INT8 ONNX export | Apache-2.0 (model card; base google-bert/bert-base-uncased Apache-2.0) | Upstream has no LICENSE file: redistribution must ship Apache-2.0 text + attribution (credits page). |
| Tokenizer | in-tree | AGPL-3.0 (own code) | No third-party tokenizer library. |

Both MIT dependencies are compatible with AGPL-3.0 CE and with
the commercial edition, provided copyright/license notices are
preserved (credits page + shipped notices).

## Requirements

- Default model: BERT-class sequence classifier, ~110M parameters,
  ONNX artifact ~100MB (fp32; int8 quantization would shrink this
  roughly 4x — estimate, to be measured on the chosen checkpoint),
  downloaded separately, never embedded in the binary.
- Synchronous inference on the request path, CPU only, **one core**
  budget: exactly one in-flight inference (semaphore in this
  package) and engine intra-op threads = 1.
- Optional later: Qwen2.5-0.5B GGUF for asynchronous deep
  inspection (llama.cpp family, not ONNX — separate engine decision).
- YingShield CE is AGPL-3.0 with a commercial edition; every
  integrated third-party project must be listed on the
  attribution/credits page with author and repository, and
  non-commercial-license models are excluded.

## Options

| Option | License | cgo / native lib | Maturity | Performance | Verdict |
|---|---|---|---|---|---|
| `github.com/yalue/onnxruntime_go` + Microsoft ONNX Runtime | MIT + MIT | cgo required; `libonnxruntime.so` dlopen'd at runtime via `SetSharedLibraryPath`; binding is pinned to a specific ORT C-API header version, shared lib must match | Actively maintained, widely used, cross-platform (incl. Windows) | Fastest CPU option; hand-tuned kernels, graph optimizations, int8 quantization support | **Recommended engine**, behind an opt-in build tag |
| `github.com/knights-analytics/hugot` (pure-Go backend via GoMLX) | Apache-2.0 (GoMLX also Apache-2.0) | No cgo for the Go backend; ORT/XLA backends are build-tag opt-ins | Active, production use at Knights Analytics; large dependency tree (gomlx, onnx-gomlx, go-huggingface, …) | Upstream: Go backend is for "simpler workloads"/smaller models, ~5x slower than its XLA backend on average models; recommends a C backend when performance matters | Fallback candidate if single static binary is mandatory; must benchmark BERT@seq256/1-core before committing |
| `github.com/gomlx/onnx-gomlx` direct | Apache-2.0 | No cgo with Go backend | Self-described experimental / under development | Same GoMLX backend as hugot | Prefer hugot's pipeline layer over using this raw |
| `github.com/AdvancedClimateSystems/gonnx` | Apache-2.0 | Pure Go | Unmaintained since 2021 | ~8x slower than ONNX Runtime on a BERT-based sentence encoder (measured by GoMLX project) | Rejected: stale + slow |
| `github.com/oramasearch/onnx-go` (revival of owulveryck/onnx-go) | MIT | Pure Go | Revived 2024 after archival; partial ONNX op coverage, experimental API | CPU only, same class as gonnx | Rejected for now: op coverage risk for a BERT graph |
| Hand-rolled BERT forward pass in pure Go | n/a (own code) | No | We would own correctness + performance | Naive matmul without SIMD/BLAS is far behind ORT; Go `simd` is still experimental (`GOEXPERIMENT=simd`) | Rejected: reinventing a runtime |
| Sidecar process (llama-server / LocalAI / Ollama over HTTP) | varies (llama.cpp MIT) | Separate process | Mature | Extra hop + process management; breaks single-binary deployment story | Rejected for the synchronous BERT path; plausible for the async GGUF path |

## Why onnxruntime_go is opt-in, not default

1. **It breaks the current build contract.** The repo builds with
   `CGO_ENABLED=0` into a single static binary. `onnxruntime_go`'s
   dlopen shim is a cgo file on every platform, so `CGO_ENABLED=0`
   builds fail outright, and deployment gains a version-matched
   `libonnxruntime.so` (~tens of MB — estimate; exact size depends
   on the ORT release/build) that must ship next to the binary and
   be upgraded in lockstep with the binding's pinned headers.
2. **Distribution is the bottleneck.** CE users install one binary
   today. Making the default build require a native library and a
   ~100MB model download before the WAF even starts would hurt
   adoption; the AI layer must be opt-in and degrade honestly
   (rules + heuristic) when absent.
3. **No model exists yet.** There is no trained/fine-tuned YingShield
   classifier checkpoint to run. The engine seam is now wired and
   verified against a synthetic BERT-shaped graph, but product
   claims wait for the real checkpoint, its training data
   rendering (`Input.Text()`), and its license.

## Integration shape (implemented)

- `engine_ort.go` (`//go:build yingshield_ort`) implements the
  unexported `engine` interface via `onnxruntime_go`;
  `engine_none.go` keeps the default build dependency-free.
  `EngineCompiledIn()` / `Provider.EngineAvailable()` expose the
  state for status surfaces.
- Inputs `input_ids` (+ `attention_mask`/`token_type_ids` when
  declared), int64 batch=1, from the in-tree WordPiece tokenizer;
  output logits -> softmax -> attack probability in
  `Provider.Classify`. For the candidate five-label head
  (benign/sqli/xss/cmdi/path_traversal) the attack probability is
  the sum of the non-benign softmax probabilities, with the most
  probable attack class as the category; binary label sets keep
  the malicious/last-label rule (see `attackProbability`).
- Release packaging: ORT-enabled builds ship `libonnxruntime`
  beside the binary with MIT license + `ThirdPartyNotices.txt` +
  attribution entry; model + `vocab.txt` are downloaded on
  operator opt-in with checksum verification, never silently.
- Still to do before product claims: benchmark on a 1-core-capped
  container — BERT-base seq 128/256 latency and RSS, fp32 vs
  int8 — on the real checkpoint; re-evaluate hugot's pure-Go
  backend with the same harness if a static binary with real
  inference becomes mandatory. All latency/memory numbers in
  product docs must be labelled estimates until then.

## Model licensing notes

- BERT (Google) checkpoints: Apache-2.0. Fine-tuned derivatives keep
  attribution obligations; record the exact checkpoint + author on
  the credits page.
- Qwen2.5-0.5B: Apache-2.0 (verify against the exact checkpoint
  card at integration time).
- Any candidate model with a non-commercial or research-only
  license is excluded outright, however good its benchmark looks.

## Sources

- Go wiki, AI page: https://go.dev/wiki/AI (onnxruntime_go, hugot,
  GoMLX, yzma listings)
- yalue/onnxruntime_go README (MIT; cgo + shared-library
  requirements, header-version pinning)
- knights-analytics/hugot README (Apache-2.0; three backends,
  pure-Go backend positioning)
- gomlx/onnx-gomlx README (Apache-2.0; gonnx ~8x figure,
  experimental status)
- oramasearch/onnx-go README (MIT; partial spec, experimental API)
- AdvancedClimateSystems/gonnx (Apache-2.0; last updated 2021)
