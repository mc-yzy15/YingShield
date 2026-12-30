# Local model engine selection (internal/localmodel)

Status: **no engine is compiled in yet.** `Provider.Classify` returns
`ErrEngineUnavailable`; `HeuristicProvider` is the labelled no-model
fallback. This file records the survey behind that decision so the
engine can be wired in without re-litigating it. Surveyed 2026-12-30
against upstream repositories/docs. No dependency was added to
`go.mod` for this stage.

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

## Why not just take onnxruntime_go now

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
   classifier checkpoint to run. Wiring an engine before the model,
   its training data rendering (`Input.Text()`), and its license are
   settled would be scaffolding around a guess.

## Planned integration shape

- New file(s) in this package behind `//go:build yingshield_ort`
  implementing the unexported `engine` interface via
  `onnxruntime_go`; the default build keeps `eng == nil` and the
  honest `ErrEngineUnavailable`.
- Session options: `intra_op_num_threads = Options.IntraOpThreads`
  (default 1), `inter_op_num_threads = 1`, graph optimization on,
  CPU execution provider only.
- Inputs `input_ids` + `attention_mask` (int64, batch=1) from this
  package's WordPiece tokenizer; output logits → softmax → attack
  probability (already implemented in `Provider.Classify`).
- Release packaging: ORT-enabled builds ship `libonnxruntime.so`
  beside the binary with its MIT license + attribution entry;
  model + `vocab.txt` are downloaded on operator opt-in with
  checksum verification, never silently.
- Before committing: benchmark on a 1-core-capped container —
  BERT-base seq 128/256 latency and RSS, fp32 vs int8 — and
  re-evaluate hugot's pure-Go backend with the same harness. All
  latency/memory numbers in product docs must be labelled estimates
  until measured on the real checkpoint.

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
