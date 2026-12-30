# YingShield Roadmap — 路线图

[README](README.md) | [简体中文 README](README-ZH.md)

This roadmap covers the open-source Community Edition in this
repository: what works today, what is being worked on next, and
what is a longer-term goal. It is a statement of direction, not a
schedule — items move between horizons as evidence comes in, and
no dates are promised.

For what works right now, the status table in
[README.md](README.md#status-v01) is authoritative. When this
roadmap and the status table differ, trust the status table.

**Status legend:** ✅ done / 🚧 in progress / 📋 planned /
🔭 longer-term goal. "Done" means implemented and covered by the
repository's tests; it does not mean production-hardened — see
real-traffic validation below.

## Principles — 原则

- **Defend against AI-automated probing, scanning, and attacks**,
  including exploitation paths through unknown (0-day)
  vulnerabilities, by watching the behavior chain — not only by
  matching static rules. AI API abuse is one scenario, not the
  main purpose.
- **Safe defaults for any website.** The default ruleset is a
  filtered, high-confidence subset, so installing YingShield with
  default settings protects a site without breaking it.
- **Honest degradation.** When a component is unavailable (for
  example the local model), YingShield says so in its output and
  falls back to rules and heuristics. Heuristic output is never
  presented as model output, and estimates are labelled as
  estimates until measured.
- **Self-hosted and source-only.** You download the source,
  compile it yourself, and run a single binary; request data does
  not leave your server. No prebuilt binaries and no official
  prebuilt image are provided.
- **No telemetry.** Updates, when they exist, are pull-based and
  carry no site or traffic information.

## Done — 已完成

Early development: the current state is a **v0.1 skeleton, not
production-ready yet**.

- ✅ **v0.1 skeleton** — Go reverse proxy routing by Host to
  upstreams, with streaming passthrough, rate limiting (token
  bucket, per-IP and per-IP+path), an event log, coarse
  protection-level presets (low / medium / high / under attack),
  and scope limits (1 zone, up to 10 hostnames; over-limit
  creations are rejected individually with a warning and existing
  protection is never dropped because of a limit).
- ✅ **OWASP CRS 4.32.0 filtered subset** — **124 rules** wired in
  alongside the original base ruleset (sensitive files, path
  traversal, scanner user-agents, etc.), plus request-body
  inspection (body prefix, 64 KiB default / 1 MiB max, restored in
  full for the upstream). On a small in-house corpus (63 attack +
  62 benign requests): 42/63 blocked directly (66.7%), 17 more
  score-only, 4 missed, 0/62 benign false positives. That sample
  is small and not representative of real traffic. See
  [docs/CRS-COVERAGE.md](docs/CRS-COVERAGE.md).
- ✅ **AI defense wiring** — API endpoint inventory (OpenAPI import
  plus endpoints learned from real traffic, including undocumented
  shadow APIs), request classification (static assets pass by
  default; known APIs are checked against the inventory and the
  rules; unknown, API-shaped, or otherwise weird requests
  escalate), and the AI inspection module (budget, verdict cache,
  fail modes) in the pipeline. The local inference engine sits
  behind the opt-in build tag `yingshield_ort` (ONNX Runtime via
  cgo); the default build has no cgo/ONNX dependency and local
  mode runs a clearly labelled heuristic fallback. See
  [docs/AI-DEFENSE.md](docs/AI-DEFENSE.md).
- ✅ **Management panel** — read-only stats, events, and
  open-source credits pages, embedded in the binary, following
  Apple Design (HIG) conventions and adapting to system light/dark
  appearance; `panel_token` bearer authentication is wired in for
  use beyond loopback.
- ✅ **Proxy hardening** — slowloris bounds, bounded gzip
  decompression for inspection, body-size guards, and adversarial
  review fixes across modules. See
  [docs/HARDENING.md](docs/HARDENING.md).
- ✅ **Original proof-of-work human verification** — fully
  self-hosted, signed challenges with single-use redemption,
  replay protection, and a host-bound cookie. ALTCHA, Cap, and
  Anubis are design references only; their code is not integrated.
  See [docs/CHALLENGE-DESIGN.md](docs/CHALLENGE-DESIGN.md).

## Next — 进行中与下一步

In rough priority order. Each item states what is missing today,
so progress can be checked against the README status table.

- 🚧 **Local model: ONNX export and download enablement.** A
  candidate model snapshot is pinned, but upstream ships FP32
  safetensors only and no ONNX file, so **model download is not
  enabled** and no real classifier checkpoint is running yet. Next
  steps: export ONNX from the pinned weights, re-pin the exported
  artifact with checksums, enable opt-in download with
  verification, and measure latency/memory on the real checkpoint
  (current figures — roughly 439 MB download / 700 MB memory —
  are estimates, not measurements). See
  [docs/MODEL-SELECTION.md](docs/MODEL-SELECTION.md).
- 🚧 **Behavior-chain tuning.** Basic signals are implemented but
  not tuned on real traffic, and post-response chain feedback is
  implemented but not yet wired into the main entrypoint. Wiring
  it in and tuning thresholds needs the validation data below.
- 📋 **TLS / ACME.** Plain HTTP only today; terminate TLS in a
  front proxy. Native TLS termination with automatic certificates
  (ACME) is planned so YingShield can sit directly in front of a
  site.
- 📋 **Persistence.** Events live in an in-memory ring buffer and
  are cleared on restart; configuration changes need a file edit
  plus a restart. Durable event/config storage across restarts is
  planned.
- 📋 **Signed rule update channel.** Rules are embedded in the
  source today; there is no update channel yet. The design —
  signed rule packs, pull-based fetching with no telemetry,
  atomic activation, rollback, and offline import through the
  same verification path — is written up in
  [docs/RULE-UPDATE-CHANNEL.md](docs/RULE-UPDATE-CHANNEL.md) and
  is not yet implemented. Fast virtual patching for 0-days is the
  goal once the channel exists.
- 📋 **Full Public Suffix List decision.** Zone detection uses a
  built-in suffix subset (214 two-level public suffixes); unlisted
  multi-level suffixes fall back to a last-two-labels rule. Whether
  and when to adopt the full PSL — the research recommends a
  pinned, vendored data file with an in-tree parser, introduced
  before a formal release or when a real domain hits an unlisted
  suffix — is an open decision. See
  [docs/PSL-RESEARCH.md](docs/PSL-RESEARCH.md).
- 📋 **Real-traffic validation.** The CRS corpus numbers and
  behavior-chain signals come from small in-house samples.
  Validating false-positive and detection rates against realistic
  traffic, and publishing the methodology and results, is required
  before any production-readiness claim.
- 📋 **Smaller known gaps** — browser-environment (automated
  browser fingerprint) detection above the proof-of-work
  challenge; zone subdomain auto-protection (hostnames must
  currently be listed individually, unlisted hosts get 404);
  per-item protection switches beyond today's coarse presets.

## Later — 更长期目标

Direction only; no design is settled and nothing here is
scheduled.

- 🔭 **Clustering / multi-node operation** — running several
  YingShield nodes with shared state (events, learned endpoints,
  rate-limit and behavior-chain signals) so protection holds up
  behind load balancers and across machines.
- 🔭 **Threat intelligence** — sharing and consuming attack
  indicators (for example probing patterns and scanner
  fingerprints) in a privacy-preserving way, consistent with the
  no-telemetry principle: nothing about a protected site or its
  traffic leaves the operator's server.
- 🔭 **Deeper AI inspection** — beyond the local small classifier,
  asynchronous deep inspection of escalated requests, evaluated
  against measured cost and latency before any commitment.

## Branch model — 分支模型

YingShield uses two branches; [docs/BRANCHING.md](docs/BRANCHING.md)
is the authoritative description.

| Branch | Role | Who should use it |
| --- | --- | --- |
| `master` (mainline) | Stable line. Major versions are released from here, and urgent hotfixes are merged here directly. | Everyone running YingShield; this is the default branch when you clone. |
| `dev` (development) | Integration line for the next version; beta / test versions live here before promotion to mainline. | Testers and contributors. Expect breakage; do not run it as your only line of defense. |

There are no long-lived release branches: a release is a tag
(`vX.Y.Z`) on `master`. Roadmap items land on `dev` first and reach
`master` through release preparation; hotfixes branch from
`master`, merge back directly, and are back-merged into `dev`.
Both branches are source-only and self-compiled the same way.

## Contributing — 参与

Bug reports, false-positive reports with a reproducible request,
and corpus contributions are the most useful input right now —
they feed directly into real-traffic validation. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## 中文摘要

本路线图只覆盖本仓库的开源社区版：已完成 v0.1 骨架、OWASP CRS
4.32.0 筛选子集（124 条）、AI 防御的端点清单 / 请求分类 / AI
检查接线、遵循 Apple Design 的管理面板与代理加固；当前仍是早期
开发阶段，**尚未达到生产就绪**。下一步包括本地模型 ONNX 导出与
下载启用（目前下载未启用、默认构建为明确标注的启发式回退）、
TLS/ACME、持久化、签名规则更新通道、全量 Public Suffix List
是否引入的决策，以及真实流量验证。集群与威胁情报是更长期目标，
尚无定案设计与排期。分支模型：`master` 为主线（大版本与热修复），
`dev` 为开发线（beta / 测试）；两条线均为源码分发、自行编译。
判断「今天能用什么」以 [README.md](README.md) 的状态表为准。
