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
- **Conservative defaults.** The default ruleset uses a filtered,
  high-confidence subset. Check for false positives before deployment.
- **Honest degradation.** When a component is unavailable (for
  example the local model), YingShield says so in its output and
  falls back to rules and heuristics. Heuristic output is never
  presented as model output, and estimates are labelled as
  estimates until measured.
- **Self-hosted and source-only.** You download the source,
  compile it yourself, and run a single binary. The default local
  inspection path does not send requests off-host; online Geo is opt-in. No prebuilt binaries and no official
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
- ✅ **OWASP CRS 4.32.0 filtered subset** — **149 rules** wired in
  alongside the original base ruleset (sensitive files, path
  traversal, scanner user-agents, etc.), plus request-body
  inspection (body prefix, 64 KiB default / 1 MiB max, restored in
  full for the upstream). On a small in-house corpus (63 attack +
  62 benign requests): 51/63 blocked directly (81.0%), 10 more
  score-only, 2 missed, 0/62 benign false positives. That sample
  is small and not representative of real traffic. See
  [docs/CRS-COVERAGE.md](docs/CRS-COVERAGE.md).
- ✅ **AI defense wiring** — traffic-learned endpoint inventory with
  probation, classification, schema validation, inspection budget and
  cache, and post-response behavior feedback. OpenAPI import has no user
  entry point. See [AI defense](docs/AI-DEFENSE.md).
- ✅ **Local INT8 classifier** — pinned ONNX and vocabulary with GitHub
  `model` release URLs; the model is about 181 MB. Opt-in `yingshield_ort`
  builds run it with manually installed files and ONNX Runtime; default
  local mode uses a labelled heuristic. Shared VM measurements: ~320 MB
  peak process RSS (Python/ORT), ~40 ms at sequence length 64.
- ✅ **Management panel** — authenticated stats, events, AI, endpoints,
  Geo and certificates; coarse config edits are saved atomically and
  take effect on restart. Also supports certificate requests and nginx
  migration previews.
- ✅ **TLS / ACME** — HTTP-01 with Let's Encrypt (including staging) or
  ZeroSSL; native HTTPS, TLS 1.3 defaults and HSTS. DNS-01 and directly
  loading operator-supplied server certificates remain unsupported.
- ✅ **Attack map and trusted proxies** — offline Geo with an
  operator-supplied DB-IP Lite CSV, opt-in online Geo, and client-IP
  attribution through trusted hops and CIDRs.
- ✅ **nginx migration and proxy semantics** — preview then generate a
  config, including upstream pools, locations, caching and access
  controls. Workarounds and unsupported directives need manual review;
  failover is passive. See [migration guide](docs/NGINX-MIGRATION.md).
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

- 🚧 **Model download integration.** Connect the existing downloader
  to a user-facing path; add coordinated download and verification for
  ONNX + vocab, startup verification for manually installed files, and
  exercise update/rollback. The pinned URL does not enable automatic download.
  See [model selection](docs/MODEL-SELECTION.md).
- 🚧 **Behavior-chain tuning.** Post-response feedback is wired; real
  traffic validation and threshold calibration are still needed.
- 📋 **Persistence.** Panel config is saved to disk, but events, stats
  and runtime defense state are still in memory and reset on restart.
- 🚧 **Signed rule update channel.** The offline core verifies, self-tests,
  imports, canaries and rolls back signed CE packages. Online distribution,
  key delegation and automated rollback remain future work; see the
  [rule update design](docs/RULE-UPDATE-CHANNEL.md).
- 🚧 **Full Public Suffix List.** `psl_file` supports official snapshots,
  including wildcard, exception and private rules. The built-in subset is
  unchanged when no file is supplied; shipping a pinned snapshot is pending.
- ✅ **Browser and upstream signals.** Opt-in browser capability/automation
  bits affect PoW. Active probes combine with passive failover; results are
  visible in the panel. Real browser and production traffic validation remains open.
- 📋 **Real-traffic validation.** Neither the repository corpus nor the
  experiments below validate production traffic. Measure effects on real
  sites and browsers before claiming production readiness.
- **Zone scope.** Community routes exact configured Host names only;
  unlisted names get 404, including subdomains. Wildcard routing is commercial.
- 📋 **Deferred in this batch:** HTTP/3, clustering, threat intelligence,
  CRS PL tiering and real-traffic validation need external prerequisites or decisions.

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
- 🔭 **Deeper AI inspection (small-llm deferred)** — beyond the local classifier,
  asynchronous deep inspection of escalated requests, evaluated
  against measured cost and latency before any commitment.

## Experimental results — 实验口径

The Dec 31 lab reports used 1,676 SecLists-derived attack cases and 522
benign cases (including synthesized requests). The `medium` pipeline
counted both blocks and challenges as interceptions: baseline **66.2%**,
round one **86.1%** (131 CRS rules), and round two **97.3%** (149 rules;
1,630/1,676 = 1,390 blocks + 240 challenges). Round two blocked **0/522**
benign cases but challenged **115/522** on cold start; after endpoint
probation warmed up, benign challenges in that experiment fell to zero.

On the **131-rule** baseline, a separate INT8 ONNX run went from **86.1%**
with heuristics to **91.83%** (1,539/1,676); the benign results did not
change. The **149-rule + INT8** combination was not tested in these
reports. The **98.8%** cloud figure was an extrapolation from 46 missed
attack cases and a 30-case benign sample, not an end-to-end result. None
of these figures is a real-traffic rate or supports a 99% claim.

## Branch model — 分支模型

`master` is the only current development line and has no versioned
release. `dev` is planned, not established. See [branching](docs/BRANCHING.md)
for the current contribution flow and the proposed release flow.

## Contributing — 参与

Bug reports, false-positive reports with a reproducible request,
and corpus contributions are the most useful input right now —
they feed directly into real-traffic validation. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## 中文摘要

本路线图覆盖开源社区版。已完成：149 条 CRS 子集、请求体检查、
端点学习和校验、post-response 接线、INT8 模型钉版与可选构建、
面板可写、TLS/ACME、Geo、可信代理、nginx 迁移及代理语义。
本批新增可选浏览器信号、主动探活、离线签名规则灰度/回滚及全量
PSL 文件加载（未附快照）。社区版未列出的 Host 返回 404；small-llm
仅为推迟的研究候选。HTTP/3、集群、威胁情报、PL 分级和真实流量
验证不在本批；项目尚未达到生产就绪。

仓库语料：原创规则 + CRS 直接拦截 51/63（81.0%）。实验室样本：
1,676 条 SecLists 衍生攻击、522 条含合成请求的合法样本；`medium`
全管线二轮为 97.3%（拦截含 block 与 challenge），合法请求 0 条 block、
冷启动 115 条 challenge。131 条规则基线上真模型从启发式 86.1% 提到
91.83%，不能与二轮结果横加；149 条 + 真模型未在该实验实测。
云端 98.8% 仅是抽样外推。以上不是 99% 或真实流量拦截率。

`master` 是当前未发布的开发主线；`dev` 计划中、尚未建立。
今天可用的能力见 [README-ZH.md](README-ZH.md#状态v01)。
