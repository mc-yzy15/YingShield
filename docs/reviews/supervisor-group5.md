# 监督审查 group5（2026-12-30）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

监督 Agent 只审查、不写生产代码。本报告是本次唯一写入文件；
worker 文档与代码均未改动。审查时工作区有大量并发未跟踪文件
（AI 相关新包/文档在审查过程中陆续落地），结论以审查时点为准。

## 结论速览

| 对象 | 判定 |
|---|---|
| `docs/DEPLOYMENT-AI.md` | **有条件合格（打回小修 1 处）** |
| `docs/reviews/license-credits-audit.md` | **合格** |
| 阶段一集成提交 `6a7e9e6` 的宣称数字 | **属实**（推送状态有一处需纠正口径，见 §3.4） |

## 1. docs/DEPLOYMENT-AI.md — 有条件合格，打回小修 1 处

### 合格面（抽查属实）

- **未接线如实标注**（最重要一条）：开篇状态提醒 + §10 未接线清单
  明说 AI 组件存在但未进二进制、今天实际运行的是规则+CRS 子集+
  行为链+限流+PoW。核实：`cmd/yingshield/main.go` 与
  `internal/pipeline/` 无 aicheck/classify/endpoint/localmodel/
  cloudmodel/modeldl 引用；主 `Config` 无 `ai` 字段且
  `internal/config/config.go:149` `DisallowUnknownFields()`，
  文档警告「现在写 ai 字段会启动失败」属实。
- **配置形态与代码一致**：`internal/config/ai.go` 的
  `AIDefenseConfig`/`DefaultAIDefense`（enabled=true、mode=local、
  classifier、endpoint_discovery=true、unknown_api_policy=challenge）
  与 §2 表逐项吻合。
- **硬规则口径正确**：云端只能瀛光 AI 提供、无自定义端点字段、
  自带模型仅 Enterprise 洽谈。核实：`internal/cloudmodel`
  `vendorEndpoint = "https://ai.example.invalid/..."` 占位符、
  `ErrCustomEndpointForbidden`、`EnterpriseBYOModel` 门控均如文档所述，
  占位地址未被写成可用通道。
- **模型未钉版如实**：`internal/modeldl/candidates.go` 两候选均
  `Version: "unpinned"`、无 SHA256，下载器 fail-closed
  （`ErrMissingSHA256`）；2 GiB 上限（`DefaultMaxDownloadBytes = 2<<30`）、
  目录 0755/文件 0644（modeldl.go:268,367）与 §3 所述一致，
  且文档明确建议收紧权限、不用未验证下载逃生口。
- **资源数字全部标注预估**：§4 表头与正文反复声明「预估、非实测、
  不要对客户承诺」；1 核上限、~100 MB/~300 MB 与
  `DefaultAIDefense` 注释口径一致。符合 Smith「资源预估必须显式标注」。
- **不可用行为与代码一致**：预算 60/min、缓存 5min/4096、超时 3s
  （aicheck.go:142-145）；YS-AI-001..005 与计分 90/60/≤40/10/50/10
  （aicheck.go:130-134）与 §8 表吻合；无 fail-block、benign 不减分、
  启发式兜底标注 `localmodel:heuristic (not an AI model)` 均属实；
  本地引擎未接入返回 `ErrEngineUnavailable` 属实。
- 观察期（score→challenge→稳态）、三档回滚、key 保管（0600/吊销）
  齐全，且每节都带「当前版本提醒」防误读为已交付。

### 打回小修（1 处时效性事实错误）

- §10「请求分类与端点清单」行称
  「`internal/classify`、`internal/endpoint` 目录尚为空」——
  审查时点两目录已有实现与测试
  （classify.go/schema.go、endpoint.go/openapi.go/apishape.go，
  12:56–12:58 并发落地）。「触发器未接线」仍属实，但「目录为空」
  已不成立，须改成「模块已实现、未接线」一类表述；开篇组件清单
  也未列 classify/endpoint，建议一并补。改完这一处即合格，
  无需重审全文。

## 2. docs/reviews/license-credits-audit.md — 合格

抽查全部属实：

- `go.mod` 仅 module + go 1.27，零第三方依赖、无 go.sum/vendor（§4 属实）。
- F1：`internal/crsdata/crsdata.go:18` 只 `go:embed rules.json`，
  `LICENSE.crs`/AGPL `LICENSE`/`THIRD_PARTY_NOTICES.md` 未嵌入；
  Dockerfile 运行时 scratch、只拷二进制+CA 证书、label
  `licenses="AGPL-3.0"`——二进制/镜像不带许可证全文的判断成立，
  是本审计最有价值的发现。
- F9/F10：`docs/ALTCHA-INTEGRATION.md` 文件名与「原创 PoW、仅参照」
  内容冲突属实（文件头已更名声明）；`docs/CHALLENGE-DESIGN.md:6`
  「设计/代码参照对象」措辞属实。
- F11：README/Dockerfile/`internal/plugin` 均写已弃用的 `AGPL-3.0`
  SPDX 标识属实。
- 三处致谢核心口径一致（CRS 唯一实际使用、4.32.0、Apache-2.0、
  筛选子集标注修改；ALTCHA/Cap/Anubis 仅参照原创实现）与 §3
  复核结果吻合；F2 双授权权利链（无 CLA/DCO/版权行）、F5 钉版
  散落多处无一致性校验、F8 模型候选未进致谢体系，均为真实缺口，
  分级与修复顺序合理。未发现把参照写成整合、或夸大合规的表述。

## 3. 阶段一集成提交 6a7e9e6 复核 — 数字属实

`git show --stat 6a7e9e6`：43 文件、+14750/-73，提交信息与
宣称一致。逐项独立复算：

### 3.1 CRS 子集 124 条 — 属实

- `internal/crsdata/rules.json` 顶层数组 **124 条，ID 全部唯一**
  （脚本计数+去重），另含 8 条嵌套 chain 子规则。
- `docs/CRS-IMPORT-REPORT.md` 对账：按文件收录表求和 **124**、
  总数求和 **401**；排除清单逐条 **277 行、ID 唯一**；
  124+277=401 ✓；不支持构造统计逐项求和 **1105** 与报告头一致 ✓。

### 3.2 语料数字 66.7% / 误报 0 — 属实（本机重跑）

`go test ./tests/crs/ -count=1 -v` 全部 PASS，输出与宣称逐字吻合：

- 原创+CRS：63 攻击拦截 **42（66.7%）**、仅计分 17、漏检 4；
  62 合法**误报 0**。
- CRS 单独：29/63（46.0%）、计分 24、漏检 10、误报 0。
- 仅原创基线：24/63（**38.1%**）、误报 0。

### 3.3 致谢 4.32.0 — 属实

`docs/CREDITS.md`、`THIRD_PARTY_NOTICES.md`、面板
`internal/panel/panel.go:341` 三处均记 OWASP CRS 4.32.0
（2026-12-22、Apache-2.0、筛选子集非完整 CRS、标注修改）。

### 3.4 推送未发生 — 6a7e9e6 属实，但口径需纠正

- `git ls-remote origin master` = `c296a32`，**6a7e9e6 不在远端**，
  「本地 commit、未推送」对该提交属实 ✓。
- 但本地 `origin/master` 跟踪引用停在 `eb5207c`（未 fetch），
  `git status` 显示 ahead 3 是过期信息：实际上 `1628a5c` 与
  `c296a32` **已经推送**，当前真正未推送的只有 6a7e9e6 一个提交
  （实际 ahead 1）。后续汇报/推送计划应按此口径，勿再称三提交均本地。
