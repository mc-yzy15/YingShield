# 蜂群监督报告（组 3，1:8）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

监督日期：2026-12-30。范围：8 个并行 worker 的产出。方法：逐份通读；
审查报告抽查行号与代码原文、关键实测结论独立复现；文档核对产品规则
（云端模型只由瀛光 AI 提供、Enterprise 自带模型洽谈、资源数字标注
估算、实现状态诚实、社区版粗预设/精细设置商业版、超限只拒新增）；
测试文件查真断言并实际运行 `go test`（`source ~/workspace/yingshield/env.sh`）。
未修改任何 worker 文件。

## 汇总

| # | 产出 | 结论 |
| --- | --- | --- |
| 1 | `docs/reviews/crs-integration-review.md` | ✅ 合格 |
| 2 | `docs/reviews/proxy-body-review.md` | ✅ 合格（1 处措辞需修正，见下） |
| 3 | `docs/ENDPOINT-PROTECTION.md` | ✅ 合格 |
| 4 | `docs/MODEL-SELECTION.md` | ✅ 合格 |
| 5 | `examples/README-AI.md`（ai-defense 示例） | ✅ 合格（文件名与预期不同，理由成立，见下） |
| 6 | `docs/reviews/config-surface-review.md` | ✅ 合格 |
| 7 | `internal/args/adversarial_test.go` | ✅ 合格 |
| 8 | `internal/transform/adversarial_test.go` | ✅ 合格 |

无打回项。唯一要求修正的是 #2 的 H3 一句全称断言（不影响其结论方向）。

---

## 1. crs-integration-review.md — ✅ 合格

抽查证据（行号与代码逐一对上）：

- H1：`internal/crsengine/engine.go:226` 起 `Evaluate` 全规则遍历、
  无阈值早停；`:275-281` `@pm` 为逐短语 `strings.Contains`；
  `cmd/yingshield/main.go:121-122` 模块顺序确为
  rules → CRS → detect → ratelimit。延迟实测表（200 cookie ≈142 ms
  等）为审查者本机测量，监督未独立复测计时，但代码事实支撑其量级
  判断（124 条规则 × 逐值变换 × 逐短语扫描、无缓存）。
- H2：`engine.go:113-115` `maxValuesPerRule=512`、`maxValueBytes=8192`；
  `variables.go:82-83` `REQUEST_BODY` 截断到 8192 字节，与
  `internal/config/config.go:58-59` 的 64/1024 KiB 配置脱节属实；
  CRS 引擎不查 `BodyTruncated` 属实（全仓 grep 无 crsengine 命中）。
- H3：`@pm` 大小写敏感实现属实；6 条 pm 规则无 `t:lowercase` 的
  判断与 SSRF 大写绕过逻辑自洽；同时指出 941180 等不能无脑改不敏感，
  分寸正确。
- H4：`tools/crs-import/main.go:44` glob `REQUEST-9*.conf`、`:163-164`
  报告头硬编码 4.32.0/经 SHA-256 校验；`internal/crsdata/crsdata.go:22-39`
  `Rules()` 对 `null` 解出 nil 不报错、`Engine()` 零规则不报错；
  `main.go:113-119` `crsdata.Engine(10)` 失败只打 Error 日志继续
  serving（fail-open）——均与原文一致。
- M1：`variables.go:279` 只认精确 `application/json`（`+json` 落默认
  分支）属实。M7：`Dockerfile:40-48` scratch 镜像只有二进制+CA、
  label 只声明 AGPL-3.0，`tools/crs-import/main.go:119-120` 生成头
  `_ = header` 被丢弃，均属实。
- 124 条规则数经 `rules.json` 实际计数确认（list 长度 124）。
- 报告明确标注基线 HEAD `6a7e9e6`、并行未跟踪文件不在结论内，
  范围诚实；「查过且无问题」一节避免了误报式堆砌。

## 2. proxy-body-review.md — ✅ 合格（1 处措辞修正）

抽查证据：

- H1：`internal/proxy/proxy.go:368` 跳过条件、`:404-416`
  `isUpgradeRequest` 只查 `Upgrade` 非空 + `Connection` 含 upgrade
  token，不校验协议/方法/body——伪造 Upgrade 头跳过 body 检查成立；
  `proxy_body_test.go:231` `TestUpgradeRequestBodyNotInspected`
  确实只断言跳过行为。
- H2：`:167-175` 装 60s idle deadline、`:473` `bodyIdleTimeout=60s`、
  `:573-579` 读到字节即续期、`:178` 先 `populateBody` 后 `:187`
  inspect，顺序与无总时长/总量/并发上限均属实。
- H4：`:359-362` 注释明说不解压；全仓 `Content-Encoding` 只出现在
  proxy 及其测试，消费模块无人处理，属实。
- M3 trailer（`:291` Clone 在余量读完前）、M4（`internal/cloudmodel/
  cloudmodel.go:53` `MaxTimeout=60s` 与 deadline 耗过期）、L1
  （`:82-84` Option 无钳制、`h.maxBodyInspect+1` 溢出）行号均准。

**需修正（不打回）**：H3 称「全仓只有 `internal/args/args.go:185`
把 `BodyTruncated` 抄进 `Result.Truncated`，而 args 包无人消费」。
监督 grep 发现另有三处消费：`internal/classify/schema.go:320-323`
（截断 +15 风险分，正是报告建议的处置）、`internal/endpoint/
endpoint.go:1006`、`internal/cloudmodel/cloudmodel.go:267,297`。
但三者均未接进 `internal/pipeline`/`cmd` 判定路径（grep 无引用），
所以 H3 的实质结论（现行判定路径对截断无信号）成立，只是全称
措辞不准。建议作者把该句改为「判定路径上无人消费（classify 已
实现计分但未接线）」。

## 3. ENDPOINT-PROTECTION.md — ✅ 合格

- 状态诚实：文首 🚧 进行中、指向 README-ZH 状态表；与 README-ZH
  第 122-123 行状态表（端点清单与请求分类 🚧、AI 检查模块 🚧、
  推理引擎未接入/模型未钉版）一致；第 7 节 ✅ 表下有明确注脚
  「不代表今天已可用」；第 5 节有现状提醒。
- 产品规则：§5 模型来源写明本地小模型默认、云端只由瀛光 AI 提供、
  不接用户自备第三方云模型、Enterprise 可洽谈自带、其余档位不
  支持；§7 社区版粗预设 vs 商业版精细设置切分与全产品一致；
  原则 5「只锁新增，不停存量」与超限规则一致；静态默认放行、
  未知 API 升级、观察期治理齐全。无资源数字冒充实测（本文未给
  资源数字，正确）。
- 与 Cloudflare API Shield 只作概念对标、声明原创表述，无复制。

## 4. MODEL-SELECTION.md — ✅ 合格

- 数字口径：文首与 §5 双重标注全部为估算/设计目标、非实测、定版
  须实测回填；表中逐项标「估算」；3B 一节每个数字都标估算。
- 产品规则：§1 云端只由瀛光 AI 提供、Enterprise 洽谈自带、其余
  不支持；非商业许可证模型（KIN、superagent-guard）排除且不做
  官方引导；单核上限、分类器同步/LLM 异步、只升级不放行。
- 与代码核对一致：`internal/modeldl/candidates.go` 的
  `DefaultClassifier`（xxhama BERT、Apache-2.0、unpinned、
  DownloadMB 100/MemoryMB 300 估算）与 `OptionalSmallLLM`
  （Qwen2.5-0.5B、350 MB/1024 MB）与 §2/§5 数字吻合；KIN/
  superagent-guard 排除注释确在 candidates.go 头部；
  `ErrMissingSHA256`（modeldl.go:58）、2 GiB 默认上限
  （modeldl.go:45）、原子 rename（:380）、`AllowUnverifiedSHA256`
  （:150）、`ErrEngineUnavailable`（localmodel.go:65）、aicheck
  默认超时 3s（aicheck.go:142）均与 §5/§6/§7 描述一致。
- 状态诚实：未定版、引擎未接入、哈希未钉版，§9 验收清单未勾选。

## 5. examples/README-AI.md（ai-defense 示例）— ✅ 合格

- 预期产出名为 examples/ai-defense 相关；worker 交付的是
  `examples/README-AI.md` 而非 `ai-defense.json`，并在文首说明
  原因：`ai_defense` 尚未接进 `Config`，loader
  `DisallowUnknownFields` 会拒绝，放 JSON 示例会让
  `examples_test.go` 失败且误导运维。监督核实：`internal/config/
  config.go:149` 确有 `DisallowUnknownFields`，Config 无
  `ai_defense` 字段（grep 无命中），`examples_test.go` 逐个加载
  三个 JSON 示例——理由成立，这是诚实状态优于凑文件名的正确取舍。
- 内容核对：字段表与 `internal/config/ai.go:94-130`
  `AIDefenseConfig` 一致；默认值与 `DefaultAIDefense()`
  （ai.go:138-146）一致；资源表与 `ResourceSummary()`
  （ai.go:202 起）逐项吻合且标注 estimates；无云端点字段、
  云端只由瀛光 AI 提供、Enterprise 自带洽谈、自定义端点按未知
  字段拒绝——产品规则齐全；文首「not wired up yet — do not put
  this in a live config」状态诚实。

## 6. config-surface-review.md — ✅ 合格

- 静态抽查：`config.go:90-92` panel_token 注释「非回环时实际上
  必需」而 Validate 全程不查 PanelToken/TrustedProxyHops（grep
  确认两字段只在定义处出现）；`internal/panel/panel.go:181-202`
  无 token 时靠 Host 头回环放行、`guard` 在 AuthToken 为空时跳过
  token 检查——C-01 的 Host 伪造绕过成立；`cmd/yingshield/
  main.go:349-351` 警告文案恒为 has no authentication 属实；
  C-02 顺序问题在 `config.go:174-196` 原文确认（先按 MaxZones
  截断、后过滤通配符）；C-06 占位符在 README.md:193 与
  examples 两个 JSON 中确认；C-08 ai.go 未接线确认（与 #5 互相
  印证）；C-16 DEPLOYMENT.md 配置表确缺五字段；
  panel_token/trust_proxy 在 config 测试中零覆盖（grep 0 命中）。
- 独立复现（构建二进制到 /tmp 实测，非只读代码）：
  - C-02：zones=[`*.example.com`, `example.com`] → 两条警告后
    `zones=0`、进程以无 zone 启动，与报告一致；
  - C-09：配置文件内容 `null` → 以默认 listen/panel、零 zone
    启动不报错，与报告一致；
  - C-04：重复键 `panel_token` 后写空值 + `level` 后写
    `under_attack` → 静默取后者启动，与报告一致。
- 总评表与 C-01…C-16 分级清楚，建议修复顺序合理；明确标注
  「实测」与静态结论的边界。

## 7. internal/args/adversarial_test.go — ✅ 合格

- 984 行、12 个 `TestAdversarial*`、67 处 `t.Error/t.Fatal`、
  无 `t.Skip`；断言为具体期望值（`advWantValues` 精确比对、
  `advCheckInvariants` 查 MaxArgs/MaxNameBytes/MaxValueBytes/
  MaxTotalBytes 上限），不是只跑不查。
- 覆盖面真对抗：分号分隔、JSON 深嵌套/重复键/转义、multipart
  原始文件名与结构、XML 实体、cookie、Content-Type 嗅探、
  有界截断、畸形输入不 panic。
- 诚实标注：文件头声明部分用例 pin 已知缺口，`BOM defeats
  sniffing (known gap)`（:757）即一例——固定现状而非假装正确。
- 实跑：`go test ./internal/args/ -run Adversarial -count=1`
  通过；整包 `go test ./internal/args/ -count=1` 通过（0.846s）；
  gofmt 干净、go vet 通过。

## 8. internal/transform/adversarial_test.go — ✅ 合格

- 325 行、9 个测试函数、表驱动精确期望值（`runAdversarialCases`
  逐例比对 got/want）、无 `t.Skip`；含 base64 上限的精确前缀/
  MIME 包装绕过上限、UTF8 往返、注释替换大输入等真断言。
- 实跑：`go test ./internal/transform/ -run Adversarial -count=1 -v`
  全部 PASS；整包通过（0.302s）；gofmt 干净、go vet 通过。
- 观察（不打回）：个别用例 pin 的是现行语义而非理想语义，如
  MySQL 条件注释 `/*!50000SELECT*/` 被整段移除（:297-298，
  MySQL 实际会执行其中内容）、CmdLine 保留零宽空格（:141）。
  测试如实固定了行为，未来若判定为绕过面，改实现时测试会报警
  ——这正是 pin 测试的价值；建议后续审查 transform 语义时回看
  这两处。

---

## 给主 Agent 的汇总

8/8 合格，无打回。两点提请注意：

1. proxy-body-review 的 H3 有一句全称断言不准（classify 已实现
   截断计分但未接线），建议让作者改一句措辞，结论不变。
2. examples 的 ai-defense 交付物是 `README-AI.md` 不是
   `ai-defense.json`——因 `ai_defense` 未接进 Config、放 JSON
   会被 loader 拒绝，worker 的取舍正确；接线落地后按该文件文首
   清单补 JSON 示例即可。
