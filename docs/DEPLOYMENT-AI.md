# YingShield AI 防御部署指南

本文说明 AI 防御（本地模型 / 云端模型 / Enterprise 自带模型）的部署
方式、资源占用、模型不可用时的行为、观察期上线步骤与回滚方法。
基础部署（构建、配置、拓扑、systemd、面板暴露）见
[DEPLOYMENT.md](DEPLOYMENT.md)，本文不重复。

> `ai_defense` 已接入端点学习、请求分类、schema 校验、检查和响应后
> 反馈。默认构建的本地模式用明确标注的启发式；可选 `yingshield_ort`
> 构建可运行已钉版 INT8 ONNX，但须手动安装模型、词表和运行库。
> 工件托管配置指向 GitHub `model` release；下载器未接主程序。
> 云端客户端虽已接线，通道仍是占位。未完成项见 §10。

## 1. 模式总览

AI 防御的设计形态是粗粒度预设（社区版不提供精细调参）：一个总开关
加几个档位选择。请求先分类——静态资源（HTML/CSS/JS 等）默认放行，
已知 API 按端点清单与规则检查，只有未知、长得像 API、或形态怪异的
请求才升级到 AI 检查；正常流量不经过模型，不付检查代价。

| 模式 | 模型在哪跑 | 请求数据是否出本机 | 本地资源 | 适用 |
| --- | --- | --- | --- | --- |
| `local`（默认） | 默认构建：启发式；可选构建并手动安装：本地 INT8 ONNX | 否 | 见 §4 | 当前可用的本地检查路径 |
| `cloud` | 云端客户端已接线，服务地址仍为占位 | 设计上只发被升级请求的摘要 | 不需本地模型 | 未开放，不作可用部署选项 |
| `off` / 关闭总开关 | 不跑 AI 检查 | 否 | 无 | 只用规则 + 行为链 + 限流 |
| Enterprise 自带模型 | 客户自带（洽谈接入） | 按洽谈约定 | 按洽谈约定 | 仅 Enterprise 档，见第 7 节 |

两条硬规则，不分档位：

- **云端模型只能由瀛光 AI 提供。** 不接受用户自备的第三方云模型，
  配置里没有、也不会有自定义云端端点字段（见 6.1）。
- **自带模型只对 Enterprise 档开放洽谈**，其余档位（社区版、Pro、
  Business）不支持，见第 7 节。

## 2. 配置形态

AI 防御的配置结构已定义在 `internal/config/ai.go`
（`AIDefenseConfig`），当前配置如下：

```json
{
  "ai_defense": {
    "enabled": true,
    "mode": "local",
    "model_tier": "classifier",
    "endpoint_discovery": true,
    "unknown_api_policy": "challenge",
    "cloud_api_key": ""
  }
}
```

| 字段 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enabled` | `true` / `false` | `true` | 总开关。关掉后不运行模型、不发云端调用；其余字段仍须通过配置校验 |
| `mode` | `local` / `cloud` / `off` | `local` | 普通构建的 `cloud` 尚未开通，配置校验报错。没有自定义端点选项，见 6.1 |
| `model_tier` | `classifier` / `small-llm` | `classifier` | `small-llm` 已推迟，仅走本地启发式，不下载也不推理；`cloud` / `off` 时忽略 |
| `endpoint_discovery` | `true` / `false` | `true` | 从真实流量学习 API 端点清单（含未声明的影子 API），用于区分已知端点与未知 API 形态请求。轻量内存清单，不跑模型、不额外下载 |
| `unknown_api_policy` | `challenge` / `score` / `block` | `challenge` | 未知 API 形态请求的处置：人机验证 / 计分 / 直接拒绝。`score` 不关闭流水线的其它挑战和拦截，见第 9 节 |
| `cloud_api_key` | 字符串 | 空 | 瀛光 AI 云端模型的 API key，`cloud` 模式必填，见 6.3 |

> 粗粒度 AI 预设可在面板保存生效，或通过 `SIGHUP` 重读；本地模型目录变更仍需重启，详见[运行操作](OPERATIONS.md)。

## 3. 本地模型：下载目录与权限

### 3.1 目录约定

默认路径由 `internal/aidefense` 提供，无 JSON 路径字段：

| 默认路径 | 环境变量覆盖 |
| --- | --- |
| `/var/lib/yingshield/models/bert-base-uncased-webattack.onnx` | `YINGSHIELD_LOCAL_MODEL_PATH` |
| `/var/lib/yingshield/models/vocab.txt` | `YINGSHIELD_LOCAL_MODEL_VOCAB_PATH` |

目录建议 `0750`、文件 `0640`，确保服务账户可读，但不必给进程
写权限。部署到容器时可只读挂载模型目录和运行库；仓库默认镜像
配方构建的是无 cgo 的版本，挂载文件不能让它运行真实模型。

### 3.2 下载与校验行为（下载器已实现，接线未完成）

`internal/modeldl/candidates.go` 中的 `DefaultClassifier`（版本
`856ac73d-int8-export1`）和 `DefaultClassifierVocab` 分别记录 GitHub
`model` release 下载地址、大小和 SHA-256。上游 FP32 safetensors
并不是可运行的 ONNX 工件。请手动取得两文件、对照规格核对大小和
哈希，再安装。程序启动时不复验手动放置文件的哈希，也不会自动拉取。

独立下载器可验证单文件并原子落盘，未钉版的 `small-llm` 等规格
默认报 `ErrMissingSHA256`。它没有主程序、CLI 或面板入口，
也没有成套下载、验证和原子切换模型与词表的编排。

### 3.3 磁盘预留

分类器约 181 MB，词表约 232 kB；若还要保留临时文件和上一版，
可预留约 500 MB（不含 ONNX Runtime 共享库）。

## 4. 资源与预算

| 路径 | 工件大小 | 内存 / 延迟 | 状态 |
| --- | --- | --- | --- |
| `classifier` INT8 ONNX | 181,454,871 字节 | 共享 1.5-CPU VM、单推理线程：峰值进程 RSS 约 320 MB（含 Python/ORT），seq64 约 40 ms、seq190 约 126 ms | 非目标硬件 SLA；Go 进程内存会有差异 |
| `small-llm`（已推迟） | 约 300–400 MB（研究估算） | 约 1 GB（研究估算） | 无下载与异步推理，仅启发式降级 |
| `cloud` / `off` | 不下载本地模型 | 无本地模型内存 | 云端仍是占位 |

本地和云端共用每分钟 60 次的检查预算策略；冷启动或突发触发时，
预算耗尽可能增加挑战。参数与降级见 §8，目标硬件仍需实测。

## 5. 本地模式部署步骤

1. 取得 §3.2 的模型与词表，先验大小和 SHA-256，再放到 §3.1 的位置。
2. 构建可选版本：`CGO_ENABLED=1 go build -tags yingshield_ort -o bin/yingshield ./cmd/yingshield`。
   运行时通过 `ONNXRUNTIME_SHARED_LIBRARY_PATH` 指定与绑定兼容的
   ONNX Runtime 共享库（本仓库验证过 1.31.0，见
   [引擎说明](../internal/localmodel/ENGINE.md)）。
3. 在 `ai_defense` 中设置 `enabled: true`、`mode: "local"`、
   `model_tier: "classifier"`，先用 `unknown_api_policy: "score"`
   观察，再重启。`small-llm` 不能用于异步深检，执行路径尚未实现。
4. 在面板 AI 状态确认实际提供者为 ONNX Runtime；若显示启发式
   降级，检查构建标签、共享库、文件路径、词表和权限后再收紧策略。

## 6. 云端模式：key 配置

### 6.1 只能是瀛光 AI 的模型

- 云端模式的模型**只由瀛光 AI 提供**。配置里只有
  `cloud_api_key` 一个云端字段，**没有端点（endpoint）字段**；
  在配置文件里写自定义端点会被当作未知字段拒绝启动。
- 代码层同样封死：`internal/cloudmodel` 的通道地址是厂商下发的
  包内常量，不是用户设置；构造时若传入自定义端点且没有
  Enterprise 自带模型门控，直接报错
  （`ErrCustomEndpointForbidden`）。客户端不跟随重定向，防止
  调用被悄悄改道到别的地址。
- 拿第三方云模型的 key 填进来没有用：它只会被发往瀛光 AI 的
  通道并被拒绝。自带第三方模型只有 Enterprise 洽谈一条路
  （第 7 节）。

> 当前版本提醒：云端通道地址现在还是占位符
> （`ai.example.invalid`）；客户端已接线，但通道及 key 尚未开放。
> 云端模式目前不可用，不要拿占位地址做任何
> 联调预期。

### 6.2 什么数据会出本机

云端服务开放后，设计上只有被升级检查的请求才会发云端，且只发摘要
（`internal/cloudmodel` 的字段上限）：方法、路径（≤2 KiB）、
查询串（≤2 KiB）、请求体节选（≤4 KiB，截断会标注）、本地信号
列表（≤32 条、每条 ≤256 B），以及 Content-Type 和 User-Agent。
不发送客户端 IP、Host、Cookie 或鉴权头。客户端对摘要字段做
凭据脱敏，但节选仍可能含业务数据——
数据合规不允许出境/出网的部署请用本地模式。

### 6.3 key 的配置与保管

社区发行构建未开通瀛光渠道，即使填写 key 也不能启用云端模式；不会静默改用本地模型。以下仅适用于由瀛光注入正式渠道的构建：

```json
{
  "ai_defense": {
    "enabled": true,
    "mode": "cloud",
    "unknown_api_policy": "score",
    "cloud_api_key": "env:YINGGUANG_API_KEY"
  }
}
```

- `cloud` 模式下 `cloud_api_key` 必填，缺失或纯空白在配置校验
  阶段直接报错，不会带着空 key 启动后逐请求失败。
- key 只能通过向瀛光 AI 开通云端模型服务获得；开通渠道随商业化
  一同开放（当前商业版尚未发布，见第 10 节）。
- 配置文件含 key 后权限必须收紧：`0600`（或 `0640 root:yingshield`
  与 [DEPLOYMENT.md](DEPLOYMENT.md) 第 5 节一致）。程序启动时会
  对组/其他可读的配置文件打印警告，不要忽略。
- 不要把 key 写进代码仓库、镜像层或工单截图。轮换见[密钥与轮换](OPERATIONS.md#密钥与轮换)。回滚到本地/`off` 后，撤销闲置的 key。
- 当前没有可用计费方案；每分钟预算与判定缓存限制的是客户端
  调用量，并非账单承诺。

## 7. Enterprise 自带模型洽谈说明

- **谁可以**：仅 Enterprise 档客户可洽谈自带 AI 检查模型接入；
  社区版、Pro、Business 不支持，也没有自助开关。社区版代码里
  自带模型的门控（`cloudmodel.Config.EnterpriseBYOModel`）恒为
  关，任何自定义端点都会被拒绝——这不是配置没写对，是产品规则。
- **怎么接入**：洽谈达成后由商业版模块经内部插件契约注入，
  不在社区版仓库里出现，也不通过改社区版配置文件实现。不要
  试图 fork 社区版绕过门控后还要求官方支持该部署。
- **洽谈时要定的事**（提前准备能加快评估）：
  - 模型形态：自有云端端点 / 私有化部署 / 本地模型文件，接口
    协议与判定结果格式（恶意与否 + 置信度 + 类别）；
  - 模型许可证是否允许商用与再分发；
  - 数据驻留：请求摘要发到哪里、留存多久、是否用于训练；
  - 延迟与可用性承诺：单次检查超时、限流、故障时的降级方式
    （默认沿用第 8 节的 fail-open / fail-challenge，不接受
    fail-block）；
  - 成本模型：按调用 / 包量 / 自备算力，以及预算封顶方式；
  - 支持与 SLA 边界：模型侧故障与 YingShield 侧故障的责任划分。
- 当前商业版尚未发布，洽谈通道随商业版一同开放；在此之前
  没有可用的自带模型接入路径，不要按「先接上再说」做架构承诺。

## 8. 模型不可用时的行为

设计原则（`internal/aicheck`）：**AI 故障绝不变成站点故障，也绝不
被当作「判定 benign」悄悄放行。** 没有 fail-block 模式——「AI 挂了」
不许变成「全站 403」。

### 8.1 正常判定的处置（对照表）

AI 只能加风险，不能减风险：benign 判定只是记录、零分，永远不会
抵消前面规则/行为链已累计的分数，也不会单独放行任何请求。

| 判定 | 动作 | 规则 ID | 计分 |
| --- | --- | --- | --- |
| 恶意，置信度 ≥ 0.9 | 拦截 | `YS-AI-001` | +90 |
| 恶意，置信度 ≥ 0.6 | 人机验证挑战 | `YS-AI-002` | +60 |
| 恶意，置信度 < 0.6 | 只记录 | `YS-AI-003` | 按置信度比例，最高 +40 |
| benign | 只记录（不是放行） | `YS-AI-003` | 0 |

### 8.2 不可用 / 异常的处置

| 情形 | 处置 | 标记 |
| --- | --- | --- |
| 未配置模型、引擎未接入、模型文件缺失/损坏 | fail-open（默认）：记录 +10 分，请求继续走后续流水线；或 fail-challenge：转人机验证 +50 分（已验证客户端仍可通过） | `YS-AI-004`，原因含 `ai_unavailable` |
| 云端调用超时、连接失败、401/403（key 无效）、429（限流）、5xx | 同上，按 fail 模式处置；错误类型可区分（未授权/限流/上游故障），便于告警定位 | `YS-AI-004` + `ai_unavailable` |
| 模型返回畸形结果（缺字段、置信度越界/NaN） | 视为提供方错误，走不可用路径，绝不猜判定 | `YS-AI-004` + `ai_unavailable` |
| 每分钟调用预算耗尽（默认 60 次/分钟） | 不再调用模型，记录 +10 分放行继续；缓存命中不受影响 | `YS-AI-005`，原因含 `ai_budget_exceeded` |
| 触发器本身异常 | 按「已触发」处理进入上述路径，不静默放行 | 信号 `trigger_panic` |

补充说明：

- fail 模式默认 fail-open；高保护场景（未知 API 表面在分类器
  宕机时不该让未验证客户端直达）可选 fail-challenge。两种模式
  都不拦截已通过人机验证的客户端的正常访问路径（规则硬拦截与
  限流对已验证客户端照常生效，见主程序的已验证流量处理）。
- 本地无模型时还有一个**启发式兜底**（`localmodel.HeuristicProvider`）：
  确定性的载荷形态打分，**不是 AI 模型**，每条判定都自带
  `localmodel:heuristic (not an AI model)` 标记。它只能当升级
  提示，不能单独作为拦截依据；它已接进流水线，是默认构建下
  本地模式的实际提供方。
- 无论 AI 是否可用，规则引擎、CRS 子集、行为链评分与限流照常
  工作——AI 是叠加层，不是单点。

## 9. 观察期上线步骤

不要一上来就挑战/拦截。未知 API 处置与 AI 判定都需要在真实流量上
先观察误报，再收紧。建议分四阶段，每阶段至少覆盖一个完整业务
周期（含高峰时段；通常 1–2 周，按业务节奏调整）：

### 阶段 0：准备

- 备份当前二进制与配置文件（回滚用，见第 11 节）；
- 本地模式：按 §3.1 建目录、确认资源余量；云端尚不可用；
- 记录上线前基线：请求量、拦截/挑战/限流计数、源站延迟。

### 阶段 1：先用 `score` 观察

`score` 仅将未知 API 的默认处置降为计分，不是全局只观察模式。
总分阈值、规则、AI 裁决与限流仍可触发挑战或拦截。

- `ai_defense.enabled=true`，选定 `mode`，`unknown_api_policy="score"`：
  未知 API 只计分记录、不挑战不拦截；端点学习
  （`endpoint_discovery`）保持开启，让清单先从真实流量里长出来
  ——清单为空时一切都像「未知 API」，直接挑战会误伤正常客户端。
- 每天看面板事件与统计，重点盯：
  - `ai_unavailable` 占比：高说明模型/通道没真正跑起来，先修
    这个，不要带着故障进下一阶段；
  - `ai_budget_exceeded` 出现频率：频繁说明触发面太宽或预算
    太低（云端模式同时意味着账单在涨）；
  - `YS-AI-001/002` 判定抽样复核：是真攻击还是误报，误报集中在
    哪些路径/客户端；
  - 本机 CPU/内存与被升级请求的延迟增量是否在第 4 节预估内；
  - 端点清单是否已覆盖主要业务 API，影子 API 是否已收敛。
- 退出条件：`ai_unavailable` 接近于零、误报样本可接受、资源
  占用稳定。达不到就停在这一阶段排查，不要靠收紧策略「试试」。

### 阶段 2：挑战（challenge）

- `unknown_api_policy` 改为 `challenge`（默认档）并热加载。
- 盯挑战量与通过率、客服/用户反馈、关键客户端（App、第三方
  回调、监控探针）是否被误挑战。API 客户端通常解不了 PoW
  挑战——若某类合法 API 流量持续被挑战，先确认它是否应进端点
  清单，而不是直接放宽全局策略。
- 出现误伤风暴时立即退回阶段 1（改回 `score` 并热加载），这就是
  最快的止血回滚（见第 11 节）。

### 阶段 3：稳态与（可选）拦截

- AI 高置信判定（≥0.9）本身即拦截，无需额外开关；
  `unknown_api_policy="block"` 只建议在端点清单已完备、未知
  API 基本等于探测的场景使用，普通网站保持 `challenge` 即可。
- 把 `ai_unavailable` 占比、预算耗尽、挑战量纳入日常巡检；
  模型/规则版本更新后重复阶段 1 的观察，不要直接沿用旧结论。

> 用可选构建与手动文件运行真实模型时，仍应先做观察期回归；
> 默认构建的启发式结果不能当成真实推理效果。

## 10. 实现与未完成清单

AI 防御主体已接线。下表区分可用能力与仍未完成的部分：

| 部件 | 现状 | 证据位置 |
| --- | --- | --- |
| AI 配置进主配置 | ✅ 已接线：主 `Config` 含 `ai_defense` 字段（`AIDefenseConfig`，含校验/资源摘要） | `internal/config/ai.go`、`internal/config/config.go` |
| AI 检查进请求流水线 | ✅ 已接线：`internal/aidefense` 装配分类/清单/schema/AI 检查进 pipeline（预算、缓存、超时、fail 模式） | `internal/aidefense/`、`internal/aicheck/`、`cmd/yingshield/main.go` |
| 请求分类与端点清单 | 🚧 分类、流量学习、probation 和 schema 校验已接线；OpenAPI 导入无用户入口 | `internal/classify/`、`internal/endpoint/` |
| pentest post-response | ✅ 主入口已接 `WithPostResponse(ai.PostResponse)`；反馈作用于后续请求 | `cmd/yingshield/main.go`、`internal/aidefense/postresponse.go` |
| 本地推理引擎 | 已通过 opt-in 构建标签 `yingshield_ort` 接入（cgo + ONNX Runtime 共享库）；默认构建不含 cgo/ONNX，分类返回 `ErrEngineUnavailable` | `internal/localmodel/`（`engine_ort.go` / `engine_none.go`） |
| 启发式兜底 | 已实现、明确标注非 AI，且为默认构建下本地模式的实际提供方 | `internal/localmodel/heuristic.go`、`internal/aidefense/aidefense.go` |
| 模型钉版与下载 | 🚧 INT8 和词表规格已钉版，URL 指向 `model` release；手动安装可用。下载器入口、多文件编排和启动复验未实现 | `internal/modeldl/` |
| `small-llm` 异步深检 | 仅有候选规格与资源预估，异步执行路径未实现 | `internal/modeldl/candidates.go` |
| 云端通道 | 🚧 客户端已接入流水线；端点仍是占位符，key 开通渠道未开放 | `internal/cloudmodel/`、`internal/aidefense/` |
| Enterprise 自带模型 | 门控代码存在（社区版恒关），商业版模块与洽谈通道未发布 | `internal/cloudmodel/`、`internal/plugin/` |
| 面板 AI 统计 | ✅ 面板与 `GET /api/stats` 展示 AI 状态；`GET /api/endpoints` 展示端点清单 | `internal/panel/` |
| 资源数字 | 🚧 共享 VM 有工件、峰值 RSS、单次延迟实测，目标硬件压力验证待做 | §4 |

## 11. 回滚

回滚分三档，从轻到重；前两档可热切换，且 `challenge_secret` 不变时已验证 cookie 继续有效。

### 11.1 只关 AI（最常用）

把配置改成 `ai_defense.enabled=false`（或 `ai_defense.mode="off"`）并热加载。规则、
CRS、行为链、限流、PoW 全部照常，站点无感知。模型文件留在目录
里可保留；已经载入的本地模型可能缓存至进程重启，确认不再启用后再删。云端模式回滚后
记得吊销闲置的 `cloud_api_key`（6.3）。

### 11.2 策略退档（误伤止血）

观察期或收紧后出现误挑战/误拦：先把 `unknown_api_policy` 从
`block`/`challenge` 退回 `score` 并热加载，止血后再分析误报样本。
不要在故障中途同时改保护等级、规则集等其他变量，一次只退一档，
否则无法定位是哪一档的问题。

### 11.3 整版本回滚

按 [DEPLOYMENT.md](DEPLOYMENT.md) 第 7 节：换回备份的旧二进制 +
旧配置文件，重启，验证面板 `/healthz`、真实 Host 放行、探测
路径被拦。注意旧版本不认识新配置字段——回滚二进制时必须同时
回滚配置文件（例如带新字段的配置喂给旧版本会启动失败）。事件缓冲是内存态，重启即清，不影响防护本身；需要留存
观察期事件做复盘的，回滚前先从面板 `/api/events` 拉取保存。

## 12. 常见问题

- **启动报 `unknown field`**：配置里有拼写错误或当前版本
  不支持的字段（如自填云端端点），删掉或改对（第 2 节）。
- **事件里全是 `ai_unavailable`**：模型/引擎/通道没真正跑起来。
  本地模式查模型文件是否存在、权限、词表是否齐全；云端模式查
  key 是否有效（401/403）、是否被限流（429）。fail-open 下站点
  不受影响，但 AI 防御等于没开，不要误以为已受保护。
- **手动调用下载器报 `ErrMissingSHA256`**：适用于未钉版规格（如
  `small-llm`），不是默认 INT8 分类器。不要打开未验证下载。
- **云端模式启动报缺 `cloud_api_key`**：`cloud` 模式必填 key，
  且只能是瀛光 AI 下发的 key（6.1、6.3）。
- **想填第三方云模型的地址/key**：不支持。社区版与 Pro/Business
  只能用本地模型或瀛光 AI 云端模型；自带模型走 Enterprise
  洽谈（第 7 节）。
- **CPU 占用偏高**：检查触发量、预算耗尽标记与运行库配置。
  单线程不等于已验证整进程的 1 核上限；上线前在目标硬件压测。
