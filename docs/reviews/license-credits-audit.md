# 许可证与致谢审计（2026-12-30）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

范围：`THIRD_PARTY_NOTICES.md`、`docs/CREDITS.md`、面板致谢页
（`internal/panel/panel.go` 的 `credits` 数据 + `/credits` 模板）三处
一致性；OWASP CRS 的 Apache-2.0 义务；ALTCHA/Cap/Anubis 参照口径；
`go.mod` 依赖；AGPL 社区版边界。只读审计，未改代码。本文不是法律意见。

审计时工作区有未提交改动（README 修改、README-ZH 与 AI 相关新包未跟踪），
涉及未提交文件的条目已标注。

## 结论速览

三处致谢的**核心口径一致**：CRS 是唯一实际使用的第三方材料（规则底座、
Apache-2.0、4.32.0、筛选转换子集、已标注修改）；ALTCHA/Cap/Anubis 均为
参照、原创实现、未整合代码；作者/仓库/许可证四项在三处逐字一致。
缺口集中在**分发形态**（二进制/Docker 镜像不带许可证全文）、**面板页信息
缩水**、**版本钉版的多处硬编码无一致性校验**，以及 AGPL 双授权的
贡献者权利链未建立。

## 1. 三处一致性对照

| 项目 | THIRD_PARTY_NOTICES | docs/CREDITS | 面板 /credits | 一致？ |
|---|---|---|---|---|
| CRS 作者/仓库/许可证 | OWASP Foundation / CRS project、coreruleset/coreruleset、Apache-2.0 | 同左 | 同左 | ✅ |
| CRS 版权行（Trustwave 2006-2020 / CRS project 2021-2026） | 有 | 有 | **无** | ⚠️ 面板缺 |
| CRS 版本 4.32.0（2026-12-22） | 有 | 有 | 有（名称+说明） | ✅ |
| CRS 官网 coreruleset.org | 有 | 有 | **无**（只有仓库） | ⚠️ |
| CRS 使用方式（筛选高置信子集、非完整 CRS、已标注修改） | 有 | 有 | 有（压缩版） | ✅ |
| Apache-2.0 义务清单 | 有 | 有 | **无** | ⚠️ 面板缺 |
| ALTCHA 作者/仓库/许可证（MIT） | altcha-org (BAU Software s.r.o.) | 同左 | 同左 | ✅ |
| ALTCHA 官网 altcha.org | 有 | 有 | **无** | ⚠️ |
| ALTCHA 参照点 | 自部署 PoW 形态（发挑战/浏览器解题/服务端校验）、不发数据给第三方 | 签名挑战参数、无状态校验、难度成本模型；不用 widget/服务端库 | 自部署 PoW 设计参照；原创实现、未整合 | ⚠️ 三处参照点描述各不相同（见 F3） |
| Cap 作者/仓库/许可证（Apache-2.0） | tiagozip | 同左 | 同左 | ✅ |
| Cap 参照点 | 浏览器检测、siteverify 接口、站点密钥、抗 GPU PoW、难度自适应 | 同左 | 浏览器检测、siteverify、站点密钥、**面板**等思路 | ⚠️ 面板多出「面板」，另两处未提 |
| Anubis 作者/仓库/许可证（MIT） | Xe Iaso / Techaro (TecharoHQ) | 同左 | 同左 | ✅ |
| Anubis 参照点 | 全站 PoW 挑战页（SHA-256、签名 cookie）、不用品牌/吉祥物 | 同左 | 全站 PoW 机制参照；不用品牌形象（无 SHA-256/cookie/AI 爬虫细节） | ⚠️ 面板缩水 |
| 未采用清单（mCaptcha AGPL、PrivateCaptcha、Friendly Captcha） | 有 | **无** | **无** | ⚠️ |
| 原 WAF（biubo/biubo-rust）无代码声明 | 有 | 有 | **无** | ⚠️ |
| 许可证核验日期（2026-12-30） | 有 | 无 | 无 | ⚠️ |
| 语言 | 纯英文 | 中英双语引言 + 中文条目 | 纯中文 | ⚠️ 无英文版致谢页/条目 |

## 2. 发现清单

### 高

- **F1 二进制与 Docker 镜像不带任何许可证全文。** `internal/crsdata/`
  只 `go:embed rules.json`，`LICENSE.crs`（Apache-2.0 全文）未嵌入；
  根目录 AGPL `LICENSE` 与 `THIRD_PARTY_NOTICES.md` 也未嵌入。Dockerfile
  运行时阶段是 scratch，只拷二进制 + CA 证书。结果：只拿到二进制/镜像的
  用户手里没有 Apache-2.0 全文、没有 AGPL 全文、没有第三方声明——
  Apache-2.0 §4(a)（分发时附许可证副本）与 AGPL 的许可证随附要求在
  这种分发形态下不满足，面板致谢页只有许可证名称、没有全文也没有链接。
  修复方向：把三份文本嵌入二进制并在面板提供查看入口，或在镜像/发布包
  中随附文件；Docker label 已有 `licenses="AGPL-3.0"` 但不能替代全文。
- **F2 AGPL 双授权的权利链未建立。** README 宣称可售商业双授权，但仓库
  无 CLA/DCO、无贡献者协议、无版权持有人声明（README 与 LICENSE 附录
  均无 Copyright 行；抽查的源文件包注释也无版权头）。一旦接受外部贡献
  且无权利转让/许可条款，项目方无权把他人贡献纳入闭源双授权。应在接受
  第一个外部 PR 前定 CLA 或明确只接受 DCO 并放弃对贡献部分双授权。

### 中

- **F3 ALTCHA 参照点三处表述漂移。** THIRD_PARTY 说参照的是
  「challenge issuance / browser-side solving / server-side verification」
  且强调不向第三方发数据；CREDITS 说参照「签名挑战参数、无状态校验、
  难度成本模型」；面板只说「自部署 PoW 设计参照」。`docs/CHALLENGE-DESIGN.md`
  的口径与 CREDITS 一致。参照点是「学了什么」的事实记录，三处应以
  CHALLENGE-DESIGN 为准对齐，避免日后被读成整合范围不一致。
- **F4 面板致谢页信息缩水且不可公开达。** 缺 CRS 版权行、官网、义务
  清单、未采用清单、biubo 声明，也没有指向 THIRD_PARTY_NOTICES/CREDITS
  的链接；且 `/credits` 与其他面板路由一样在 `panel_token` 鉴权之后，
  只有运维者能看。致谢义务（Smith 定调：参照了就该让人家被看见）在
  产品内目前只对登录运维可见。若 F1 用嵌入文本修复，应顺带补齐面板
  字段并考虑致谢页免鉴权或在挑战页/页脚给入口。
- **F5 CRS 版本钉版散落 7+ 处、无一致性校验。** 4.32.0 同时硬编码在
  THIRD_PARTY、CREDITS、面板 `credits` 数据、`internal/crsdata` 的
  `CRSVersion` 常量、`tools/crs-fetch/README.md`（含 SHA-256）、
  `docs/CRS-IMPORT-REPORT.md`、README 状态表。`tools/crs-fetch/README.md`
  的「Updating the pin」清单只要求改 fetch.sh 与该表，**没提**同步
  THIRD_PARTY/CREDITS/面板/crsdata 常量/导入报告，与 THIRD_PARTY 中
  「更新规则集时须在此与发布说明重新记录版本」的自我要求脱节；且仓库
  无 CHANGELOG/发布说明文件承接这条要求。修复方向：更新清单补全所有
  钉版位置，或加一个测试断言各处版本字符串一致。
- **F6 `rules.json` 本身无归属/修改标注。** 转换后的规则 JSON 以裸数组
  开头，无版权头、无「源自 CRS 4.32.0、经筛选转换」标注、无逐条来源
  字段；归属只存在于仓库层面的 LICENSE.crs 与两份声明文件。Apache-2.0
  §4(b)(c)（标注修改、保留版权/归属声明）在仓库整体分发时靠声明文件
  满足，但 rules.json 被单独抽取再分发时归属即丢失。且 THIRD_PARTY 与
  CREDITS 都**没有指明** `internal/crsdata/LICENSE.crs` 这个路径，
  读者找不到 Apache 全文在哪。修复方向：声明文件补路径；考虑给
  rules.json 加元数据信封或同目录 NOTICE 式标注文件并随嵌入分发。
- **F7 NOTICE 义务未闭环记录。** 两份声明都写「复现上游随附的 NOTICE
  内容」，但未记录核查结果。审计核对：已抓取的
  `third_party/crs/`（minimal 包）**不含 NOTICE 文件**，故该义务当前
  无内容可复现——应把这一事实写进声明（注明版本与核查日期），否则
  每次审计都要重查，升级 CRS 时也容易漏。
- **F8 模型候选未进致谢/声明体系（未提交文件）。**
  `internal/modeldl/candidates.go`（未跟踪）已写明两个候选模型
  （bert-base-uncased-webattack、Qwen2.5-0.5B-Instruct-GGUF，均标
  Apache-2.0、未钉版、下载默认拒绝）及非商用模型排除名单，但
  THIRD_PARTY/CREDITS/面板均无模型条目。启用下载前必须：核实微调模型
  本体及其训练数据/基座的许可证（代码里只标了 Apache-2.0，未附核查
  依据）、钉版 revision+SHA-256（代码已有 TODO）、登记三处致谢。
  下载分发与随包分发的义务不同，需在登记时写清。

### 低

- **F9 `docs/ALTCHA-INTEGRATION.md` 文件名与口径冲突。** 内容已更名为
  「人机验证设计（原创 PoW）」并声明无集成计划，但文件名仍是
  INTEGRATION，外部链接/搜索结果会传达「已整合 ALTCHA」的错误信号，
  与「原创实现、仅参照」的定调相悖。建议改名或保留跳转说明并在文件
  顶部加重声明（现声明已在顶部，改名更干净）。
- **F10 `docs/CHALLENGE-DESIGN.md` 出现「设计/代码参照对象」措辞。**
  「代码参照」比其他各处的「设计参照」更接近「看过并借鉴了代码」，
  与「不整合、不 vendor、自行编写」的口径有张力。建议统一为
  「设计/机制参照」。
- **F11 SPDX 标识不精确。** README、Docker label、`internal/plugin`
  注释均写 `AGPL-3.0`（已弃用的 SPDX 标识），未声明 only 还是
  or-later。LICENSE 全文是 AGPL v3 本体。建议统一为 `AGPL-3.0-only`
  或 `-or-later` 并在 README 写明，商业双授权谈判时少一处歧义。
- **F12 构建/运行时第三方材料未登记。** `go.mod` 零依赖（见 §4），但
  Docker 镜像含 Go 标准库（BSD-3-Clause）编译产物与 Alpine 的
  ca-certificates 包；THIRD_PARTY 未提。严格按再分发义务，二进制分发
  应附 Go 许可证声明。属行业普遍省略项，登记成本低，建议补一行。
- **F13 商标声明只在声明文件里。** 「不用 OWASP/CRS 商标背书」在
  THIRD_PARTY/CREDITS 有，面板与 README 致谢段无；YingShield/瀛盾
  自身无商标声明。当前用法（面板写「OWASP CRS 4.32.0」作事实性
  归属）无问题，属完备性条目。

## 3. CRS Apache-2.0 义务核对

| 义务 | 状态 | 证据 |
|---|---|---|
| 附 Apache-2.0 全文 | ⚠️ 仓库内有、分发产物无 | `internal/crsdata/LICENSE.crs` 与 `third_party/crs/LICENSE` 存在；二进制/镜像不带（F1）；声明文件未指路径（F6） |
| 保留版权与归属声明 | ✅ 仓库层面 | THIRD_PARTY/CREDITS 含 Trustwave/CRS project 版权行；面板缺版权行（F4）；rules.json 本体无（F6） |
| 标注修改 | ✅ | 两份声明、面板说明、`docs/CRS-IMPORT-REPORT.md` 均标注筛选/转换、124/401 子集、非完整 CRS |
| 复现上游 NOTICE | ✅ 当前无内容 | minimal 包无 NOTICE 文件；声明未记录核查结果（F7） |
| 版本钉版 | ✅ 当前一致 | 4.32.0 + SHA-256 钉在 `tools/crs-fetch`，抓取脚本校验和 fail-closed、拒绝无 LICENSE 的树；`third_party/` 被 gitignore 不入库，派生子集入库。升级流程清单不全（F5） |
| 商标不背书 | ✅ | 两份声明明示；面板/README 未提（F13） |
| 专利条款/免责 | ✅ | 随 LICENSE.crs 全文保留，未做删改 |

与 AGPL 的组合：Apache-2.0 规则子集进入 AGPL 社区版无冲突；商业版
「完整规则集」解锁同样受 Apache-2.0 约束——可收费分发，但必须继续
附许可证、保留归属、标注修改，不能把 CRS 规则本身转为闭源专有。
这一点在现有文档中未对商业版明说，建议在商业版立项文档中写死。

## 4. go.mod 依赖清单

`go.mod` 仅 `module github.com/mc-yzy15/YingShield` + `go 1.27`，
**零第三方依赖**，无 `go.sum`，无 vendor 目录。抽查的包（panel、
crsdata、plugin、modeldl）import 均为标准库 + 本仓库 internal 包。
因此当前无 Go 依赖许可证需要登记，THIRD_PARTY 不列 Go 依赖是正确的；
仅构建工具链/CA 证书属 F12。后续引入任何依赖时，按
CHALLENGE-DESIGN §4 的自我要求先登记 THIRD_PARTY 再动手——该流程
目前只写在挑战设计文档里，建议提升到 THIRD_PARTY 或 CONTRIBUTING
层面成为全仓规则。

## 5. AGPL 社区版边界

- **文本与宣称**：根目录 `LICENSE` 为 AGPL v3 全文；README/README-ZH
  宣称社区版 AGPL-3.0 + 商业双授权、商业代码不入本仓、商业版自社区版
  大版本 fork。口径与 Smith 定调（CentOS/RHEL 式关系、CE 限 1 zone/
  10 hostname/粗粒度预设、超限拒绝新建不停保）一致，
  `internal/plugin/license.go` 的常量与注释亦一致，并诚实注明限额
  「是转化引导、不是硬锁」。
- **插件边界**：`plugin.License` 接口在社区版仓内，注释明示商业构建
  从私有仓提供实现、密钥校验永不入本仓。边界在代码层面干净；但
  「商业模块与 AGPL 核心链接后是否构成衍生作品」靠双授权解决，
  文档未写明这一法律结构（社区版代码以双授权进入商业版、商业模块
  本身闭源），建议在商业版立项时成文，避免日后对贡献者/客户解释不清
  （与 F2 权利链相关）。
- **网络使用源码提供（AGPL §13）**：面板页脚只有赞助链接与版本号，
  无源码获取入口/许可证链接。未修改的社区版由运维者自部署时 §13
  义务主要落在修改者身上，但产品内给一个源码/许可证入口是低成本
  合规姿态，且与 F1 的嵌入文本修复可一并做。挑战页未在本次抽查范围。
- **参照项目的许可证风险**：ALTCHA（MIT）、Cap（Apache-2.0）、
  Anubis（MIT）均只参照不整合，不产生再分发义务，声明口径正确；
  mCaptcha（AGPL）/PrivateCaptcha（PolyForm Noncommercial）被排除
  的理由记录在 THIRD_PARTY 与 CHALLENGE-DESIGN，与「不污染闭源商业
  模块」的边界一致。Cap 的 `siteverify` 接口形状参照属 API 兼容
  事实性描述，无商标/代码问题；Anubis 品牌与吉祥物明确不用，三处
  一致（面板为压缩版）。

## 6. 建议修复顺序

1. F1+F4+§13：许可证/声明文本嵌入二进制，面板补齐版权行、官网、
   全文入口与源码链接（一次改动解决三条）。
2. F2：定 CLA/DCO 与版权声明，再接受外部贡献。
3. F5+F6+F7：钉版更新清单补全、声明文件指明 LICENSE.crs 路径、
   记录 NOTICE 核查结果；考虑 rules.json 归属信封。
4. F3+F9+F10：参照点表述对齐、ALTCHA 文件改名、「代码参照」措辞统一。
5. F8：模型启用前完成许可证核查与三处登记（与钉版 TODO 同批）。
6. F11+F12+F13：SPDX 精确化、工具链声明、商标声明补齐。
