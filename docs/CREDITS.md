# 开源致谢 / Credits

瀛盾站在开源社区的肩膀上。以下项目在功能、机制或代码设计上
被瀛盾参照。我们把作者和仓库挂出来，是因为参照了人家的成果，
就该让人家被看见。

瀛盾的人机验证是**原创实现**：不整合、不 vendor ALTCHA、Cap、
Anubis 的代码，它们只是设计参照。检测规则集则以 OWASP CRS
为底座导入/转换，社区版默认是筛选过的高置信子集。

YingShield's human verification is an **original implementation**;
ALTCHA, Cap and Anubis are design references only — none of their
code is integrated or vendored. The detection ruleset is based on
OWASP CRS, imported/converted as described below. We credit all
authors and repositories here, and in the product panel's credits
page.

## 规则集底座 / Ruleset base

### OWASP CRS（Core Rule Set）

- 作者 / 组织：OWASP Foundation / CRS project
  （Copyright (c) 2006-2020 Trustwave and contributors;
  Copyright (c) 2021-2026 CRS project）
- 仓库：https://github.com/coreruleset/coreruleset
- 官网：https://coreruleset.org
- 版本：4.32.0（2026-12-22 发布）
- 许可证：Apache-2.0
- 使用方式：瀛盾检测规则集的底座，规则由 OWASP CRS 4.32.0
  导入/转换为瀛盾的规则格式，筛选/转换已标注为相对上游的
  修改。社区版默认规则集是筛选过的高置信子集，目标是任何
  网站默认装上就能被保护、不被打挂；它不是完整的 CRS。
- 致谢义务（Apache-2.0）：保留 CRS 版权与归属声明；分发
  含 CRS 派生规则的产物时附 Apache License 2.0 全文；复现
  上游随附的 NOTICE 内容；转换/筛选过的规则标注已修改；
  不得用 OWASP/CRS 商标为瀛盾背书。当前内置规则集基于
  CRS 4.32.0（2026-12-22 发布）；每次更新内置规则集时，
  须在此与发布说明中重新记录所导入的 CRS 确切版本。
- 许可证全文位置：源码树 `third_party/crs/LICENSE` 与
  `internal/crsdata/LICENSE.crs`；release tarball 内为
  `Apache-2.0.txt`，同包还有瀛盾自身的 AGPL-3.0 `LICENSE`
  与 `THIRD_PARTY_NOTICES.md`；Docker 镜像内
  `/usr/local/share/doc/yingshield/` 下的 `Apache-2.0.txt`，
  同目录还有瀛盾自身的 AGPL-3.0 `LICENSE`、
  `THIRD_PARTY_NOTICES.md` 与本文件 `CREDITS.md`。
- NOTICE 核查：所抓取的 CRS 4.32.0 上游包不含 NOTICE 文件
  （2026-12-30 核查），当前无上游 NOTICE 内容可复现；每次
  升级 CRS 时须重新核查，若出现 NOTICE 须在此与镜像中复现。

## 使用的库 / Libraries used

### golang.org/x/crypto（acme/autocert）、x/net、x/text

- 作者 / 组织：The Go Authors / Go 项目
- 仓库：https://github.com/golang/crypto
- 版本：x/crypto v0.62.0（x/net v0.65.0、x/text v0.45.0 为传递依赖，go.mod 钉版）
- 许可证：BSD-3-Clause
- 使用方式：ACME 协议客户端，负责向 Let's Encrypt / ZeroSSL
  申请与续期证书（`internal/certmgr`）。

## 设计参照 / Design reference

### ALTCHA

- 作者 / 组织：altcha-org（BAU Software s.r.o.）
- 仓库：https://github.com/altcha-org/altcha
- 官网：https://altcha.org
- 许可证：MIT
- 参照点：完全自部署的 PoW 人机验证形态、签名挑战参数、
  无状态校验与难度成本模型。瀛盾的实现为自行编写，
  不使用其 widget 或服务端库。

## 功能参照 / Feature reference

### Cap

- 作者 / 组织：tiagozip
- 仓库：https://github.com/tiagozip/cap
- 许可证：Apache-2.0
- 参照点：工作量证明之上的浏览器环境检测、`siteverify`
  兼容验证接口、站点密钥管理、抗 GPU 的工作量证明、
  挑战难度自适应。瀛盾的实现为自行编写。

## 机制参照 / Mechanism reference

### Anubis

- 作者 / 组织：Xe Iaso / Techaro（TecharoHQ）
- 仓库：https://github.com/TecharoHQ/anubis
- 许可证：MIT
- 参照点：全站工作量证明挑战页机制（SHA-256 挑战、
  解题后签名 cookie），用于抵御 AI 爬虫。瀛盾不使用
  Anubis 的品牌与吉祥物形象。

## 已整合（仅 opt-in 构建标签）/ Used (opt-in build tag only)

### 推理引擎：onnxruntime_go + ONNX Runtime

- 作者 / 组织：yalue（Nathan Otterness，Go 绑定）；
  Microsoft（ONNX Runtime）
- 仓库：https://github.com/yalue/onnxruntime_go 、
  https://github.com/microsoft/onnxruntime
- 许可证：MIT（绑定，Copyright (c) 2023 Nathan Otterness）+
  MIT（ONNX Runtime，Copyright (c) Microsoft Corporation）
- 使用方式：本地模型推理引擎代码已整合于
  `internal/localmodel/engine_ort.go`，位于 opt-in build tag
  `yingshield_ort` 之后，按 onnxruntime_go v1.38.1 与
  ONNX Runtime 1.31.0 头文件核实（见
  `internal/localmodel/ENGINE.md`）。它不在 `go.mod` 中，
  默认 `CGO_ENABLED=0` 构建不含其任何代码；opt-in 的构建者
  显式添加 require。标签构建需要 cgo 与版本匹配的
  `libonnxruntime` 共享库随二进制分发，并附其 MIT 许可证
  全文与 ONNX Runtime 的 `ThirdPartyNotices.txt`；共享库
  永不内嵌、永不静默下载。在可运行模型产物钉版（见下）
  之前，默认构建如实报告引擎不可用并走兜底。纯 Go 备选
  knights-analytics/hugot + GoMLX（均 Apache-2.0）同为
  候选，均未整合。

## 候选（未整合、未启用）/ Candidates (not integrated, not enabled)

以下模型条目仅为致谢与许可证登记的预先记录：**均未整合、未
vendor、未随 Docker 镜像分发、默认不下载**（本地模型路径
当前跑的是明确标注的启发式兜底）。列在这里不代表已在使用；
每条都写明启用条件，满足并真正启用后才移入上文「已使用」
并随附钉版产物与许可证全文。

### 本地模型候选：xxhama/bert-base-uncased-webattack

- 作者 / 组织：xxhama（Hugging Face）
- 仓库：https://huggingface.co/xxhama/bert-base-uncased-webattack
- 许可证：Apache-2.0（模型卡元数据声明值）；声明的基座
  google-bert/bert-base-uncased 同为 Apache-2.0。上游仓库
  本身不含 LICENSE / NOTICE 文件，任何再分发须由我们随附
  Apache-2.0 全文与归属声明；模型卡所列训练数据来源
  （ODC-By、CC-BY-4.0、Apache-2.0、MIT 条款）亦须在分发
  前在此登记致谢。
- 候选角色：默认本地分类器——BERT 级（约 1.1 亿参数）序列
  分类，同步、CPU、单核预算内检查被规则层升级的请求，
  经由钉版上游权重导出的 ONNX 运行（上游不发布 ONNX
  文件）。
- 状态 / 启用条件：**上游快照已钉版**（revision
  `856ac73d78af600ec8005e5c6e52caedb6379484`，2026-12-30
  核实；完整文件清单、大小与 SHA-256 见 `internal/modeldl`
  的 `DefaultClassifierPin`；合计 438,918,408 字节，权重
  仅 FP32 `model.safetensors`）。2026-12-31 已自导出
  ONNX 并 INT8 量化，工件已钉版（181,454,871 字节，
  SHA256 0f46ae7f…b8fa04，见 `internal/modeldl`），Go
  引擎实测跑通。工件已发布于 GitHub release（tag `model`），下载验哈希、
  不匹配 fail-closed；永不内嵌
  二进制/镜像、永不静默拉取。资源数字已实测（2026-12-31）：INT8 ONNX 工件
  181,454,871 字节、内存约 320 MB、单核 seq64 约 40 ms。非商业许可证模型一律排除。

### 本地模型候选：Qwen2.5-0.5B-Instruct（GGUF）

- 作者 / 组织：Qwen（阿里云）
- 仓库：https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF
- 许可证：Apache-2.0（启用前须按钉版 checkpoint 卡复核）
- 候选角色：可选第二意见，仅异步复检采样/升级流量，永不
  进同步请求路径。Qwen3-0.6B（GGUF，Apache-2.0）为同级
  备选，二者至多取一，定版时实测对比后决定。
- 状态 / 启用条件：已登记于代码但未钉版、默认不下载；
  启用条件同上（钉版、哈希、opt-in 下载、许可证复核），
  且 GGUF 引擎（llama.cpp 系）为独立选型，同样未整合。

## 说明

- 许可证明细与声明见仓库根目录
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)。
- 瀛盾不包含原 WAF（biubo / biubo-rust）的任何代码、素材
  或品牌；它只是前置学习产品与参照对象。

## 地理数据源 / Geolocation data sources

攻击地图的地理数据默认离线解析，在线渠道均为运营者显式可选，
默认不启用、瀛盾不内置任何 key。启用在线渠道即把攻击来源 IP
发送至该服务，面板攻击地图会如实标注。

### DB-IP Lite（默认离线）

- 组织：DB-IP
- 下载：https://db-ip.com/db/download/ip-to-country-lite
- 许可证：CC BY 4.0（商用可用，须归属；网页展示结果须带
  DB-IP 链接，面板攻击地图页脚已带）
- 使用方式：运营者自行下载免费月度国家级 CSV（无需账号），
  以 `geo.database_path` 指向；数据库不随瀛盾分发、不自动下载。

### IPinfo Lite（在线可选）

- 组织：IPinfo
- 官网：https://ipinfo.io/lite
- 许可证：CC BY-SA 4.0（商用可用，须归属标注，面板地图页脚带链接）
- 使用方式：`geo.provider=ipinfo`，运营者自备免费 token；
  国家级、无请求上限。

### FreeIPAPI（在线可选）

- 官网：https://freeipapi.com
- 条款：免费计划商用可用、无需账号、60 次/分钟、HTTPS
- 使用方式：`geo.provider=freeipapi`，城市级。

### dklyIPdatabase（在线可选）

- 官网：https://ipinfo.dkly.net
- 条款：运营者自备 API key（瀛盾不内置、不分发任何 key）
- 使用方式：`geo.provider=dkly`，城市级，60 次/分钟。

已评估排除：ip-api.com（免费端点 HTTP-only 且禁商用）、
ipapi.co（免费为试用、非生产）。MaxMind GeoLite2 需账号且
再分发受限，未作默认离线源。
