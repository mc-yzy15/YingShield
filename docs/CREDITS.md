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

## 说明

- 许可证明细与声明见仓库根目录
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)。
- 瀛盾不包含原 WAF（biubo / biubo-rust）的任何代码、素材
  或品牌；它只是前置学习产品与参照对象。
