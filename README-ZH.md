# YingShield-瀛盾

[English](README.md) | [简体中文](README-ZH.md)

**防御 AI 自动化探测、扫描与攻击资产的开源 WAF。**

AI 正在被用来自动化地对网站、服务器、接口、后台与云资源进行
探测、扫描和攻击，尤其是利用 0day 漏洞。传统 WAF 靠静态规则，
0day 不在规则库里，等规则更新出来，资产可能早已被打穿。

瀛盾的思路是看**行为链**：AI Agent 观察返回结果、调整下一步
动作、持续试探后台与接口、枚举权限、寻找未知漏洞的利用路径，
这些动作连起来是有特征的。瀛盾的目标是在利用成功之前识别并
拦截这条链，而不是等某一条规则命中。AI API 密钥探测、额度
滥用、注册滥用是其中一个场景，不是主要目的。

本 README 描述瀛盾是什么、往哪走；[状态表](#状态v01)如实标注
每一项做到哪一步。两者不一致时，以状态表为准判断今天能用什么。

## 特性

- **AI 防御**：从流量学习端点并进入观察期，按类型处理请求、校验
  已知 API 的 schema。未知 API 可触发挑战或升级检查。OpenAPI
  导入目前只有库实现，没有用户入口。
- **本地 AI 检查**：默认构建使用明确标注的启发式；可选构建
  用 ONNX Runtime 在 CPU 上推理，模型文件须手动安装。
- **OWASP CRS + 原创规则**：内置筛选后的 149 条 CRS 规则；支持离线签名包。
  上线前先在测试环境验证误报。
- **原创 PoW 人机验证**，完全自部署，不把访客数据交给第三方
  验证服务；ALTCHA、Cap、Anubis 仅作设计参照（见
  [致谢](docs/CREDITS.md)），不整合其代码
- **Go 反向代理**：按 Host 路由，支持行为链评分、限流、ACME HTTPS、
  可信代理与 nginx 配置迁移。
- **管理面板**：事件、AI 和端点视图、攻击地图、证书管理、粗粒度
  热加载、Prometheus 指标、JSONL 导出。
- **保护范围**：1 个 zone（一个注册域及其子域），zone 下最多
  10 个主机名。超限的新创建（新 zone / 新站点 / 通配符）逐个
  拒绝并警告；已保护的域名不会因超限而裸奔
- **粗粒度预设**：保护等级（低 / 中 / 高 / 被攻击中）与开关，
  默认参数由我们调好

## 从源码安装

瀛盾只分发源码：不提供预编译二进制，也不发布官方预编译镜像，
下载源码自行编译安装。需要与 `go.mod` 匹配的 Go 工具链
（当前 Go 1.27；如有变动以 `go.mod` 为准）。

`master` 是当前未发布的开发主线，也是默认检出的分支。
独立的 `dev` 分支仍在计划中，尚未建立。

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
go build -o yingshield ./cmd/yingshield
# 或：make build   # 产物 bin/yingshield
```

也可以用仓库 `Dockerfile` 自行构建镜像：

```sh
docker build -t yingshield:local .
```

## 快速开始

写好配置文件 `yingshield.json`（见[配置](#配置)），然后运行：

```sh
./yingshield -config yingshield.json
```

- 代理监听 `listen`（默认 `:8080`），把要保护域名的流量指到
  这里；当前未在 `sites` 中列出的 Host 返回 404
- 管理面板监听 `panel_listen`（默认 `127.0.0.1:8081`），打开
  `http://127.0.0.1:8081/` 看统计与最近事件，`/credits` 是
  开源致谢页。用户名 `admin`，密码为 `panel_token` 或自动生成的
  `state_dir/panel-token`。建议保留回环绑定或配置 `panel_tls`。
- 不带 `-config` 且当前目录没有 `yingshield.json` 时以默认配置
  启动（无保护站点）；显式指定不存在的配置文件会直接报错

## 配置

字段与 `internal/config` 的 schema 一致；未知字段会被拒绝。
热加载、密钥轮换、告警和 DNS-01 见[运行操作](docs/OPERATIONS.md)。

```json
{
  "listen": ":8080",
  "panel_listen": "127.0.0.1:8081",
  "level": "medium",
  "challenge_secret": "change-me-at-least-16-chars",
  "zones": [
    {
      "zone": "example.com",
      "sites": [
        { "host": "example.com", "upstream": "http://127.0.0.1:3000" },
        { "host": "www.example.com", "upstream": "http://127.0.0.1:3000" }
      ]
    }
  ]
}
```

[配置项全表](docs/DEPLOYMENT.md#21-配置项参考)覆盖 TLS、可信代理、
Geo、AI 及 nginx 风格站点选项。

## 文档索引

- [路线图](ROADMAP.md) ·
  [部署](docs/DEPLOYMENT.md) ·
  [AI 部署](docs/DEPLOYMENT-AI.md) ·
  [分支模型](docs/BRANCHING.md) ·
  [开发](docs/DEVELOPMENT.md) ·
  [参与贡献](CONTRIBUTING.md)
- [AI 防御](docs/AI-DEFENSE.md) ·
  [AI 渗透威胁模型](docs/THREAT-MODEL-AI-PENTEST.md) ·
  [威胁模型](docs/THREAT-MODEL.md) ·
  [端点保护](docs/ENDPOINT-PROTECTION.md) ·
  [模型选型](docs/MODEL-SELECTION.md)
- [CRS 策略](docs/CRS-STRATEGY.md) ·
  [CRS 覆盖](docs/CRS-COVERAGE.md) ·
  [CRS 导入报告](docs/CRS-IMPORT-REPORT.md) ·
  [规则集调研](docs/RULESET-RESEARCH.md) ·
  [规则更新通道](docs/RULE-UPDATE-CHANNEL.md)
- [挑战设计](docs/CHALLENGE-DESIGN.md) ·
  [加固](docs/HARDENING.md) ·
  [安全](docs/SECURITY.md) ·
  [致谢](docs/CREDITS.md)

## 状态（v0.1）

早期开发中（v0.1 骨架阶段），尚不适合生产环境。
✅ 已实现 / 🚧 进行中 / 📋 规划中。

| 能力 | 状态 | 说明 |
| --- | --- | --- |
| 反向代理（按 Host 路由） | ✅ | HTTP；流式透传；slowloris 有界防护与 gzip 有界解压检查 |
| 规则引擎与原创基础规则集 | ✅ | 敏感文件、穿越、扫描器 UA 等 |
| OWASP CRS 筛选子集 | ✅ | CRS 4.32.0 **149 条**。原创规则 + CRS 在仓库语料直接拦截 **51/63（81.0%）**，10 条仅计分、2 条漏检，合法误报 0/62；并非真实流量 |
| 请求体检查 | ✅ | 有界前缀检查（默认 64 KiB，上限 1 MiB），向上游恢复完整请求体；可启用 `strict_body_inspection` 拒绝检查盲区 |
| AI 防御：端点清单与请求分类 | 🚧 | 流量学习含观察期，请求分类、schema 校验与面板清单已接线；OpenAPI 导入无用户入口 |
| AI 防御：AI 检查模块 | 🚧 | INT8 ONNX 已钉版，托管 URL 指向 GitHub `model` release（约 181 MB）。共享 VM 实测峰值进程内存约 320 MB（含 Python/ORT）、seq64 约 40 ms。真推理需 `yingshield_ort`、ONNX Runtime 和手动安装模型及词表；自动下载未接线。默认构建的本地模式用明确标注的启发式 |
| 行为链评分 | 🚧 | post-response 反馈已接线；阈值未经真实流量调优 |
| 限流 | ✅ | 令牌桶，per-IP 与 per-IP+路径 |
| 人机挑战（原创 PoW） | ✅ | 签名挑战、单次兑换、防重放、host 绑定 cookie |
| 浏览器环境信号 | ✅ | 可选；仅传四位能力/自动化标志，与 PoW 融合，不上传原始指纹，不作机器人身份证明 |
| 管理面板 | ✅ | 令牌鉴权；指标、JSONL 导出、粗粒度热切换、申请证书和 nginx 迁移预览 |
| 保护范围限制（1 zone / 10 主机名） | ✅ | 超限新创建逐个拒绝并警告，存量保护不受影响 |
| Zone 主机名路由 | ✅ | 仅保护和转发 `sites` 逐个列出的 Host；未列出返回 404，社区版无通配路由 |
| 防护设置 | ✅ | 面板支持保护等级预设和 `ruleset` 选择 |
| TLS / ACME | ✅ | HTTP-01 或 DNS-01（手工/webhook）；自带服务端证书、可选面板 TLS |
| TLS 策略 | ✅ | 所有 HTTPS 站点默认 **TLS 1.3 + X25519MLKEM768 后量子混合**密钥交换与 **HSTS**；自签名/过期/域名不匹配证书默认拒绝（放行自签名需显式确认文案） |
| nginx 迁移 | ✅ | CLI 先预览再生成配置，面板支持预览；990 条指令矩阵标出需人工处理的替代方案和不支持项，原配置不动。见[迁移指南](docs/NGINX-MIGRATION.md) |
| nginx 语义 | ✅ | upstream 负载均衡、备用池、被动转移及可选主动探活（面板可见）；location、`proxy_*`、gzip、缓存、鉴权、限额及静态路由 |
| 持久化（事件/配置） | 🚧 | 配置原子落盘、面板令牌持久化、部分运行状态有界保留；进程指标重启清零 |
| 攻击地图（Geo） | ✅ | 默认离线 DB-IP Lite，运营者自备 CSV；在线查询需显式启用 |
| 可信代理 | ✅ | 支持跳数和 CIDR 白名单；默认忽略转发头 |
| 云端分类器 | 🚧 | 普通社区版未开通；未注入瀛光渠道的构建会拒绝 cloud 配置 |
| 签名规则更新 | 🚧 | 离线 Ed25519 验签/导入、灰度及上一版回滚；无公钥默认关闭，无在线轮询 |
| 公共后缀表（PSL） | 🚧 | 可加载官方 `.dat`，支持通配及例外规则；默认仍用内置子集，未附带全量快照 |
| small-llm | 📋 | 研究候选已推迟，无模型下载与异步推理 |
| 本批范围外 | 📋 | HTTP/3、集群、威胁情报、CRS PL 分级、真实流量验证 |

## 许可证与致谢

本项目以 **AGPL-3.0** 开源，见 [LICENSE](LICENSE) 与[许可补充条款](docs/LICENSE-ADDITIONAL.md)（版本分档、商标、禁止闭源利用）。

设计上参照了优秀的开源项目；规则集以 OWASP CRS（Apache-2.0）
为底座。明细见 [docs/CREDITS.md](docs/CREDITS.md) 与
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

瀛盾是全新用 Go 编写的项目。前置学习产品 biubo-rust 仅作参照，
本仓库不包含原 WAF 的任何代码、素材或品牌。

---

本项目由瀛光 AI 赞助

[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)
