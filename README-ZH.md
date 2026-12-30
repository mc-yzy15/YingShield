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

- **专防 AI 自动渗透**：攻击者用 AI Agent 不断试探、变形、绕过，
  不该因为静态规则没命中就放行（例如规则集未收录的 XSS 变体）
- **API 端点清单**：导入 OpenAPI 描述、从真实流量学习实际被
  调用的端点（含未声明的影子 API）；清单外的请求不默认信任
- **请求分类**：静态资源（HTML/CSS/JS）默认放行；已知 API 按
  清单与规则检查；未知、长得像 API 或形态怪异的请求升级到
  强防御，包括 AI 检查模块
- **本地 AI 检查**：设计为可下载的本地小模型（CPU 推理，请求
  数据不出你的服务器）；做到哪一步见状态表
- **规则以 OWASP CRS 为底座**：默认规则集是 Core Rule Set 的
  筛选高置信子集加原创规则，任何网站装上即受保护、且不被默认
  规则打挂；目标是通过签名更新通道下发规则、快速虚拟补丁 0day
- **原创 PoW 人机验证**，完全自部署，不把访客数据交给第三方
  验证服务；ALTCHA、Cap、Anubis 仅作设计参照（见
  [致谢](docs/CREDITS.md)），不整合其代码
- **Go 反向代理**：按 Host 路由到上游，含行为链评分、限流、
  事件日志与管理面板；产物为自部署单二进制
- **保护范围**：1 个 zone（一个注册域及其子域），zone 下最多
  10 个主机名。超限的新创建（新 zone / 新站点 / 通配符）逐个
  拒绝并警告；已保护的域名不会因超限而裸奔
- **粗粒度预设**：保护等级（低 / 中 / 高 / 被攻击中）与开关，
  默认参数由我们调好

## 从源码安装

瀛盾只分发源码：不提供预编译二进制，也不发布官方预编译镜像，
下载源码自行编译安装。需要与 `go.mod` 匹配的 Go 工具链
（当前 Go 1.27；如有变动以 `go.mod` 为准）。

- **主线分支**：大版本与 hotfix 直接并入主线，正常使用从主线
  取源码编译
- **开发分支**：beta / 测试版。检出后同样自行编译试用；预期
  会有 breakage，不要把它当唯一防线

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
# 默认检出主线；试用 beta/测试版时改为检出开发分支，再构建：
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
  开源致谢页。把 `panel_listen` 改到非回环地址前必须设置
  `panel_token`
- 不带 `-config` 且当前目录没有 `yingshield.json` 时以默认配置
  启动（无保护站点）；显式指定不存在的配置文件会直接报错

## 配置

字段与 `internal/config` 的 schema 一致；未知字段会被拒绝。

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

- `level`：`low` / `medium` / `high` / `under_attack`
- `ruleset`：`filtered`（默认，CRS 筛选子集 + 原创规则）/ `off`
- `body_inspect_limit_kb`：请求体检查上限（默认 64，最大 1024）
- `challenge_secret`：至少 16 字符；省略时生成临时密钥，重启后
  已验证的 cookie 失效
- `panel_token`：管理面板的令牌鉴权；把 `panel_listen` 暴露到
  回环之外前必须设置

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
| OWASP CRS 筛选子集 | ✅ | CRS 4.32.0 筛选子集 **124 条**，与原创规则共同接线。内部语料（63 条攻击 + 62 条合法请求）：直接拦截 42/63（**66.7%**），另 17 条仅计分、4 条漏检；合法请求误报 0/62。自建小样本，不代表真实流量表现 |
| 请求体检查 | ✅ | 请求体前缀进入检查（默认 64 KiB，上限 1 MiB），检查后完整恢复透传上游 |
| AI 防御：端点清单与请求分类 | 🚧 | 已接入管线：OpenAPI 导入 + 流量学习影子 API；静态默认放行 / 未知 API 挑战 / schema 校验 |
| AI 防御：AI 检查模块 | 🚧 | 检查模块已接入（预算、结论缓存、fail 模式）。本地推理引擎经 **opt-in 构建标签 `yingshield_ort`** 接入（cgo 调用 ONNX Runtime；默认构建不含 cgo/ONNX，本地模式跑明确标注的启发式降级）。候选模型快照已钉版，但上游只有 FP32 safetensors、**没有 ONNX 文件**，因此**模型下载尚未启用**（下载约 439 MB、内存约 700 MB，均为估算、非实测） |
| 行为链评分 | 🚧 | 基础信号已实现，未经真实流量调优；post-response 行为链反馈已实现但主入口尚未接线 |
| 限流 | ✅ | 令牌桶，per-IP 与 per-IP+路径 |
| 人机挑战（原创 PoW） | ✅ | 签名挑战、单次兑换、防重放、host 绑定 cookie |
| 浏览器环境检测 | 📋 | 自动化浏览器痕迹检测规划中，位于 PoW 之上 |
| 管理面板 | ✅ | 只读统计/事件/致谢页（`internal/panel/web/`，经 `go:embed` 嵌入）；`panel_token` 令牌鉴权已接线 |
| 保护范围限制（1 zone / 10 主机名） | ✅ | 超限新创建逐个拒绝并警告，存量保护不受影响 |
| zone 子域自动保护 | 📋 | 当前须在 `sites` 逐个列出主机名，未列出返回 404 |
| 粗粒度开关 | 🚧 | 保护等级预设与 `ruleset` 开关已实现，逐项开关待补 |
| TLS / ACME | ✅ | ACME 自动申请/续期（Let's Encrypt / ZeroSSL，HTTP-01、显式同意条款、仅已配置主机名）；`tls_listen` 提供 HTTPS。DNS-01 已预留接口、尚未接线 |
| TLS 策略 | ✅ | 所有 HTTPS 站点默认 **TLS 1.3 + X25519MLKEM768 后量子混合**密钥交换与 **HSTS**；自签名/过期/域名不匹配证书默认拒绝（放行自签名需显式确认文案） |
| nginx 一键迁移 | ✅ | `yingshield migrate nginx -from /etc/nginx/nginx.conf` 先预览后写 YingShield 配置（面板也有预览接口）；990 条指令支持矩阵，不支持指令逐条报告理由，原配置不动。见 [docs/NGINX-MIGRATION.md](docs/NGINX-MIGRATION.md) |
| nginx 语义 | ✅ | upstream 负载均衡（加权/least_conn/ip_hash/random/hash、backup）、location、`proxy_*` 全家、gzip、缓存、`auth_basic`、allow/deny、`limit_req`/`limit_conn`、静态 `root`/`try_files`、`return`/`rewrite`、`error_page` |
| 持久化（事件/配置） | 📋 | 事件在内存环形缓冲，重启清空；配置改文件后重启 |
| 规则更新通道 | 📋 | 规则内嵌在源码中；签名更新通道尚未实现 |

## 许可证与致谢

本项目以 **AGPL-3.0** 开源，见 [LICENSE](LICENSE)。
商业授权请通过本仓库联系维护者。

设计上参照了优秀的开源项目；规则集以 OWASP CRS（Apache-2.0）
为底座。明细见 [docs/CREDITS.md](docs/CREDITS.md) 与
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

瀛盾是全新用 Go 编写的项目。前置学习产品 biubo-rust 仅作参照，
本仓库不包含原 WAF 的任何代码、素材或品牌。

---

本项目由瀛光 AI 赞助

[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)
