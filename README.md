# YingShield-瀛盾

**防御 AI 自动化探测、扫描与攻击资产的开源 WAF。**
A self-hosted, open-source WAF that defends your assets against
AI-automated probing, scanning, and attacks.

> 本 README 是瀛盾的**产品定义**：我们按这里写的目标开发。
> 「产品定义」一节描述瀛盾是什么、将成为什么；「当前实现状态」
> 一节如实标注每一项做到哪一步。两者不一致时，以状态表为准
> 判断今天能用什么，以产品定义为准判断往哪走。
>
> This README is YingShield's **product definition** — development
> follows it. "Product definition" describes what YingShield is and
> will be; "Implementation status" states honestly how far each item
> has gotten. When they differ, trust the status table for what works
> today and the definition for where we are headed.

## 产品定义 / Product definition

### 定位 / What it defends

AI 正在被用来自动化地对资产进行探测、扫描和攻击：网站、服务器、
接口、后台、云资源都在射程之内，尤其是利用 0day 漏洞。传统 WAF
靠静态规则，0day 不在规则库里，等规则更新出来，资产早已被打穿。

瀛盾的思路是看**行为链**：AI Agent 观察返回结果、调整下一步
动作、持续试探后台与接口、枚举权限、寻找未知漏洞的利用路径，
这些动作连起来是有特征的。瀛盾在利用成功之前识别并拦截这条链，
而不是等某一条规则命中。

AI API 密钥探测、额度滥用、模型与分组枚举、注册滥用，是其中一个
场景，但不是瀛盾的主要目的。

YingShield watches the *behavior chain* of AI-automated probing,
scanning, and attacks against websites, APIs, admin panels, and cloud
assets, including 0-day exploitation attempts, and intervenes before
the exploit lands. AI API abuse is one scenario, not the main purpose.

### 形态 / Form factor

- Go 单二进制，自部署，无外部服务依赖
- 反向代理形态，坐在你的站点前面，终止 TLS 并按 Host 路由到上游
- 原创 PoW 人机验证，完全自部署，不把访客数据交给第三方
  验证服务；设计上参照 ALTCHA、Cap、Anubis 等开源项目
  （见 [致谢](docs/CREDITS.md)），不整合其代码
- 行为链评分、规则引擎、限流、事件日志与管理面板
- 规则以 **OWASP CRS**（Core Rule Set）为底座：社区版默认规则集
  是经筛选的高置信子集，任何人的任何网站装上都应被保护、且不被
  默认规则打挂；完整规则集与精细调优在商业版解锁
- 规则集通过签名更新通道持续下发，0day 虚拟补丁快速跟进

- Single Go binary, self-hosted, no external service dependency
- Reverse proxy in front of your sites, terminating TLS and routing
  by Host to upstreams
- Original proof-of-work human verification, fully self-hosted;
  ALTCHA, Cap, and Anubis are design references only (see
  [credits](docs/CREDITS.md)), their code is not integrated
- Behavior-chain scoring, rules engine, rate limiting, event log,
  and a management panel
- Rules are based on the **OWASP CRS** (Core Rule Set): the
  Community Edition default ruleset is a filtered, high-confidence
  subset, so any website can be protected out of the box without
  default rules breaking it; the full ruleset and fine-grained
  tuning are commercial unlocks
- Signed rule updates, with fast virtual patching for 0-days

### 社区版与商业版 / Community vs. commercial

社区版与商业版是 **CentOS 与 RHEL** 的关系：同一套核心，社区版
真能用、负责分发铺量；商业版是下游加固版，卖稳定版、长期维护、
安全补丁优先与支持/SLA，**再加功能解锁**。商业版在社区版大版本
之上分叉，商业代码不在本仓库。

**社区版**（本仓库，AGPL-3.0 开源，功能真能用，限制在规模和
控制权）：

- 只保护 **1 个 zone**（一个注册域及其全部子域，按
  [Cloudflare 的 zone 模型](https://www.cloudflare.com/learning/dns/glossary/dns-zone/)
  理解即可），zone 下最多 **10 个主机名**
- 默认规则集为 OWASP CRS 的筛选子集：只含高置信、低误杀规则，
  目标是任何网站默认即受保护。完整规则集、规则分级与例外调优
  是商业版功能
- 只有粗粒度预设：保护等级（低 / 中 / 高 / 被攻击中）与开关，
  默认参数由我们调好。精细调整（阈值、窗口、规则例外、按路径
  策略等）是商业版功能
- 超限只锁新增，不停存量：超出限制的新创建会被直接拒绝，
  已保护的域名不会因超限而裸奔
- 小微企业可邮件申请，审核后赠送商业版最低档

**商业版**按 Cloudflare 式分档售卖（Pro / Business / Enterprise，
按 zone 计费），在社区版之上提供：

- 多 zone 与更多主机名、通配符
- 全部精细设置：阈值、窗口、挑战难度、规则例外、按路径/UA/IP
  策略、误报白名单、日志保留与导出、告警方式
- 完整的 AI 攻击链检测与浏览器环境检测
- 跨站威胁情报、集群部署
- 稳定版、长期维护、安全补丁优先与支持/SLA

The Community Edition protects 1 zone (a registrable domain and its
subdomains, Cloudflare-style) with up to 10 hostnames, ships a
filtered high-confidence subset of the OWASP CRS as its default
ruleset (any website protected by default, without breakage), and
offers preset protection levels and coarse switches only. Creations beyond
the limits are rejected; existing protected sites keep running.
Fine-grained settings, multiple zones, full AI attack-chain
detection, threat intel, clustering, and support/SLA are part of the
commercial edition — sold in Cloudflare-style per-zone tiers
(Pro / Business / Enterprise), forked from Community Edition major
versions, with RHEL-style assurance plus feature unlocks. No
commercial code lives in this repository. Small and micro businesses
can apply by email for a granted entry commercial tier.

## 当前实现状态 v0.1 / Implementation status (v0.1)

早期开发中（v0.1 骨架阶段），尚不适合生产环境。状态分三档：
✅ 已实现 / 🚧 进行中 / 📋 规划中。

Early development (v0.1 skeleton), not production-ready yet.
✅ implemented / 🚧 in progress / 📋 planned.

| 能力 / Capability | 状态 / Status | 说明 / Notes |
| --- | --- | --- |
| 反向代理（按 Host 路由） | ✅ | HTTP；流式透传 |
| 规则引擎与基础规则集 | ✅ | 原创基础规则；敏感文件、穿越、扫描器 UA 等 |
| OWASP CRS 规则导入 | 🚧 | CRS 导入/转换层开发中；社区版默认将切换为 CRS 筛选子集（高置信、低误杀） |
| 请求体检查 | 🚧 | 请求体进入检查上下文开发中，覆盖 POST body 注入等 |
| 行为链评分 | 🚧 | 基础信号已实现，未经真实流量调优 |
| 限流 | ✅ | 令牌桶，per-IP 与 per-IP+路径 |
| 人机挑战（原创 PoW） | ✅ | 原创实现：签名挑战、单次兑换、防重放、host 绑定 cookie；ALTCHA/Cap/Anubis 仅作设计参照 |
| 浏览器环境检测 | 📋 | 自动化浏览器痕迹检测规划中，PoW 之上再加一层 |
| 管理面板 | 🚧 | 只读统计/事件/致谢页；登录鉴权接线中 |
| 社区版限制（1 zone / 10 主机名） | 🚧 | 校验已实现；「超限只拒新增」语义实现中，当前超限仍整体拒绝加载 |
| zone 子域自动保护 | 📋 | 当前须在 `sites` 逐个列出主机名，未列出返回 404 |
| 粗粒度开关 | 🚧 | 当前只有保护等级预设，逐项开关待补 |
| TLS / ACME | 📋 | 当前只监听明文 HTTP，需前置代理终止 TLS |
| 持久化（事件/配置） | 📋 | 事件在内存环形缓冲，重启清空；配置改文件后重启 |
| 规则更新通道 | 📋 | 规则随二进制发布 |
| 商业版（多 zone、精细设置、威胁情报、集群、SLA） | 📋 | 未发布；商业代码不在本仓库 |

## 快速上手 / Quickstart

需要 Go 1.27（见 `go.mod`）。

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
go build -o yingshield ./cmd/yingshield
```

写配置文件 `yingshield.json`（字段与 `internal/config` 的 schema
一致；未知字段会被拒绝）：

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

```sh
./yingshield -config yingshield.json
```

- 代理监听 `listen`（默认 `:8080`），把要保护域名的流量指到这里；
  当前版本未在 `sites` 中列出的 Host 返回 404
- 管理面板监听 `panel_listen`（默认 `127.0.0.1:8081`），
  浏览器打开 `http://127.0.0.1:8081/` 看统计与最近事件，
  `/credits` 是开源致谢页。面板鉴权接线完成前不要把
  `panel_listen` 改到公网地址
- `level` 取值：`low` / `medium` / `high` / `under_attack`
- `challenge_secret` 至少 16 字符；省略时会生成临时密钥，
  重启后已验证的 cookie 失效
- 不带 `-config` 且当前目录没有 `yingshield.json` 时以默认配置
  启动（无保护站点）；显式指定不存在的配置文件会直接报错

Requires Go 1.27. Build with `go build -o yingshield
./cmd/yingshield`, write `yingshield.json` as above, and run
`./yingshield -config yingshield.json`. The proxy listens on
`listen` (default `:8080`); in the current version unlisted hosts
get 404. The panel listens on `panel_listen`
(default `127.0.0.1:8081`); do not expose it publicly until panel
authentication is wired in.

## 许可证 / License

本项目以 **AGPL-3.0** 开源，见 [LICENSE](LICENSE)。

如果你需要把瀛盾用于闭源 SaaS、嵌入闭源产品，或需要商业支持与
保障，可以购买**商业双授权**，免除 AGPL 义务。（购买渠道随
商业版一同开放，见上方状态表。）

YingShield is licensed under AGPL-3.0. A commercial dual license is
available for closed-source SaaS, proprietary embedding, and
supported deployments. (Purchasing opens with the commercial
edition; see the status table above.)

## 致谢 / Credits

瀛盾在设计上参照了优秀的开源项目；规则集以 OWASP CRS
（Apache-2.0）为底座。明细见
[docs/CREDITS.md](docs/CREDITS.md) 与
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 关于代码来源

瀛盾是全新用 Go 编写的项目。前置学习产品 biubo-rust 仅作参照，
本仓库不包含原 WAF 的任何代码、素材或品牌。

---

本项目由瀛光 AI 赞助

[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)
