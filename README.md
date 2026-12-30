# YingShield-瀛盾

**防御 AI 自动化探测、扫描与攻击资产的开源 WAF。**
A self-hosted, open-source WAF that defends your assets against
AI-automated probing, scanning, and attacks.

> 状态：早期开发中（v0.1 骨架阶段），尚不适合生产环境。
> Status: early development. Not production-ready yet.

## 定位 / What it defends

AI 正在被用来自动化地对资产进行探测、扫描和攻击：网站、服务器、
接口、后台、云资源都在射程之内，尤其是利用 0day 漏洞。传统 WAF
靠静态规则，0day 不在规则库里，等规则更新出来，资产早已被打穿。

瀛盾的思路是看**行为链**：AI Agent 观察返回结果、调整下一步动作、
持续试探后台与接口、枚举权限、寻找未知漏洞的利用路径，这些动作
连起来是有特征的。瀛盾在利用成功之前识别并拦截这条链，而不是等
某一条规则命中。

AI API 密钥探测、额度滥用、模型与分组枚举、注册滥用，是其中一个
场景，但不是瀛盾的主要目的。

YingShield watches the *behavior chain* of AI-automated probing,
scanning, and attacks against websites, APIs, admin panels, and cloud
assets, including 0-day exploitation attempts, and intervenes before
the exploit lands. AI API abuse is one scenario, not the main purpose.

## 形态 / Form factor

- Go 单二进制，自部署，无外部服务依赖
- 反向代理形态，坐在你的站点前面
- 内置 ALTCHA 人机验证（MIT，见 [致谢](docs/CREDITS.md)）
- 行为链评分、规则引擎、限流、事件日志与管理面板

## 社区版 / Community Edition

本仓库是社区版，AGPL-3.0 开源，功能真能用，限制在规模和控制权：

- 只保护 **1 个 zone**（一个注册域及其全部子域，按
  [Cloudflare 的 zone 模型](https://www.cloudflare.com/learning/dns/glossary/dns-zone/)
  理解即可），zone 下最多 **10 个主机名**
- 只有粗粒度预设：保护等级（低 / 中 / 高 / 被攻击中）与开关，
  默认参数由我们调好。精细调整（阈值、窗口、规则例外、按路径
  策略等）是商业版功能
- 超限只锁新增，不停存量：已保护的域名不会因超限而裸奔

商业版在社区版大版本之上分叉，提供多 zone、全部精细设置、
AI 攻击链检测、威胁情报、集群与支持/SLA 等。商业代码不在本仓库。

The Community Edition protects 1 zone with up to 10 hostnames and
offers preset protection levels only. Fine-grained settings, multiple
zones, AI attack-chain detection, threat intel, clustering, and
support/SLA are part of the commercial edition, which is forked from
Community Edition major versions. No commercial code lives in this
repository.

## 许可证 / License

本项目以 **AGPL-3.0** 开源，见 [LICENSE](LICENSE)。

如果你需要把瀛盾用于闭源 SaaS、嵌入闭源产品，或需要商业支持与
保障，可以购买**商业双授权**，免除 AGPL 义务。

YingShield is licensed under AGPL-3.0. A commercial dual license is
available for closed-source SaaS, proprietary embedding, and
supported deployments.

## 致谢 / Credits

瀛盾整合或参照了优秀的开源项目，明细见
[docs/CREDITS.md](docs/CREDITS.md) 与
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 关于代码来源

瀛盾是全新用 Go 编写的项目。前置学习产品 biubo-rust 仅作参照，
本仓库不包含原 WAF 的任何代码、素材或品牌。

---

本项目由瀛光 AI 赞助

[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)
