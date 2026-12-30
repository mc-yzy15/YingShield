# YingShield Community Edition 开发计划

> 历史快照（2026-12-30）：这份启动分工已被 [路线图](../ROADMAP.md)
> 和 [加固台账](HARDENING.md) 取代；贡献流程见
> [CONTRIBUTING.md](../CONTRIBUTING.md)。

定位：防御 AI 自动化探测、扫描与攻击资产（含 0day），
AI API 滥用只是一个场景。Go 单二进制自部署，AGPL-3.0。

红线：
- 永不使用原 WAF（biubo / biubo-rust）的代码、素材或品牌，只参照。
- 商业代码永不进入本仓库；商业模块在私有仓库实现
  `internal/core` 的接口，以插件形式挂载。
- 第三方项目登记在 `THIRD_PARTY_NOTICES.md` 与面板致谢页。

## v0.1 骨架（蜂群并行开发，2026-12-30 启动）

共享契约：`internal/core`（Action / Decision / RequestContext /
Module 接口 / ProtectionLevel / ZoneConfig）。

模块分工（文件所有权互不重叠，main 负责集成）：
- `internal/config`：配置加载与校验，社区版限制（1 zone / 10 主机名）
- `internal/zone`：zone 判定（公共后缀内置子集，全量 PSL
  调研见 `docs/PSL-RESEARCH.md`）、主机名计数
- `internal/proxy`：反向代理与请求上下文构建
- `internal/pipeline`：模块流水线、评分汇总、最终裁决
- `internal/rules`：规则引擎与内置基础规则集
- `internal/ratelimit`：限流（IP/路径维度）
- `internal/challenge`：原创 PoW 挑战发/验与 cookie
  （ALTCHA/Cap/Anubis 仅设计参照，见 `docs/CHALLENGE-DESIGN.md`）
- `internal/detect`：行为链评分（AI 自动化探测特征）
- `internal/events`：事件日志与统计
- `internal/panel`：管理面板 API 与开源致谢页
- `internal/plugin`：商业模块插件接口与注册表
- `cmd/yingshield`：主程序装配（集成阶段）
- 文档/CI/Docker/Makefile、`THIRD_PARTY_NOTICES.md`

约束：优先标准库；新增第三方依赖必须先核许可证并登记致谢。
每个模块自带单元测试，`go vet` 与 `go test` 全绿才合并。
