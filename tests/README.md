# YingShield 集成测试（tests/）

黑盒集成测试 harness。只依赖 `internal/core` 共享契约与标准库，
不依赖尚未完成的 feature 模块，蜂群并行开发期间保持全绿。

## 内容

- `harness.go`：测试脚手架（非生产代码）
  - `DummyUpstream`：httptest 假源站，回显 method/host/path/query/UA
    并计数 hits，断言请求是否真的到达源站。
  - `FakeModule` 及构造器（Allow/Block/Challenge/RateLimit/Log/Func）：
    可脚本化的 `core.Module` 假实现，并发安全、计数调用次数。
  - `NewRequestContext`：按代理预期的方式构建 `core.RequestContext`
    （去端口 host/IP、挑战 cookie 置 Verified、header 隔离）。
  - `RunModules`：流水线契约语义——Allow/Log 继续，Block/Challenge/
    RateLimit 终止，决策按序累积、分数求和。真实 pipeline 落地后
    以其实现为准。
  - `Harness`：proxy+pipeline 的黑盒替身，按 Host 路由到源站，
    裁决映射为 HTTP 状态，Allow 时真实反向代理。
- `contract_test.go`：契约钉死测试——`Action.String()` 拼写、
  `TotalScore()` 聚合、`ProtectionLevel` 取值、模块/流水线语义。
  改这些等于破坏面板、事件与商业模块的兼容，必须先在这里失败。
- `harness_test.go`：用假模块预演下方 e2e 矩阵的全部场景。
- `load_test.go`：负载与并发硬化——`BenchmarkProxyPipeline*`
  基准（放行 / 拦截 / 6:2:1:1 混合 / 并行放行，含 req/s 指标）、
  32 goroutine × 50 的并发混合流量精确计数测试（配合 `-race`）、
  人机验证全流程演练（挑战 → 持 cookie 放行 → 伪造/丢弃 cookie
  重新挑战）。

运行：

```sh
source ~/workspace/yingshield/env.sh
cd ~/workspace/repos/YingShield
go vet ./tests/... && go test ./tests/... -v
CGO_ENABLED=1 go test -race ./tests/...
go test -run '^$' -bench . -benchtime=100x ./tests/
```

## 计划中的 e2e 矩阵

真实 proxy/pipeline/rules/ratelimit/challenge/detect 集成后，
以下场景必须对真实实现原样通过（当前以假模块预演）：

| # | 场景 | 输入 | 期望 | 源站 |
|---|------|------|------|------|
| 1 | 正常放行 | 浏览器 UA 请求已配置主机名 | 200，响应为源站内容，Host 保留 | 到达 1 次 |
| 2 | 扫描器 UA 挑战 | Nuclei/sqlmap 类 UA，无挑战 cookie | 403 + `X-YingShield-Action: challenge`（真实实现返回 ALTCHA 挑战页） | 不到达 |
| 3 | .env 探测拦截 | `GET /.env` | 403 + action=block、rule=probe-env | 不到达 |
| 4 | 限流 429 | 同一 IP/路径超阈值 | 429 + `Retry-After` | 不到达 |
| 5 | 观察模式只记日志 | 观察模式下发 .env/扫描请求 | 200 放行，记录 would-be action（`X-YingShield-Observed-Action`），事件日志有记录 | 到达 1 次 |
| 6 | 未知主机名 404 | 未配置的 Host | 404，不泄露已配置站点 | 不到达 |
| 7 | 挑战 cookie 放行 | 扫描器 UA + 有效挑战 cookie | 200 放行（cookie 失效/伪造则回到场景 2） | 到达 1 次 |

后续补充（模块落地后）：挑战 PoW 发/验全流程、zone 上限
（1 zone / 10 主机名）拒绝新增、保护等级切换、面板 API 与
致谢页、事件统计计数。

## 约定

- 挑战 cookie 名 `yingshield_verified` 为占位，challenge 模块
  定稿后同步 `VerifiedCookie` 常量与本表。
- 拦截状态码：Block/Challenge 403、RateLimit 429、未知主机 404；
  真实实现如改挑战页状态码，先改本表再改测试。
- 每个场景断言源站 hits：被拦请求绝不能到达源站，
  观察模式绝不能拦截。
