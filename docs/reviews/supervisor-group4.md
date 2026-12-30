# 监督审查报告 — Group 4（1:8）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

- 日期：2026-12-30
- 基线：`6a7e9e6` + 并行未提交工作区（8 份产出均为未跟踪文件，审查期间逐个落地）
- 方法：逐份通读；5 个测试文件跑对应包 `go test -count=1`（events 另跑 `-race`，需 `CGO_ENABLED=1`）；`go vet` 五包、`gofmt -l` 五文件；3 份文档抽查关键断言回源码核对，zone 两条 P1 用 `go test -overlay` 临时探针独立复测（探针在 `/tmp`，已删除，未改任何 worker 文件）。
- 结论：**8/8 合格，0 打回。** 附带跟进项见各条「备注」与文末汇总。

## 逐项判定

### 1. `internal/pm/bench_test.go`（274 行）— ✅ 合格

- 真断言：重叠匹配用 brute-force oracle（`strings.Index` 逐字节枚举）全量比对，含 limit 必须是无 limit 结果的严格前缀；空 pattern 在任意位置报 `ErrEmptyPattern` 且 matcher 为 nil；Unicode 字节偏移精确断言（瀛盾 [7,13)）、无规范化（预组合 é ≠ e+组合符）、希腊 sigma SimpleFold、土耳其 İ 不折叠到 i。
- 基准公平：512 pattern、同一语料、同一布尔问题，AC 与 `strings.Contains` 循环成对跑，setup 先断言两边答案一致（语料假设破了直接 Fatal，不会跑出假数字）。三场景（无命中/首个命中/末尾命中）覆盖 Contains 循环最好与最坏情形。
- 验证：4 个新测试 PASS；`Benchmark512*` 实跑（benchtime 20x）无命中 AC 849µs vs Contains 9.08ms，末尾命中 141µs vs 8.19ms，量级合理。
- 备注（不打回）：EarlyHit 的 MB/s 被 `SetBytes(全文长)` 放大（命中即退出、并未扫全文），两边同口径可比，但绝对 MB/s 无意义，引用时别拿这个数字对外。

### 2. `internal/pipeline/score_test.go`（374 行）— ✅ 合格

- 真断言：分数跨模块求和与顺序、阈值边界 99/100/101 及多小分凑满、自定义阈值 49/50、Block 短路（后置模块 runs=0 且其 500 分不计）、Block 不被阈值降级为 Challenge、未知 Action（5/99/-1）fail-closed 转 Block 且保留模块 RuleID、panic（含 Name() 也 panic）转 `module_panic` 且 panic 值不泄进 Reason、负分钳 0 不能抵扣、单模块分钳 `MaxDecisionScore`。计数器 runs 证明短路而非靠结果猜。
- 验证：7 个 `TestScoreAgg*` 全 PASS，整包 PASS。

### 3. `internal/ratelimit/bounds_test.go`（600 行）— ✅ 合格

- 真断言且精确到个位数：默认 cap 65536 洪泛后 Len 恰为 cap、放行恰为 cap+1（溢出桶 1 个名额）；并发 5000 key 放行恰 cap+limit；Inspect 双桶溢出只扣一次（含奇数 cap 跨界 101→53）；溢出桶跨 Allow/Inspect 命名空间共享且存量桶配额不受影响；溢出桶半窗/全窗回填精确；IPv6 /64 轮换 1000 地址只占 2 桶；路径变体喷洒（1005 种拼写）只占 2 桶——用桶数证明归一而非靠 per-IP 上限蒙混；存储 key 长度边界（恰满存原文、超 1 字节哈希）；Cleanup 窗口边界精确到纳秒；sweep 阈值与节流边界；退化输入零分配。
- 验证：19 个 `TestBounds*` 全 PASS，整包 36 测试 PASS。
- 备注（不打回）：`TestBoundsDefaultCapKeyExplosion` 单测约 1.6s（70k key 洪泛），是全仓较慢的测试之一；价值在钉死生产 cap，可接受，若 CI 时长敏感可考虑 `-short` 跳过。

### 4. `internal/challenge/flaky_investigation_test.go`（113 行）— ✅ 合格（根因有实证）

- 结论：`TestProofCookie` 把 `"999999999"` 硬编码为无效 nonce，但 `IssueForHost` 每挑战抽 16 字节随机盐（`challenge.go:139-140`），该 nonce 恰好满足难度 10 的概率 2^-10≈0.1%，此时 CheckCookie 接受是**正确行为**，是测试 bug 非生产 bug；时间边界被排除的理由成立（过期检查 `challenge.go:239` 只会拒绝、永不放行；TTL 截断到秒后仍有 59–60s）。
- 证据核对：`challenge_test.go:167` 硬编码属实、难度 10 属实、盐与截断行号属实。监督实跑复现：attempt 809 时该 nonce 得 12 个前导零位、被正确接受，且同挑战下构造的真不足 nonce 被拒——判别力完整。修正版断言（先验哈希再选坏 nonce）连跑 256 个新挑战全过。整包 PASS。
- 跟进（重要）：本文件只调查、未改 `TestProofCookie` 本身，**flaky 仍在**（约每 1024 次 CI 跑一次挂）。建议主 agent 排期把修正模式落回 `challenge_test.go:167`，否则下次挂还会再查一遍。

### 5. `docs/reviews/panel-review.md`（284 行）— ✅ 合格

- 抽查 6 处关键断言全部属实：
  - P1-1：`hostAllowed`（panel.go:181-201）只看 Host 头、全文件无 `RemoteAddr`；`Validate()` 不校验非 loopback 必须有 token、也不查 token 强度（对比 challenge_secret ≥16 校验存在）；`main.go:350` 非 loopback 警告无条件写 "has no authentication"、`:232` 过期注释属实。
  - P1-2：token 只认 `X-YingShield-Panel-Token`/`Bearer` 头（panel.go:214-227），浏览器无路可走属实。
  - P2-3：`AllowedHosts` 在 `main.go:158` 构造 Deps 时未传、出厂不可达属实。
  - P2-6：`TestCredits` 断言清单只有 ALTCHA/Cap/Anubis、无 CRS——唯一真整合条目无测试锁定，属实。
  - P2-7：`aicheck.Stats` 注释明说 "for the panel"（aicheck.go:268）但面板无 AI 字段，属实。
  - P2-8：`main.go` adapter 总请求取终身 `Recorded`、分项取环内 `ByAction`，口径不一致属实。
- 备注：个别行号因并行改动漂移（如 challenge_secret 校验报告写 config.go:295-299、现为 289-292），报告开头已声明快照口径，可接受。P1 两条建议优先修（非 loopback 无 token 拒绝启动 + 浏览器登录路径），否则运维必然裸奔面板。

### 6. `docs/THREAT-MODEL-AI-PENTEST.md`（222 行）— ✅ 合格

- 定位诚实：通篇「抬成本、早暴露」而非拦截承诺，§4 残余风险表逐条写明上限，并给出对外口径红线（一击型 0day、合法凭据滥用、源站直连绕过等均不承诺），与产品规则一致。
- 交叉引用核对：总模型「单点特征不可靠，行为链可识别」原文属实；共同原则 1（挑战不是终点）引用准确；§5 边界（终端/内网不在范围）准确；`CHALLENGE-DESIGN.md`/`CRS-STRATEGY.md`/`HARDENING.md` 均存在。挑战写「原创 PoW」、全文无 ALTCHA 整合声称，口径正确。
- 备注：§2 多项处置（响应统一化、跨 IP 目标侧关联、阈值随机化）是设计目标而非已实现，文档 §2.6 已自标注「落地程度以实现与 HARDENING 缺口登记为准」；对外引用时注意别把目标写成现状，README 状态表需与之对齐。

### 7. `docs/reviews/zone-limit-review.md` — ✅ 合格

- 两条 P1 监督独立复测均复现（overlay 探针，`config.Load` 实测）：
  - ZL-01：`zone: "bj.cn"` + `alice.bj.cn`/`bob.bj.cn` 加载成功、零警告——省级公共后缀不在手工表内（表内 .cn 仅 com/net/org/gov/edu/ac/mil 7 个），1 名额装 2 个无关可注册域名属实，推至 10 个同理。
  - ZL-02：zones = [`*.example.com`, `other.com`] 加载成功但 **0 个 zone**，警告顺序正是「other.com 先因超限被拒、通配再被拒」——`applyCommunityLimits` 先截断后过滤通配（config.go:175-193）属实，直接违背「只拒新增、存量不停」。
- ZL-05 常量重复属实：`config.go:29-30` MaxZones=1/MaxSites=10 与 `plugin/license.go:7-8` CommunityMaxZones/Hostnames 各一份、无关联。
- 报告方法（overlay 探针不改仓库）、绕过核对表、修复顺序与测试缺口清单完整；把「手工小表是已知取舍」与 README 对外口径的冲突点明为缺陷而非取舍，判断正确。
- 备注：ZL-01 修复涉及引入完整 PSL（含 MPL 许可证核查），是产品级决策，需 Smith 拍板；ZL-02/ZL-03 是纯顺序 bug，可直接排修。

### 8. `internal/events/bounds_test.go`（477 行）— ✅ 合格

- 真断言：9 字段逐个字节 cap 精确等于上限且前缀保留、聚合字节与 JSON 编码双有界、多字节截断不产出非法 UTF-8；环形容量 64 灌 10000 条 Len 永不超限、计数器 Total/Recorded/Dropped 精确、幸存者为最近 64 条且顺序正确；过滤 16 组组合（AND、精确匹配、Since 含/Until 不含、MinScore 含、Limit 取最近）逐组断言 ID 串；并发 8 写 4 读下不变量（Recorded=Total+Dropped、ByAction 和=Total）与零值并发首用；敏感数据（query token/Bearer/Cookie/密码/UA）不进存储字段、不进三种编码、Event 结构体字段白名单与 JSON key 白名单双锁定、记录不落盘（TempDir 为空）。
- 验证：5 个 `TestBounds*` 在 `-race`（CGO_ENABLED=1）下全 PASS 无竞态报告，整包 PASS。
- 备注（不打回）：测试证明的是「Record 不抄敏感字段」，但 `Reason` 是自由文本、模块若把命中原文拼进 Reason 仍会进事件——与 panel-review P2-5 同一残余面，靠模块侧立约（Reason 只写规则名/类别）堵，测试本身无责。

## 汇总

| # | 产出 | 判定 | 关键证据 |
|---|---|---|---|
| 1 | pm/bench_test.go | ✅ | oracle 全量比对；基准成对同语料；实跑量级合理 |
| 2 | pipeline/score_test.go | ✅ | 边界 99/100/101、短路计数、fail-closed 全断言 |
| 3 | ratelimit/bounds_test.go | ✅ | 19 测精确计数（cap+1、奇数 cap 跨界、纳秒边界） |
| 4 | challenge/flaky_investigation_test.go | ✅ | 根因实证：监督实跑 attempt 809 复现；flaky 本体待修 |
| 5 | panel-review.md | ✅ | 6 处抽查全属实（P1-1 无 RemoteAddr 等） |
| 6 | THREAT-MODEL-AI-PENTEST.md | ✅ | 残余风险诚实；交叉引用与 PoW 口径准确 |
| 7 | zone-limit-review.md | ✅ | ZL-01/ZL-02 监督探针独立复现 |
| 8 | events/bounds_test.go | ✅ | -race 干净；字段/JSON 白名单双锁定 |

跟进清单（给主 agent 排期，非打回项）：

1. **修 flaky 本体**：`challenge_test.go:167` 硬编码坏 nonce 改为先验哈希（调查文件已给出修正模式），否则约 1/1024 概率 CI 挂。
2. **Panel P1**：非 loopback 无 token 拒绝启动 + token 最小长度；浏览器登录路径（否则 token 模式不可用、运维裸奔）。
3. **Zone ZL-02/ZL-03**：限额顺序 bug（先过滤/合并再截断、site 级错误逐条拒），纯修复可直接排；ZL-01 完整 PSL 引入需 Smith 决策（含许可证核查）。
4. 威胁模型 §2 设计目标与 README 状态表对齐，避免目标写成现状。
