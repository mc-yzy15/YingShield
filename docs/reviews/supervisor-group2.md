# 监督审查报告 — Group 2（1:8）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

审查范围：8 个 worker 产出。方法：逐文件通读断言/文案、与代码及既有
文档核对数字、实跑 `go test` 对应包 + `gofmt -l` + `go vet`。
结论：**7 合格、1 打回小修**（docs/AI-DEFENSE.md）。未改动任何
worker 文件。

## 汇总

| # | 产出 | 结论 |
|---|---|---|
| 1 | docs/AI-DEFENSE.md | ❌ 打回小修（交叉引用错位 + 状态表过期） |
| 2 | README.md + README-ZH.md | ✅ 合格 |
| 3 | internal/crsengine/adversarial_test.go | ✅ 合格 |
| 4 | internal/crsimport/crsimport_test.go | ✅ 合格 |
| 5 | internal/crsdata/crsdata_test.go | ✅ 合格（带备注） |
| 6 | internal/proxy/body_limits_test.go | ✅ 合格 |
| 7 | internal/rules/body_adversarial_test.go | ✅ 合格 |
| 8 | internal/detect/body_adversarial_test.go | ✅ 合格（包级失败源于他人文件，见下） |

实跑证据（source ~/workspace/yingshield/env.sh）：

```text
ok  internal/crsengine  2.620s
ok  internal/rules      0.404s
ok  internal/crsimport  0.091s
ok  internal/crsdata    0.903s
ok  internal/proxy      0.776s / 复跑 1.095s
ok  internal/detect -run TestBodyAdv  0.181s
gofmt -l（6 个测试文件）：无输出；go vet（6 包）：无输出
```

⚠️ `go test ./internal/detect/` 全包 FAIL，但失败在并行 worker 的
`pentest_test.go:101: cumulative 73 exceeds cap 60`（untracked，
非本组文件）；本组 `TestBodyAdv*` 全部 PASS。需 pentest worker 修。

## 1. docs/AI-DEFENSE.md — ❌ 打回小修

内容本身扎实：三层分工、静态防伪装、学习防投毒、裁决"永不单独
放行"不变式、预算硬上限、失败模式、云端仅瀛光 AI / Enterprise
洽谈自带 / 其余不行、精细设置商业版——与已定方向一致。数字纪律
合格：资源表明确标"预估、非实测"（§4.2）；阈值 low 80/medium 60/
high 40/under_attack 20 与 +25/+50 映射与 docs/CRS-STRATEGY.md
§5 一致；候选模型 xxhama/bert-base-uncased-webattack（Apache-2.0）、
KIN/superagent-guard 非商业排除与 docs/MODEL-SELECTION.md 一致；
无 PL2 宣称、无学生字样。打回原因（均为小修，但状态如实是硬线）：

1. **交叉引用错位 6 处**（章节重排后未同步）：
   L56「第 4.3 节裁决映射」应为 3.3；L58「第 4.6 节失败模式」应为
   3.6；L104「见第 3.3 节」（候选端点学习）应为 2.3；L114「见第
   4.4 节」（预算）应为 3.4；L148、L207「见第 6 节」（商业版切分）
   应为第 5 节（§6 是落地顺序）。
2. **§7 状态表已过期、与 README 矛盾**：CRS 底座标 🚧「导入/转换
   开发中」、请求体检查标 🚧，但二者已集成（commit 6a7e9e6，
   README 标 ✅，124 条规则在 rules.json 实测）；端点清单/OpenAPI/
   shadow/AI 触发标 📋「未实现」，但 internal/endpoint、classify、
   aicheck 已有代码（未接线 cmd），README 标 🚧。方向是低报不夸大，
   但两份文档状态不一致即不实，须与 README 对齐。
3. 备注：§4.2 默认档预估「约 100MB / 约 300MB」与 README「110–440MB
   / 256MB–1GB」口径不一（均为预估），建议统一表述免读者困惑。

## 2. README.md + README-ZH.md — ✅ 合格

- **双语同步**：标题层级一一对应（9 个标题）；状态表图标序列
  diff 完全一致；表格行数同为 26；全文数字抽取比对一致（124、
  42/63、66.7%、0/62、64 KiB、1 MiB、110/440 MB、256 MB–1 GB、
  1 zone/10 主机名等）。EN 多一行 "Sponsored by Yingguang AI"，
  属英文版应有，不算失同步。
- **赞助徽标逐字**：两版徽标行与 HEAD 原文逐字一致：
  `[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)`，
  「本项目由瀛光 AI 赞助」一行亦保留。
- **无 PL2 宣称**：两版均明说 PL 划分「尚未定案 / not yet decided，
  以 CRS 导入实测决定」；grep `PL2|paranoia-level/2` 无命中。
  **无学生/student 字样**。
- **状态如实**：AI 端点清单/分类、AI 检查标 🚧 并明说本地推理
  引擎未接入、模型未钉版、当前不可用（核：cmd/ 与 pipeline 未
  import aicheck/localmodel/endpoint/classify，属实）；TLS/持久化/
  规则更新/商业版标 📋；产品定义与状态表分离、目标功能未删。
- **数字不编造**：124 条 = internal/crsdata/rules.json 实测长度；
  语料 63+62、42/63（66.7%）、17 仅计分、4 漏检、误报 0/62 与
  docs/CRS-IMPORT-REPORT.md 语料复测节逐项一致且注明自建小样本；
  body 默认 64 KiB/上限 1 MiB = config DefaultBodyInspectLimitKB=64、
  Max=1024；Go 1.27 = go.mod；ruleset filtered/off、level 四档、
  panel_token 均与 internal/config 一致；模型资源数字明确标预估
  非实测。超限逐个拒绝、存量不停、原创 PoW（ALTCHA/Cap/Anubis
  仅参照）表述准确。

## 3. internal/crsengine/adversarial_test.go — ✅ 合格

898 行、27 个 Test、81 处 Errorf/Fatalf，非走过场：9 种 ReDoS
形态近失/命中双向断言 + 5s 预算（goroutine 超时防挂套件）；
64 恶意规则、参数/头洪泛的条目/值/匹配三重上限与"匹配上限不
停计分"（200 规则全计分）；body 截断边界（恰达上限可见、跨界
不可见、超限不可见）；取反算子空集合 vs 空标量不对称、逐值取反、
计数变量、数值边界、链 AND 嵌套/深 32 层、pm 子串与分词、
t:none 重置、畸形规则 23 类拒绝且 fail-closed（引擎为 nil、
错误聚合）。两处软点（不构成打回）：超大正则用例接受"拒绝或
命中"二选一（已注释说明）；链否决后 Matches 残留仅 t.Log 未
断言（注释已点名该幻影命中问题，属已知行为记录）。

## 4. internal/crsimport/crsimport_test.go — ✅ 合格

441 行、16 个 Test。断言精确到拒绝原因字符串逐字相等（严重度
地板、pass+skipAfter 排除、pmFromFile 缺数据、宏展开、未支持
变换名原样保留、XML/FILES/正则键变量丢弃、链子继承且不污染
源规则、removeTags→removetag 别名）。注：PL2+ 被过滤的用例是
对现行代码行为的事实断言（CE 默认子集基线），不是对外 PL2
分级宣称，与 README「PL 划分未定案」不冲突——但若日后 PL
切分改判，此测试须同步改。

## 5. internal/crsdata/crsdata_test.go — ✅ 合格（带备注）

107 行、2 个 Test，本组最薄但断言真实：嵌入子集 ≥100 条、
顶层 ID 唯一、每条（含链子）Score>0；Engine(10) 编译 ≥100 条、
UNION SELECT 样本 Score>0 且有命中、正常浏览器请求 Score==0
（误报防线）。备注：条数只断言 ≥100 未钉 124（防子集增删脆断，
可接受）；无畸形 JSON/版本字段断言，后续可补。

## 6. internal/proxy/body_limits_test.go — ✅ 合格

367 行、7 个 Test，位置相关确定性载荷防前后缀混淆：恰达/低于
上限不截断、超 1/2 字节与 100KB 只截检查不截上游（字节精确 +
ContentLength 保留）、chunked 进出保持 chunked（不发明
ContentLength）、gzip 超限字节精确透传且可解回原文、GET 无体、
读错误 fail-closed（400、inspect 0 次、上游 0 命中，含恰达上限
后报错）、禁用检查（0/-1）流式不动。断言均查上游实收内容，
非只查状态码。

## 7. internal/rules/body_adversarial_test.go — ✅ 合格

388 行、6 个 Test、约 70 个用例，每例断言 Action 且多数断言
具体 RuleID。难得诚实：26 处 GAP（JSON 键盲区、重复键首值、
Content-Type 混淆、MySQL /*! */、multipart 文件名/文件内容
穿越、五层编码超解码轮次、分号参数等）与 6 处 FP（教程/代码
片段字面命中）均以 Allow/Block 钉住现状并注明"记录而非认可、
覆盖时同改翻转"。中文富文本 10 例全 Allow 防误杀。GAP 清单
本身是给主 agent 的已知盲区台账，建议后续排期修而非只钉住。

## 8. internal/detect/body_adversarial_test.go — ✅ 合格

500 行、5 个 Test 多子例，精确分数断言：撞库别名字段/嵌套
JSON/改名端点、阈值边界（第 5 次 0 分、第 6 次 15 分；同账号
第 10 次 30 分）、大小写/空白身份归一、窗口过期重置；API key
六种载体同计数、第 5/10 把 30/45 分、Basic 不误报；注入形状
只计分不硬拦（叠加封顶 100 仍 Allow）、GET 查询不计 body 分、
安全散文不计分；用户名/key 仅哈希存储（内部状态 dump 无明文、
哈希值精确、反射断言事件结构体无 string 字段）；正常登录/
家庭 NAT/强密码/注册/合法 API 客户端零误报。
