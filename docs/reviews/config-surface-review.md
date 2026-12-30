# Config 面审查（internal/config）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

审查日期：2026-12-30。范围：`internal/config/config.go`、`internal/config/ai.go`
（审查时为未跟踪的在途文件）、其在 `cmd/yingshield/main.go` 与
`internal/panel/panel.go` 的消费点、README / `docs/DEPLOYMENT.md` /
`examples/*.json` 的配置说明。方法：逐行读代码 + 用当前源码构建的二进制
（输出到 /tmp，未改仓库）实测 30 余种配置，下文标注「实测」的均为真实运行结果。
本文只列问题与建议，不含代码修改。

## 总评

| 审查面 | 结论 |
|---|---|
| 社区粗粒度预设（精细设置商业版） | 基本守住：level / ruleset / AI 均为封闭枚举，无阈值、窗口、逐规则、逐路径字段；但 `body_inspect_limit_kb` 与 `trusted_proxy_hops` 是数值型精细旋钮（见 C-11），且 AI 预设根本没接进 Config（C-08） |
| ruleset / body limit 校验 | ruleset 枚举校验扎实；body limit 范围校验扎实，但与 `BodyInspectLimitBytes()` 的钳制语义双轨（C-10），且可调到 1 KiB 近乎关停而无警告（C-11） |
| 超限只拒新增、已有不停 | 主路径成立（Load 软拒绝 + Warnings），但顺序敏感：通配符 zone 在前会把合法 zone 一起丢掉、变零 zone（C-02）；保留条目非法/重复则整份配置加载失败（C-03）；`Validate()` 直调是全有全无（C-10） |
| panel_token | 最弱一环：不强制、不限强度、不限空白，非回环无 token 只警告不拦截，且面板的 Host 回退检查可被伪造 Host 头绕过（C-01、C-05） |
| secret 处理 | challenge_secret 有长度/空白校验但放行公开占位符与低熵值（C-06）；三类 secret 三种策略；明文落盘、无 env/file 引用、无脱敏序列化（C-15） |
| 未知字段容忍度 | `DisallowUnknownFields` 严格且递归生效（嵌套 zones/sites 未知字段实测被拒）；但重复键后写覆盖、键名大小写不敏感、null 静默等于未填，三处把严格性掏空（C-04、C-09） |

守住的部分（实测确认）：ruleset 只接受 `filtered`/`off`（`paranoia2` 被拒，
config.go:282-284）；body limit 拒绝负数、>1024、小数（config.go:285-288）；
未知字段在顶层与嵌套层均被拒（config.go:149）；尾随数据被拒（config.go:158-164）；
配置文件 1 MiB 上限（config.go:25、144-146）；zone 必须为可注册域名、
通配符 site 不占名额；panel token 比较为 SHA-256 后常量时间
（panel.go:214-227）；upstream 内嵌凭据被拒（config.go:444-446）；
错误信息与日志均未发现打印 secret/token 值。

---

## P1

### C-01 panel 非回环暴露时 panel_token 不强制，Host 回退检查可伪造

- 位置：`internal/config/config.go:90-92`（注释称「非回环时实际上必需」）、
  `config.go:259-321`（Validate 全程不查 PanelToken 与 PanelListen 的关系）、
  `cmd/yingshield/main.go:349-351`（只 `slog.Warn` 后照常启动）、
  `internal/panel/panel.go:181-202`（无 token 时靠 Host 头是否回环放行）。
- 实测：`panel_listen: 0.0.0.0:18081` 且无 token，进程正常启动；
  对面板发 `Host: localhost` 的请求直接拿到 `/api/stats` JSON。
  Host 头是客户端自填的，远程攻击者连公网 IP 时填 `Host: localhost`
  即可绕过这层回退，面板事件（客户端 IP、被探路径、拦截原因）裸奔。
- 附带误导：main.go:350 的警告文案恒为「has no authentication」，
  即使已设 token 也照样打印（实测 `panel_token:"x"` + 非回环仍打印此句），
  运维无法从日志判断到底有没有鉴权；`isLoopbackListen`
  （main.go:234-241）把 `localhost:8081` 也判为暴露，同样误报。
- 建议：Validate 层硬规则——panel_listen 非回环（非回环 IP 且非
  `localhost`）时 panel_token 必填且达强度（见 C-05），否则拒绝启动；
  警告文案按是否设 token 分开写。

### C-02 超限拒绝顺序敏感：通配符 zone 在前，合法 zone 被连带丢弃、变零 zone

- 位置：`internal/config/config.go:174-196`。`applyCommunityLimits`
  先按 `MaxZones` 截断（175-184），再过滤通配符 zone（186-196）。
- 实测：zones = [`*.example.com`, `example.com`] 时，两条警告后
  `zones=0`，进程以「无 zone、全 404」启动。合法的既有保护被
  「先截断、后过滤」的顺序吃掉，直接违反「超限只拒新增、已有保护
  永不停」的产品规则；把两条顺序对调则正常。文件顺序即「新旧」，
  无创建时间概念，重排文件就改变谁被拒。
- 建议：先剔除通配符（商业功能）条目，再对剩余条目做数量截断；
  site 层已经是这个顺序（config.go:197-205 先查通配符再计数），
  zone 层应对齐。

### C-03 保留条目非法/重复时整份配置加载失败；重复条目还占名额

- 位置：`internal/config/config.go:160-165`（Load 先软拒绝再 Validate）、
  `config.go:197-213`（计数不去重）、`config.go:294-321`（Validate 硬错误）。
- 实测三例，均为整进程退出、零保护：
  1. zones = [非法 zone `com`, 合法 `example.com`]：合法者先被当超限
     拒绝，非法者保留后 Validate 报错，启动失败（与 C-02 同根）。
  2. 10 个唯一 site + 1 个重复条目（共 11 条）：重复条目占掉一个名额，
     第 11 条唯一 site 被拒，随后 Validate 因重复 host 整份报错。
     重复条目放在第 11 位则只是被拒、正常启动——同一配置内容、
     不同顺序、两种结局。
  3. 前 10 个 site 中有一个 upstream 非法、第 11 个合法：合法者被拒，
     非法者使整份加载失败。
- 说明：非法配置报错本身没错，问题在与「只拒新增」承诺的边界不一致——
  超限条目从不校验（被拒即弃），保留条目一处非法则全站停摆，
  且名额按条目数而非唯一 host 数计。
- 建议：计数前先按 canonical host 去重（重复条目单独警告拒绝）；
  明确并写进文档：保留区内的非法条目是硬错误、超限区不校验，
  或改为逐条拒绝非法条目只保留合法者（更贴合产品规则）。

### C-04 重复 JSON 键后写覆盖、键名大小写不敏感，严格性被掏空

- 位置：`internal/config/config.go:146-154`（标准库 Decoder +
  `DisallowUnknownFields`，但标准库不查重复键、键匹配大小写不敏感）。
- 实测：
  - `{"panel_token":"强token","panel_token":""}` → 静默变成无 token 启动。
    配置被脚本拼接/合并时，后段注入可无声关掉鉴权、改 level
    （`{"level":"low","level":"under_attack"}` 实测取后者）。
  - `{"LISTEN":...,"Panel_Listen":...,"LEVEL":"high","Panel_Token":"x"}`
    全部生效。拼写「差不多对」的键不报错，与未知字段严格拒绝的
    设计意图（拼错要大声失败）矛盾，也让商业版字段名大小写变体
    这类探测无法被发现。
- 建议：解码前做一遍 token 级扫描拒绝重复键（顶层与嵌套对象）；
  键名大小写若决定容忍，写进文档并加测试锁定，不要是标准库的意外行为。

---

## P2

### C-05 panel_token 零强度/零格式校验

- 位置：`internal/config/config.go:90-92` 定义后 Validate 不再触碰；
  消费端 `internal/panel/panel.go:172、214-227`。
- 实测：`panel_token:"x"`（1 字符）+ 非回环面板正常启动，面板无
  任何限速/锁定，1 字符 token 可在线枚举；`panel_token:" "`（单空格）
  也被接受——此时 AuthToken 非空使任意 Host 放行（panel.go:201），
  但 HTTP 头值会被修剪为空、tokenOK 恒假，面板对所有人锁死且无日志
  提示；带首尾空格的 token 同理永远对不上（运维自锁）。
- 建议：与 challenge_secret 对齐：非空时至少 16（宜 32）字符、
  拒绝首尾/纯空白；非回环时必填（C-01）。

### C-06 challenge_secret 放行公开占位符与低熵值，门槛自相矛盾

- 位置：`internal/config/config.go:80-83、289-293`（≥16 即可）、
  `cmd/yingshield/main.go:354-356`（<32 只警告）、
  `README.md:193` 示例 `change-me-at-least-16-chars`、
  `examples/behind-nginx.json` / `under-attack.json` 示例
  `replace-with-a-long-random-secret`。
- 实测：上述占位符原样复制、以及 `aaaaaaaaaaaaaaaa`（16 个 a）均
  通过校验启动。占位符是公开仓库里的已知值，照抄部署等于用
  公开密钥签 verified cookie，可被任何人伪造跳过人机验证。
  内部含 `\n`/`\t` 的 secret 也通过（只查首尾空白）；长度按字节计，
  与文案「16 characters」不完全一致（多字节字符时）。
- 建议：占位符 denylist（至少仓库示例里出现过的几个）直接拒绝；
  门槛统一为 32 并在 config 层执行而非 cmd 层警告；拒绝控制字符。

### C-07 trust_proxy / trusted_proxy_hops 完全未校验

- 位置：`internal/config/config.go:84-89` 定义，Validate 不查；
  默认值逻辑散落在 `cmd/yingshield/main.go:142-148`。
- 实测均正常启动且无警告：`trusted_proxy_hops:-5`（被 main 静默
  改成 1——拼错符号反而开启信任）、`999999`（链长够时客户端 IP
  取到攻击者可控的 XFF 左端，等于自填身份，见
  `internal/proxy/proxy.go:449-457`）、未开 `trust_proxy` 却设
  hops=5（静默忽略，运维以为生效）。
- 这是安全相关数值旋钮，却是全 config 唯一无范围校验的数值字段
  （body limit 有、端口有）。
- 建议：Validate 查 `0 ≤ hops ≤ 10`（或更小上限）；hops>0 而
  trust_proxy=false 时报错或警告；默认值在 config normalize 里
  落地，不要靠 cmd 兜底。

### C-08 AI 预设未接进 Config：`ai` 字段被当未知字段拒绝，注释与现实不符

- 位置：`internal/config/ai.go:94-130` 定义 `AIDefenseConfig`，
  但 `internal/config/config.go:62-97` 的 Config 无对应字段，
  全仓库无消费方（grep 仅 ai.go/ai_test.go 自引用）。
- 实测：`{"ai":{"enabled":true,"mode":"local"}}` →
  `unknown field "ai"` 启动失败。ai.go:86-90 注释称「自定义云端点
  会被 Load 当未知字段拒绝」，实际是整个 ai 对象都被拒绝，
  `DefaultAIDefense()` 的 enabled=true/local 默认值（ai.go:138-147）
  无处生效。README 状态表称 AI 防御「🚧 开发中」，但 config 面
  这一层容易让人误以为已可配。
- 附带：`AIDefenseConfig.Validate` 在 `Enabled=false` 时仍要求
  cloud 模式填 key（ai.go:192-194，关掉的功能还要密钥）；
  `cloud_api_key` 无最小长度（测试里用 `"k"`，ai_test.go:127），
  且 normalize 静默 TrimSpace（ai.go:172），与 challenge_secret
  「拒绝首尾空白」、panel_token「不查」构成三类 secret 三种策略；
  `Active()`（ai.go:150-152）对未校验的非法 Mode 也返回 true。
- 建议：要么把 `ai` 字段正式接进 Config + Load + Validate 并加
  集成测试，要么在 ai.go 文件头明确标注未接线、勿据注释判断行为；
  secret 策略三处统一。

### C-09 null 静默等于未填，整份 `null` 配置以无保护默认值启动

- 位置：`internal/config/config.go:146-160`（解码到 Defaults 基底上，
  标准库对 null 不赋值）。
- 实测：配置文件内容为 `null` → 以默认 listen/panel、零 zone 启动
  （全 404、无保护），不报错；`{"level":null,"listen":null,
  "zones":null,"body_inspect_limit_kb":null}` 全部静默取默认值；
  `{"panel_token":null}` + 非回环面板同样无鉴权启动。生成配置的
  脚本把变量写成 null 时，故障形态是「静默裸奔」而非启动失败。
- 建议：顶层非对象、字段显式 null 应报错（token 级扫描可与 C-04
  一并做）；至少顶层 `null` 必须拒绝。

### C-10 Load 与 Validate 双轨语义，绕过 Load 即绕过产品规则

- 位置：`internal/config/config.go:161-165`（只有 Load 做软拒绝）、
  `config.go:294-307`（Validate 对超限/通配符硬报错）、
  `config.go:112-125`（`BodyInspectLimitBytes` 对负数取默认、
  超限钳制，与 Validate 拒绝的语义相反）、
  `cmd/yingshield/main.go:54-68、111`（非法 level 落 medium、
  非法 ruleset 当 filtered 跑）。
- 影响：未来面板保存配置、商业插件、测试或任何直调 `Validate()`
  的路径，拿到的是「全有全无」而非「只拒新增」；直构 Config 不经
  Validate 时，非法枚举被静默降级为中档/过滤集（方向偏安全，
  但无任何日志）。产品规则目前只由 Load 一条路径保证。
- 建议：把 applyCommunityLimits 收进 Validate 或提供统一入口
  （如 `Normalize()` 返回 warnings），让所有路径语义一致；
  cmd 层对非法枚举应报错而非兜底。

---

## P3

### C-11 粗粒度边界的两处数值例外（已文档化，但与原则有张力）

- 位置：`internal/config/config.go:54-77`（body limit 1-1024 任意整数）、
  `config.go:87-89`（hops 任意整数，见 C-07）。
- level（4 档）、ruleset（2 档）、AI（3×2×3 档）都是封闭预设，
  无阈值/窗口/逐规则/逐路径字段，精细设置守商业版这一条成立。
  但 body limit 是 1024 个取值的连续旋钮，且实测设 1 KiB 可在
  ruleset 开启时近乎关停 body 检查、无任何警告；README:159 已
  明文写「adjustable via body_inspect_limit_kb」，属已批准的例外，
  建议在 config 注释里点明它是运营旋钮而非防护调参，避免日后
  以此为例开口子；或收敛为 64/256/1024 三档预设与其它旋钮对齐。
  `ruleset:"off"` + `level:"low"` 可全关规则，属粗开关的既定语义，
  启动日志不特别提示（可考虑加一行警告）。

### C-12 未知字段严格拒绝的可用性代价 + 无 schema 版本字段

- 位置：`internal/config/config.go:149`、Config 无 version 字段
  （config.go:62-97）。
- 实测：拼错字段（`levl`）、UTF-8 BOM 开头、空文件均启动失败。
  严格本身是既定设计（README:186、DEPLOYMENT 已声明），代价是：
  新版配置喂旧二进制（回滚场景）或一处笔误，整站保护停摆而非
  降级，与「已有保护永不停」的精神有张力；且无 version 字段，
  将来字段改名/新增必填校验时无迁移抓手，只能靠报错文案。
- 建议：保留严格拒绝，但考虑加 `version` 字段（未知版本明确报错、
  给迁移提示）；BOM 可在解码前剥离（Windows 编辑器常见）。

### C-13 panel_listen 无法关闭，与 cmd 层死代码矛盾；空值语义不统一

- 位置：`internal/config/config.go:268-272、323-326`（panel_listen
  必填，空即报错）vs `cmd/yingshield/main.go:215-217、347-348`
  （空 panel_listen = 面板禁用，两处分支永远走不到）。
- 实测：`{"panel_listen":""}` 启动失败。想完全关面板的运维只能
  绑回环端口。空值语义全表不一致：level 空=报错、ruleset 空=默认、
  body 0=默认、listen/panel 空=报错、secret 空=临时生成、
  token 空=无鉴权、hops 0=cmd 兜底 1，文档未集中说明。
- 建议：二选一对齐（允许空=禁用并删必填校验，或删 cmd 死分支）；
  空值/零值语义做成一张表写进 DEPLOYMENT。

### C-14 超限警告无上限、只进日志、被拒条目不留痕

- 位置：`internal/config/config.go:93-96`（Warnings 不序列化）、
  `config.go:174-213`（逐条生成警告）、`cmd/yingshield/main.go:340-342`
  （逐条 slog 输出）。
- 实测：2000 个 site 的配置（远在 1 MiB 上限内）启动打出 1990 行
  警告。日志洪泛且淹没真警告；被拒条目只存在于启动日志，
  日后若有工具按 Config 结构体回写配置文件，被拒的 zone/site
  会被静默永久删除，运维无从察觉。
- 建议：警告聚合（「拒绝 N 个 site，前 5 个为…」）；回写配置的
  功能上线前先解决被拒条目留痕问题。

### C-15 secret 明文落盘且无脱敏/轮换设计（当前无实际泄漏点）

- 位置：`internal/config/config.go:83、92`、`ai.go:129`
  （secret/token/key 均为普通 json 字段，无 MarshalJSON/String 脱敏）；
  `cmd/yingshield/main.go:379-387`（权限警告只提 challenge_secret，
  不提 panel_token；且只警告不拒绝，Load 本身不查文件权限）。
- 现状核查：全仓库未发现打印/序列化整个 Config 的代码，日志不带
  secret 值——无现行泄漏。但任何未来的调试打印 `%+v`、面板展示
  配置、配置导出功能都会默认把三类 secret 一并带出；无
  `*_env`/`*_file` 引用方式，secret 只能明文进 JSON；单 secret
  无双密钥轮换，换 secret 即全体 verified cookie 失效。
- 建议：给 Config 加脱敏 String()/MarshalJSON（或把 secret 字段
  移出可序列化结构）；权限警告文案覆盖 panel_token；中期支持
  env/file 引用与双 secret 轮换。

### C-16 文档漂移与报错文案小疵

- `docs/DEPLOYMENT.md` 配置项表（约 50-56 行）缺 `ruleset`、
  `body_inspect_limit_kb`、`panel_token`、`trust_proxy`、
  `trusted_proxy_hops` 五个已上线字段；README:214-217 建议
  「panel 移出回环前设 panel_token」，但面板只有 HTTP、无 TLS
  配置面，token 在明文信道上可被嗅探，文档未提示需反代 TLS。
- `{"level":""}` 的报错为 `invalid level "unknown"`
  （config.go:280 对 ProtectionLevel 用 %q，触发其 String()
  把空值渲染成 unknown，core.go:228-233），运维看到的不是自己
  写的值，排查误导。
- 测试缺口：`internal/config` 全部测试中 panel_token、trust_proxy、
  trusted_proxy_hops 零覆盖（grep 无命中）；C-01/C-05/C-07 正是
  这片空白。

---

## 建议修复顺序

1. C-01 + C-05：panel 非回环强制强 token（安全裸奔，先堵）。
2. C-02 + C-03：超限拒绝顺序与去重（产品规则的正确性）。
3. C-04 + C-09：重复键/null 扫描（严格性补漏，一处实现两处受益）。
4. C-06 + C-07：占位符 denylist、hops 校验（小改动、高收益）。
5. C-08 + C-10：AI 接线或标注、Load/Validate 语义统一（结构问题，
   趁商业版分叉前定）。
6. C-11 至 C-16：边界声明、version 字段、panel 可关闭、警告聚合、
   secret 脱敏、文档补齐。
