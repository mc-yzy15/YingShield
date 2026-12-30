# Panel 审查报告（internal/panel）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

- 审查时间：2026-12-30 20:55（Asia/Shanghai）时的工作区快照；仓库当时有多个
  并行改动在进行（AI 相关包未跟踪/未接线），行号以该快照为准，后续合并后需复核。
- 范围：`internal/panel/panel.go`（527 行）及两份测试，并交叉核对
  `cmd/yingshield/main.go`、`internal/config/config.go`、`internal/events`、
  `internal/aicheck`、`internal/config/ai.go`、`docs/CREDITS.md`、
  `THIRD_PARTY_NOTICES.md`。只审查，未改代码。
- 结论：面板本身的输出编码、CSP、事件限长做得扎实，未发现 payload 反射 XSS；
  真问题集中在**鉴权强制力**（非 loopback 绑定 + 无 token 时 Host 头可伪造直读）、
  **token 模式浏览器不可用**、**致谢页被鉴权挡住且 CRS 无测试锁定**、
  **AI 防御状态在面板完全不可见**。

严重度：P1 = 可被远程利用/产品承诺落空；P2 = 真实缺陷或明显缺口；
P3 = 体验/一致性小问题。

---

## P1

### P1-1 非 loopback 绑定 + 无 token 时，远程伪造 `Host: localhost` 即可直读面板

- `panel.go:20-25` 声称无 token 是 "loopback-only development mode"，
  `panel.go:181-201` 的 `hostAllowed` 只看 `Host` 头、从不看 `RemoteAddr`。
  Host 守卫只能挡浏览器 DNS rebinding（攻击者域名作 Host）；非浏览器攻击者
  把面板绑在 `0.0.0.0:8081` 后直接发 `Host: 127.0.0.1` 即可通过，
  读到全部事件（客户端 IP、被探测路径、拦截原因）、统计、zone、版本。
- 强制力缺失三处互相印证：
  - `panel.go:14-16` 写 "Required whenever the panel listens on a
    non-loopback address"，但只是注释；
  - `internal/config/config.go:90-92` 写 `panel_token` "Required in
    practice"，而 `Validate()`（`config.go:259` 起，面板段在
    `config.go:268-276`）只校验 `panel_listen` 格式与端口重叠，
    **不校验非 loopback 时必须有 token**，也不校验 token 强度（对比
    `challenge_secret` 在 `config.go:295-299` 有 ≥16 字符校验）；
  - `cmd/yingshield/main.go:347-350` 对非 loopback 绑定只 `slog.Warn`
    后照常启动；且警告文案无条件写 "has no authentication"，设了 token
    也报，属误报；`main.go:230-233` 注释还留着 "the panel has no
    authentication yet" 的过期说法。
- 建议：`Validate` 中 `panel_listen` 非 loopback 且 `panel_token` 为空/
  过短直接报错（或启动时拒绝绑定）；警告文案按有无 token 分支；
  文档明确 Host 守卫不是访问控制。

### P1-2 token 模式浏览器不可用，且无爆破防护——实际把运维推回无 token

- 鉴权只认请求头：`panel.go:214-227`（`X-YingShield-Panel-Token` 或
  `Authorization: Bearer`），`panel.go:172-175` 失败返回
  `WWW-Authenticate: Bearer`。浏览器不会为 Bearer 弹登录框，面板内导航
  （`panel.go:476` 的 `/`、`/credits`、`/api/stats` 链接）也带不了头，
  即**设了 token 后人用浏览器打不开面板**，只有 curl/脚本能用。
  `panel.go:17-19` 的 TODO（生成/持久化 token、商业版账号会话）至今
  只接了配置字段（`main.go:156-159`），无生成、无登录页、无 cookie 会话。
- 无失败限流/锁定/审计日志：`guard`（`panel.go:154-179`）对 401 不计数
  不记录；配合 P1-1 的 token 无最小长度，短 token 可在线猜测且无痕。
- token 明文传输：面板服务器是明文 HTTP（`main.go:218-226`，
  `serveServers` 用 `Serve` 非 TLS）；HSTS 只在 `r.TLS != nil` 时下发
  （`panel.go:143-145`），出厂二进制里永远不触发，TLS 终止型反代后
  也触发不了。README 状态表亦承认 TLS/ACME 未做。
- 小瑕疵：`Bearer ` 前缀大小写敏感（`panel.go:217`，RFC 7235 方案名
  应大小写不敏感）；`X-YingShield-Panel-Token` 非空但错误时不会回退
  试 `Authorization`（`panel.go:215-220`）；`panel_token` 不做
  trim/规范化（`config.go` 的 `normalize` 未处理该字段），带首尾空格的
  token 经 HTTP 头 OWS 裁剪后永远对不上，表现为无故 401。
- 建议：至少给浏览器一条路（登录页 + HttpOnly/SameSite 会话 cookie，
  或 Basic 挑战）；token 最小长度校验；401 计数限流 + 日志。

## P2

### P2-3 DNS rebinding 守卫的边界与不可达配置

- `AllowedHosts` 在出厂二进制里不可达：`main.go:156-159` 构造
  `panel.Deps` 时不传该字段，`config.Config` 也无对应配置项；
  `panel.go:23-25` 指导运维"把反代主机名列入 AllowedHosts"照做不了，
  只能二选一：token + 任意 Host，或 loopback Host。
- 匹配规范化缺口（`panel.go:181-210`）：
  - 尾点不处理：`localhost.`、`panel.internal.`（尾点 FQDN）被拒，
    与 `internal/proxy` 的 `normaliseHost`（剥尾点）不一致；
  - IDN：AllowedHosts 写 Unicode、浏览器 Host 发 punycode，永不相等；
  - AllowedHosts 条目写成带 scheme/路径（如 `https://panel.internal`）
    静默永不匹配，无校验报错；
  - loopback 永远放行（`panel.go:187-189`），即便同时设了 token +
    AllowedHosts 想收紧，loopback Host 仍绕过白名单（只剩 token 一道）；
  - `*.localhost` 任意子域放行（`panel.go:205`），依赖本地解析器
    把 `.localhost` 指向 loopback 的约定，个别环境不成立；
  - 端口被忽略（`panel.go:183` 剥端口）：Host 带任意端口都算数，
    经反代转发时虚拟主机区分被抹掉；
  - token 模式 + AllowedHosts 为空时空 Host 也放行（`panel.go:201`）。
- `Sec-Fetch-Site` 只挡 `/api/` 且只认精确值 `cross-site`
  （`panel.go:166-170`）：跨站顶层导航到 `/`、`/credits` 在无 token
  loopback 模式照常出页；`same-site`（兄弟子域）打 API 不挡。
  当前只读 GET + SOP/CORP 使其读不到内容，风险限于存在性/时序探测；
  但一旦面板加任何状态变更路由，这就是现成的 CSRF 缺口，注释
  `panel.go:9-10` 的"无 CSRF 面"届时失效，需同步补防。
- `/healthz` 豁免全部三道守卫（`panel.go:156-159`）：只回
  `{"ok":true}`（`panel.go:287-290`）不泄版本，这点好；代价是
  rebinding 页面可时序探测本机面板端口是否开着。可接受，但应明示。

### P2-4 CSP 与安全头：主体强，两个真问题

做对的：`panel.go:128-148` 全路由（含 401/403/404）统一
`default-src 'none'`、`frame-ancestors 'none'`、`base-uri/form-action/
object-src 'none'`、nosniff、no-referrer、CORP/COOP same-origin、
`Cache-Control: no-store`；无脚本无外链资源，事件 payload 无从注入
样式/脚本。测试 `panel_security_test.go` 的 `TestTightenedHeaders`
覆盖了 403 带头。

- `style-src 'unsafe-inline'`（`panel.go:136-137`）：内联 `<style>`
  是静态的，可改 hash 白名单收紧；现状下若将来模板把事件字段拼进
  style 属性，CSP 不拦。低风险，但属可消除项。
- HSTS `includeSubDomains`（`panel.go:144`）：面板若挂在共享子域下，
  会把 HSTS 扩散到同级子域；且如 P1-2 所述出厂路径根本不下发，
  属于"写了但没生效 + 生效时可能过宽"。建议去掉 includeSubDomains
  或改为显式配置，并支持反代 `X-Forwarded-Proto` 场景的下发策略。
- `Permissions-Policy`（`panel.go:141`）只关四项（camera/mic/geo/
  payment），usb/serial/bluetooth/display-capture 等未关；无 COEP。
  面板无子资源，实际风险低，列为完整性补齐项。

### P2-5 事件数据泄漏面：编码安全，但原文照登、无脱敏

做对的：`html/template` 转义 + `encoding/json` 默认 HTML 转义
（`panel.go:281-285`），`sanitizeEvent`/`cleanField`
（`panel.go:257-279`）剥控制符与 Cf 类（bidi 控制、零宽）、字段限长；
provider 不守 limit 时面板二次截断（`panel.go:236-250`，API 上限 200、
仪表盘 20）；上游 `proxy.requestContext` 的 `Path` 只取 `URL.Path`
不含 query，query 里的 token 默认不进事件。贪婪 provider 的测试
（`panel_security_test.go` `TestEventSanitizationAndProviderCap`）
覆盖了脚本注入与控制符。

真问题：

- **Path 原文展示、无脱敏**：`Path` 512 runes 原样进仪表盘
  （`panel.go:493-498`）与 API。路径型密钥（`/reset/<token>`、
  `/api/keys/<key>`、路径里的邮箱/手机号）会被存进 10000 条环形缓冲
  并展示给任何能读面板的人；`ClientIP` 全量展示。面板层无脱敏开关，
  `sanitizeEvent` 只清控制符不限内容。
- **Reason 无密钥模式过滤**：`panel.go:253-256` 注释自认 Reason
  "quoting request data"，但清洗只做控制符/长度。CRS 引擎的
  `Match.Value` 是命中原文（截断后"for logs/panel only"），AI 裁决
  Reason 是模型生成文本、可能把送检的 body/query 片段（含密钥）复述
  回来（`aicheck` 侧清洗同样只管控制符与长度）。一旦某模块把命中值
  拼进 Reason，面板即成为密钥陈列柜。建议在事件入店或面板出口做
  一层凭据模式脱敏（Authorization/Cookie/api-key 形态、长 hex/base64
  串），并立约：Reason 只许写规则名与类别，不许引用原文。
- **显示欺骗残留**：`cleanField` 不处理同形字、纯 RTL 字母串、
  U+2028/U+2029、组合字符堆叠（zalgo），攻击者可用 Path/Reason 在
  运维面板里伪造行内容观感。`Score`、`Time` 在 `sanitizeEvent`
  未做范围钳制（负分/天文数字/零时间可直达 API）。
- 仪表盘事件表只有时间/主机/客户端/请求/动作/原因六列
  （`panel.go:490`），不显示 `Module`/`RuleID`/`Score`（API 有，
  `panel.go:52-63`）：运维在页面上分不清是自研规则、CRS 还是 AI
  拦的，必须另用带头的工具打 API。时间列无时区标注
  （`panel.go:494`），与 API 的 RFC3339 UTC 不一致，取证易错位。

### P2-6 致谢页：口径正确，但被鉴权挡住、CRS 无测试锁定、三处手工同步

口径核对通过（与 `docs/CREDITS.md`、`THIRD_PARTY_NOTICES.md` 一致）：

- OWASP CRS 4.32.0 标"规则底座"、筛选转换子集、非完整 CRS
  （`panel.go:341-348`）——是真整合，未降格为"参照"；
- ALTCHA 标"设计参照" + "原创实现，未整合其代码"
  （`panel.go:349-356`），页眉重申（`panel.go:510-511`），
  未声称整合 ALTCHA；
- Cap"功能参照"（`panel.go:357-364`）、Anubis"机制参照" +
  不用品牌形象（`panel.go:365-372`）。`go.mod` 零依赖，
  当前无 Go 库需要致谢；未采用的 mCaptcha/PrivateCaptcha
  不出现在致谢页是对的。

真问题：

- **致谢页在鉴权之后**：`guard` 对除 `/healthz` 外所有路由一视同仁
  （`panel.go:154-176`），无 token 时只有 loopback Host 能看。
  被 PoW 挑战的访客、拿到二进制的接收者都看不到这页，
  `docs/CREDITS.md` 所说"产品面板致谢页"的对外归属目的落空；
  Apache-2.0 义务只能靠随包的 `THIRD_PARTY_NOTICES.md`
  （打包是否包含该文件本次未核）。建议 `/credits` 公开只读
  （它不含运营数据），或明确它只是运维自查页、对外归属以 notices
  文件为准并保证打包包含。
- **CRS 条目无测试锁定**：`panel_test.go:167` `TestCredits` 的断言
  清单（`panel_test.go:175-184`）只有 ALTCHA/Cap/Anubis，
  没有 OWASP/CRS/4.32.0/规则底座——唯一真整合、带 Apache 义务的
  条目被删或改错口径，测试全绿。
- **版本三处手工同步**：CRS 4.32.0 硬编码在 `panel.go:342,347`、
  `docs/CREDITS.md`、`THIRD_PARTY_NOTICES.md`，无单一数据源、
  无交叉校验测试；下次 CRS 升级漏改面板即对外报错版本。
- 面板条目比 docs 薄：CRS 版权人（Trustwave/CRS project 年份）、
  Apache 许可证全文/NOTICE 链接缺失，作者只写
  "OWASP Foundation / CRS project"（`panel.go:343`）；面板无指向
  `THIRD_PARTY_NOTICES.md`/`docs/CREDITS.md` 的链接。Cap 条目漏
  docs 里的抗 GPU PoW 与难度自适应，Anubis 漏吉祥物形象，
  ALTCHA 漏签名挑战/无状态校验——参照点完整性弱于 docs 版。
- **AI 模型/引擎致谢缺位（前瞻性真问题）**：候选模型
  `bert-base-uncased-webattack`（xxhama）与 Qwen2.5-0.5B 均为
  Apache-2.0、尚未 pin/未整合（`internal/modeldl/candidates.go`），
  引擎候选 onnxruntime_go + ONNX Runtime 为 MIT
  （`internal/localmodel/ENGINE.md` 明文要求整合项目必须上致谢页
  并列作者与仓库）。面板致谢是静态四条、无动态模型条目，
  一旦开启模型下载而忘改面板，即违反自家规则。建议致谢数据改为
  由实际启用组件拼装，或在模型启用路径加致谢完整性校验。
- 邻接口径残留（不在 panel 内，但会被抄进面板/文档）：
  `internal/core/core.go` 的 `ActionChallenge` 注释写
  "human verification (ALTCHA PoW)"、`internal/proxy/proxy.go`
  包注释写 "The real ALTCHA challenge page is integrated later"，
  与"原创实现、ALTCHA 仅设计参照"口径冲突，应一并清。

### P2-7 AI 防御状态展示：整块缺失，面板无法区分"没开/没装/挂了"

- 数据面无 AI 字段：`Deps`（`panel.go:84-103`）、`Stats`
  （`panel.go:42-49` 六个计数）、`pageData`（`panel.go:374-381`）、
  `/api/stats`（`panel.go:292-300`）、仪表盘卡片
  （`panel.go:478-485`）均无 AI 相关项。副标题却宣称
  "防御 AI 自动化探测、扫描与攻击"（`panel.go:475`）。
- 运维看不到的至少包括：AI 开/关、模式（local/cloud/off）、
  provider 与模型名/版本/是否已下载 pin 住、引擎不可用时的
  heuristic 降级、端点清单规模与 shadow API 数、unknown-API 策略、
  触发/调用/缓存命中/预算拒绝/错误/超时/`ai_unavailable` 计数、
  fail 模式、资源估算（下载/内存/1 核上限，须标估算）、
  cloud 模式"请求摘要离开本机 + 按次计费"提示。
- 后端其实已备好一半：`internal/aicheck` 的 `Stats` 明说
  "for the panel"（triggered/calls/cache_hits/budget_rejected/
  errors/timeouts/blocks/challenges/provider/fail_mode），
  `internal/config/ai.go` 有模式/档位/策略与 `ResourceSummary`；
  但审查时 `AIDefenseConfig` 未挂进 `config.Config`/`Load`，
  `main.go:110-123` 的模块链只有 rules+detect+ratelimit，
  面板无 adapter。结果是 AI 未接线、模型缺失、provider 宕机、
  预算耗尽，在面板上与"一切正常、零触发"长得一模一样。
- 事件侧同样看不见：AI 的 benign/suspect/不可用（fail-open）都是
  Log 级决定，管线最终裁决为 Allow 并只记录最终裁决，
  这类事件不进面板事件流，"仅记录"卡片也计不到；
  仪表盘又不显示 Module/RuleID（见 P2-5），AI 拦截与规则拦截
  在页面上不可分辨。
- 顺带同类盲区：规则集状态（filtered/off、CRS 子集加载失败时
  `main.go:113-119` 只打日志、面板无降级指示）、观察模式开关、
  站点数、运行时长，面板均不展示；`Stats`/`Events` 为 nil 时
  面板回零值/空表（`panel.go:229-234,236-239`），与"无流量"
  不可区分；`/healthz` 在这些降级下仍回 ok（存活≠就绪）。

### P2-8 统计口径不一致：总请求是终身值，分项是环内值

- `main.go:70-79` 的 adapter：`TotalRequests` 取终身计数
  `Recorded`，Allowed/Blocked/… 取当前环形缓冲内（默认 10000 条）
  的 `ByAction`。事件溢出后六张卡片加总 ≠ 总请求，且面板不显示
  已丢弃数（`Dropped`）与保留数，运维会误读拦截率。建议统一口径
  或在卡片区标注保留窗口并展示 dropped。

## P3

- `Deps.Zone` 只显示第一个 zone（`main.go:151-154`），CE 单 zone
  下无碍，商业版多 zone 需改；`Level` 非法值经 `String()` 显示
  "unknown"，无告警色。
- 无自动刷新、无事件过滤/分页（API 只有 limit），长时间盯守需
  手动刷新；表格无 `scope`/caption 等无障碍标注；致谢页仓库 URL
  与项目名链接重复展示（`panel.go:519`）。
- 鉴权顺序先 Host 403 后 token 401（`panel.go:160-175`），
  给探测者一个区分"Host 不对/没 token"的 oracle，信息量低。
- `tokenOK` 每次对配置 token 现算 SHA-256（`panel.go:224-226`），
  常量时间比较本身正确；可预计算摘要，纯性能小项。

## 已验证无问题（避免重复排查）

- 路由全 GET 只读（`panel.go:120-124`），无状态变更、无 CSRF 面
  （现状）；未知路径 404、非 GET 405，且都带安全头。
- token 比较走 SHA-256 摘要 + `subtle.ConstantTimeCompare`
  （`panel.go:214-227`），长度/前缀不泄时序；token 不接受 query
  参数（不进日志/历史）。
- 事件字段双重转义 + 控制/bidi 清洗 + 限长 + provider 二次截断，
  未发现反射 XSS；Path 不链化、Reason 不链化，运维点击不中招。
- `/healthz` 不泄版本/服务指纹；`Cache-Control: no-store` 全覆盖，
  事件数据不进共享缓存；无 CORS 头，跨源读不到 API。
- 致谢四条的种类口径（底座/设计/功能/机制参照）与 docs 一致，
  ALTCHA 未被声称整合，CRS 未被降格为参照。

## 建议修复顺序

1. 非 loopback 无 token 拒绝启动 + token 最小长度（P1-1）；
   浏览器登录路径 + 401 限流审计（P1-2）。
2. `/credits` 公开只读或明确归属载体；补 CRS 致谢断言；
   CRS 版本单一数据源（P2-6）。
3. 面板加 AI 状态区（模式/provider/模型/计数/ai_unavailable/
   资源估算标估算）与规则集降级指示；事件表补 Module/RuleID/Score
   （P2-7、P2-5）。
4. 事件脱敏层 + Reason 不引用原文立约（P2-5）；统计口径统一
   （P2-8）。
5. AllowedHosts 接线或删文档承诺；Host 规范化补尾点/IDN（P2-3）；
   CSP style hash、HSTS 策略（P2-4）。
