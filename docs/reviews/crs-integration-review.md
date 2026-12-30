# CRS 集成审查报告

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

- 审查对象：`internal/crs`、`internal/crsengine`、`internal/crsimport`、
  `internal/crsdata`、`tools/crs-import`，及 `cmd/yingshield` 接线
  （连带核对了直接相关的 `internal/config`、`internal/pipeline`、
  `internal/proxy` body 读取、`internal/events` 记录路径）。
- 基线：HEAD `6a7e9e6`（CRS 4.32.0 筛选子集集成提交）。审查期间工作区有
  并行新增的未跟踪文件（如 `internal/crsengine/adversarial_test.go`、
  `internal/crsimport/crsimport_test.go`），不在本报告结论内；行号以
  HEAD 版本为准。
- 方法：逐行读代码；用 `rules.json` 与上游 `third_party/crs` 规则逐条
  对照统计；在本机回环上实测了构建出的二进制（filtered 与 off 对照、
  填充绕过、内容类型绕过）；在仓库副本上实测了导入工具的空树行为与
  可复现性。未改任何代码，未提交。
- 结论总览：未发现 Critical。High 4 项（CPU 放大、填充截断绕过、
  `@pm` 大小写语义错误、导入/加载静默失效链），Medium 7 项，
  Low 3 项。子集本身的筛选是诚实的（124 条全 PL1、排除逐条有原因），
  问题主要在运行时语义保真度与资源上限设计，而不是选规则。

严重度定义：High = 默认配置下可被远程利用来绕过检测或放大资源消耗，
或可导致规则集静默消失；Medium = 特定流量形态下绕过/误报，或语义
与上游不一致但影响面有限；Low = 健壮性、流程与文档问题。

---

## High

### H1. 攻击者可控输入造成 CPU 放大，且限流排在 CRS 之后

位置：

- `internal/crsengine/engine.go:226-266` `Evaluate`：对全部 124 条规则
  逐条取变量、逐值做变换、逐值跑算子；达到拦截阈值（10 分）后不
  早停，`maxMatches` 满了也继续扫完所有规则的全部值。
- `internal/crsengine/engine.go:269-284` `match`：`@pm` 用
  `strings.Contains` 逐短语扫描（932160 一条就有 758 个短语），
  仓库里已有的 Aho-Corasick 实现 `internal/pm` 没有被引擎使用。
- 同一组变量值被每条规则重复变换（83 条规则查
  `REQUEST_COOKIES`+`REQUEST_COOKIES_NAMES`，87 条查 `ARGS_NAMES`，
  90 条查 `ARGS`），无变换结果缓存、无预过滤。
- `cmd/yingshield/main.go:121-122`：模块顺序为规则 → CRS →
  detect → ratelimit；pipeline 对 Block 短路，所以被拦请求永远
  不进限流桶，洪泛请求先把 CRS 的 CPU 吃满才轮到限流。

实测（本机回环、单客户端顺序请求、中位数；off 同时关掉原创规则，
差值是“原创+CRS”合计，但洪泛形态下量级由 CRS 决定）：

| 请求形态 | filtered | off |
|---|---:|---:|
| 简单 GET | 1.57 ms | 1.14 ms |
| 512 个 query 参数（各 100 B） | 57 ms | 2.4 ms |
| 200 个 cookie（各 100 B，约 20 KB 头） | 142 ms | 1.6 ms |
| 63 KB 表单 body（600 参数） | 52 ms | 2.3 ms |

即约 20 KB 的 cookie 头可换约 140 ms 单核 CPU，个位数 req/s
即可打满一核；分布式来源或已验证 cookie（仍跑 CRS，见 M4）
都不受 300/min/IP 限流保护，因为限流在 CRS 之后执行。

复现思路：对默认配置发带 200 个百字节 cookie 的 GET，观察
单请求延迟与 CPU；与 `ruleset:"off"` 对照。

建议方向：阈值达成后早停（或至少 Block 后停）、`@pm` 接
`internal/pm`、按（变量集+变换链）缓存变换结果、限流前置或
给 CRS 前加廉价的请求规模闸门、补 CRS 引擎 benchmark
（现有 `tests/load_test.go` 基准用的是假模块，不含 CRS）。

### H2. 填充即可绕过：512 值 / 8192 字节 / 64 KiB 三重截断且不告警

位置：

- `internal/crsengine/engine.go:113-115`：`maxValuesPerRule=512`、
  `maxValueBytes=8192`；`internal/crsengine/variables.go:56`
  `maxEntries=1024`，`:151-196` `values()` 按变量顺序截断到 512。
- `internal/crsengine/variables.go:82-83`：`REQUEST_BODY` 只取
  前 8192 字节，尽管 `body_inspect_limit_kb` 默认 64、可配到
  1024（`internal/config/config.go:58-59`，注释称上限与规则
  引擎 1 MiB 对齐，但 CRS 引擎实际只看 8 KiB，配置调大对
  单值/`REQUEST_BODY` 规则无效）。
- `rc.BodyTruncated`（`internal/proxy/proxy.go:378` 设置）在
  CRS 引擎里从未被检查：body 超限截断后引擎照常给出
  Allow/Log，不产生任何“未检完”信号。

实测（默认配置，SSRF 载荷 `u=http://169.254.169.254/latest/`
单独出现时被 931100+934110 拦截）：

- 前置 600 个无害参数后：放行（200 参数时仍拦截）；
- 载荷放在 9000 字符参数值的尾部：放行；
- 载荷放在 600 个填充 cookie 之后：放行；
- 载荷放在 70 KB 表单 body 的尾部（超 64 KiB 检查上限）：放行。

复现思路：同上构造请求对比状态码；或单元层面对
`crsdata.Engine(10).Evaluate` 喂 600 参数的 `RequestContext`。

说明：上限本身是防 DoS 的必要设计（与 H1 互相制衡），问题在
于截断是静默的、顺序可预测的（GET 参数先于 POST、cookie 按
发送顺序），且与可配的 body 上限脱节。至少应：截断发生时
计分/记录、把 `REQUEST_BODY` 上限与配置对齐、文档明示
“填充绕过”边界。

### H3. `@pm`/`@pmFromFile` 大小写语义与 ModSecurity 相反方向实现

位置：`internal/crsengine/engine.go:275-281`（`strings.Contains`
大小写敏感）；`internal/crsimport/crsimport.go:92-99`（短语原样
内联）；`internal/crsengine/transform.go` 的 `cmdline` 变换会
把值转小写（经 `internal/transform` 的 `CmdLine`）。

ModSecurity 的 `@pm`/`@pmFromFile` 是大小写不敏感匹配。当前
子集 6 条 pm 规则（932160、933130、934110、934190、941180、
944130）无一带 `t:lowercase`，于是：

- 934110/934190（SSRF）：`u=HTTP://169.254.169.254/LATEST/`
  实测放行（小写形态被拦截）；scheme/host 大小写不敏感，
  这是真实绕过，不只是少计分——该例中 931100 的正则也未
  命中大写形态。
- 932160：值经 `t:cmdline` 转小写，但短语表含 24 个大写短语
  （如 `${HOME}`），永远匹配不上；实测 `q=${HOME}` 与
  `q=${home}` 都不触发 932160。这批短语是死规则。
- 941180/944130/933130 的短语本身大小写敏感才符合目标语言
  语义（JS/PHP/Java），改成不敏感会增加误报面——所以修复
  不能无脑全开不敏感，需要按规则决定，或与上游语义对齐后
  用语料回归误报。

复现思路：上面的 SSRF 大小写对照；或引擎层面对 932160 喂
`${HOME}`。

附带：短语经 `strings.Join(phrases, " ")` 再
`strings.Fields` 切分（`crsimport.go:98`、`engine.go:189`），
含空格的短语会被拆成多个独立短语。当前 5 个被引用的
`.data` 文件无含空格短语（已核对），但这是未来上游更新的
静默语义变化点；`loadDataFiles` 还会 `TrimSpace` 每行，
与 ModSecurity 的处理不完全一致。

### H4. 导入与加载的静默失效链：空树可清空规则集，运行时零规则不告警

位置：

- `tools/crs-import/main.go:44` glob `REQUEST-9*.conf`，
  `:108-132` 无条件写出 `rules.json`/`LICENSE.crs`/报告；
  无最少规则数、无树版本/来源校验（不读 provenance），
  报告头硬编码“4.32.0、经 SHA-256 校验”（`:163`）。
- `internal/crsdata/crsdata.go:22-39`：`Rules()` 对 `null`
  解码出 nil 切片且不报错；`Engine()` 对零规则不报错。
- `cmd/yingshield/main.go:113-119`：CRS 加载失败只打一条
  Error 日志就继续以原创规则 serving（fail-open）；加载
  成功时也不记录规则数/版本，面板致谢是静态文案，规则集
  为空或关闭时照样展示。

实测：在仓库副本上对空目录树（仅放一个假 `LICENSE`）运行
`go run ./tools/crs-import faketree`，退出码 0，
`rules.json` 被写成 `null`，`LICENSE.crs` 被假文件覆盖，
报告仍声称上游 4.32.0 且经校验。随后构建的二进制将以
零 CRS 规则启动且无任何告警。

复现思路：同上（务必在副本上做，会覆盖工作区文件）。

建议方向：导入时校验树版本与规则数下限、写前 diff 摘要；
`crsdata.Engine` 对零规则返回错误；cmd 启动日志打印 CRS
版本+规则数，加载失败应拒绝启动或至少在面板/健康检查
显形。嵌入数据损坏属于构建缺陷，fail-open 与 WAF 定位
相悖。

---

## Medium

### M1. 内容类型与变量覆盖盲区：XML、FILES、+json、gzip、multipart 文件名

位置：`internal/crsimport/crsimport.go:149-175`
`convertVariables` 静默丢弃不支持的正变量；
`internal/crsengine/variables.go:267-316` `parseBodyArgs`。

量化（与上游逐条对照）：124 条收录规则中 87 条上游带
`XML:/*|XML://@*` 变量，转换时全部丢弃（共 174 处）；
6 条带 `FILES`、2 条带 `FILES_NAMES` 同样丢弃。后果是
这些规则对 XML body、上传文件元数据完全失明，且导入
报告只在“不支持构造统计”里出现 `variable XML: 355`
（那是全部解析规则的计数），没有逐条标注“收录但降级”
的规则——`crsimport.go:162-164` 注释称“记录在导入报告
头部”，但 `writeReport` 并没有写这部分。

实测（SSRF 载荷，默认配置）：

- `application/xml` body：放行（JSON body 同载荷被拦截）；
- `application/vnd.api+json` body：放行（只认精确
  `application/json`，`variables.go:279`；`+json` 后缀
  落入默认分支，无 `=` 就无参数）；
- gzip 压缩的表单 body：放行（proxy 明确不解
  Content-Encoding，`internal/proxy/proxy.go:359-362`
  注释有说明；但 CRS 层也没有对压缩 body 计分或记录，
  后端若解压则完全绕过）；
- multipart：922 家族 0 条收录；文件名不进任何变量
  （`FILES_NAMES` 被丢），part 内容只读首个
  `part.Read`（`variables.go:304`，单次 Read 不保证
  读满 8192，短读会随机截断），文件 part 与普通字段
  不区分。实测 PHP 上传被原创/CRS 其他规则拦下，但
  靠的是内容而非文件名/922 语义。

复现思路：同载荷换 Content-Type 对照状态码。

说明：XML/FILES 不支持本身可以是 CE 的取舍，但应在报告
与 README 中按“收录规则的实际覆盖面”明示，而不是只报
124 条。gzip 同理：至少对带 Content-Encoding 的 body
产生弱信号。

### M2. 请求行/协议/TE 变量是伪造或缺失的，协议类规则误报与漏报并存

位置：`internal/crsengine/variables.go:62-80`；
`internal/proxy/proxy.go:332-350`（`requestContext` 只带
已解码的 `r.URL.Path` 与 `RawQuery`）。

- `REQUEST_URI_RAW` 与 `REQUEST_URI` 相同，且 Path 已被
  Go 解码：`%2e%2e%2f` 变 `../`、`%20` 变空格。依赖
  原始编码形态的规则（子集内 4 条用 `REQUEST_URI_RAW`）
  看到的不是原始请求。
- `REQUEST_LINE` 用解码后路径拼 `HTTP/1.1`：合法请求
  `GET /search%20x HTTP/1.1` 拼出的请求行含多余空格，
  会触发 920100（协议格式，warning 3 分）；反之真实
  的 HTTP/1.0、HTTP/2、畸形协议版本永远看不到，
  `REQUEST_PROTOCOL` 恒为 `HTTP/1.1`，920180 的
  HTTP/2 豁免分支是死代码（当前 cmd 只监听明文
  HTTP/1.x，影响有限，但变量语义是假的）。
- Go 服务端把 `Transfer-Encoding` 从 Header 中剥离
  （实测确认），而引擎只从 Header 取
  `REQUEST_HEADERS:Transfer-Encoding`，且
  `RequestContext` 不带 `r.TransferEncoding`。后果：
  920181（CL+TE 共存，走私信号）与 920171（GET 带 TE）
  在生产路径永远不触发；920180 对合法 chunked POST
  误报 warning（`&TE eq 0` 恒真）。注：CL+TE 请求经
  Go 反向代理转发时只剩 chunked，走私面被 Go 本身
  消解，所以这是检测失效+误报，不是可利用的走私洞。
- 语料测量被同一问题污染：`tests/crs/corpus.go:120`
  等多条载荷 Query 含字面空格（真实 HTTP 请求行里
  不可能出现），拼出的 `REQUEST_LINE` 非法，920100
  给多条 SQLi 载荷白送 3 分。README/导入报告的
  66.7% 等数字因此偏高（幅度不大，但方向确定）；
  语料应改用编码后形态并经真实 proxy 路径构造。

复现思路：`GET /search%20x` 看事件分（需看 Log 决策，
见 M4 的可见性问题）；chunked POST 与 CL+TE 原始
socket 请求对照；语料里去掉空格后重跑
`TestCRSSubsetCorpus` 对比。

### M3. 部分转换静默降级：动作被忽略、`multiMatch` 未实现

位置：`internal/crsimport/crsimport.go:86-147` `Convert`
不检查 `Result.Unsupported`、不看 disruptive 动作；
`internal/crs/crs.go:155-161` 支持动作表与引擎能力脱节。

当前子集内已核实无害的部分：124 条全为 `block`、
setvar 只有异常分累加（已映射为 Score）、`capture`/
`logdata`/`ver` 忽略不影响检测、`skipAfter` 仅 920280
一条且其跳过目标 920290 在 Host 缺失时本就不匹配。
真实受影响的是：

- `multiMatch` 5 条（930110、934100、934130、934160、
  942500）被忽略：ModSecurity 在每步变换后都试算子，
  引擎只试最终变换结果。实测 934100 对明文
  `q=eval(x)` 不命中（base64Decode 把明文搅乱），
  对 base64 形态命中——与上游注释“sometimes (but
  not always) used to encode”正好相反地漏掉明文面。
- 通用转换路径（未来扩规则/商业版复用时）：`ctl`、
  `pass`/`deny`+severity、无 id 规则（转成 ID `"0"`）、
  重复 id，全部静默接受并按普通计分规则执行。实测
  构造 `ctl:ruleRemoveById=941100` 的规则被正常收录
  且 ctl 被丢弃；`pass`+CRITICAL 规则被当计分规则。
  解析器把这些记进 `Unsupported`，但导入工具从不
  按规则核对。

复现思路：副本上用 `crs.ParseString`+`crsimport.Convert`
喂上述构造（本报告已实测）；934100 用引擎 Evaluate
对照明文/base64。

### M4. 阈值、已验证通道与可观测性：单条 critical 不处置且命中不可见

位置：`cmd/yingshield/main.go:110-122,172-188`；
`internal/crsengine/engine.go:325-355`；
`internal/events/events.go:40,289-310`。

- CRS 拦截阈值硬编码 10 分（`main.go:113`），与保护
  等级预设无关：low/high/under_attack 下 CRS 行为
  完全相同，只有 pipeline 挑战阈值在变。单条 critical
  = 5 分 → Log 50 分：medium（阈值 60）不挑战、
  high（40）挑战、low（80）无事。这是策略选择，
  但与 `docs/CRS-STRATEGY.md` §5 的 warning=25 映射
  也不一致（实现是 ×10，warning=30）。
- 已验证 cookie 通道 `inspectVerified` 只认 Block，
  CRS 的 Log 分数被丢弃：解过 PoW 的客户端发单条
  critical 攻击形态直接放行，且不累积。注释称
  “recorded on rc”，但事件记录只存最终决策
  （`store.Record(rc, decision)`），Log 决策实际
  不落盘、面板不可见。
- 同理所有低于阈值的 CRS 命中在面板/事件里完全
  不可见（最终决策 Allow、分数 0），运营者无法调优、
  无法发现 H2/M2 类误报漏报；命中规则 ID 以逗号
  拼接后还会被事件层截断到 64 字节
  （`events.go:40`），多规则命中时 ID 列表残缺。

复现思路：发单条 SSRF 载荷（只命中一条 critical 的
形态）看面板事件；带已验证 cookie 重发。

### M5. 解析器边缘构造会静默改义

位置：`internal/crs/crs.go:338-366`（变量按 `|` 切分）、
`:393-415`（动作按单引号状态切分）、`:417-479`；
`internal/crsimport/crsimport.go:149-175`（排除处理）。

实测（副本上 `ParseString`+`Convert`）：

- 正则键含 `|`：`ARGS:/^(a|b)$/` 被切成
  `ARGS:/^(a` 与伪变量 `B)$/`，后者记 Unsupported
  但规则仍被收录，变量集已变义。XML 的
  `XML:/*|XML://@*` 恰好靠这个切分“工作”，属于
  巧合而非支持。
- msg 内转义单引号 `msg:'it\'s, bad'`：动作切分
  错位，生成伪动作 `bad',tag`，tag 丢失，规则仍
  收录。当前上游规则未触发，但上游更新一改 msg
  就会静默丢 tag（PL 判定依赖 tag，丢 tag 可能把
  PL2 规则误判为 PL0 收进默认集——这是筛选完整性
  问题，不只是日志文案）。
- 排除变量跨集合（`ARGS_GET|!ARGS:password`）或
  正变量带键（`ARGS:password|!ARGS:password`）时
  排除被静默丢弃（`crsimport.go:168-173` 只给
  无键同名正变量挂 Exclude），规则覆盖面变大
  （误报方向）。
- 操作符用 tab 分隔（`@rx\tattack`）解析失败但
  以 Unsupported 形式排除整条——方向安全，仅记录。

复现思路：同 M3 的构造喂入法。

### M6. Body/参数解析与后端语义差（parser differential）

位置：`internal/crsengine/variables.go:135-145`（cookie）、
`:238-262`（parseArgs）、`:267-347`（body 解析）。

- JSON 重复键：`{"q":"<载荷>","q":"safe"}` 实测不
  命中（Go map 后者胜）；后端若取首值则绕过。
  嵌套对象的键名不进 `ARGS_NAMES`（只产叶子），
  `{"sessionid":{"x":1}}` 对 943120 类规则不可见；
  `null` 值被丢弃。
- Cookie 用 Go `Request.Cookies()` 解析：畸形 cookie
  被整条丢弃，CRS 本应检查的畸形形态看不到；后端
  解析更宽容时形成差异。
- 参数先 `tolerantUnescape` 解码一次，规则变换
  `t:urlDecodeUni` 再解一次：双重编码形态会被当
  明文命中（误报方向，语料里 double-encoded 一条
  正是靠这个计分；后端只解一次时是误报）。
  `;` 也被当参数分隔符（`variables.go:243`），
  多数后端不认，同样是误报方向。
- 集合键匹配用 `EqualFold`（`:174`）且排除也折
  大小写：`ARGS:ID` 会匹配 `id` 参数。ModSecurity
  对 ARGS 键大小写敏感（头/cookie 名不敏感），
  当前子集键ed 变量全是请求头，未受影响；通用
  路径上是语义差。
- `ARGS_NAMES` 去重后计数、`REQUEST_HEADERS` 计数
  按值数而非名数，与 ModSecurity 的 `&` 语义在
  重复名场景下不一致（当前子集 count 变量全是
  头部键ed，影响小）。

复现思路：引擎层面对照喂入；JSON 重复键已实测。

### M7. 许可证义务：源码分发基本齐全，二进制/Docker 分发有缺口

位置：`Dockerfile:45-48`；`internal/crsdata/crsdata.go:18`
（只 embed `rules.json`）；`tools/crs-import/main.go:119-121`
（生成头写了又丢弃，`_ = header`）。

已做对的：源码仓库内 `internal/crsdata/LICENSE.crs` 与
上游 LICENSE 逐字一致；`THIRD_PARTY_NOTICES.md`、
`docs/CREDITS.md`、面板致谢页都登记了 CRS 4.32.0、
仓库、Apache-2.0、筛选/转换属修改、非完整 CRS；
上游 minimal 包无 NOTICE 文件，无 4(d) 义务；
AGPL-3.0 与 Apache-2.0 组合无冲突。

缺口：

- Docker 镜像只有二进制+CA 证书，镜像内无 Apache-2.0
  全文、无版权声明（面板致谢有归属与版本，但无
  Trustwave/CRS project 版权行、无许可证文本）。
  Apache-2.0 §4(a) 要求分发时附许可证副本，§4(c)
  要求保留版权/归属声明；单独分发二进制同理。
  镜像 label 只声明 AGPL-3.0。
- `rules.json` 本身无任何出处/修改标注（生成头被
  丢弃），文件被单独取出时不满足 §4(b) 的修改标注；
  标注目前只存在于周边文档。

复现思路：`docker build` 后检查镜像文件清单；
`head internal/crsdata/rules.json`。

说明：这是分发合规缺口，不是代码安全问题；修复成本低
（镜像内放 LICENSE+NOTICES、rules.json 加元信息头或
并行 manifest）。

---

## Low

### L1. 导入报告与版本信息的多处漂移

- 报告“解析的顶层规则：401”只统计未跳过的文件
  （`tools/crs-import/main.go:61-65` 跳过
  901/905/949/980/999，glob 只取 REQUEST-9*，
  响应侧 95x/959/980 完全不在分母里），报告未
  说明分母口径；911 方法强制 0 收录、922 0 收录
  等与 `docs/CRS-STRATEGY.md` 的“精选”取向差距
  只在逐条清单里可见。
- 报告尾部语料复测一节是手写追加的，下次运行
  导入工具会被整文件覆盖丢失（实测 diff 确认：
  重新生成与仓库版本仅差这一节）。
- 版本号在 fetch 脚本、`crsdata.CRSVersion`、报告
  模板、面板、README 多处硬编码，导入工具不校验
  树与版本号是否一致（与 H4 同源）。
- 输出路径相对 CWD（`main.go:121,129,193`），在
  非仓库根目录运行会把文件写到错误位置并新建
  目录；三文件非原子写，中途失败留下不一致组合。
- `rules.json` 无 schema 版本、无 json tag 约定
  （字段名即 Go 导出名，`Children` 有 omitempty
  其余没有，空值以 null 出现），未来规则包通道
  复用时易踩兼容坑。

### L2. 引擎 API 健壮性（当前嵌入数据触发不了，规则包通道前应修）

位置：`internal/crsengine/engine.go:166-223,226-266,325-355`。

- `New` 不限制规则数、短语数、正则长度、链嵌套深度
  （`compileRule` 递归），`Evaluate` 不查 ctx
  （只在 `Inspect` 入口查一次），长评估不可取消。
- `Score` 无上限，`Inspect` 里 `res.Score*10` 理论
  溢出；score=0 的命中规则在 `Inspect` 里被当
  Allow 且规则 ID 丢失。
- `Result.Matches` 会包含父规则命中即使链子规则
  最终不匹配（`engine.go:241-258` 先记 Matches
  后验 children），调用方若用 Matches 做报告会
  高报。当前 cmd 不用 Matches，影响限于 API 语义。
- 解析器/导入器/引擎三处“支持列表”互相漂移：
  `REQUEST_URI_RAW` 解析器不支持但导入器/引擎支持
  （报告里记 7 处 Unsupported 却实际收录）；
  `FILES` 解析器支持但引擎不支持；变换列表三处
  各一份。靠人工同步，更新上游时易再漂移。

### L3. 变换保真度小差（当前子集影响有限）

位置：`internal/crsengine/transform.go:146-175` 等。

- `htmlEntityDecode` 先 `html.UnescapeString` 再解
  数字实体，`&#38;#106;` 会被双重解码成 `j`
  （误报方向）。
- `removeTag` 是朴素状态机（引号内 `>`、未闭合
  标签都会吞内容），但当前子集无规则用
  `t:removeTags`，仅通用路径风险。
- `jsDecode`/`cssDecode`/`urlDecodeUni` 不处理
  代理对拼接，星平面字符形态与 ModSecurity 有差；
  `normalizePath` 与 `t:normalizePathWin` 未区分
  （后者被导入器拒绝，方向安全）。
- `base64Decode` 只解最长可解前缀（经
  `internal/transform`），与 ModSecurity 的整串
  解码在含非法字符时结果不同；与 M3 的 multiMatch
  叠加时更难推理。

---

## 查过且无问题（或已确认的正确行为）

- 正则在 `New` 时一次性编译，PCRE 专有构造在导入时
  逐条排除并记录原因（`tools/crs-import/main.go:95-103`）；
  RE2 无回溯，`@rx` 无 ReDoS 面。112 条 rx 最长约
  11 KB（932235），编译期成本可接受。
- 链规则 AND 语义、嵌套链、每规则只计分一次、
  子规则继承 severity/phase，均与 CRS 一致；
  子集 8 个链节点结构完整。
- 算子参数含宏 `%{...}`、pmFromFile 数据缺失、
  不支持的算子/变换，导入时整条拒绝并记录，不会
  字面匹配或静默放行（变量与动作的静默降级见
  M1/M3，是例外）。
- 筛选真实性：124 条全为 PL1、critical 117 +
  warning 7，与报告一致；277 条排除逐条有原因；
  用同一上游树重新导入，`rules.json` 与
  `LICENSE.crs` 与仓库版本逐字一致（可复现），
  报告仅差手写追加节（L1）。
- 并发安全：引擎编译后不可变、每请求独立提取
  变量、变换表只读；`Evaluate` 对 nil 引擎/nil
  请求返回零值，`Inspect` 对已取消 ctx fail-closed。
- 命中值不回显客户端：阻断响应是通用文案，
  `Match.Value` 不进 Decision/事件；事件 Reason
  只含分数与阈值。
- body 读取：检查前缀与剩余流拼接还原、上游收到
  字节一致；body 读错误 fail-closed 400；空闲读
  超时防慢速上传；升级请求跳过 body 读取。
- 配置校验：`ruleset` 只接受 filtered/off，
  `body_inspect_limit_kb` 范围校验，未知字段拒绝。
- 源码分发的许可证登记（见 M7 已做对部分）；
  上游树不进仓库（`.gitignore` 覆盖
  `third_party/`，已核对 `git ls-files`）。
- 运行了 HEAD 已有相关测试（crs 解析、crsengine、
  `TestCRSSubsetCorpus`），全部通过；语料数字
  （CRS 单独拦截 29/63、合并 42/63、误报 0/62）
  可复现，但受 M2 的 920100 白送分影响，真实
  HTTP 形态下会略低。

## 建议修复顺序（供参考，非本报告范围）

1. H4（零规则 fail-closed + 导入校验）——改动小，
   防规则集静默消失。
2. H3（pm 大小写按规则对齐上游语义）+ M3 的
   multiMatch——直接补检测面。
3. H1（早停、pm 接 Aho-Corasick、变换缓存、限流
   顺序）与 H2（截断信号与上限对齐）一起设计，
   两者是同一组资源上限的正反面。
4. M2（真实请求行/协议/TE 进 RequestContext，
   语料改真实形态重测）。
5. M1/M4/M7 的明示与补齐（覆盖面声明、Log 命中
   落盘、镜像内许可证）。
