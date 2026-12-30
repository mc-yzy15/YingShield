# Supervisor Group 1 审查报告（AI 防御层 8 个 worker）

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

审查范围：`internal/endpoint`、`internal/classify`、`internal/aicheck`、
`internal/modeldl`、`internal/localmodel`、`internal/cloudmodel`、
`internal/config/ai.go`、`internal/detect/pentest.go`。
审查方式：逐文件读源码 + `go vet` + `go test`（见文末验证记录）+
overlay 注入探针实证绕过假设（探针不落盘到仓库）。本报告不改 worker 代码。

## 总评

| 包 | 结论 | 一句话 |
|---|---|---|
| endpoint | **打回** | 流量学习可被攻击者 5 次请求投毒晋升为"已知端点"；静态后缀硬负例可绕过 API 形状判定 |
| classify | **打回** | 未知 API 大面积漏判为 Page/0 分；`shell.php5.png` 判 Static/0；schema 与 endpoint 类型词表不兼容 |
| aicheck | 有条件合格 | "AI 永不单独放行"设计成立；缓存存原始 verdict 字符串无界、三包契约不一致需修 |
| modeldl | 有条件合格 | 下载逻辑 fail-closed 扎实、哈希不编造；但候选未 pin，AllowUnverified 会把仓库 HTML 页当模型下下来 |
| localmodel | 有条件合格（仅作脚手架） | 无引擎诚实报错、heuristic 明确标注非 AI；但适配示例类型不存在，heuristic 分数经朴素映射可单独触发 Block |
| cloudmodel | 有条件合格 | 云端 endpoint 默认锁定成立；Enterprise 开关只是自报 bool，注释声称的 plugin 注入契约不存在 |
| config/ai.go | 有条件合格 | 无 endpoint 字段、资源预估标注齐全；但尚未接线进 Config/Load，注释声称与现状不符 |
| detect/pentest.go | 有条件合格 | 状态有界、增量预算设计好；轮换 UA 即可同时逃逸 cohort 信号并触发共享 IP 折扣 |

任务边界：8 个 worker 均只新增了自己名下的文件/目录，未修改任何已跟踪
文件（`git status` 中其余未跟踪文件属其他组，README.md 的修改不在本组
8 个产出内）。边界合格。

跨包系统性问题（集成前必须解决，单包修复不够）：

1. **三套不兼容的 Input/Verdict 契约**：aicheck.Input 含
   ContentType/UserAgent/Body []byte/Signals，cloudmodel.Input 无
   ContentType/UserAgent，localmodel.Input 的 Body 是 string 且无
   Signals；localmodel.Verdict 是 Score/Label/Reasons/Provider，
   与 aicheck/cloudmodel 的 Malicious/Confidence/Category/Reason
   完全不同。三处注释都声称"field-for-field mirror / trivial struct
   copy"，与事实不符（localmodel.go 包注释里的适配示例甚至引用了
   不存在的 `aicheck.Verdict{Score, Label}` 字段）。集成层需要真正的
   适配器，且必须定义 Score→(Malicious, Confidence) 的安全映射：
   heuristic 分数上限 0.99，朴素映射（Malicious=label==malicious、
   Confidence=Score）下 sqli+xss+扫描器 UA+双重编码+高熵即可越过
   aicheck 的 BlockThreshold 0.9——与 heuristic.go 自称"never as a
   blocking decision on its own"矛盾。修复要求：适配器对 heuristic
   来源封顶（最高 Challenge，或 Confidence 封顶 <0.9），并写测试。
2. **endpoint.Schema 与 classify.EndpointSpec 类型词表不兼容**：
   前者 Type 为 string/integer/number/boolean/object/array，后者
   ParamType 为 string/int/bool/float 且无 object/array。OpenAPI
   导入的 integer/boolean 参数喂给 ValidateParams 会被判
   "invalid parameter spec" 全量 fail-closed（50 分），object/array
   参数根本无法校验。集成前须统一词表或写转换层并测试。
3. **投毒放大链**：endpoint 学习晋升（见下 P0）一旦被集成，
   classify 的 KnownAPI 判定与 pentest 的 EndpointKnown 信号都会
   把攻击者自选端点当合法端点，unknown-API 升级与
   pentest-unknown-api 信号同时失效。学习晋升的门槛修复是集成前置条件。
4. 8 个产出目前均未被任何其他包引用（grep 无外部引用），
   config/ai.go 未接线进 Config 结构体。属并行开发的正常中间态，
   但任何"已实现 AI 防御"的汇报在此刻都不成立——只有模块级实现。

---

## 1. internal/endpoint — 打回

### P0：流量学习投毒（Observe 无任何晋升门槛保护）

`Observe` 只要求 API 形状 + 同一模板出现 LearnThreshold（默认 5）次
即晋升为 learned 已知端点。不看响应状态（Observe 根本没有 status
入参，404 探测照样计数）、不要求不同客户端、不要求时间跨度、
candidate 计数永不衰减。探针实证：同一来源连发 5 次
`POST /api/admin/delete`（JSON body）即 `promoted=true`，
随后 `Match` 返回 Source=learned 的已知端点。AI 自动化探测的
第一步恰恰是反复试探未知端点——现设计等于让探测者自己给自己发
"已知端点"通行证，下游 schema 校验/已知端点放行随之失效。

修复要求（至少组合两项，且写投毒测试）：
- Observe 增加响应状态入参，仅 2xx/3xx（或非 404）计数晋升；
- 晋升要求 ≥N 个不同客户端 IP 或 ≥T 时间跨度；
- candidate 计数带衰减/过期；
- learned 端点的下游待遇不得等同 manual/OpenAPI（例如仍走
  unknown-API 的 AI 升级、只免 schema 校验），或在文档中明确
  learned 仅作清单展示、不作放行依据。

### P0：静态后缀硬负例绕过 API 形状判定

`IsAPIShaped` 第 1 步：GET/HEAD + 静态扩展名直接 return false，
在强信号（JSON Accept、/api/ 段、API key 头）之前。探针实证：
`GET /api/users.css` + `Accept: application/json` → false；
`GET /.env.css` → false。给 API 路径加 `.css` 后缀即可让它
既不进 shadow candidate、也不触发 unknown-API 升级。classify 包
对静态伪装有完整识破，但 endpoint 包独立使用时（Observe 学习、
IsAPIShaped && Match==nil 的升级判定）是裸奔的。

修复要求：静态扩展名不得压过强信号；至少对含敏感词干
（.env/.git/config/credentials 等）或 /api/ 段的路径取消硬负例，
并补 `/.env.css`、`/api/x.css`+JSON Accept 的测试。

### P1：%2f 编码段可命中占位符模板

`cleanConcretePath` 先 path.Clean 再逐段 PathUnescape，
`/api/files/..%2f..%2f.env` 解码后单段含 `../../.env`，
探针实证可命中模板 `/api/files/{id}`。占位符匹配应拒绝含 `/`
或 `..` 的解码段。反之 `/api/%2e%2e/admin` 不命中已知 `/admin`
（fail-safe 方向，可接受，但与 classify 的 canonical 形式不一致，
集成时注意）。

### P1：内存上限可被配置放大

注释声称"misconfiguration can never unbound memory"，但
withDefaults 只把 ≤0 拉回默认，正数无上限：MaxEndpoints/
MaxCandidates 设为 1e9 即实际无界。pentest.go 有硬封顶
（100000/1024），endpoint 应照此封顶。另：Add/OpenAPI 的
Schema.ContentTypes 数量与 Param.Type/Format/In 长度无界
（Params 数量截断 512、Name 截断 128，但 ContentTypes 没有），
16MiB OpenAPI 文档可塞入大量 content-type 字符串常驻。

### P2：OpenAPI 导入缺口

- 忽略 `servers` 基路径：文档声明 `servers: [{url: /api/v1}]`
  时导入的模板缺前缀，全部匹配不上（静默失效）。
- 组件 parameter 内部再套 $ref 不解析（resolveParameter 只解一层，
  链式引用被静默跳过）。
- parseOpenAPI 不检查尾随 JSON 数据。
- 容量预检在模板归一化碰撞时重复计数（保守方向，可接受）。

做得好的：注册表并发安全（RWMutex + 深拷贝快照 + 并发测试）、
LRU 淘汰、manual/OpenAPI 不被淘汰、OpenAPI $ref 深度/环保护、
学习参数数量/名称长度有界、文档诚实标注 YAML 不支持。

## 2. internal/classify — 打回

静态伪装识破的主干是扎实的（多轮解码、%u、overlong UTF-8、
Unicode 分隔符、ADS 冒号、双扩展名、.env 任意后缀——探针
`/.env.css`→Other/100、`shell.php.png`→Other/85 均正确）。
打回原因是未知 API 漏判面与个别伪装漏网：

### P0：未知 API 大面积判 Page/0 分

探针实证（均无 inventory 命中时）：
- `GET /admin/users` + curl UA + `Accept: */*` → **page, risk=0**
- `GET /foo/bar/api/users` + curl → **page, risk=0**
  （looksLikeAPI 只看前 2 段，api 段在第 3 段不认；
  endpoint.IsAPIShaped 是任意段，两包不一致）
- `POST /admin/delete` + form-urlencoded → **page, risk=0**
  （isFormPost 一律当页面表单）

shadow/unknown API 正是本包存在的理由；非 JSON、非 /api/ 前缀的
未知端点（大量真实 API 与探测目标长这样）拿到 0 分且不升级 AI，
等于没防。修复要求：extensionless 路径 + 非浏览器 UA / Accept
不含 text/html 时至少 UnknownAPI 或 Other+风险；api 段检查放宽到
任意段；form POST 到未列入 inventory 的路径不得默认 Page/0。
补上述三条探针为回归测试。

### P1：伪装漏网

- `GET /shell.php5.png` → **static, risk=0**（探针实证）：
  isDangerousExt 缺 php5/php7/php8 等版本化扩展名。补齐
  php\d、asp 变体，并考虑"内层扩展名非静态白名单即危险"的反向判定。
- `GET /credentials.json`、`/secrets.json` → unknown_api/30：
  软敏感词干只在静态后缀时 severe，.json 后缀反而降级。
  敏感词干 + 任意后缀应 severe（至少 credentials/secrets/passwd）。
- `/config.yml` → other/30（未知扩展名 15+other 15）：
  yml/yaml/toml/env 等配置扩展名应进 isSensitiveFinalExt。

### P1：schema.go 与 endpoint 契约不兼容 + 收集无界

见跨包问题 2。另：collectParams 在计数上限检查之前已全量解析
query/body，Undeclared/Reasons 列表无界（攻击者塞 10 万个参数名
即 10 万条 reason 常驻于 Validation）；maxParams 只加分不截断。
Classify 对超长 path（>2048 已判 severe）仍做 4 轮全量解码拷贝，
输入长度无界时 CPU/内存随之无界——应先截断/短路。
ParamSpec.Location 非法值（如 "header"）不校验，required 的
header 参数永远 Missing；数组参数（?tag=a&tag=b）一律判重复
Invalid，合法 API 会被误伤；顶层 JSON 数组 body 判 malformed。

做得好的：零值 ClassOther fail-closed、severe 压过 inventory
命中、Reasons 不回显原始路径（但内层扩展名 tok 未清洗，
含控制字符时可污染日志，建议 safeExt 同等处理）、
重复参数/位置混淆/JSON 重复键的污染判定、并发安全（纯函数）。

## 3. internal/aicheck — 有条件合格

核心安全不变量成立且有测试：AI 结论永不单独放行——benign 是
ActionLog/0 分而非 Allow，低置信 malicious 只加分，唯一 Allow 是
"trigger 未触发"；provider 失败/超时/panic/非法置信度走
ai_unavailable 标记的 fail 路径，无 fail-block；预算（滑动窗口）
+ LRU+TTL 缓存限流；trigger panic 按已触发处理不静默放行。

修复项：
- **缓存存原始 verdict**：cachePut 存 provider 返回的
  Category/Reason 原文，sanitize 只发生在 decide 的拷贝上。
  4096 条 × 任意长字符串 = 内存无界（cloud/local provider 自带
  截断，但 Provider 接口不保证）。入缓存前截断。
- **缓存键不含 ContentType/UserAgent/Host/Signals**：同
  method+path+query+body、不同 Content-Type 的请求共享 verdict；
  数字/UUID/长 hex 段折叠使 /user/123 的 benign 判定回放到
  /user/456（设计如此，但须知 payload 相同才成立，query/body
  已入键，这点是对的）。至少把 ContentType 入键。
- MaxCallsPerMinute 负数 = 无限预算、CacheMaxEntries 正数无封顶：
  配置面可放大成本/内存，建议硬封顶（参考 pentest）。
- provider 忽略 ctx 时 goroutine 泄漏到其返回为止（注释已诚实
  说明）；无限预算 + 挂死 provider = goroutine 累积。集成时
  provider 必须 honour ctx，写进集成检查单。
- 包注释与 cloud/local 的"mirror"声称不实，见跨包问题 1，改注释
  或统一契约。
- Body 全量拷贝（append([]byte(nil), rc.Body...)）依赖 core 的
  inspection limit 兜底，集成时确认上限存在。

## 4. internal/modeldl — 有条件合格

做得好的：fail-closed 下载（无 pin 哈希默认拒绝
ErrMissingSHA256）、流式哈希不占内存、临时文件+rename 原子落盘、
失败删临时文件、大小封顶（声明长度与实际流双查）、文件名
路径穿越校验、候选模型诚实标注 unpinned + TODO(pin)、
资源预估全部标注 estimate、非商用许可模型（KIN、
superagent-guard）明确排除并写明原因。**模型哈希没有编造**——
SHA256 留空并拒绝下载，这是正确做法。

修复项：
- **AllowUnverifiedSHA256 + 当前候选 URL = 下载 HTML 当模型**：
  候选 URL 指向 Hugging Face 仓库主页而非 artifact 文件，
  一旦调用方开了 AllowUnverified，下载到的是仓库 HTML 页，
  会被 rename 成 `bert-base-uncased-webattack.onnx` 落盘，
  后续 Verify（无哈希时仅结构检查）还会放行。修复：未 pin 的
  候选即使 AllowUnverified 也应拒绝（URL 不是文件），或
  AllowUnverified 仅允许 URL 以已知 artifact 后缀结尾的 spec。
- 已存在文件复用：无哈希时任意非空文件即 Verify 通过并被
  Download 直接返回（手动放置场景，注释有说明）；集成层须知
  这不构成真实性保证，面板上不得显示为"已验证"。
- 候选 License "Apache-2.0" 为 worker 声明，本次审查未联网核实
  xxhama/bert-base-uncased-webattack 仓库的实际许可；pin 之前
  必须核实并留证（商用红线）。Qwen2.5-0.5B Apache-2.0 同理留证。
- http:// URL 允许（有哈希时可接受；无哈希+AllowUnverified 时
  是明文投毒面，与上一条合并修复）。
- 默认 http.DefaultClient 无超时，依赖调用方 ctx；集成时必须传
  带超时的 ctx 或在 Options 层给默认超时。
- 并发下载同一 dest：临时文件唯一、rename 后写者胜，可接受；
  无跨进程锁，注明即可。

## 5. internal/localmodel — 有条件合格（仅作脚手架）

诚实度合格：无引擎时 Classify 返回 ErrEngineUnavailable 绝不
编造 verdict；HeuristicProvider 每条 verdict 自带
"localmodel:heuristic (not an AI model)"；ENGINE.md 记录了引擎
选型与 cgo/单二进制冲突，结论（build tag opt-in）合理；
一核预算用信号量串行化、不动 GOMAXPROCS；tokenizer 是真
WordPiece 实现非 stub。**若 worker 汇报声称"本地模型推理已
实现"，属夸大**——现状是 tokenizer + heuristic + 引擎接缝，
BERT 推理不存在，模型文件也不存在（modeldl 未 pin）。

修复项：
- 包注释适配示例引用不存在的 aicheck.Verdict 字段（跨包问题 1），
  且 heuristic 分数经朴素映射可单独 Block，适配层必须封顶。
- Tokenizer.Encode 对任意长 text 先全量 Tokenize 再截断到
  MaxSeqLen：攻击者大 body 造成无界 CPU/内存（heuristic 的
  decodeTwice 同理，Input.Text() 无界拼接）。Classify 入口应先
  截断输入字节数（如 8KiB）再 tokenize/打分。
- ReadTokenizer 词表行数无界（运营方文件，风险低，但应封顶
  如 200k 行）；单行已封 1MiB。
- Options.IntraOpThreads 可被调 >1，一核预算只是默认而非硬限；
  社区版粗粒度预设下不应暴露此旋钮，集成时写死 1。
- softmax 对 NaN logits 产生 NaN Score，labelForScore 把 NaN
  判 benign——未来引擎接入时须校验 logits 有限性，NaN 应报错
  而非 benign。
- New 只 stat 模型文件（任意非目录文件都过），不校验大小/哈希；
  与 modeldl.Verify 的衔接要在集成层做，面板不得因 New 成功
  就显示"模型就绪"（EngineAvailable 已提供，集成须用）。

## 6. internal/cloudmodel — 有条件合格

做得好的：vendor endpoint 是包内常量、用户配置无处可填
（config/ai.go 也无此字段，双层锁定）；CustomEndpoint 非空且
无 Enterprise 门时构造即报错；不跟随重定向（防 Authorization
被带走）；请求/响应全维度有界（超时封顶 60s、响应 64KiB、
body/path/query/signals 截断）；verdict 解析严格（缺字段/
越界置信度/尾随数据一律报错，绝不猜 benign）；错误不回显
上游 body；prompt 把不可信数据 JSON 化并声明为 data。
vendorEndpoint 是 `ai.example.invalid` 占位且注释明说待厂商
下发——诚实，但意味着云端模式现在实际不可用，汇报不得称
"云端模型已接通"。

修复项：
- **Enterprise 开关是自报 bool**：`Config.EnterpriseBYOModel`
  是导出字段，任何构造 Config 的代码设 true 即可用任意
  endpoint；注释声称"only a commercial module may set (injected
  through the internal/plugin contract)"，但 internal/plugin
  里不存在此契约，仓库内也无任何代码设置它。社区版不可达
  目前仅靠"没人接线"这一约定。修复：要么把开关移出导出
  Config（商业模块用独立构造路径/内部包），要么改注释如实
  说明这是集成纪律而非机制保证，并加一条测试/静态检查保证
  CE 代码路径永不设置它。集成层严禁把该字段接进用户配置。
- Enterprise 自定义 endpoint 允许 http://，API key 明文传输；
  应强制 https（localhost 例外可议）。
- Model 名用户可填：若瀛光渠道上有多模型，用户可选任意模型
  （含更贵/非分类用途）。产品规则只锁 endpoint，此项请
  parent 确认是否也要锁模型名/白名单。
- APIKey/Model 长度无界（validateToken 只查空与空白/控制符），
  建议封顶。Provider 并发安全（只读字段 + http.Client），合格。

## 7. internal/config/ai.go — 有条件合格

做得好的：粗粒度预设符合社区版定位（off/local/cloud +
classifier/small-llm + unknown-api 三档），**无 cloud endpoint
字段**、无细粒度阈值字段；非法枚举的报错信息明确指向商业版；
ResourceSummary 把下载量/内存/一核/延迟全部标注为 estimate
且与 modeldl 候选数字基本一致（small-llm 此处 ~400MB vs
modeldl 350MB estimate，统一一下）；cloud 模式要求 key 且
说明数据出境。

修复项：
- **未接线**：Config 结构体无 AI 字段，Load 不认识 ai 段。
  注释声称"config file naming a custom cloud endpoint is
  rejected as an unknown field by Load"——现状是整个 ai 段
  都会被 DisallowUnknownFields 拒绝，注释超前于实现。接线时
  必须：以 DefaultAIDefense 为解码基底（注释已说明 bool 默认
  值问题）、Validate 进 Load 流程、补 Load 层测试（含
  `{"ai":{"cloud_endpoint":...}}` 被拒）。
- DefaultAIDefense 默认 Enabled=true + local：集成后等于默认
  下载 ~100MB 模型。ResourceSummary 必须在下载前展示并取得
  运营方确认（注释有此要求，集成须落实），或默认改为
  Enabled=false 待运营方开启——请 parent 定夺。
- CloudAPIKey 明文存配置文件（与现有 PanelToken 等模式一致，
  但面板/日志回显时必须脱敏，集成注意）。
- Validate 允许 local/off 模式下残留 CloudAPIKey、cloud 模式
  下 ModelTier 任意合法值（无害，但 ResourceSummary 在
  未 Validate 的空 Mode 时走 default 分支提示，集成须先 Validate）。

## 8. internal/detect/pentest.go — 有条件合格

做得好的：状态严格有界且配置硬封顶（MaxIPs≤100000、
MaxEventsPerIP≤1024、MaxScore≤100），事件只存哈希、密钥字段
不入 payload 哈希（argValues 键已小写化，与 secretArgFields
匹配）、增量 delta + 每 epoch 发射预算防重复计数、采样淘汰
防锁 DoS、时钟回拨保护、静态资产排除沿用 detect 的防伪装
分类（/.env.css 不会被当静态跳过）、并发安全且有并发测试。

修复项：
- **轮换 UA 双重逃逸**：variants/retry 按 UA cohort 分组，
  每请求换 UA 即两信号归零；同时 ≥8 个不同 UA 触发 sharedIP
  折扣把 enumeration/unknownAPI 再减半。AI 自动化工具换 UA
  是零成本操作。修复：cohort 键弱化 UA（或增加不分 cohort 的
  IP 级 variants 信号，阈值更高），sharedIP 折扣要求 UA
  多样性持续存在而非窗口内凑数。
- MaxScore 可配到 100，与注释"never single-handedly to a hard
  block"矛盾（默认 60 成立）。硬封顶应 ≤ 阻断阈值之下，
  或改注释。
- 慢速/分布式探测天然逃逸（2 分钟窗口、阈值 ≥8~20 路径）：
  属行为链检测的固有限制，文档应明说，不得宣传为能抓慢速
  AI 探测；与 Module 的长窗口信号如何叠加需集成层定义，
  避免双计（注释已意识到 enumeration 与 Module 重叠）。
- epoch 以首个观察锚定、整窗重置发射预算：持续攻击在 epoch
  边界瞬间重发全量 delta，依赖调用方衰减累加器配合——该
  契约只写在注释里，集成时必须实现衰减并测试，否则分数
  阶梯式跳变。
- 404 比例分母含 WAF 自身 403：上游 SPA 全 200 或 WAF 大量
  拦截时 enumeration 信号被稀释。考虑只统计上游状态或把
  403 计入"不存在/被拒"侧。
- curPath 截断 256 字符后做 endpoint 分组，长路径前缀相同
  的不同端点被并组（误报/漏报各半），注明或加长。

---

## 验证记录

- `go vet` 8 包全过；`gofmt -l` 无输出（cloudmodel_test.go 审查
  期间曾未格式化，后被 worker 修正）。
- `go test -count=1` 逐包全过：endpoint 0.065s、classify 0.005s、
  aicheck 0.049s、modeldl 0.017s、localmodel 0.370s、
  cloudmodel 0.072s、config 0.014s、detect 0.101s。
  （首次 8 包并行跑因蜂群 CPU 争抢 4 分钟无输出，杀掉逐包重跑
  即秒过，非测试挂死。）
- `CGO_ENABLED=1 go test -race` endpoint/aicheck/detect/
  cloudmodel 全过，无数据竞争报告。
- overlay 探针实证（不落盘）：classify 对
  `/admin/users`(curl)、`/foo/bar/api/users`(curl)、
  `POST /admin/delete`(form) 均判 page/0；`/shell.php5.png`
  判 static/0；`/credentials.json`、`/secrets.json` 判
  unknown_api/30；`/.env.css` 判 other/100、`shell.php.png`
  判 other/85。endpoint `IsAPIShaped(GET /api/users.css,
  Accept: application/json)=false`；5 次相同
  `POST /api/admin/delete` 观察后晋升 learned 且 Match 命中；
  `/api/files/..%2f..%2f.env` 命中模板 `/api/files/{id}`。
- 边界：`git status` 显示本组 8 产出均为新增未跟踪文件，
  未修改已跟踪文件；8 产出均无包外引用（未集成）。
- 未核实项：modeldl 候选模型的 Apache-2.0 许可声明（未联网
  核实上游仓库）；localmodel ENGINE.md 的引擎性能/许可调研
  数字（未逐项复核上游）。
