# Zone 与社区限制审查

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

- 日期：2026-12-30
- 基线：`6a7e9e6`（审查时工作区另有并行未提交文件，未纳入；`internal/zone/`、`internal/config/config.go` 与基线一致）
- 范围：`internal/zone/zone.go`、`internal/config/config.go` 的社区版限制（1 zone / 10 主机名、公共后缀判定、纯 IP 占名额、通配符拒绝、超限只拒新增不停存量），及大小写 / 尾点 / IDN / punycode 绕过手法；连带核对了实际消费方 `internal/proxy/proxy.go`、`cmd/yingshield/main.go`、`internal/plugin/license.go`。
- 方法：逐行读代码 + 用 `go test -overlay` 注入临时探针测试实测下文标「实测」的用例（探针在 `/tmp`，未改仓库代码）。行号为基线行号。

产品规则（README「Community vs. commercial」）：社区版 1 个 zone（可注册域名及其子域）、zone 下至多 10 个主机名；超限新建（新 zone / 新 site / 通配符）逐个拒绝并警告，存量保护永不停。

## 结论摘要

正常路径（`example.com`、`example.com.cn`、`user.github.io` 这类表内后缀）限制成立，大小写/尾点/IPv6 展开等同名异写也堵住了。但有两条真问题直接打穿或违背产品规则：

1. **未收录的公共/私有后缀可冒充 zone**，一个名额塞进至多 10 个互不相关的可注册域名（ZL-01，P1）。
2. **通配符/空/同名 zone 排在前面会吃掉唯一名额**，后面的合法 zone 被拒、甚至整个配置加载失败，存量保护停摆（ZL-02，P1）。

其余为顺序依赖、全有全无校验、执行点不一致、纯 IP 名额语义、IDN 校验缺失等 P2/P3 问题。

## 问题清单

### ZL-01（P1）未收录的公共后缀 / 私有后缀可作 zone，1 个名额装 10 个无关域名

- 位置：`internal/zone/zone.go:25`（`multiLevelSuffixes` 手工小表，仅两级后缀）、`zone.go:302-312`（未命中时回退「最后两级即 zone」）、`internal/config/config.go:390-392`（zone 合法性只靠 `RegistrableDomain(zone) == zone`）。
- 机理：后缀不在表里时，后缀本身被判为可注册域名，于是它可以当 zone，其下每个租户域名都判为「zone 内主机名」。
- 实测全部加载成功、无警告：
  - `zone: "bj.cn"`，sites `alice.bj.cn` + `bob.bj.cn`（`bj.cn` 是 PSL 中的北京市级公共后缀；表里只有 `com.cn` 等 7 个 `.cn` 二级，省级后缀 `bj.cn`/`sh.cn`/`gd.cn`… 全缺，对中国用户最相关）；
  - `zone: "duckdns.org"`、`zone: "run.app"`，sites 为两个不同租户（PSL 私有后缀；表里收了 `github.io`、`pages.dev`、`vercel.app` 等，但 `duckdns.org`、`run.app`、`trycloudflare.com`、`ngrok-free.app`、`s3.amazonaws.com`、`co.com`/`eu.com`/`uk.com` 等 CentralNic 后缀、`ddns.net`、`r2.dev`、`gitbook.io`、`readthedocs.io` 等均未收）；
  - `zone: "com.es"`，sites `alice.com.es` + `bob.com.es`（`com.es`、`co.at`/`or.at`、`on.ca` 等省级、`.bd`/`.lk` 整组二级、`mil.cl` 等 ICANN 后缀未收）；
  - 三级后缀与通配规则完全无法表达：`a.k12.ca.us` 实测判 zone 为 `ca.us`，即 `zone: "ca.us"` 可装各学区域名；PSL 的 `*.ck`（`!www.ck` 例外）、`*.er`、`*.fk`、`*.mm` 等通配规则下 `x.ck` 实测判为 zone 本身，`a.x.ck`、`b.x.ck` 两个可注册域名同装一槽。日本 `*.kawasaki.jp` 类、意大利省级后缀同理。
- 影响：免费注册 10 个 DuckDNS 之类子域即可在一个社区名额内保护 10 个互不相关的站点，正是 `config.go:386-389` 注释声称要防的「smuggle up to ten unrelated registrable domains」，只是防住了表内后缀。`zone.go:8-14` 把这写成已知取舍（stdlib-only、不引完整 PSL），但与 README「Protects 1 zone only」的对外口径不一致，应按缺陷处理而非取舍。
- 建议：引入完整 PSL（含 ICANN + private 两段、通配与例外规则），数据以生成代码/嵌入文件形式随仓库走并定期更新；引入前先做许可证核查（PSL 数据为 MPL，`golang.org/x/net/publicsuffix` 的数据来源与许可需单独确认，`zone.go:13-14` 已有此提醒）。仅往小表里补条目只能缩小、不能关闭此洞；补表可作为临时缓解，优先补 `.cn` 省级与常用私有后缀。

### ZL-02（P1）通配符 / 空 / 同名 zone 排在前面吃掉唯一名额，合法 zone 被拒或全配置失败

- 位置：`internal/config/config.go:174-193`。`applyCommunityLimits` 先按 `MaxZones` 截断到第一个 zone（175-182 行），之后才过滤通配符 zone（184-193 行）；空 zone、非法 zone 则留到 `Validate` 全有全无报错（373-394 行）。
- 实测：
  - zones = [`*.example.com`, `other.com`] → 加载成功但 **0 个 zone**，两条警告（`other.com` 先因超限被拒，`*.example.com` 再因通配被拒）。合法存量被一条通配条目挤掉，直接违背「超限只拒新增、存量不停」。
  - zones = [空 zone, `other.com`] → `Load` 整体报错 `zone name is required`，什么都不保护。
  - zones = [`example.com`（0 sites）, `EXAMPLE.com.`（1 site）] → 同一 zone 拆成两条不合并，第二条按「多 zone」拒绝，结果 zone 在、site 全丢。配置生成工具按 site 分组写出时很容易踩。
- 对照：site 侧顺序是对的——通配 site 在计数前跳过（197-202 行），不占 10 个名额。zone 侧应同理。
- 建议：先逐条过滤通配/空/非法 zone 并合并同名 zone（规范化后同名），再做 1-zone 截断；被过滤条目逐条警告。补测试：通配在前、空在前、同名拆分三种顺序。

### ZL-03（P2）限额内出现重复/非法/越界 site 时全配置失败，与「只拒新增」不一致且顺序依赖

- 位置：`internal/config/config.go:161-165`（`Load` = normalize → applyCommunityLimits → Validate）、`259-320`（`Validate` 对重复主机名 312-314 行、越界/非法 site 396-419 行一律返回 error）。
- 实测：2 个 site 中第二个是 `A.example.com.`（与第一个同名异写）→ 整体报错；第二个是 zone 外的 `b.other.com` → 整体报错。重启即全部主机名裸奔。
- 顺序依赖：同样的坏条目排在第 11 位会被限额逻辑先丢弃、配置正常加载；排在前 10 位则全灭。用户「新增一个 site 写错了」与「存量配置本来就错」在文件里无法区分，但产品规则承诺的是逐个拒绝新建、存量不停，当前实现只对「超数/通配」兑现，对「写错」不兑现。
- 建议：site 级错误（重复、越界、非法、upstream 非法）也逐条拒绝 + 警告，保留其余 site；至少重复条目应只丢后出现的那条。若担心静默丢弃存量 site 导致裸奔，警告已由 `main.go:340-342` 打日志，可再在面板露出 `Warnings`。无论选哪种，行为不应取决于坏条目排第几。

### ZL-04（P2）「存量/新增」靠文件顺序猜，无创建时间；重排即驱逐

- 位置：`internal/config/config.go:174-213`（先到先得）、`internal/core/core.go` 的 `ZoneConfig`/`Site` 无 `created_at` 字段。
- README 写「newest … are rejected」，实现实际是「文件里靠后的被拒」。用户把新 zone 插到文件顶部、或配置工具按字母序重排，旧 zone/旧 site 会被当作超限丢弃——存量停保护且只有一条日志警告。面板将来做增删时若不引入创建时间/稳定 ID，此语义会继续漂移。
- 建议：文档先改口径为「保留文件中最靠前的条目」；面板落地前给 zone/site 加创建时间并按其排序拒绝。

### ZL-05（P2）执行点不一致：`Validate` 硬报错、`proxy.New` 完全不限额、限额常量两处定义

- `Load` 路径正确（`cmd/yingshield/main.go:300` 加载、149 行把 `cfg.Zones` 交给 proxy），配置文件用户无法绕过。但：
  - 导出的 `Validate()` 不调用 `applyCommunityLimits`，超限直接 error（`config.go:294-306`）。任何绕开 `Load`、自己组装 `Config` 再 `Validate` 的调用方（未来面板、商业版 fork）拿到的是全有全无语义，与 ZL-03 同源。
  - `proxy.New`（`internal/proxy/proxy.go:107-130`）对 zones/sites 数量、通配、zone 归属一概不查，路由表照单全收（通配 host 因 `normaliseHost` 字符集检查被静默跳过，`proxy.go:638-673`；重复 host 后写覆盖先写）。当前唯一调用方是 `main.go:149` 且数据已过 `Load`，所以不是现行绕过；但它是纵深防御缺口，商业版/面板一旦直连 `proxy.New` 即无限制。
  - 限额常量重复定义：`internal/config/config.go:28-31` 与 `internal/plugin/license.go:6-9` 各一份 1/10，无编译期关联，改一处漏一处即口径漂移。
- 建议：限额常量收敛到一处（如 `core`），`plugin` 与 `config` 共用；明确 `Validate` 语义（改名为严格校验或让它也走逐条拒绝）；`proxy.New` 至少对超限输入做防御性截断/报错，或在注释中写明「调用方必须先过 config 限额」。

### ZL-06（P2）纯 IP / 单标签内网名占 zone 名额，但实际只能保护 1 个主机名

- 位置：`internal/config/config.go:380-382`（裸 IP 直接放行占槽）、`396-419`（site 必须与 zone 同可注册域名）、`internal/zone/zone.go:285-296`（IP、单标签名各自为 zone；仅 `localhost` 例外允许子域，288-290 行）。
- 实测：`zone: "203.0.113.10"` 下加第二个 IP `203.0.113.11` → 报错越界；`zone: "nas"` 下加 `api.nas` → 报错。后果：纯 IP 部署名义上有 10 个主机名名额、实际只能用 1 个；同一台机器的 IPv4 + IPv6 算两个 zone；域名 zone 与 IP 入口不能并存（第二条被拒）。这与「10 hostnames under it」的对外说法不符，至少需要产品确认是有意（IP 即一个站点）还是应允许 IP zone 下挂多个 IP/主机名。
- 附带：`0.0.0.0`、`::`、组播/广播地址也可作 zone+site（实测 `0.0.0.0` 加载成功），无实际路由意义但占槽；建议拒绝未指定/组播地址。
- 注：IP 同名异写已正确归一——`::ffff:127.0.0.1`、`[0:0:0:0:0:0:0:1]`、尾点 `127.0.0.1.` 均规范化为同一形式（`config.go:241-256`），不能靠异写多占名额；`inet_aton` 形式（`127.1`、`0177.0.0.1`、`0x7f000001`、`2130706433`）在 zone/site/upstream 三处均拒绝（`zone.go:205-234`），这部分是好的。

### ZL-07（P3）裸 TLD 判定表不全且规则自相矛盾

- 位置：`internal/zone/zone.go:315-344`。`commonTLDs` 是手工小表，`isBareTLD` 对任意两字母标签一律判 ccTLD。
- 实测：`zone: "zip"` 可加载（`.zip` 是真 gTLD，未收录，被当内网名；只能挂同名 site，所以不构成多域名绕过，只是占槽的无意义 zone）；`zone: "pi"` 被拒（两字母内网名如 `pi`/`db`/`gw` 一律误杀）。`.page`/`.mov`/`.foo` 等新 gTLD 同 `zip`。引入完整 PSL 后此表应一并退役（PSL 本身即含全部 TLD）。

### ZL-08（P3）IDN：Unicode 形式拒绝（正确）但 punycode 不校验、报错无提示

- Unicode IDN 在 zone/site/upstream 均拒绝，要求 punycode（`zone.go:236-262` 仅 ASCII；`example。com` 全角句点、零宽字符、全角字母均拒绝，这部分是好的）。但：
  - A-label 合法性不校验：实测 `zone: "xn--a.com"`（非法 punycode）加载成功。占槽但 Host 头按字面路由，不构成绕过；问题是用户写错 punycode 时静默建了个永远匹配不到真实域名的 zone。标准库无 IDNA，校验需引 `x/net/idna`（先做许可证核查）或自带最小 punycode 解码校验。
  - zone/site 的报错只说 `invalid zone name`/`invalid site host`，不提示「IDN 请用 punycode」；upstream 报错有此提示（`config.go:452`），三处应一致。
  - 大小写：`XN--…` 正确折叠小写；Kelvin 符号 `K.example.com` 经 `ToLower` 折叠为 `k.example.com`（实测），与 IDNA 映射一致且 config/proxy 两侧一致，不构成异写绕过。

### ZL-09（P3）下划线主机名三处口径不一

- `zone.NormalizeHost` 允许下划线（`zone.go:236-262`，注释称内网常见），proxy 路由允许（`proxy.go:638-673`），upstream 允许（实测既有测试 `origin_host` 通过）；但 config 的 `validHostname` 不允许（`config.go:486-510`），实测 site `my_host.example.com` 被拒。结果是能路由、能作源站、唯独不能配置为受保护主机名。需产品定口径后三处对齐。

### ZL-10（P3）双尾点被 `Load` 接受、三尾点被拒；`NormalizeHost` 两者都拒

- 机理：`canonicalName` 只去一个尾点（`config.go:241-245`），而 `Load` 先 `normalize()`（161-163 行）、`Validate` 又 `normalize()` 一次（264 行），两次叠加恰好吞掉两个尾点。实测 `example.com..` 加载成功并规范化为 `example.com`，`example.com...` 报错；`zone.NormalizeHost("example.com..")` 返回 `""`。不构成绕过（规范化后同名，重复检测仍生效），但同一拼写在不同入口一收一拒，`[::1]..` 同理。建议 `canonicalName` 幂等化（循环去尾点或明确只接受至多一个并在单次规范化后校验），并补测试钉住口径。
- 同类小不一致：`NormalizeHost` 接受空端口与 0 端口（`example.com:`、`example.com:0` 实测通过，`zone.go:187-196` 的 `validPort` 允许 0），proxy 路由拒绝两者（`proxy.go:640-645` 要求 1-65535）。配置侧 site 带端口一律拒绝，所以只是 API 层不一致。

### ZL-11（P3）`NormalizeHost` / `IsSubdomainOf` 是宽松解析器，作安全判定易误用

- 位置：`internal/zone/zone.go:114-185`、`:362-375`。`NormalizeHost` 会剥 scheme、userinfo、path、port 与 `*.` 前缀；实测 `IsSubdomainOf("https://evil.com@example.com", "example.com") == true`、`IsSubdomainOf("api.example.com", "*.example.com") == true`（通配 zone 参数被静默当 apex）。当前 config 路径有 `NormalizeHost(x) == x` 等值检查兜底（`config.go:383-385`、`:409-412`），所以配置里写 scheme/通配/端口都会被拒或逐条丢弃，无现行绕过；风险在未来调用方拿它直接做归属判定。建议拆一个严格版（如 `ParseHostStrict`，只接受裸主机名/IP）供判定用，宽松版改名或在注释中标明「提取」语义。

### ZL-12（P3）警告条数无上限

- 位置：`internal/config/config.go:24`（配置上限 1 MiB）、`:174-213`（每条超限条目一条警告）、`cmd/yingshield/main.go:340-342`（逐条打日志）。1 MiB 内可塞数万个极简 site/zone 条目，启动时产生数万条警告日志。属自伤型问题，建议警告封顶（如前 20 条 + 一条汇总计数）。

## 绕过手法核对表

| 手法 | 结果 | 依据 |
|---|---|---|
| 大小写异写重复占名额（`API.example.com` + `api.example.com`） | 堵住：规范化后判重 | `config.go:217-256,312-314`，既有测试覆盖 |
| 单尾点异写（`api.example.com.`） | 堵住：同上 | 同上；双尾点见 ZL-10（收但归一，不多占） |
| Unicode IDN / 全角句点 / 零宽字符 | 拒绝 | `zone.go:236-262`，既有 adversarial 测试覆盖 |
| 合法 punycode（`xn--mnchen-3ya.de`） | 正常可用，大小写折叠 | 既有测试覆盖 |
| 非法 punycode（`xn--a.com`） | 接受（占槽无绕过） | ZL-08 |
| Kelvin 符号等 Unicode 折叠异写 | 折叠为同一 ASCII 名，不多占 | ZL-08 实测 |
| 通配 site（`*.example.com`、`*example.com`、`example.*`、全角 `＊`） | 逐条拒绝且不占名额；全角形式按非法字符拒绝 | `config.go:197-201`；`Validate` 路径报错 |
| 通配 zone 排第一 | **挤掉合法 zone** | ZL-02 实测 |
| 公共后缀作 zone（表内：`com`/`com.cn`/`github.io`） | 拒绝 | `config.go:390-392`，既有测试覆盖 |
| 公共后缀作 zone（表外：`bj.cn`/`duckdns.org`/`run.app`/`com.es`/`ca.us`/`x.ck`） | **接受，10 个无关域名同槽** | ZL-01 实测 |
| 子域冒充 zone（`api.example.com` 作 zone 装 `www.api.example.com` 等） | 拒绝（zone 必须等于自身可注册域名） | `config.go:390-392`，既有测试覆盖 |
| 纯 IP 多占（异写、第二 IP、v4+v6） | 异写归一；第二 IP 越界报错；v4+v6 算两 zone | ZL-06 |
| `inet_aton` IP 异写（`127.1`、`0x7f000001` 等） | zone/site/upstream 均拒绝 | `zone.go:205-234`，既有测试覆盖 |
| scheme/userinfo/path 混入 site host | 拒绝（等值检查） | `config.go:405-412`；API 层宽松见 ZL-11 |
| 超限 site / 第二 zone（正常顺序） | 逐条拒绝 + 警告，存量保留 | `config.go:174-213`，既有测试覆盖 |
| 未列名主机名请求 | proxy 404，不存在默认站点/兜底 vhost | `proxy.go:151-156` |
| 多进程各跑一份配置 | 每进程一份限额，无机器级 enforcement | AGPL 开源版固有，`plugin/license.go:25-29` 已明说限额是转化引导非硬锁，不算缺陷 |

## 建议修复顺序

1. ZL-01：完整 PSL（先许可证核查）；临时先补 `.cn` 省级后缀与常用私有后缀，并把 README 口径与实现对齐。
2. ZL-02 + ZL-03：限额逻辑重排为「逐条过滤/合并 → 截断」，site 级错误逐条拒绝；补顺序相关测试（通配在前、空在前、同名拆分、坏 site 在前 10 内）。
3. ZL-05：限额常量单点定义；明确 `Validate` 与 `proxy.New` 的限额契约。
4. ZL-06：产品确认纯 IP 名额语义并写进 README；拒绝未指定/组播 IP。
5. ZL-04、ZL-07～ZL-12：文档口径、IDN 校验与报错提示、下划线口径、规范化幂等、严格解析 API、警告封顶，随 PSL 引入一并处理 ZL-07。

## 测试缺口（现有测试未覆盖）

- 通配/空/同名 zone 排在合法 zone 之前（ZL-02）；坏 site 排在前 10 内 vs 第 11 位（ZL-03）。
- 表外后缀作 zone 的回归向量：`bj.cn`、`duckdns.org`、`run.app`、`com.es`、`ca.us`、`x.ck`（ZL-01，引入 PSL 后应全部拒绝）。
- 双尾点、三尾点、`[::1]..`（ZL-10）；`xn--a.com` 非法 A-label（ZL-08）；`zip`/`pi` 单标签（ZL-07）；`0.0.0.0` 作 zone（ZL-06）；下划线 site（ZL-09）。
- `Validate` 直接调用超限配置的语义（ZL-05）；警告条数上限（ZL-12）。
