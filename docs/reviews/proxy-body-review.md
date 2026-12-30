# Proxy Body 读取审查

> **2026-12-30 审查快照。** 保留当时结论与行号，不是当前待办清单；
> 当前状态见 [加固台账](../HARDENING.md)。

- 范围:`internal/proxy/proxy.go` 的 `populateBody` 一带(`ServeHTTP` L167–222、`populateBody` L367–391、`restoredBody` L393–399、`isUpgradeRequest` L404–416、`idleDeadlineReader` L567–579),并核对了 `internal/core/core.go`、`internal/config/config.go`、`cmd/yingshield/main.go` 及消费 `rc.Body` 的模块。
- 方法:静态审查 + Go 标准库源码核对语义(`net/http` server / httputil ReverseProxy / Request.Clone)。未改代码。
- 结论先行:正常路径的逐字节恢复是对的(前缀含探针字节回放 + 余量流式),前缀读失败 fail-closed 也是对的;但存在一个可直接绕过 body 检查的入口(伪造 Upgrade 头)、一个 slowloris 形态的资源耗尽面(只有 idle 超时、没有总量/总时长/并发上限,且读 body 在限速判定之前),以及若干流式/长尾语义问题(trailer 丢失、交互式上传死锁、Expect: 100-continue 被提前触发)。

## 高

### H1. 伪造 Upgrade 头即可整段跳过 body 检查,且 body 照常转发上游

- 位置:`proxy.go:368`(跳过条件)、`proxy.go:404-416`(`isUpgradeRequest`)。
- `isUpgradeRequest` 只看 `Upgrade` 头非空 + `Connection` 含 `upgrade` token,不校验协议名(websocket/h2c/任意字符串都行)、不校验方法、不校验是否真有 `Sec-WebSocket-*`。普通 `POST /api` 带上 `Connection: Upgrade` + `Upgrade: websocket` 和任意恶意 body,`populateBody` 直接返回,`rc.Body` 为空且 `BodyTruncated=false`(模块看到的是"无 body",不是"未检查")。
- 转发侧不会兜底:httputil.ReverseProxy 对带 Upgrade 的请求是把 `Connection: Upgrade`/`Upgrade` 头加回出站请求并照常发送 body(标准库 `reverseproxy.go` reqUpType 逻辑);上游若不是 WebSocket 端点、忽略 Upgrade 头,就会收到完整未检查的 body 并正常处理。这是经典 WAF 绕过。
- 附带:`proxy_body_test.go:231` 的 `TestUpgradeRequestBodyNotInspected` 只断言了跳过行为,没有断言"带 body 的升级请求应被拒/应检查",等于把绕过写成了预期。
- 建议方向:仅当请求形态确为升级握手(方法 GET、无 body 或 ContentLength=0、协议在白名单)才跳过;带 body 的 Upgrade 请求要么按普通请求检查,要么直接 400。`rc` 上应有"body 未检查"标记而非空 body 冒充无 body。

### H2. 只有 60s idle 超时:1 字节/59s 可无限期钉住连接,且发生在限速/检查判定之前

- 位置:`proxy.go:167-175`(装 deadline)、`proxy.go:473`(`bodyIdleTimeout=60s`)、`proxy.go:573-579`(每次读到 >0 字节就续期)、`proxy.go:178` 先 `populateBody`、`proxy.go:187` 后 `inspect`。
- 没有总时长上限、没有最小吞吐、没有 body 总量上限、没有并发上限。攻击者每 59s 发 1 字节,前缀阶段可把连接+goroutine+缓冲区钉住任意久(凑满 64KiB 理论上 ~44 天);超过前缀后余量阶段同样续期,还额外钉住一条上游连接。`cmd/yingshield/main.go:207-214` 的 proxy server 也没有连接数限制配合。
- 更糟的是顺序:body 读取在 pipeline(限速/规则)之前,被限速的 IP 也能先让 WAF 替它读完 64KiB 前缀才拿到 429;slowloris 流量在判定前就占用资源,限速模块对它毫无作用。
- 建议方向:前缀阶段加总 deadline(或最小速率),余量阶段加总量/总时长上限(可配置,超限 413);至少把廉价的限速/IP 判定提到读 body 之前。

### H3. 超过检查上限的 body 余量完全不检查,且 `BodyTruncated` 没有进入任何判定

- 位置:`proxy.go:77`(默认 64KiB)、`proxy.go:373-382`(只读 limit+1)、`internal/config/config.go:59`(配置上限 1MiB)。
- 这是设计取舍本身,但现状是取舍没有配套信号消费:全仓只有 `internal/args/args.go:185` 把 `BodyTruncated` 抄进自己的 `Result.Truncated`,而 args 包在判定路径上无人消费;`internal/rules`、`internal/crsengine`、`internal/detect` 均不看该标记。攻击者把 payload 垫到 64KiB 之后(multipart 前置大字段、JSON 前置长字符串)即可整段绕过 body 规则,且不产生任何额外风险分/挑战。
- 建议方向:截断至少应计入风险分或触发挑战/记录;文档需明示"body 检查只覆盖前 N 字节"。

### H4. `Content-Encoding: gzip` 等压缩 body 对检查完全不透明,模块侧无人处理

- 位置:`proxy.go:359-362`(注释明说不解压、"modules that care must check")。
- 核对结果:消费 `rc.Body` 的模块(rules/crsengine/detect/args)没有一个检查 `Content-Encoding`。上游框架若自动解压请求体(不少框架/中间件会),gzip 编码的 payload 即可绕过全部 body 规则。注释把责任推给模块,但模块没接。
- 建议方向:要么在 proxy 层对压缩 body 做有上限的解压检查(防 zip bomb 用限长读),要么对带 `Content-Encoding` 的请求计风险分/拒绝,并把结论写进产品文档。

## 中

### M1. 同步读满前缀才转发:交互式/流式上传死锁或被 60s 掐断

- 位置:`proxy.go:178` + `proxy.go:373`(`io.ReadAll(LimitReader(limit+1))` 阻塞到读满或 EOF)。
- body 小于上限但客户端分片发送、且期望先看到响应再发后续(双向流式、chunked 长连接上传、某些 gRPC-over-HTTP/1 形态):`populateBody` 一直等 EOF,上游永远收不到请求头,60s idle 到期后返回 400。即使最终能凑满,上游也要等整个前缀到齐才开始,给所有大上传加了 store-and-forward 延迟。
- 这是"先检查后转发"架构的固有代价,但应有文档说明不支持的流量形态;或对已知流式 Content-Type 做策略化放行并记录。

### M2. `Expect: 100-continue` 被检查读提前触发,判定前客户端已被放行上传

- 位置:`proxy.go:373` 首次 `Read` 即触发 Go server 自动回 `100 Continue`(标准库语义),而判定在 `proxy.go:187` 之后。
- 客户端用 Expect 本是想等服务端点头再传大 body;现在 WAF 在判定前就点头,被 block/challenge 的请求也已上传了前缀,Expect 的省流量作用对 WAF 失效。出站侧 `Expect` 头未剥离,`proxy.go:495` `ExpectContinueTimeout=1s` 后 transport 不等上游点头就发 body,上游的 417/拒绝也来不及拦。语义上不算漏洞,但与"检查后放行"的预期不符,大上传被拒时客户端行为(已发一半收到 403)也更易出现连接重置。

### M3. 大 body(chunked)的 trailer 丢失,甚至变成空值

- 位置:`proxy.go:291`(`sanitiseInbound` 里 `r.Clone`)在余量读完之前执行;`Request.Clone` 深拷贝 `Trailer` map(标准库 `request.go`)。
- trailer 值在 body EOF 时由 server 填入**原**请求的 `Trailer` map;出站用的是克隆时那份(只有声明的 key、值为 nil)。结果:body 超过检查上限的 chunked 请求,trailer(校验和、gRPC 风格尾随元数据等)到上游时丢失/变空。body 不超过上限时 `populateBody` 已读到 EOF,克隆发生在填充之后,trailer 正常——同一接口大小不同行为不同,最难排查。
- 逐字节结论的边界:payload 字节逐字节成立;chunk 边界、chunk extension 不保留(语义无碍),trailer 不成立(语义有损)。

### M4. 检查耗时可把已武装的读 deadline 耗过期,余量随后必失败

- 位置:`proxy.go:168` 武装 deadline、`proxy.go:187` 同步 inspect、`proxy.go:573-579` 只在读成功后才续期。
- body 超过上限时余量未读,deadline 是"最后一次前缀读 +60s"。inspect 若耗时接近/超过 60s(cloudmodel 超时上限即 60s,`internal/cloudmodel/cloudmodel.go:53`),deadline 在检查期间过期;标准库明确"过期后重设不能延长"(`responsecontroller.go:84`),随后 transport 读余量立即报错,已判定 Allow 的请求以 502 收场,上游可能已收到请求头+前缀。检查越慢、body 越大,越容易中招。
- 建议方向:inspect 前后刷新 deadline,或把 deadline 的续期点放到真正开始转发时。

### M5. 内存:每请求前缀无全局预算,并发即放大

- 位置:`proxy.go:373`(`io.ReadAll` 无容量提示,扩容峰值可达约 2×(limit+1))、`proxy.go:379-381`(`rc.Body` 与回放共用同一底层数组)。
- 默认 64KiB 时 1 万并发 ≈ 0.64–1.25GiB 仅前缀;配置到 1MiB 上限时 1 千并发即 1–2GiB。之后各模块再把 `rc.Body` 复制成 string 多次(rules 归一化、crsengine 变量、detect、args),瞬时放大数倍。全程无信号量/全局预算,配合 H2 的慢速钉住,内存耗尽不需要大流量、只需要多连接。
- 建议方向:给 `ReadAll` 预分配容量(`bytes.Buffer.Grow` 或 `io.ReadAll` 前用 `make` + `io.ReadFull` 风格),并考虑全局并发/字节预算。

### M6. 前缀之后才发生的读错误:上游已收到部分 body,失败模式从 fail-closed 退化为"半截转发"

- 位置:`proxy.go:178-186`(前缀读错 → 400,不转发,正确);余量错误发生在 `proxy.go:222` 的 ReverseProxy 内部。
- Content-Length 谎报偏大、chunked 中途断开、余量阶段 idle 超时:只要已越过 limit+1,检查已放行,上游收到请求头+部分 body 后连接被掐。上游若边收边处理(落盘、流式执行),会留下半截副作用;客户端收到的是 502 而非 400,与前缀阶段的 400 不一致,排障时易误判为上游故障。
- Content-Length 谎报的其余形态由 Go server 在进 handler 前兜住:重复/冲突 CL、CL+chunked 并存会被解析层拒绝;CL 偏小则多余字节被当作下一条 pipelined 请求单独检查,不会借道上游;CL 偏大但总量在上限内会在前缀读时报 unexpected EOF → 400。这一块总体是稳的,问题只在"越过上限后"的窗口。

### M7. Block/Challenge/RateLimit 后不排空余量,大上传客户端可能收不到判定响应

- 位置:`proxy.go:191-214` 直接 `reject`/serveChallenge,未读完的 body 不处理。
- 客户端仍在快速上传时服务端回 403 并关连接,TCP RST 可能抢在客户端读到响应之前,浏览器侧表现为连接错误而非挑战页/拦截页;challenge 场景尤其伤(用户看不到验证页)。Go server 回 handler 后只会有限排空(256KiB 量级)以图复用连接,大 body 必然关连接。

## 低

### L1. `WithMaxBodyInspectBytes` 无上限钳制,极端值静默 fail-open

- 位置:`proxy.go:82-84`、`proxy.go:373` 的 `h.maxBodyInspect+1`。
- 配置路径有钳制(`internal/config/config.go:121-124`,≤1MiB),但公开 Option 本身不设防:`math.MaxInt64` 时 +1 溢出为负,`LimitReader` 立即 EOF,body 完全不检查却照常转发且 `BodyTruncated=false`;设成数 GiB 时则按 H2/M5 放大内存。属 API footgun,建议在 Option 内钳制。

### L2. `rc.Body` 与上游回放字节共用底层数组,模块改写即篡改转发内容

- 位置:`proxy.go:379-387`。`core.RequestContext` 注释要求模块只读(`internal/core/core.go` RequestContext 说明),但无强制;任一模块原地改 `rc.Body`(如归一化时就地替换)都会让上游收到的字节与检查时不一致。当前模块未发现原地改写,属防御性问题:回放前复制一份或给 `rc.Body` 独立副本即可消除。

### L3. 无 `GetBody`:幂等请求在复用连接失效时不能透明重试

- 位置:`proxy.go:386-389` 只换 `r.Body`,未设 `GetBody`。
- 入站请求本来就没有 `GetBody`,所以这不是回归;但小 body 已被完整读入内存,本可顺手设置,让 transport 对 PUT/带 body 的 GET 在 stale 连接上重试,而不是直接 502。大 body 无法回放,维持现状。

### L4. 空 chunked body 被转发成 chunked 空 body,而非 Content-Length: 0

- 位置:`proxy.go:368` 只跳过 `http.NoBody`;chunked 空 body 不是 NoBody,`populateBody` 读到空前缀后仍包装 `restoredBody`,`ContentLength=-1` 保留,出站为 chunked。个别上游对 GET/DELETE 的 chunked body 不友好。兼容性小问题。

### L5. 带 body 的真升级请求会被 60s 读 deadline 掐断

- 位置:`proxy.go:167-174` 对升级请求同样武装 deadline(只要 body 非 NoBody),`proxy.go:368` 跳过读取。
- 常规 WebSocket 握手无 body(`http.NoBody`),不武装 deadline,且 101 响应在 `proxy.go:551` 被排除在响应 idle reader 之外——主路径没问题。但握手带 body(Content-Length>0)时,劫持后的连接读走裸 `net.Conn`,不经过 `idleDeadlineReader` 续期,60s 后连接被 deadline 掐断,与帧活动无关。defer 清除在 `ServeHTTP` 返回时才执行,对劫持连接太晚。

### L6. `SetReadDeadline` 不支持时静默无防护(HTTP/2 等)

- 位置:`proxy.go:168` 忽略错误,注释亦承认。当前 `main.go` 是明文 HTTP/1 监听,不受影响;一旦加 TLS 并启用 HTTP/2,慢速 body 的 idle 防护整体失效且无日志。建议至少在不支持时记一次警告。

### L7. 读错误一律 400,不分超时/客户端断开/截断

- 位置:`proxy.go:182-185`。idle 超时更接近 408,客户端已断开时回什么都无所谓但日志会记成客户端错误。仅可观测性/语义问题。

### L8. 上游 URL 无效时仍先读 body、先检查,502 被判定掩盖

- 位置:`proxy.go:217-220` 的 `rt.proxy == nil` 检查在 populate+inspect 之后。配置错误站点上,被 block 的请求回 403 而非 502,掩盖配置问题;也白读一遍 body。小问题。

## 已核对无问题(避免误报)

- **逐字节恢复(正常 server 路径)**:前缀含第 limit+1 探针字节整段回放(`proxy.go:387` 用完整 `prefix` 而非截断后的 `rc.Body`),余量流式;Content-Length 与 chunked 语义保留,已有测试覆盖(`proxy_body_test.go`、`body_limits_test.go` 的 at/over/chunked/gzip 用例)。例外见 M3(trailer)、L4(空 chunked)。
- **前缀读失败 fail-closed**:`proxy.go:178-186` 不转发、不进 inspect,有测试覆盖(`TestBodyReadErrorFailsClosed` 等)。inspect panic 同样 fail-closed(`proxy.go:235` 起的 `inspectSafely`)。
- **大上传内存不随总量增长**:余量不落内存,内存只与检查上限和并发相关(问题在并发无预算,见 M5)。
- **长响应不被读 deadline 误杀**:body 读到 EOF 后 Go server 的 background read 会清除读 deadline(标准库 `server.go` `startBackgroundRead`),POST 后 SSE 长流不会在 60s 被掐;此点经源码核对,非问题。
- **WebSocket 主路径**:无 body 握手不读、不武装 deadline,101 不套响应 idle reader;升级后的帧内容不检查是既定取舍(仅握手过 pipeline),应在产品文档明示。
- **检查禁用/无 inspect 时**:`maxBodyInspect<=0` 或 `inspect==nil` 时 body 原样流式转发,仍有 idle deadline 保护(`proxy.go:167-175` 在 inspect 判断之外)。

## 测试缺口(与上文对应)

- 无"伪造 Upgrade 头 + body"用例(H1);现有升级用例反而固化了跳过行为。
- 无慢速 body 用例:分片慢发、idle 续期、检查耗时耗过期(M4/H2 均无覆盖)。
- 无 trailer 用例(M3),无 Expect: 100-continue 用例(M2),无交互式流式上传用例(M1)。
- 无并发内存/连接数上限相关用例(M5/H2)。
