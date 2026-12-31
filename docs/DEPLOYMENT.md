# YingShield 部署指南

本文只描述当前代码（v0.1 骨架）已经实现的行为。尚未实现的能力
（事件持久化、配置热加载、指标导出等）
会明确标注为「未实现」，不要按本文之外的假设部署。

> 状态提醒：项目仍处于早期开发阶段，尚不适合直接承载生产流量。
> 先在测试环境或观察场景验证，再决定是否上线。

## 1. 从源码构建安装

**当前没有正式版本或预编译的程序/镜像。** 从 `master` 获取源码
并自行构建；它是尚未发布的开发主线，`dev` 计划中、尚未建立。
Go 版本以 `go.mod` 为准。默认构建不需要 cgo 或 ONNX Runtime，
但并非只用标准库：ACME 使用 `golang.org/x/crypto`，其传递依赖
也由 `go.mod` 管理。ONNX Runtime 与 cgo 仅用于可选 AI 构建，
见 [AI 部署指南](DEPLOYMENT-AI.md)。CI 检查格式、构建、vet、测试和 race。

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
make build          # 产物 bin/yingshield，静态二进制（CGO_ENABLED=0）
./bin/yingshield -version
```

等价的手工命令：

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/yingshield ./cmd/yingshield
```

自行构建时可用 `-ldflags "-X main.version=<版本号>"` 注入版本号，
`-version` 输出和面板页脚会显示该版本；不注入时为 `0.1.0-dev`。

仓库根目录也有 `Dockerfile`（多阶段构建，运行时为 scratch 镜像、
非 root 用户 `65534:65534`）。这是**自建镜像的配方，不是官方
预编译分发**：不发布任何 registry 镜像，请自行构建并为自己
构建的镜像负责：

```sh
docker build -t yingshield:local .
```

## 2. 配置

配置文件为 JSON，默认路径是工作目录下的 `yingshield.json`，
可用 `-config <path>` 指定。行为细节：

- 默认路径的配置文件不存在时，程序用内置默认值启动并打印警告
  （此时没有任何受保护的 zone，所有请求都会 404）；
  显式用 `-config` 指定的文件不存在则直接报错退出。
- 未知字段会被拒绝（拼写错误会启动失败，而不是被静默忽略），
  JSON 之后有多余内容同样报错。
- 保护等级及粗粒度策略可从面板立即应用，或修改文件后通过面板重读 / `SIGHUP` 生效；详见[运行操作](OPERATIONS.md)。
- 社区版限制在校验阶段强制执行：最多 1 个 zone、最多 10 个
  主机名、不支持通配符主机名。只有逐个列在 `sites` 的 Host 会被
  保护并转发；同 Zone 未列出的子域名在代理入口直接返回 404。

### 2.1 配置项参考

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `listen` | string | `:8080` | 数据面（反向代理）监听地址，格式 `host:port`，host 可省略表示监听所有接口 |
| `panel_listen` | string | `127.0.0.1:8081` | 管理面板监听地址，必须与 `listen` 不同 |
| `level` | string | `medium` | 保护等级预设：`low` / `medium` / `high` / `under_attack` |
| `ruleset` | string | `filtered` | `filtered`（原创规则 + CRS）或 `off` |
| `body_inspect_limit_kb` | int | `64` | 请求体检查前缀上限，最大 1024 KiB |
| `strict_body_inspection` | bool | `false` | 拒绝无法完整检查的请求体（413/415），而不是计分并进入正常裁决 |
| `challenge_browser_signals` | bool | `false` | 挑战页提交四位环境信号，由服务器加 0–3 位 PoW；不采集指纹原文 |
| `psl_file` | string | 空 | 可选官方 PSL `.dat` 路径（相对配置目录）；未配置使用内置子集 |
| `rule_updates` | object | 关闭 | `public_key`（base64 Ed25519 公钥）、`channel`（默认 `stable`）、`canary_percent`（默认 `0`） |
| `panel_token` | string | 自动生成 | 至少 16 个可见 ASCII 字符，不含空格；默认保存于 `state_dir/panel-token`（见 §4） |
| `state_dir` | string | `yingshield-state` | 相对路径以配置目录为基准；`-` 禁用持久化，此时必须配置面板令牌 |
| `trust_proxy` | bool | `false` | 启用全局 `X-Forwarded-For` 信任，见 §3.3 |
| `trusted_proxy_hops` | int | 启用时 `1` | 可信代理追加的跳数，1–10；`0` 表示使用默认值 |
| `trusted_proxy_cidrs` | string[] | 空 | 限制有权提供转发头的直连代理 IP 网段（IPv4/IPv6）；建议必填 |
| `ai_defense` | object | 本地 classifier | `enabled`、`mode`、`model_tier`、`endpoint_discovery`、`unknown_api_policy`、`cloud_api_key`，见 [AI 配置表](DEPLOYMENT-AI.md#2-配置形态) |
| `tls.disable_hsts` | bool | `false` | 禁用 HSTS 注入 |
| `tls.hsts_max_age_seconds` | int | `31536000` | HSTS 缓存秒数；`0` 使用默认值 |
| `tls.hsts_include_subdomains` | bool | `true` | 是否包含 `includeSubDomains` |
| `tls.allow_self_signed` | bool | `false` | 显式允许自带的自签服务端证书；仍校验域名与有效期 |
| `tls.allow_self_signed_ack` | string | 空 | 放行自签证书时必须精确填写 `I understand self-signed certificates are insecure` |
| `zones` | array | 无 | 最多 1 个 zone，见下 |
| `challenge_secret` | string | 空 | 人机验证 cookie 的签名密钥；设置时至少 16 个字符 |
| `tls_listen` | string | 空 | HTTPS 监听；必须选择 `acme.enabled` 或 `tls_files` |
| `tls_files` / `panel_tls` | object | 空 | 自带证书和私钥文件；`panel_tls` 还要求 `hostname`（[示例](OPERATIONS.md)） |
| `alerts` | object | 关闭 | 对每个固定窗口的阻断、挑战、限流裁决数告警；可选 HTTPS webhook |
| `acme.enabled` | bool | `false` | 启用 ACME 自动申请/续期证书 |
| `acme.ca` | string | `letsencrypt` | `letsencrypt` / `letsencrypt-staging`（测试）/ `zerossl` |
| `acme.email` | string | 空 | ACME 账户邮箱（CA 到期通知）；启用时必填 |
| `acme.accept_terms` | bool | `false` | 你本人同意所选 CA 服务条款的显式记录；启用时必须为 `true`，程序不会替你同意 |
| `acme.cache_dir` | string | `yingshield-certs` | 证书/私钥/账户密钥存储目录（0700，文件 0600） |
| `acme.challenge` | string | `http-01` | `dns-01` 必须显式选择 `acme.dns.provider` 为 `manual` 或 `webhook`；不降级 |
| `acme.eab_key_id` / `acme.eab_hmac_key` | string | 空 | ZeroSSL 必填的 External Account Binding 凭据（HMAC 密钥为机密，只存配置文件） |
| `acme.renew_before_days` | int | `30` | 到期前多少天开始续期（1–60） |
| `geo.provider` | string | `offline` | 攻击地图地理数据源：`offline`（默认，本地数据库）/ `off` / `ipinfo` / `freeipapi` / `dkly`（后三者为在线可选渠道，启用即把攻击来源 IP 发送至该服务） |
| `geo.database_path` | string | 空 | 离线 DB-IP Lite 国家 CSV 路径（可 `.gz`）；从 db-ip.com 免费下载（CC BY 4.0，面板地图带归属链接），不随瀛盾分发。为空时攻击地图诚实显示未接入 |
| `geo.api_key` | string | 空 | 在线渠道运营者自备 key/token（`ipinfo`/`dkly` 必填，瀛盾不内置任何 key；机密，只存配置文件） |
| `geo.server_ip` | string | 空 | 本机出口公网 IP（地图绿点）；离线模式靠它定位，在线模式为空时用服务商出口查询 |

`zones[]` 每项：

| 字段 | 说明 |
| --- | --- |
| `zone` | 注册域名（如 `example.com`、`example.com.cn`）；裸 IP 也可以，会占用唯一的 zone 名额；不允许通配符 |
| `sites[]` | 该 zone 下受保护的主机名列表，全部 zone 合计最多 10 个 |
| `sites[].host` | 裸主机名（不带协议、端口、路径），必须是 zone 本身或其子域名；不允许通配符，重复主机名报错 |
| `sites[].upstream` | 单个源站；带 host 的 `http://` 或 `https://` URL，禁止凭据、query 或 fragment |
| `sites[].upstreams[]` | 源站池；`url`、`weight`、`backup`、`max_fails`、`fail_timeout_seconds`、`slow_start_seconds`、`max_conns` |
| `sites[].locations[]` | 路径路由；`path`、`modifier`、`upstream`、`upstreams` 及可覆盖的代理选项 |
| 站点或独立 location 的 `health_check` | 主动探活：`path`，可选 `interval_seconds`、`timeout_seconds`、`failure_threshold`、`success_threshold` |
| 站点路由与文件 | `upstream_lb`、`upstream_hash_key`、`root`、`index`、`autoindex`、`autoindex_format`、`autoindex_localtime`、`try_files`、`return`、`rewrites`、`error_pages` |
| 代理与连接 | `proxy`（含转发、重试、TLS 与缓存）、`proxy_set_headers`、`proxy_timeouts`、`client_max_body_bytes`、`client_header_timeout_seconds`、`client_body_timeout_seconds`、`client_header_buffer_bytes`、`client_body_buffer_bytes`、`keepalive_timeout_seconds`、`keepalive_requests` |
| 响应与内容 | `add_headers`、`add_trailers`、`gzip`、`expires`、`etag`、`charset`、`charset_types`、`types`、`default_type` |
| 访问控制与限额 | `access_rules`、`auth_basic`、`satisfy`、`limit_req`、`limit_conn`、`real_ip_header`、`set_real_ip_from`、`real_ip_recursive` |
| 日志、协议与兼容选项 | `access_log`、`log_format`、`error_log`、`server_tokens`、`underscores_in_headers`、`ssl_protocols`、`ssl_ciphers`、`http2`、`sendfile`、`tcp_nopush`、`tcp_nodelay`、`open_file_cache`、`absolute_redirect`、`port_in_redirect`、`merge_slashes` |

站点及 location 的嵌套字段以 `internal/core/core.go` 的 `Site`、
`Location`、`SiteOptions`、`ProxyOptions` 等 JSON 标签为准。
字段存在不代表 nginx 指令完全等价；迁移前对照
[指令支持矩阵](NGINX-MIGRATION.md)，检查预览中的替代方案和不支持项。

主机名和 zone 会在加载时统一转小写。

### 2.2 示例

```json
{
  "listen": ":8080",
  "panel_listen": "127.0.0.1:8081",
  "level": "medium",
  "challenge_secret": "replace-with-at-least-16-random-chars",
  "zones": [
    {
      "zone": "example.com",
      "sites": [
        { "host": "example.com", "upstream": "http://127.0.0.1:3000" },
        { "host": "api.example.com", "upstream": "http://127.0.0.1:3001" }
      ]
    }
  ]
}
```

`challenge_secret` 请务必显式设置并妥善保管（配置文件权限建议
`0600`）：为空时程序每次启动会生成临时密钥，已通过人机验证的
cookie 在重启后全部失效，用户会被重新挑战。

### 2.3 保护等级预设

社区版只有粗粒度预设，精细参数（限流阈值、挑战难度、评分阈值）
不可单独调整。当前预设值（`cmd/yingshield/main.go`）：

| 等级 | 评分挑战阈值 | 限流（每 IP / 每 IP+路径） | PoW 挑战难度（前导零位数） |
| --- | --- | --- | --- |
| `low` | 80 | 600 次/分钟 | 16 |
| `medium` | 60 | 300 次/分钟 | 18 |
| `high` | 40 | 180 次/分钟 | 20 |
| `under_attack` | 20 | 60 次/分钟 | 22 |

### 2.4 浏览器信号与主动探活

- 仅在显示挑战页时收集 `webdriver`、JS 特性、Canvas 2D 上下文和 WebGL API 的布尔存在性；不读像素、不取 GPU 型号，不存储或外发信号。缺少能力加一位 PoW，`webdriver=true` 加两位；启用后必须通过同源 JSON POST 兑换，不接受备用证明 cookie。信号可伪造，不能用作身份或机器人证明；真实设备通过率尚未验证。
- 在拥有独立 upstream 池的站点或 location 中加入 `"health_check":{"path":"/ready","interval_seconds":10,"timeout_seconds":2,"failure_threshold":2,"success_threshold":1}`。这些数字也是默认值（填 `0` 使用默认）；上限分别为 3600 秒、30 秒及 20 次。继承池的 location 共用站点探活。
- 使用配置的上游连接安全策略对每个主/备源站发 GET；`path` 从源站根开始，Host 为配置的站点主机名。不随访问者转发请求头、不跟随重定向，仅 2xx 算成功。探活和被动停用独立，任一停用即跳过；池耗尽且无可用备用时返回 502。初始在阈值触发前仍可选。面板「系统状态」显示两类状态。

### 2.5 加载和刷新 PSL

本仓库暂未附官方全量快照。部署方可获取[官方 `public_suffix_list.dat`](https://publicsuffix.org/list/public_suffix_list.dat)，按上游提交或版本钉版，保留文件头及 MPL-2.0 声明，并记录来源和 SHA-256。将数据放在版本化的部署目录（例如 `data/public_suffix_list.dat`），配置 `"psl_file":"data/public_suffix_list.dat"`。加载包括 ICANN 与 PRIVATE 两段，支持 `*.`、`!` 和 IDN；站点 Host 仍须写成 ASCII/Punycode。PSL 通配规则只判定注册域，不是 Host 通配路由。

更新时先在副本检查已有 Zone/站点边界，再原子替换数据文件并重读配置；重读失败保留旧一代。显式配置缺失或格式错误的文件会报错，不会静默退回内置子集；只有未配置路径才使用内置表。随制品再分发快照时应一并保留上游数据许可和来源。见 [PSL 调研](PSL-RESEARCH.md)。

### 2.6 离线签名规则

用受信来源的 Ed25519 公钥启用；`state_dir` 必须持久化。先运行 `yingshield rules verify -config yingshield.json PACK SIG`，再停实例运行 `yingshield rules import -config yingshield.json PACK SIG` 后启动。默认先以 `canary_percent: 0` 暂存，之后按运维观测逐步提高至 `100`（配置重读）。回滚需停实例运行 `yingshield rules rollback -config yingshield.json` 后启动；签名包、上一版、序号高水位随状态目录保留。详见[规则包格式与限制](RULE-UPDATE-CHANNEL.md#当前实现离线核心)。

`small-llm` 已推迟，仅使用启发式降级；不下载、不运行小 LLM。HTTP/3、集群、威胁情报、CRS PL 分级和真实流量验收不在本批。

## 3. 部署拓扑

### 3.1 直接暴露（仅适合测试）

未启用 ACME 或 `tls_files` 时 YingShield 只提供 HTTP。把 `listen` 直接暴露到
公网意味着明文传输，不要这样承载真实业务。

启用 ACME（见 `examples/acme-https.json`）后，YingShield 可自行
终止 TLS：`listen` 绑 `:80` 回答 HTTP-01 验证（CA 必须能从公网
访问该端口的 `/.well-known/acme-challenge/`），`tls_listen` 绑
`:443` 按 SNI 提供已配置主机名的证书。证书只为已配置的
`sites[].host` 签发；启动时即申请、到期前自动续期，失败按退避
重试并在面板证书管理页如实显示状态。先用
`acme.ca: "letsencrypt-staging"` 验证链路再切生产 CA，避免触发
生产速率限制。

### 3.2 前置 nginx / CDN 终止 TLS（推荐形态）

```
客户端 --HTTPS--> nginx 或 CDN --HTTP--> YingShield --HTTP--> 源站
```

- TLS 在 nginx/CDN 层终止，YingShield 的 `listen` 只绑内网或
  回环地址（如 `127.0.0.1:8080`），源站同样不要直接暴露公网，
  否则攻击者绕过 YingShield 直连源站，防护等于不存在。
- YingShield 按 `Host` 头路由到 `sites[].upstream`，未知 Host
  返回 404；前置层需原样透传 Host。
- 源站是 HTTPS 时 `upstream` 可以写 `https://`，YingShield 会
  正常校验证书。

### 3.3 可信代理与真实客户端 IP

全局默认 `trust_proxy: false`，使用连接对端 IP，不信任
`X-Forwarded-For`。位于 CDN 或反向代理后时，按真实拓扑配置：

```json
{
  "trust_proxy": true,
  "trusted_proxy_hops": 1,
  "trusted_proxy_cidrs": ["127.0.0.1/32", "::1/128"]
}
```

上例只适用于同机回环代理；替换为实际直连代理的网段。可信前置层
应清理外部提供的转发链并按约定追加地址，跳数须与实际追加层数
一致。程序从右侧可信段取客户端地址；对端不在白名单、可信段
不足或无效时回退到直连对端 IP。没有 CIDR 时启动会警告，任何
能直连数据面的人都可能影响 IP 归属；不要以此替代防火墙。
迁移配置中的站点级 `real_ip_header` / `set_real_ip_from` 是另一条
路径；成功解析时优先于全局配置，需单独复核信任范围。

## 4. 管理面板鉴权与路由

未配置 `panel_token` 时，启动生成并持久化令牌。浏览器使用用户名
`admin`、令牌作为密码；程序可发送 `Authorization: Bearer <token>` 或
`X-YingShield-Panel-Token`。只有 `/healthz` 和 `/.well-known/security.txt`
不需令牌。面板默认 HTTP，配置 `panel_tls` 可启用 HTTPS，非回环 HTTP
会警告令牌明文传输。建议保留默认 `127.0.0.1:8081`，
通过 `ssh -L 8081:127.0.0.1:8081 <server>` 访问，或用受限的 HTTPS
管理代理/VPN；经代理访问也应设置令牌，不直接向公网开放面板。

| 方法与路径 | 用途 |
| --- | --- |
| `GET /` | 仪表盘：统计、事件、AI、端点、Geo、证书及配置视图 |
| `GET /api/stats` | 统计、AI 状态及 Geo 数据 |
| `GET /api/events?limit=N` | 最近事件 |
| `GET /api/events.jsonl?limit=N` | 导出最近的脱敏裁决，按时间从旧到新 |
| `GET /metrics` | Prometheus 指标，须通过面板鉴权 |
| `GET /api/config` | 脱敏配置视图 |
| `POST /api/config` | 粗粒度配置编辑（CSRF 保护）；原子落盘后立即应用 |
| `POST /api/config/reload` | 从磁盘重读（CSRF 保护）；失败保留旧配置 |
| `GET /api/endpoints` | 学习到的端点清单 |
| `GET /api/certificates` | ACME 证书状态 |
| `POST /api/certificates/obtain` | 为已配置主机名申请证书，需要启用 ACME |
| `POST /api/migrate/nginx/preview` | nginx 配置迁移预览，不写配置 |
| `GET /credits` | 开源致谢 |
| `GET /static/panel.css`、`GET /static/panel.js`、`GET /static/vendor/<name>` | 内嵌面板资源 |
| `GET /healthz` | 面板存活探针，无需令牌 |
| `GET /.well-known/security.txt` | 公开漏洞披露信息 |

使用下文 systemd 示例时，配置路径是只读的，面板不能落盘编辑；
如需启用写入，仅给服务账户专用配置目录的写权限（原子替换需要
目录可写），并保留最小文件权限，不要放宽整个 `/etc` 的写权限。

## 5. systemd 部署示例

```ini
# /etc/systemd/system/yingshield.service
[Unit]
Description=YingShield WAF (Community Edition)
After=network.target

[Service]
Type=simple
User=yingshield
Group=yingshield
ExecStart=/usr/local/bin/yingshield -config /etc/yingshield/yingshield.json
Restart=on-failure
RestartSec=2
# 优雅停机：程序处理 SIGTERM，最长等待 10 秒排空连接
TimeoutStopSec=15
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

配套准备：

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin yingshield
sudo install -m 0755 bin/yingshield /usr/local/bin/yingshield
sudo install -d -m 0750 -o root -g yingshield /etc/yingshield
sudo install -m 0640 -o root -g yingshield yingshield.json /etc/yingshield/yingshield.json
sudo systemctl daemon-reload
sudo systemctl enable --now yingshield
```

注意：`listen` 若要绑 80/443 等特权端口，非 root 用户需要
`AmbientCapabilities=CAP_NET_BIND_SERVICE`，或改用高端口加
前置 nginx 转发（更推荐，见 3.2）。程序收到 SIGINT/SIGTERM
会优雅关闭所有已启动的监听（10 秒超时），systemd 默认的 SIGTERM
停机方式与之匹配。

## 6. 日志与可观测性

- 进程日志走标准错误（`log/slog` 默认文本格式），只记录
  启动、监听地址、警告（如未设 `challenge_secret`、无配置文件）
  和停机；默认不逐请求打日志，可单独配置站点 `access_log`。systemd 部署时用
  `journalctl -u yingshield` 查看。
- 请求级事件保存在**内存环形缓冲**中（最近 10000 条），
  通过面板 `/api/events` 和仪表盘查看；进程重启后事件清空，
  没有落盘、没有外发。需要长期留存时，当前版本只能靠外部
  定时拉取 `/api/events` 自行保存。
- 统计汇总在 `/api/stats`（总请求、放行/拦截/挑战/限流/记录
  计数、zone、保护等级、版本）。
- 健康检查：面板端口 `GET /healthz`。注意它只证明面板进程
  活着；数据面是否正常应另行用真实 Host 请求验证。
- 当前没有 Prometheus 指标端点，也没有告警集成。

## 7. 升级与回滚

社区版没有自动更新机制，也没有预编译二进制可下载；升级就是
拉主线新源码、重新编译、替换你自己构建的产物：

1. 在构建机拉主线新源码，`make build`（Go 版本以 `go.mod` 为准），
   `./bin/yingshield -version` 确认版本；
2. 备份当前自建二进制和配置文件
   （如 `cp /usr/local/bin/yingshield /usr/local/bin/yingshield.prev`）；
3. 替换二进制，`sudo systemctl restart yingshield`；
4. 验证：`journalctl -u yingshield` 无报错、面板 `/healthz`
   正常、用真实 Host 请求确认放行、`.env` 之类探测路径被拦。

回滚：把备份的旧自建二进制换回并重启即可（或检出旧源码
重新编译）。配置文件是纯 JSON、
无状态迁移；但注意新版本可能新增必填校验，升级前先看
变更说明。只要 `challenge_secret` 不变，已验证 cookie 在
升级/回滚后继续有效；事件缓冲是内存态，重启即清，不影响
防护本身。

## 8. 常见问题

- **启动报 unknown field**：配置里有拼写错误或当前版本
  不支持的字段，删掉或改对。
- **所有请求 404**：没有配置 zone（或配置文件没被读到，
  看启动日志警告），或请求 Host 不在 `sites[].host` 里。
- **502**：源站不可达或 `upstream` 写错；先在 YingShield
  所在机器上直接 `curl` 源站验证。
- **重启后用户被重新挑战**：没设 `challenge_secret`，
  见 2.2。
- **限流误伤所有人**：多半是套在 CDN/nginx 后 IP 聚合，
  见 3.3。
