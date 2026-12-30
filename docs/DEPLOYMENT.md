# YingShield 部署指南

本文只描述当前代码（v0.1 骨架）已经实现的行为。尚未实现的能力
（事件持久化、配置热加载、指标导出等）
会明确标注为「未实现」，不要按本文之外的假设部署。

> 状态提醒：项目仍处于早期开发阶段，尚不适合直接承载生产流量。
> 先在测试环境或观察场景验证，再决定是否上线。

## 1. 从源码构建安装

**社区版不提供预编译二进制。** 社区版只分发源码：下载源码、
自行编译、自行安装产物。（商业版为固定架构预编译单包，单个
系统包，架构/格式细节尚未定案，不在本文范围。）需要与
`go.mod` 匹配的 Go 工具链（当前为 Go 1.27，如有变动以
`go.mod` 为准）。默认构建只用标准库，无第三方依赖。

分支模型：**主线分支**承载大版本与 hotfix（直接并入），正常
部署从主线取源码；**开发分支**承载 beta / 测试版，试用时
检出其源码同样自行编译，不要当唯一防线。

CI 在每次 push/PR 时构建并验证源码（gofmt、vet、测试、race
检测与编译检查）。如有 release 产物，它是主线 release 的
编译产物；其具体形式与提供方式尚未定案，本文不作承诺。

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
- 配置只在启动时读取一次，**不支持热加载**；改完配置需要重启进程。
- 社区版限制在校验阶段强制执行：最多 1 个 zone、最多 10 个
  主机名、不支持通配符主机名。

### 2.1 配置项参考

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `listen` | string | `:8080` | 数据面（反向代理）监听地址，格式 `host:port`，host 可省略表示监听所有接口 |
| `panel_listen` | string | `127.0.0.1:8081` | 管理面板监听地址，必须与 `listen` 不同 |
| `level` | string | `medium` | 保护等级预设：`low` / `medium` / `high` / `under_attack` |
| `zones` | array | 无 | 最多 1 个 zone，见下 |
| `challenge_secret` | string | 空 | 人机验证 cookie 的签名密钥；设置时至少 16 个字符 |
| `tls_listen` | string | 空 | HTTPS 监听地址，证书由 ACME 管理；设置时必须同时启用 `acme` |
| `acme.enabled` | bool | `false` | 启用 ACME 自动申请/续期证书 |
| `acme.ca` | string | `letsencrypt` | `letsencrypt` / `letsencrypt-staging`（测试）/ `zerossl` |
| `acme.email` | string | 空 | ACME 账户邮箱（CA 到期通知）；启用时必填 |
| `acme.accept_terms` | bool | `false` | 你本人同意所选 CA 服务条款的显式记录；启用时必须为 `true`，程序不会替你同意 |
| `acme.cache_dir` | string | `yingshield-certs` | 证书/私钥/账户密钥存储目录（0700，文件 0600） |
| `acme.challenge` | string | `http-01` | 域名验证方式；`dns-01` 已预留接口、尚未接线，配置会被拒绝 |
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
| `sites[].upstream` | 源站地址，必须是带 host 的 `http://` 或 `https://` URL；不允许内嵌凭据、query 或 fragment |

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

## 3. 部署拓扑

### 3.1 直接暴露（仅适合测试）

未启用 ACME 时 YingShield 只提供 HTTP。把 `listen` 直接暴露到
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

### 3.3 ⚠ 客户端 IP 与 trust-proxy（当前版本的重要限制）

代理层代码里有 `WithTrustProxy` 选项（信任 `X-Forwarded-For`
取真实客户端 IP），但**当前二进制没有把它接出来：配置文件里
没有对应开关，启动时也没有启用**。实际行为是：

- 客户端 IP 一律取 TCP 连接的对端地址；
- 入站的 `Forwarded` / `X-Forwarded-For` / `X-Forwarded-Host` /
  `X-Forwarded-Proto` 头会被剥离，防止伪造链传到源站。

后果：套在 nginx/CDN 后面时，YingShield 看到的「客户端 IP」
全是 nginx/CDN 节点的 IP。按 IP 的限流和行为链评分会把所有
访客聚合成少数几个 IP：限流更容易误伤，行为链信号被稀释。
部署前请知悉这一限制；在 trust-proxy 配置开关落地之前，
需要精确到访客 IP 的场景请谨慎评估，或让 YingShield 尽量
靠近流量入口（例如由它直接接收来自可信前置层的连接并接受
上述聚合效应）。

反过来也不要为了拿真实 IP 就把 YingShield 直接暴露公网并
指望它信任转发头——当前版本不信任，这是刻意的安全默认：
能直连 YingShield 的客户端伪造 `X-Forwarded-For` 就能逃逸
IP 规则和限流。

## 4. 管理面板暴露警告

面板（`panel_listen`）的鉴权是可选的 `panel_token` 令牌
（`Authorization: Bearer <token>` 或
`X-YingShield-Panel-Token`，`/healthz` 除外）。**未设置
`panel_token` 时没有任何登录鉴权**，任何能连上该端口的人都能
看到统计、最近事件（IP、路径、裁决原因）和致谢页。因此：

- 保持默认的 `127.0.0.1:8081` 回环绑定，通过 SSH 隧道访问：
  `ssh -L 8081:127.0.0.1:8081 <server>`，然后打开
  `http://127.0.0.1:8081/`。
- 把 `panel_listen` 改到非回环地址前必须设置 `panel_token`；
  即便设了令牌，也不要直接暴露公网——放在带鉴权的反向代理或
  VPN/内网之后，并用防火墙限制来源。面板前端按 Apple HIG
  （Apple Design）设计，为独立文件（`internal/panel/web/` 的
  HTML/CSS/JS，经 `go:embed` 嵌入你自行编译的产物）。
- 面板路由：`/` 仪表盘、`/api/stats` 统计 JSON、
  `/api/events?limit=N` 事件 JSON、`/credits` 开源致谢、
  `/healthz` 健康检查。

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
会优雅关闭两个监听（10 秒超时），systemd 默认的 SIGTERM
停机方式与之匹配。

## 6. 日志与可观测性

- 进程日志走标准错误（`log/slog` 默认文本格式），只记录
  启动、监听地址、警告（如未设 `challenge_secret`、无配置文件）
  和停机，**不逐请求打日志**。systemd 部署时用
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
