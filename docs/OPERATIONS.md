# 运行操作

## 热加载

通过面板保存保护等级、规则集、AI 粗粒度预设、请求体检查或可信代理设置，保存成功即对新请求生效。也可原子替换 JSON 配置文件，再点面板「设置 → 重读并应用」，或向进程发送 `kill -HUP <pid>`。先重读手工修改的配置，再用面板保存其他改动，避免面板用正在生效的配置覆盖未加载的文件。

校验、配置构建或面板落盘失败时仍运行旧配置；错误在面板或服务日志报告。已开始处理的请求继续使用原来的规则和数据面。裁决记录、进程指标、端点清单和挑战防重放状态不会因热加载清空。切换保护等级后使用该档位独立的限流桶。

监听地址、`state_dir`、面板令牌、挑战密钥、TLS/ACME、告警设置、本地模型目录、涉及 TLS/ACME 的站点变更和影响监听超时/请求头限制的站点变更必须重启；如果与热加载项一起修改，重读会整批拒绝。PEM 文件内容更换也需重启。

## 指标、裁决和告警

- Prometheus：抓取面板地址的 `/metrics`，使用 `authorization.credentials_file` 读取面板令牌（让 Prometheus 的运行用户能够读取其专用凭据副本）。`yingshield_decisions_total{action=…}` 按最终 WAF 裁决累计，进程重启清零；不包含未进入检查管线的请求。`yingshield_decisions_retained` 是当前可导出记录数。
- JSONL：`GET /api/events.jsonl?limit=500` 下载最近裁决（上限 5000，默认 5000；实际受事件保留上限约束），一行一个 JSON 对象，按记录顺序从旧到新。导出经过面板脱敏，不包含请求体、请求头或原始查询串，仍可能含客户端 IP 等敏感运维信息。不是无损、长期审计日志。
- 告警：`"alerts":{"threshold":100,"window_seconds":60}` 表示每个固定窗口内 `block`、`challenge`、`rate_limit` 合计达到 100 时记录一次 WARN，递增 `yingshield_alerts_total`。默认 `threshold:0`（关闭），启用后窗口默认 60 秒。
- 可选 `alerts.webhook_url` 和 `alerts.webhook_token`：向 HTTPS 地址 POST `window_end`、`window_seconds`、`threshold`、`decisions`，可选 Bearer 令牌；没有逐请求数据。不跟随重定向，不在请求路径上推送，不重试，失败递增 `yingshield_alert_webhook_failures_total`。

## 密钥与轮换

`challenge_secret`、`panel_token`、`ai_defense.cloud_api_key`、`geo.api_key`、`acme.eab_key_id`、`acme.eab_hmac_key` 和两个 webhook 的 `webhook_token` / `webhook_url` 支持 `env:VAR` 或 `file:/absolute/path`。缺失、空白、不可读或超过 64 KiB 会报错；文件支持末尾一个换行。不展开嵌套引用。面板落盘保留引用，不写入解析后的密钥。

建议用服务账户可读的 `0600` 文件，先把新值写到同目录临时文件，再原子替换。支持热加载的 `geo.api_key`（以及已开通构建的 `cloud_api_key`）可用 `SIGHUP` 重读；面板、挑战、ACME、告警凭据需重启。环境变量来自正在运行的进程，变更 service/容器环境必须重启。先验证新凭据，再撤销旧凭据；怀疑泄露时优先撤销并尽快切换。更换 `challenge_secret` 会使此前的挑战与验证 cookie 失效。

省略 `panel_token` 时自动生成 `state_dir/panel-token`，权限严格为 `0600`，后续启动复用且不会在日志里输出其内容。浏览器用 `admin` 和该令牌登录。轮换时停服务，删除自动生成的令牌再启动，或改成显式的 `file:`/`env:` 引用；同步更新监控凭据。`state_dir: "-"` 必须显式配置令牌。

## 自托管 Canary 接收器

按 Smith 2027-01-02 定版，CE 只接受站点诱饵 `mode`、`preset`、`confirmed` 和接收器 `enabled`、`host`、`confirmed`（实例 `schema_version: 1`）。从旧配置迁移至 CE 时，请移除站点 `decoy.entries` 及实例 `decoy.receiver` 下的 `path`、`port`、`exposure`、`tls_terminated`，按需启用 `standard` 或 `canary` 预设。即使字段值为空或 `false`，也不会被静默忽略；保留细调需要商业版和其诱饵插件。参见 [诱饵插件对接说明](DECOY-PLUGIN.md)。

默认关闭，不新开监听器、不回源，也不会访问瀛光 AI、共享回调服务或任何第三方。先确认接收器和诱饵两条路由都不承载业务；建议另用一个已登记的接收器子域名，不为它配置兜底回源。以下片段与实例其余配置合并，原生 HTTPS 另按「自带证书与 DNS-01」配置 `tls_listen` 和证书：

```json
{
  "decoy": {
    "schema_version": 1,
    "receiver": {"enabled": true, "confirmed": true, "host": "receiver.example.com"}
  },
  "zones": [{"zone": "example.com", "sites": [
    {"host": "receiver.example.com", "locations": [{"path": "/health", "modifier": "=", "return": {"code": 200}}]},
    {"host": "preview.example.com", "locations": [{"path": "/health", "modifier": "=", "return": {"code": 200}}],
      "decoy": {"mode": "active", "preset": "canary", "confirmed": true}}
  ]}]
}
```

- **路由与暴露：** 接收器使用持久化随机路径和 HTTPS。私有部署须在入口限制网络可达性；只有客户端实际访问自托管的接收器时才能观察到使用。令牌被发往其他站点时不保证可见。
- **反向代理：** 推荐 TLS 透传，或用 HTTPS 连接 YingShield 后端。只代理已确认的精确 HTTPS 路径，保留 `Host`、方法与 `Authorization`，不要重写或重定向，也不要缓存或记录该头、查询串和请求/响应体；投放页也不能缓存或记录响应体。同一个反代会共享后端来源配额，仍应在公网入口添加连接和速率限制。明文直连不会验证凭据。
- **触发与告警：** 在受控测试中，对诱饵 JSON 的 `canary.endpoint` 发送无请求体的 HTTPS `POST`，仅用 `Authorization: Bearer` 提交 `canary.api_key`，勿将值复制到工单、URL、命令行历史或日志。有效、无效、过期、吊销均显示空 `401`；触发与否从本地日志、事件导出和 `/metrics` 的 `yingshield_canary_alerts_total` 核验。GET/HEAD 不触发，超限统一返回 `429`。接收器拒绝携带请求体的提交，每个令牌最多 256 字节，实例/zone 分别上限 128/16 次每秒、每个直连来源 10 次每分钟，独立于业务额度。仅首用产生高优先级本地告警，不增加 WAF 分数，不封禁；宽限期旧批次只留低优先级证据。本切片不配置 Canary Webhook。
- **面板：** 站点 → Zone → 子域名 → AI 诱饵。优先设为 `observe` 核对事件，再确认 `active`。激活和开启接收器前均校验真实路由与端点清单；冲突时保留现有配置。接收器只有一个，在其归属主机设置；「已绑定」不表示从外部可达。面板仅显示脱敏事件及批次标识，不显示 Canary 凭证。
- **轮换与急停：** 批次每 24 小时自动更换，退役后至多再观察 48 小时。运行时可在投放主机的诱饵区手动轮换或吊销；吊销立即生效。需离线写入时先停服务，再用 `yingshield decoy canary rotate [-config PATH] -host HOST -template ai-tools-v1` 或 `yingshield decoy canary revoke [-config PATH] -batch ID`。`yingshield decoy receiver status [-config PATH]` 检查配置开关和地址，`yingshield decoy canary status [-config PATH]` 检查磁盘上的批次。急停时先把活动 Canary 站点切换到 `observe` 或 `off`，再关闭接收器。停用后不要把旧路径指向业务源站；同步关闭反代入口。
- **状态与恢复：** `state_dir/decoy/` 权限 `0700`、其中 `canary.json` 为 `0600`，包含独立 HMAC 签发材料但无明文诱饵值。保护备份目录和文件，不要回滚到可能包含已吊销批次的旧快照。原子更新投放/吊销和首用记录；事件分区仍在内存中，进程崩溃时可能丢失尚未输出的告警。状态写入不确定时停止签发和校验；`yingshield_canary_persistence_failures_total` 为未确认持久化的首用告警计数。不要把该告警视为已持久化的去重记录。

## 离线签名规则模块

- 面板的实例级「签名模块」可验签导入 `.ysmod`（最多 8 MiB）和可选签名策略（最多 2 MiB），并管理活动集、回滚和卸载。导入只暂存新包；如同时更新策略，运行实例会重新核验活动集。模块状态写入与离线 CLI 共用状态锁。若保存后无法切换运行代，外部模块停用、核心防护继续；检查日志后重读配置或重启。`unwired` 构建无导入或信任绕过入口。
- `yingshield module status [-config PATH]` 显示根指纹、策略序号、吊销 epoch 和活动状态，`module list` 列出已导入的精确发行。正式构建嵌入生产信任锚，材料损坏时启动报错；配置不能指定模块信任根。
- 停止实例后运行 `yingshield module import FILE.ysmod --policy POLICY.json`，再运行 `yingshield module activate ID@VERSION`。本地策略仍有效时可省略 `--policy`。策略封套是 JSON 对象，`payload`、`signature`、`leaf_der`、`intermediate_der` 均为标准 Base64；保留签名覆盖的原始策略字节。使用 `module rollback` 恢复上一合格集，或 `module remove ID` 卸载。没有浮动版本，也不会联网找依赖。
- 激活批准模块声明的作用域类别下当前配置的 zone 或 hostname；之后新增对象不自动授权。MVP 复用 CRS `rules.json`，仅允许读取有界的请求方法和路径。分值接在核心检查之后，不产生独立放行或阻断。构建一旦注入模块信任锚，旧 `.yspack` 安装与运行入口不再启用。
- 运行实例与离线写操作共用 `state_dir` 锁；保持该目录及其路径由受信任的系统账号控制。启动时重新校验策略与完整制品，当前集失败时仅尝试记录的上一集；状态或策略不可验证则只运行核心。策略过期后，已加载规则也停止贡献分值。过期前离线获取并导入新策略，保留当前状态备份和高水位；不要删除状态来解除拒绝。
- MVP 只支持与制品同事务刷新策略。状态最多保留 128 份策略和 4096 条审计操作；到达上限时拒绝写入，不静默清除高水位或审计。卸载移除引用，不立即删除内容寻址对象。

### 签发与应急吊销

1. **Muse 在隔离签名机发布。** 路径必须显式指定，`--leaf` 和 `--intermediate` 各传一份 PEM 或 DER 证书。`pack` 从只含载荷的目录计算签名者字段和文件清单；输入使用严格清单 JSON，`signer` 可用空字符串字段占位，`files` 可填 `[]`，两者都会重算。策略的目录必须批准最终已签清单的 SHA-256，而不是草稿摘要；私钥匹配不等于发行获得运行时授权。

   ```sh
   yingshield module pack --input manifest.json --payload payload/ --key /secure/publisher.pem \
     --leaf publisher-leaf.crt --intermediate publishing-intermediate.crt --output release.ysmod
   tar -xOzf release.ysmod manifest.json | sha256sum
   yingshield module sign-policy --input policy-unsigned.json --key /secure/policy.pem \
     --leaf policy-leaf.crt --intermediate policy-intermediate.crt --output policy.json
   ```

2. **Smith 在离线根签名机吊销。** 核对目标证书的 DER SHA-256、签发者 SPKI SHA-256 和证书序列号，登记高于已发行值的新 epoch，按 `docs/MODULE-SYSTEM.md` 第 6.5 节填写 UTC 签发和 180 天到期时间。应急发布建议包含全部应保留的吊销项，覆盖未导入历史的实例。根密钥仅在 Smith 的设备使用，不发送给 Muse 或实例管理员。证书签发继续使用独立运维脚本，不使用额外的 YingShield 工具。

   ```sh
   yingshield module sign-revocation --input revocation-unsigned.json \
     --key /offline/root-encrypted.pem --output revocation.json
   ```

   签名命令支持 PKCS#8 私钥（PEM 或 DER）。加密 PKCS#8 支持 PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC；Linux 可在控制终端无回显输入，也可指定 `--passphrase-file /secure/passphrase`（单行；私钥和口令文件权限不开放给组或其他用户）。不接受命令行明文口令，不在磁盘写解密后的密钥，不覆盖现有输出文件。

3. **实例管理员导入并核对。** 在线用已认证面板「签名模块 → 导入根签吊销包」，选文件并确认永久吊销；离线则停服务，使用同一 `state_dir` 导入后重启：

   ```sh
   yingshield module revoke-import revocation.json --config /etc/yingshield/yingshield.json
   yingshield module status --config /etc/yingshield/yingshield.json
   yingshield module list --config /etc/yingshield/yingshield.json
   ```

   确认 epoch 提升，被吊销项已标记且不在运行活动集，核心防护仍在线。若报告运行代待重载，先保持外置模块停用，查看日志再重读或重启。包过期后不能新导入，但已提交的吊销不失效；不要用更旧备份或删除状态清除吊销。信任链失陷时另外分发经可信发行渠道验证的 hot fix，以摘除失陷授权并引导替换证书；保留当前高水位与吊销集。审计或集合容量耗尽时保持外置模块停用，联系发行方迁移状态，不清空状态恢复服务。

## 自带证书与 DNS-01

```json
{
  "tls_listen": ":443",
  "tls_files": {"cert_file": "/etc/yingshield/fullchain.pem", "key_file": "/etc/yingshield/key.pem"},
  "panel_tls": {"hostname": "panel.example.com", "cert_file": "panel-fullchain.pem", "key_file": "panel-key.pem"}
}
```

`tls_files` 与 ACME 二选一。证书须覆盖所有受保护主机；面板证书须覆盖 `panel_tls.hostname`。PEM 路径可以相对配置目录。默认拒绝不受信、自签、过期和主机名不匹配的证书；自签例外沿用 `tls.allow_self_signed` 与确认文案，仍校验有效期和主机名。保持 TLS 1.3、PQ 混合密钥交换优先和 HSTS 默认策略。配置 `panel_tls` 后，面板只在 `panel_listen` 提供 HTTPS，不另开明文端口。

使用 ACME 时可设 `"challenge":"dns-01","dns":{"provider":"manual","timeout_seconds":600}`。在服务日志看到 TXT 名称和值后添加记录；进程轮询系统解析器，看到精确的值才通知 CA。收到清理日志后只移除该值。续期也需要同样的操作。

自动方式设置 `"dns":{"provider":"webhook","webhook_url":"https://dns.example.com/records","webhook_token":"env:DNS_WEBHOOK_TOKEN"}`。YingShield 向同一 HTTPS 地址发送 `{"action":"present","name":"_acme-challenge.example.com.","type":"TXT","value":"…"}`，结束后发送 `action: "cleanup"`。可选 Bearer 认证；接收端须让 `present` 在记录可被 CA 查询后才返回 2xx，并让两个操作幂等，只清理匹配值。`timeout_seconds` 默认 600，最大 3600；失败以退避重试，存量证书继续服务至过期。DNS-01 不启用 HTTP-01 或 TLS-ALPN-01，不支持通配符，首次签发完成前 TLS 握手不会成功。先用 staging 验证流程；正式 CA 建议使用独立缓存目录。

## 构建与披露

`make build VERSION=1.2.3` 注入版本，`yingshield --version` 输出实际版本。普通构建未配置瀛光渠道，`cloud` 校验直接报错；仅厂商发行构建可通过 `-X github.com/mc-yzy15/YingShield/internal/cloudmodel.vendorEndpoint=<provisioned-HTTPS-endpoint>` 注入渠道，不接受部署端自定义地址。披露政策见 [SECURITY.md](../SECURITY.md)，发布维护者须保持 `security.txt` 的 `Expires` 有效并确认 GitHub 私密报告入口已启用。
