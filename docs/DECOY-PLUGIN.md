# 诱饵细调插件对接：Smith 2027-01-02 定版

CE 不以许可证分支保留商业实现。无插件时，细调字段会被识别并明确拒绝；仅有商业许可证不会启用这些字段。

## 审计与归属

| 位置 | CE 保留 | 从 CE 移除／交商业插件 |
| --- | --- | --- |
| `internal/config/decoy.go`、`strict_json.go` | 字段识别、配置结构校验、预设展开、已解析路由的通用安全校验 | `plugin.License` 分支及静默丢弃；商业字段的类型、优先级、语义和默认值由插件解析 |
| `internal/decoy`、`internal/core/decoy.go` | `off` / `observe` / `active`、`standard` / `canary` 和内置静态 JSON；精确路由与真实路由冲突检查、响应预算、Canary 批次和持久化随机路径 | 不再从配置反序列化逐条路由；移除接收器端口／暴露范围解释和 URL 端口拼接 |
| `internal/proxy/decoy*.go` | 消费已解析的路由和接收器计划；保留端点清单优先、接收器所有权、HTTPS 默认、无体 POST、独立限流和告警 | 移除内置外部 TLS 终止／回环接收策略；自定义地址、端口和终止策略由插件决定 |
| `internal/panel`、`cmd/yingshield/panel_security_features.go` | 预设、模式、接收器启停、批次管理、确认、鉴权、CSRF、验证和原子保存 | 移除逐条路径、模板、用途和接收器精确路径／TLS 终止控件及专用表单序列化分支；控件由插件注入 |
| `cmd/yingshield/decoy_commands.go` | 接收器状态、实际通告 URL、批次状态及轮换／吊销 | 移除 CLI 对 `exposure` 的解释；CE 不推断接收器外部可达性 |

## 商业构建接线

1. 商业实现包仅导入公开接口 `github.com/mc-yzy15/YingShield/decoyplugin`，实现 `DecoyTuningProvider`。不导入 `internal`。在商业构建的私有 `cmd/yingshield` 组装文件中，于启动前把商业实现赋给 `runtimeDecoyTuning`；CE 不提供实现，也不动态装载不受信任的代码。授权检查如有需要，在商业构建组装或商业实现中完成。启动、CLI、迁移与热重载使用同一个 provider。
2. `ResolveSite` 仅在出现 `zones[].sites[].decoy.entries` 时调用。插件严格解析原始 JSON，承担逐条路径、模板选择、用途和与预设的优先级；无 `entries` 时宿主直接用预设。返回 `nil, nil` 可回落预设，返回非 `nil` 的空列表不是回落。关闭模式仍会验证字段，但不投放路由。`Route` 是已解析值：精确 `Path`、稳定的 `TemplateID`、`Kind`（空、`endpoint` 或 `canary`）。`TemplateBody` 留空时可引用 `ai-tools-v1`；自带模板须为有界静态 JSON 对象，不能包含预置凭证。Canary 模板不要预置 `canary` 根字段，并须在 4 KiB 响应上限内为宿主注入留出空间。避免复用不同模板的 ID，因为 ID 用于批次归属。
3. `ResolveReceiver` 仅在出现 `decoy.receiver.path`、`port`、`exposure` 或 `tls_terminated` 时调用。插件负责严格解码和校验、决定网络暴露策略，并可返回精确 `Path`、`Endpoint`、`AcceptTransport`。空计划使用 CE 默认（持久化随机路径、同主机标准 HTTPS URL、仅原生 TLS）。覆盖 URL 须保留绑定主机及路径，且必须为 HTTPS；端口可由插件加入。若实现外部 TLS 终止，插件负责校验监听拓扑和实际直连对端。传输回调只接收原生 TLS 状态和直连对端 IP，不接收转发头或凭证，也不绕过 CE 的路由、方法、配额和 Canary 检查。
4. 可选实现 `PanelProvider`，通过 `DecoyControls` 返回同站点两处表单插槽的可信 `template.HTML`；无插件不渲染。用 `html/template` 转义配置值，勿输出令牌。扩展表单字段使用 `data-extension-json` 和对应的字段名，值须为序列化 JSON，空白表示不修改。`configure` 可提交 `entries`，`receiver` 可提交 `path`、`port`、`exposure`、`tls_terminated`；仍走 `POST /api/decoys/change` 的鉴权、CSRF 与确认。需要组合编辑器时，可选实现 `PanelScriptProvider`，宿主会在面板主脚本之前加载同源脚本；无插件则不注册该资源。省略细调字段的粗粒度保存不会清除已保存的细调。
5. Provider 可能在预检／重载中重复调用，应无外部副作用。计划回调须适合并发使用。原始字段原样保留到配置文件；已解析路由、模板和回调不写回配置。降级至 CE 请从文件删除商业字段，而非将它们改成空值。
