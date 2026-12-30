# ALTCHA 集成计划（人机验证）

状态：调研与计划，2026-12-30 核实。本文不引入任何第三方代码；
真正集成时按本文的版本、许可证与致谢要求执行，并登记到
`THIRD_PARTY_NOTICES.md` 与面板致谢页。

## 1. 选型结论

YingShield 的人机验证采用 ALTCHA：widget 嵌挑战页/表单，
服务端在 YingShield 进程内发挑战、验答案，单二进制自部署，
不依赖 ALTCHA 的托管服务（Cloud/Sentinel 付费产品不使用）。

| 组件 | 仓库 | 许可证 | 核实版本（2026-12-30） |
| --- | --- | --- | --- |
| Widget（Web Component） | [altcha-org/altcha](https://github.com/altcha-org/altcha) | MIT | v3.9.2（2026-12-23 发布） |
| Go 服务端库 | [altcha-org/altcha-lib-go](https://github.com/altcha-org/altcha-lib-go) | MIT | v2.5.0（2026-11-17 发布），模块路径 `github.com/altcha-org/altcha-lib-go/v2` |
| Go 示例（仅参照） | [altcha-org/altcha-starter-go](https://github.com/altcha-org/altcha-starter-go) | 仓库未标注许可证 | 不复制其代码，只看接法 |

许可证核实方式：GitHub API 仓库元数据（`license.spdx_id`）与
仓库内 `LICENSE.txt` 原文双查。版权人：widget 为
`Copyright (c) 2023-2026 Daniel Regeci, BAU Software s.r.o.`，
Go 库为 `Copyright (c) 2023 Daniel Regeci`。

注意事项：

- Go 库 v1（模块路径无 `/v2`，PoW v1 协议）为 legacy，不用；
  统一用 v2 模块（PoW v2 协议）配 widget v3。
- Go 库 `v2.0.0`–`v2.3.0` 已被上游 retract（原因：
  `VerifySolution` 可接受未验证的解），**必须使用 v2.4.0 以上**，
  当前锁定 v2.5.0。升级时先看上游 retract 与安全说明。
- Go 库 v2.5.0 的 `go.mod` 要求 Go 1.25.0，依赖
  `golang.org/x/crypto`（间接 `golang.org/x/sys`）；集成时
  核其许可证并一并登记致谢。YingShield 工具链为 Go 1.27.5，
  满足要求。

## 2. Widget 分发方式与体积

Widget 以 npm 包 `altcha` 分发（npm 元数据许可证同为 MIT），
也可直接用 `<script type="module">` 加载构建产物。YingShield
不走 CDN、不要求用户装 Node：集成时把选定版本的构建产物
纳入仓库并 `embed.FS` 进二进制（见第 4 节）。

v3.9.2 各构建产物大小（jsDelivr 包清单实测，未压缩）：

| 产物 | 大小 | 说明 |
| --- | --- | --- |
| `dist/main/altcha.min.js` | 129,952 B | 默认包，样式与 worker 内嵌单文件；上游称 gzip 约 40 kB |
| `dist/main/altcha.i18n.min.js` | 215,584 B | 含全部翻译，gzip 约 64 kB |
| `dist/external/altcha.min.js` | 94,945 B | 严格 CSP 用，样式/worker 外置 |
| `dist/external/altcha.css` | 16,564 B | external 包配套样式 |
| `dist/workers/pbkdf2.js` 等 | 6.5–48 kB | external 模式下按算法加载的 worker |

选型：默认用 `dist/main/altcha.min.js`（单文件、免 CSP 折腾）；
需要中文文案时评估 i18n 包体积，或只带所需语言文件。
浏览器要求：Web Components + Web Crypto（`crypto.subtle`），
Chrome/Edge 107+、Firefox 104+、Safari 15.4+。挑战页在
不支持的浏览器上要给出明确提示而非白屏。

## 3. 挑战/验证协议摘要（PoW v2，KDF 式）

1. **发挑战**：服务端 `CreateChallenge` 生成参数
   （`algorithm`、`nonce`、`salt`、`cost`、`keyLength`、
   `keyPrefix`、可选 `expiresAt` 与 `data`），并以
   `HMACSignatureSecret` 对参数做 HMAC 签名，返回
   `{parameters, signature}` JSON。Widget 通过
   `<altcha-widget challenge="URL">` 拉取。
2. **解题**：浏览器在 Web Worker 里递增 counter，用约定
   KDF（默认推荐 `PBKDF2/SHA-256`；另有 Scrypt、Argon2id
   两种内存硬算法与 legacy 的迭代 SHA）派生密钥，直到派生
   密钥匹配 `keyPrefix`。`cost` 控制工作量，难度即成本。
3. **提交**：Widget 把 `{challenge, solution}` 作为 payload
   放进隐藏表单字段（默认名 `altcha`）或按配置发 cookie。
4. **验证**：服务端 `VerifySolution` 校验 HMAC 签名、
   过期时间与派生密钥，结果含 `Verified`、`Expired`、
   `InvalidSignature`、`InvalidSolution`。验证本身无状态，
   成本远低于解题。

YingShield 侧必须自己补的（库不负责）：

- **防重放**：payload 在过期前可重复提交。验证通过后把
  payload 哈希记入已用缓存（TTL 到挑战过期为止），重复
  提交直接拒绝。
- **密钥管理**：`HMACSignatureSecret` 由 YingShield 配置/
  密钥文件注入，禁止硬编码、禁止进仓库；轮换时旧挑战
  自然过期即可。
- **通过凭证**：验证通过后由 YingShield 发自己的签名
  cookie（绑定 zone、IP 段或 UA 指纹、有效期），后续请求
  凭 cookie 放行，与 `internal/challenge` 的裁决衔接。
- **难度策略**：社区版用默认难度预设（保护等级映射 cost）；
  精细难度与自适应升难度为商业版设置。Argon2id/Scrypt
  抗 GPU 更强但耗内存，启用前要在低端手机上实测耗时。

## 4. 单二进制嵌入方案（embed.FS）

集成时（不在本文执行）的文件布局建议：

```text
internal/challenge/
  challenge.go        # 发/验逻辑，调用 altcha-lib-go/v2
  assets/
    altcha.min.js     # 锁定版本的 widget 构建产物
    LICENSE.txt       # ALTCHA MIT 许可证原文，随产物保留
  assets.go           # //go:embed assets/*
```

要点：

- 用 `//go:embed` 把 widget JS 与许可证原文一起编进二进制，
  通过 YingShield 自己的路径（如 `/.yingshield/altcha.js`）
  提供，带版本号路径或内容哈希，响应头设长缓存 immutable。
- Go 库走正常模块依赖（`go.mod` 锁定 v2.5.0），不 vendor
  源码进仓库；`go.sum` 校验完整性。
- Widget 产物更新流程：下载新版 npm 包 → 核许可证未变 →
  替换 `assets/altcha.min.js` → 更新本文与致谢页版本号 →
  跑挑战页端到端测试（发挑战、浏览器解题、验证、防重放）。
- 挑战端点与验证端点只绑 YingShield 自身监听，不新增
  外部请求；全程离线可用，符合自部署定位。

## 5. 致谢与许可证义务（MIT）

MIT 允许商用、修改、再分发（含闭源商业版），义务只有一条：
在软件的副本或主要部分中保留版权声明与许可证原文。具体到
YingShield：

- `THIRD_PARTY_NOTICES.md` 登记：项目名 ALTCHA、作者
  Daniel Regeci / BAU Software s.r.o.、仓库
  https://github.com/altcha-org/altcha 与
  https://github.com/altcha-org/altcha-lib-go 、MIT 许可证、
  使用版本、用途（人机验证 widget 与服务端库）。
- 面板“开源致谢”页面同步展示同一条目。
- Widget 产物旁保留 `LICENSE.txt` 原文并随二进制分发；
  若产物文件头已有版权声明，不得删除。
- 不使用 ALTCHA 的商标做产品背书；widget 自带页脚署名
  默认保留（`hideFooter` 不开启），除非另行取得授权。

## 6. 参考链接

- Widget 仓库：https://github.com/altcha-org/altcha
- Go 库仓库：https://github.com/altcha-org/altcha-lib-go
- Go 库模块：https://pkg.go.dev/github.com/altcha-org/altcha-lib-go/v2
- npm 包：https://www.npmjs.com/package/altcha
- 官网与文档：https://altcha.org
