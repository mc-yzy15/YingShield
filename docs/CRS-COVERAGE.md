# OWASP CRS 覆盖面与社区版筛选建议

> 本文筛选建议是调研快照；实际 149 条收录与排除以
> [CRS 导入报告](CRS-IMPORT-REPORT.md) 为准。

日期：2026-12-30。本文调研 OWASP Core Rule Set（CRS）4.x 的
规则家族结构、偏执等级（Paranoia Level, PL）分布与误报热点，
为瀛盾社区版默认规则集的筛选提供依据。**不复制任何 CRS 规则
原文、正则或签名**；只描述分类与机制。CRS 许可证为
Apache-2.0（见 `docs/RULESET-RESEARCH.md` 的核实记录），引入时
须登记 `THIRD_PARTY_NOTICES.md` 与面板致谢页。

定位前提（Smith 定）：规则以 OWASP CRS 为底座；社区版默认
规则集做筛选，只给高置信、低误杀子集——任何人的任何网站都
应该能被保护，默认装上不能把站打挂。PL 如何映射到商业分档
尚未定，本文不预设结论，只给筛选依据。

## 1. 规则家族总览（REQUEST-9xx）

CRS 按攻击类别分文件，规则 ID 前三位即家族号。请求侧家族
（CRS 4.x；个别文件随版本增减，如 CRS 3 的 IP 信誉 910、
DoS 912 在 4.x 已移除，DoS 交给引擎/限流层）：

| 家族 | 文件 | 覆盖内容 | 主要阶段 |
| --- | --- | --- | --- |
| 900 | EXCLUSION-RULES-BEFORE-CRS | 用户在 CRS 前置的排除规则（模板，非检测） | 1/2 |
| 901 | INITIALIZATION | 初始化：PL、评分阈值、变量与默认值 | 1 |
| 903 | 应用排除包（WordPress/Drupal/Nextcloud/DokuWiki/cPanel 等） | 已知应用的误报排除预设 | 1/2 |
| 905 | COMMON-EXCEPTIONS | 通用误报例外（静态资源、健康检查类形态） | 1/2 |
| 911 | METHOD-ENFORCEMENT | HTTP 方法白名单强制 | 1 |
| 913 | SCANNER-DETECTION | 扫描器/爬虫 UA 与特征识别 | 1（部分 2） |
| 920 | PROTOCOL-ENFORCEMENT | 协议合规：请求行/头格式、Content-Length、编码、参数数量与长度上限等 | 1 为主，部分 2 |
| 921 | PROTOCOL-ATTACK | 协议攻击：请求走私、响应拆分、头注入、XXE 类形态 | 1/2 |
| 922 | MULTIPART-ATTACK | multipart 解析攻击：边界混淆、畸形 part、上传绕过 | 2 |
| 930 | APPLICATION-ATTACK-LFI | 本地文件包含与路径遍历、敏感文件访问 | 2（URI 部分可在 1） |
| 931 | APPLICATION-ATTACK-RFI | 远程文件包含、SSRF 类 URL 参数形态 | 2 |
| 932 | APPLICATION-ATTACK-RCE | 远程命令执行：Unix/Windows shell、PowerShell 形态 | 2 |
| 933 | APPLICATION-ATTACK-PHP | PHP 注入：函数名、变量、代码片段形态 | 2 |
| 934 | APPLICATION-ATTACK-GENERIC | 通用应用攻击：Node.js、SSRF、模板/表达式注入等跨栈形态 | 2 |
| 941 | APPLICATION-ATTACK-XSS | 跨站脚本：标签、事件属性、JS 混淆形态 | 2 |
| 942 | APPLICATION-ATTACK-SQLI | SQL 注入：含 libinjection 式指纹与正则两类 | 2 |
| 943 | APPLICATION-ATTACK-SESSION-FIXATION | 会话固定：URL/参数中携带 session id 形态 | 1/2 |
| 944 | APPLICATION-ATTACK-JAVA | Java 攻击：反序列化 gadget、OGNL/Struts、Log4Shell 类形态 | 2（头向量在 1） |
| 949 | BLOCKING-EVALUATION | 入站异常评分汇总与拦截裁决（非检测） | 2 末 |

响应侧为 95x 家族（数据泄露、错误信息、WebShell 回显）加
959 出站裁决、980 相关性日志。本文只讨论请求侧；响应侧
社区版默认不做（见第 4 节）。

阶段语义（ModSecurity/Coraza 五阶段）：phase 1 只有请求行与
头，phase 2 才有解析后的请求体参数。对瀛盾的含义：911/913/
920/921 的头侧规则可在读 body 前廉价裁决；93x/94x 注入类
必须等请求体检查扩进 `core.RequestContext` 后才完整，当前
只能覆盖 URI/query/头/cookie 向量，body 向量是已知缺口。

评分机制：单条命中不直接拦截，按严重度累分（critical 5 /
error 4 / warning 3 / notice 2），949 在 phase 2 末按入站
阈值（默认 5）裁决。PL 决定启用多少规则，阈值决定多少分
拦截，两旋钮独立；CRS 4 另有 detection PL，高等级规则可
只记录不计入拦截分。

## 2. PL 分布的定性图景

精确到每家族的规则计数随版本变化，本文不编造数字，只给定性
分布（依据 CRS 官方 PL 文档与 FAQ）：

- **PL1**：每家族都有 PL1 规则，是“基线安全、极少误报、
  适合所有站点”的子集。注入家族（941/942）PL1 以高置信
  指纹/强特征为主；协议家族 PL1 以明确畸形为主。官方明确
  PL1 出现误报应向项目报告，即 PL1 的设计目标是近零误报。
- **PL2**：增量集中在 941/942 的正则类注入规则、932/933 的
  关键词扩展、920 的更严协议约束。官方承认 PL2 预期出现
  误报、需要写排除规则；部分 PL2 规则正是 CRS 2.x 默认、
  因误报投诉在 3.x 降到 PL2 的。
- **PL3/PL4**：更专门的攻击形态与更宽的关键词表（933/934/
  944 的长尾、941 混淆类），误报被官方视为预期内，面向
  网银级/核心资产且有专人调优的部署。
- 严格兄弟规则（stricter siblings）是常见模式：同一攻击
  PL1 一条保守规则、PL2/PL3 一条更严规则叠加。筛选时按
  规则取舍而非整家族开关，才能保留 PL1 的保守版本。

## 3. 已知误报热点

按家族与触发形态归纳（多来源一致：CRS 官方文档、托管 WAF
调优指南、WordPress 误报案例）：

| 热点 | 典型合法流量 | 说明 |
| --- | --- | --- |
| 941 XSS | 富文本编辑器提交 HTML、CMS 文章/评论含标签与脚本示例、代码教程 | 误报第一大户；编辑器保存即“HTML 注入”形态 |
| 942 SQLi | 搜索框、评论中的引号与注释符、含 SQL 关键词的正文、长 token/cookie、GraphQL 查询 | 关键词类规则对自然语言不友好 |
| 920 协议 | 非常规但合法的头、超长 cookie、大量参数的表单、缺 Accept 的 API 客户端、大文件上传 | 协议“洁癖”与真实客户端多样性冲突 |
| 932 RCE | cookie/随机串中偶然的 shell 形子串、自由文本中的管道符、PowerShell 运维文档 | 随机串碰撞是 WordPress 后台常见误报 |
| 933 PHP | 主题/插件文件编辑器提交真实 PHP、代码片段表单、cookie 名含函数名形态 | CMS 后台合法发送代码 |
| 930/931 文件包含 | 参数里合法的文件路径、URL 预览/webhook/导入工具传 URL | 与 SSRF 形态同构，需按端点排除 |
| 934 通用/SSRF | webhook、URL 抓取类功能、表达式形模板内容 | 功能本身即“让服务器取 URL” |
| 922 multipart | 大文件/归档上传、非浏览器客户端的 multipart 实现差异 | 解析严格度与客户端实现方差 |
| 913 扫描器 | 正常爬虫、监控探活、API 客户端非常规 UA | 识别本身不等于处置，应联动行为链而非直接拦 |
| 943 会话固定 | 旧式应用 URL 带 session id、第三方回跳链接 | 存量应用形态，非攻击 |
| 903 应用排除包 | WordPress/Drupal 等后台与 REST API | CRS 官方为此维护整包排除，说明通用规则与 CMS 后台天然冲突 |

共同教训：误报处置靠**窄排除**（规则 ID + 路径 + 参数），
不是关家族；949 裁决规则本身不是误报源，调它等于拆评分。
社区版没有精细排除编辑（商业功能），所以默认子集必须比
“PL1 全量”再保守一档，并把 903 式应用排除做成粗粒度
预设开关（如“WordPress 站点”一键预设），否则 CMS 用户
第一天就关 WAF。

## 4. 社区版默认筛选建议

原则：高置信、低误杀、默认开；低置信信号只记录喂行为链
评分，不单独处置（对应 CRS detection PL 思想）。按家族：

**默认启用（拦截评分）**

- 911 方法强制：方法白名单误报面小，收益明确。
- 920/921 协议类 PL1 强畸形子集：走私、拆分、非法编码、
  空字节、畸形 Content-Length 等无合法形态的规则；长度/
  数量上限类放宽或只记录（大表单/长 cookie 是合法常态）。
- 930 LFI/遍历 PL1：敏感文件与遍历形态高置信，与瀛盾
  现有原创规则同向，合并去重。
- 932/933/934/944 的 PL1 高置信子集：明确命令执行、
  Log4Shell 类、反序列化 gadget 类形态；关键词长尾不进
  默认集。
- 941/942 PL1 指纹类：libinjection 式 SQLi 指纹与强 XSS
  形态进默认集；宽泛关键词/正则类降为只记录。
- 905 通用例外与 903 应用排除预设：作为默认集的一部分
  一起发，预设粗粒度开关，不暴露逐条编辑。

**只记录不拦截（喂行为链）**

- 913 扫描器识别：打标加分，处置交给行为链与挑战联动，
  不因 UA 单独拦截。
- 941/942 宽泛关键词、920 长度类、943 会话固定形态：
  累分信号，多信号叠加才处置。

**默认不启用**

- PL2 及以上规则整体：等真实流量误报数据与排除能力
  就绪后再议启用方式（分档归属未定，见文首）。
- 922 multipart 严格子集：上传是高频合法功能，先只启用
  明确畸形形态，严格解析类观察后再开。
- 响应侧 95x：需要响应体检查与出站评分，社区版默认
  不做；商业版或后续版本。
- 901/949 不是规则内容而是机制：瀛盾以自有 pipeline
  评分与阈值预设实现对应语义，不照搬变量体系。

**筛选流程要求**：逐条规则登记来源家族、PL、严重度、
默认动作（拦截评分/只记录/不启用）与误报说明；新规则先
观察期只记录，看命中分布再转拦截；正常流量回归语料必须
覆盖富文本、文件上传、搜索评论、base64/JWT、webhook
回调、WordPress 后台六类热点形态，零新增拦截才发布。

## 5. 来源

- CRS 官方 PL 文档：https://coreruleset.github.io/documentation/2-how-crs-works/2-2-paranoia_levels/index.html
- CRS 官方 FAQ（PL 选择与误报）：https://coreruleset.org/faq/
- CRS 官方 PL 实践：https://coreruleset.org/20211028/working-with-paranoia-levels/
- CRS 异常评分文档：https://coreruleset.github.io/documentation/2-how-crs-works/2-1-anomaly_scoring/index.html
- CRS 仓库（家族文件清单）：https://github.com/coreruleset/coreruleset/issues/4480
- WordPress 后台误报家族分布：https://dealinweb.com/modsecurity-wordpress-false-positives/
- 托管 WAF 误报调优（941/942/930/920 热点）：https://vmpsecurity.com/waf-blocking-legitimate-users-fix-false-positives/
- Azure WAF CRS 误报处置：https://hubdatai.com/posts/application-gateway-waf-blocks-legitimate-requests-403/
