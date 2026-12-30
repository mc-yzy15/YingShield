# CRS 导入报告

上游：OWASP Core Rule Set **4.32.0**（2026-12-22 发布，Apache-2.0，
coreruleset/coreruleset），经 `tools/crs-fetch` 钉版下载并校验 SHA-256，
由 `tools/crs-import` 按 `docs/CRS-STRATEGY.md` 筛选转换。筛选/转换是
相对上游的修改，已在此标注；内置子集不是完整 CRS。

- 解析的顶层规则：401（chain 子规则 69）
- 进入社区版默认子集：**124**
- 排除：277（逐条原因见下）
- 解析器不支持构造：1105 处

## 按文件收录

| 文件 | 收录 | 总数 |
|---|---:|---:|
| REQUEST-911-METHOD-ENFORCEMENT.conf | 0 | 9 |
| REQUEST-913-SCANNER-DETECTION.conf | 1 | 9 |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 21 | 68 |
| REQUEST-921-PROTOCOL-ATTACK.conf | 10 | 27 |
| REQUEST-922-MULTIPART-ATTACK.conf | 0 | 7 |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 2 | 14 |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 3 | 13 |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 19 | 57 |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 12 | 29 |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 8 | 22 |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 24 | 42 |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 18 | 71 |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 2 | 11 |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 4 | 22 |

## 不支持构造统计

- action ctl：3
- action logdata：275
- action ver：401
- directive SecAction：1
- directive SecMarker：14
- operator @detectSQLi：2
- operator @detectXSS：2
- operator @validateByteRange：6
- operator @validateUrlEncoding：1
- operator @validateUtf8Encoding：1
- transformation t:escapeSeqDecode：7
- transformation t:removeCommentsChar：2
- variable ARGS_COMBINED_SIZE：1
- variable FILES_COMBINED_SIZE：1
- variable MATCHED_VAR：3
- variable MATCHED_VARS：13
- variable MULTIPART_PART_HEADERS：6
- variable REQBODY_PROCESSOR：3
- variable REQUEST_BODY_LENGTH：1
- variable REQUEST_URI_RAW：7
- variable XML：355

## 排除清单（逐条）

| 文件 | 规则 ID | 原因 |
|---|---|---|
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911011 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911012 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911100 | convert: chain child: macro expansion in operator argument |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911013 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911014 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911015 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911016 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911017 | filter: severity  below CE default floor |
| REQUEST-911-METHOD-ENFORCEMENT.conf | 911018 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913011 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913012 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913013 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913014 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913015 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913016 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913017 | filter: severity  below CE default floor |
| REQUEST-913-SCANNER-DETECTION.conf | 913018 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920011 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920012 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920120 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920190 | convert: chain child: macro expansion in operator argument |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920250 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920270 | convert: operator @validateByteRange not supported by engine |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920310 | filter: severity NOTICE below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920311 | filter: severity NOTICE below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920330 | filter: severity NOTICE below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920380 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920360 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920370 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920390 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920400 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920410 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920420 | convert: chain child: macro expansion in operator argument |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920480 | convert: chain child: macro expansion in operator argument |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920640 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920430 | convert: chain child: macro expansion in operator argument |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920440 | convert: no supported positive variables |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920450 | convert: chain child: macro expansion in operator argument |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920539 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920013 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920014 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920200 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920201 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920230 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920271 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920320 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920121 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920451 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920240 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920650 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920015 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920016 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920272 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920300 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920490 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920510 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920521 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920017 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920018 | filter: severity  below CE default floor |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920202 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920273 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920274 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920275 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-920-PROTOCOL-ENFORCEMENT.conf | 920460 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921011 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921012 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921290 | convert: transformation t:hexEncode not supported by engine |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921250 | convert: no supported positive variables |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921013 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921014 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921151 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921422 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921015 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921016 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921230 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921170 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921180 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921210 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921017 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921018 | filter: severity  below CE default floor |
| REQUEST-921-PROTOCOL-ATTACK.conf | 921220 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-922-MULTIPART-ATTACK.conf | 922160 | filter: severity  below CE default floor |
| REQUEST-922-MULTIPART-ATTACK.conf | 922100 | convert: no supported positive variables |
| REQUEST-922-MULTIPART-ATTACK.conf | 922140 | filter: severity  below CE default floor |
| REQUEST-922-MULTIPART-ATTACK.conf | 922150 | filter: severity  below CE default floor |
| REQUEST-922-MULTIPART-ATTACK.conf | 922110 | convert: no supported positive variables |
| REQUEST-922-MULTIPART-ATTACK.conf | 922120 | convert: no supported positive variables |
| REQUEST-922-MULTIPART-ATTACK.conf | 922130 | convert: no supported positive variables |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930011 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930012 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930120 | convert: transformation t:normalizePathWin not supported by engine |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930130 | convert: transformation t:normalizePathWin not supported by engine |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930140 | convert: transformation t:normalizePathWin not supported by engine |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930013 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930014 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930121 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930015 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930016 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930017 | filter: severity  below CE default floor |
| REQUEST-930-APPLICATION-ATTACK-LFI.conf | 930018 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931011 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931012 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931013 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931014 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931130 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931131 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931015 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931016 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931017 | filter: severity  below CE default floor |
| REQUEST-931-APPLICATION-ATTACK-RFI.conf | 931018 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932011 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932012 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932013 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932014 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932371 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932231 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932131 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932200 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932205 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932206 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932207 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932220 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932240 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932281 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932210 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932300 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932310 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932320 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932236 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932239 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932161 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932390 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932015 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932016 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932232 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932237 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932238 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932400 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932290 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932190 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932350 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932301 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932311 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932321 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932331 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932271 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932017 | filter: severity  below CE default floor |
| REQUEST-932-APPLICATION-ATTACK-RCE.conf | 932018 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933011 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933012 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933150 | convert: chain child: no supported positive variables |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933013 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933014 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933151 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933152 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933153 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933015 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933016 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933131 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933161 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933111 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933190 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933211 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933017 | filter: severity  below CE default floor |
| REQUEST-933-APPLICATION-ATTACK-PHP.conf | 933018 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934011 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934012 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934013 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934014 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934101 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934120 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934140 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934180 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934220 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934015 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934016 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934210 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934017 | filter: severity  below CE default floor |
| REQUEST-934-APPLICATION-ATTACK-GENERIC.conf | 934018 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941011 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941012 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941010 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941100 | convert: operator @detectXSS not supported by engine |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941310 | convert: chain child: no supported positive variables |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941013 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941014 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941101 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941150 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941181 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941320 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941330 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941340 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941380 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941015 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941016 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941017 | filter: severity  below CE default floor |
| REQUEST-941-APPLICATION-ATTACK-XSS.conf | 941018 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942011 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942012 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942100 | convert: operator @detectSQLi not supported by engine |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942190 | convert: transformation t:removeCommentsChar not supported by engine |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942570 | convert: transformation t:removeCommentsChar not supported by engine |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942013 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942014 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942120 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942130 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942133 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942131 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942134 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942150 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942180 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942200 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942210 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942260 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942300 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942310 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942330 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942340 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942361 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942362 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942370 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942380 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942390 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942400 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942410 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942470 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942480 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942430 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942440 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942450 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942510 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942520 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942521 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942522 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942101 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942152 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942321 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942015 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942016 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942251 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942490 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942420 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942431 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942460 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942511 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942530 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942017 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942018 | filter: severity  below CE default floor |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942421 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-942-APPLICATION-ATTACK-SQLI.conf | 942432 | filter: paranoia-level/4 above CE default baseline |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943011 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943012 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943110 | convert: chain child: chain child: macro expansion in operator argument |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943013 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943014 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943015 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943016 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943017 | filter: severity  below CE default floor |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf | 943018 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944011 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944012 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944110 | convert: chain child: no supported positive variables |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944120 | convert: chain child: no supported positive variables |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944013 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944014 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944151 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944200 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944210 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944240 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944250 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944260 | filter: paranoia-level/2 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944015 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944016 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944300 | filter: paranoia-level/3 above CE default baseline |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944017 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944018 | filter: severity  below CE default floor |
| REQUEST-944-APPLICATION-ATTACK-JAVA.conf | 944152 | filter: paranoia-level/4 above CE default baseline |

## 语料复测（2026-12-30，tests/crs 63 攻击 + 62 合法）

- CRS 子集单独：直接拦截 29/63（46.0%），仅计分 24（多为单条
  critical=50 分，需叠加行为链或第二信号才处置，符合
  CRS-STRATEGY §5 映射），完全漏检 10；合法误报 0/62。
- 原创规则 + CRS 子集（cmd 实际接线）：直接拦截 42/63（66.7%），
  仅计分 17，完全漏检 4；合法误报 0/62，且合法流量最高分低于
  medium 挑战阈值 60。
- 对比基线：仅原创手写规则时检出 38.1%、误报 0%。
- 已知漏检含 open redirect、rce newline/semicolon、xxe body 等，
  属 PL1 子集与 @detectSQLi/@detectXSS 未整合的预期缺口，
  不宣称完整 CRS 覆盖。
