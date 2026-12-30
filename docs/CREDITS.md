# 开源致谢 / Credits

瀛盾站在开源社区的肩膀上。以下项目被整合进瀛盾，或在功能与机制
上被参照。我们把作者和仓库挂出来，是因为用了人家的成果，就该
让人家被看见。

YingShield builds on open-source work. The projects below are
integrated into YingShield or referenced in its design. We credit
their authors and repositories here, and in the product panel's
credits page.

## 整合使用 / Integrated

### ALTCHA

- 作者 / 组织：altcha-org（BAU Software s.r.o.）
- 仓库：https://github.com/altcha-org/altcha
- 官网：https://altcha.org
- 许可证：MIT
- 在瀛盾中的用途：人机验证组件与服务端工作量证明挑战的
  发放/校验，完全自部署，访客数据不经过任何第三方。

## 功能参照 / Feature reference

### Cap

- 作者 / 组织：tiagozip
- 仓库：https://github.com/tiagozip/cap
- 许可证：Apache-2.0
- 参照点：工作量证明之上的浏览器环境检测、`siteverify`
  兼容验证接口、站点密钥管理、抗 GPU 的工作量证明、
  挑战难度自适应。瀛盾的实现为自行编写。

## 机制参照 / Mechanism reference

### Anubis

- 作者 / 组织：Xe Iaso / Techaro（TecharoHQ）
- 仓库：https://github.com/TecharoHQ/anubis
- 许可证：MIT
- 参照点：全站工作量证明挑战页机制（SHA-256 挑战、
  解题后签名 cookie），用于抵御 AI 爬虫。瀛盾不使用
  Anubis 的品牌与吉祥物形象。

## 说明

- 许可证明细与声明见仓库根目录
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)。
- 瀛盾不包含原 WAF（biubo / biubo-rust）的任何代码、素材
  或品牌；它只是前置学习产品与参照对象。
