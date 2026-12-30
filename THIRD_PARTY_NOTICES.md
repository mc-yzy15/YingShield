# Third-Party Notices

YingShield Community Edition integrates or references the open-source
projects below. Each project remains under its own license; this file
records attribution as required by those licenses and as a matter of
credit. Licenses were verified against the upstream repositories on
2026-12-30. When a component is integrated, its exact version is
pinned in `go.mod` / release notes and recorded here.

## Integrated

### ALTCHA

- Author / organization: altcha-org (BAU Software s.r.o.)
- Repository: https://github.com/altcha-org/altcha
- Website: https://altcha.org
- License: MIT
- Use in YingShield: human-verification (CAPTCHA) widget and
  server-side proof-of-work challenge issuance/verification,
  self-hosted in-process. No visitor data is sent to any third party.

MIT License terms (summary): permission is granted, free of charge,
to use, copy, modify, merge, publish, distribute, sublicense, and/or
sell copies of the software, subject to including the copyright
notice and permission notice in all copies or substantial portions.
The software is provided "as is", without warranty of any kind. The
full license text ships with the upstream repository and with any
vendored copy of the component.

## Referenced (ideas studied, implemented independently)

### Cap

- Author / organization: tiagozip
- Repository: https://github.com/tiagozip/cap
- License: Apache-2.0
- Referenced for: browser instrumentation checks on top of
  proof of work, `siteverify`-compatible verification API shape,
  site-key management, GPU-resistant proof of work, and adaptive
  challenge difficulty. YingShield's implementations are its own.

### Anubis

- Author / organization: Xe Iaso / Techaro (TecharoHQ)
- Repository: https://github.com/TecharoHQ/anubis
- License: MIT
- Referenced for: whole-site proof-of-work challenge page mechanism
  (SHA-256 challenge, signed cookie after solving) against AI
  crawlers. YingShield does not use Anubis branding or mascot
  artwork, which remain Techaro's.

## Not used

For the record, these were evaluated and deliberately not adopted:

- mCaptcha (https://github.com/mcaptcha/mcaptcha, AGPL-3.0):
  copyleft would contaminate the closed commercial modules.
- PrivateCaptcha (PolyForm Noncommercial): commercial use is not
  free under its license.
- Friendly Captcha: verification is a hosted service, not fully
  self-hostable.

## Original WAF code

YingShield contains no code, assets, or branding from the original
WAF (biubo / biubo-rust), which served only as a predecessor learning
product and reference for feature ideas and architecture lessons.
