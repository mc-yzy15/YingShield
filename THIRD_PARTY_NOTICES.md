# Third-Party Notices

YingShield Community Edition references the open-source projects
below. Each project remains under its own license; this file records
attribution as a matter of credit. Licenses were verified against
the upstream repositories on 2026-12-30. YingShield's
human-verification is an original implementation; no third-party
CAPTCHA code is integrated or vendored.

## Referenced (ideas studied, implemented independently)

### ALTCHA

- Author / organization: altcha-org (BAU Software s.r.o.)
- Repository: https://github.com/altcha-org/altcha
- Website: https://altcha.org
- License: MIT
- Referenced for: design reference only — self-hosted
  proof-of-work human-verification design (challenge issuance,
  browser-side solving, server-side verification). YingShield's
  implementation is its own original code; ALTCHA is not integrated
  and none of its code is vendored. No visitor data is sent to any
  third party.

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
