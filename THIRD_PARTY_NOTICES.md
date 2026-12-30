# Third-Party Notices

YingShield Community Edition uses and references the open-source
projects below. Each project remains under its own license; this
file records attribution and the obligations that come with it.
Licenses were verified against the upstream repositories on
2026-12-30. YingShield's human-verification is an original
implementation; no third-party CAPTCHA code is integrated or
vendored.

## Used (ruleset base)

### OWASP CRS (Core Rule Set)

- Author / organization: OWASP Foundation / CRS project
  (Copyright (c) 2006-2020 Trustwave and contributors;
  Copyright (c) 2021-2026 CRS project)
- Repository: https://github.com/coreruleset/coreruleset
- Website: https://coreruleset.org
- Version: 4.32.0 (released 2026-12-22)
- License: Apache-2.0
- Used as: the base of YingShield's detection ruleset. Rules are
  imported/converted from OWASP CRS 4.32.0 into YingShield's rule
  format, and the filtering/conversion is marked as a change from
  upstream. The Community Edition default ruleset is a filtered,
  high-confidence subset of CRS, selected so any website can be
  protected by default without breakage; it is not the full CRS.
- Attribution obligations (Apache-2.0): retain the CRS copyright
  and attribution notices; include a copy of the Apache License
  2.0 with any distribution that contains CRS-derived rules;
  reproduce the contents of any upstream NOTICE file that
  accompanies the CRS material used; mark converted/filtered rules
  as changed from upstream; do not use OWASP/CRS trademarks to
  endorse YingShield. The bundled ruleset is based on CRS 4.32.0
  (released 2026-12-22); the exact CRS version imported must be
  re-pinned and recorded here (and in release notes) whenever the
  bundled ruleset is updated.
- License text locations: `third_party/crs/LICENSE` and
  `internal/crsdata/LICENSE.crs` in the source tree (Apache-2.0
  full text); in the release tarball as `Apache-2.0.txt`,
  alongside YingShield's own AGPL-3.0 `LICENSE` and this file
  (`THIRD_PARTY_NOTICES.md`); in the Docker image,
  `/usr/local/share/doc/yingshield/Apache-2.0.txt`, alongside
  YingShield's own AGPL-3.0 `LICENSE`, this file
  (`THIRD_PARTY_NOTICES.md`) and `CREDITS.md` in the same
  directory.
- NOTICE check: the fetched upstream CRS 4.32.0 package contains
  no NOTICE file (checked 2026-12-30), so there is currently no
  upstream NOTICE content to reproduce. Re-check for a NOTICE
  file on every CRS upgrade; if one appears, reproduce its
  contents here and in the image.

## Used (libraries)

### golang.org/x/crypto (acme/autocert), x/net, x/text

- Author / organization: The Go Authors / Go project
  (Copyright 2009 The Go Authors)
- Repositories: https://github.com/golang/crypto,
  https://github.com/golang/net, https://github.com/golang/text
- Versions: x/crypto v0.62.0, x/net v0.65.0 and x/text v0.45.0
  (pinned in go.mod; x/net and x/text are transitive dependencies
  of x/crypto/acme)
- License: BSD-3-Clause (each module)
- Used as: `golang.org/x/crypto/acme` + `acme/autocert` implement
  the ACME protocol client for certificate issuance/renewal from
  Let's Encrypt / ZeroSSL (`internal/certmgr`). BSD-3-Clause
  attribution: retain the copyright notice, license conditions
  and disclaimer in redistributions; do not use the Go project's
  name to endorse YingShield.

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

## Used (opt-in build tag only)

### Inference engine: onnxruntime_go + ONNX Runtime

- Authors / organizations: yalue (Nathan Otterness, Go binding);
  Microsoft (ONNX Runtime)
- Repositories: https://github.com/yalue/onnxruntime_go and
  https://github.com/microsoft/onnxruntime
- Licenses: MIT (binding; Copyright (c) 2023 Nathan Otterness)
  and MIT (ONNX Runtime; Copyright (c) Microsoft Corporation)
- Used as: the local-model inference engine code is integrated
  in `internal/localmodel/engine_ort.go` behind the opt-in build
  tag `yingshield_ort`, verified against onnxruntime_go v1.38.1
  with ONNX Runtime 1.31.0 headers (see
  `internal/localmodel/ENGINE.md`). It is not in `go.mod` and the
  default `CGO_ENABLED=0` build contains none of it; a builder
  opting in adds the require explicitly. Tag builds require cgo
  and a version-matched `libonnxruntime` shared library shipped
  beside the binary together with its MIT license text and ONNX
  Runtime's `ThirdPartyNotices.txt`; the library is never
  embedded or downloaded silently. Until a runnable model
  artifact is pinned (see below), the default build reports the
  engine as unavailable and falls back honestly. Pure-Go
  alternatives (knights-analytics/hugot + GoMLX, both
  Apache-2.0) remain a fallback candidate; neither is integrated.

## Candidates (not integrated, not enabled)

The model entries below are recorded for attribution planning
only. Neither model is integrated, vendored, downloaded, or
enabled in the current build: no model file ships in the binary
or the Docker image, and the local-model path currently runs a
labelled heuristic fallback. Listing a candidate here does not
mean it is used; each entry states the conditions that must be
met before it may be enabled, at which point it moves to a
"Used" section above with its pinned artifact and license text
shipped alongside.

### Local model candidate: xxhama/bert-base-uncased-webattack

- Author / organization: xxhama (Hugging Face)
- Repository: https://huggingface.co/xxhama/bert-base-uncased-webattack
- License: Apache-2.0, as declared in the model-card metadata;
  the declared base model google-bert/bert-base-uncased is
  likewise Apache-2.0. The upstream repository contains no
  LICENSE or NOTICE file of its own, so any redistribution must
  ship the Apache-2.0 text and attribution ourselves; the
  training-data sources listed on the card (ODC-By, CC-BY-4.0,
  Apache-2.0 and MIT terms) must likewise be attributed here
  before any distribution.
- Candidate role: default local classifier — BERT-class
  (~110M parameters) sequence classifier, run synchronously on
  CPU within a one-core budget for requests escalated by the
  rules layer, via an ONNX export produced from the pinned
  upstream weights (upstream publishes no ONNX file).
- Status / enabling conditions: the upstream snapshot is pinned
  (revision `856ac73d78af600ec8005e5c6e52caedb6379484`, verified
  2026-12-30; complete file manifest with sizes and SHA-256 in
  `internal/modeldl` `DefaultClassifierPin`; 438,918,408 bytes
  total, FP32 `model.safetensors` the only weights file). On
  2026-12-31 we exported the pinned weights to ONNX ourselves
  (`scripts/export-bert-onnx.py`) with INT8 dynamic quantization;
  the artifact is pinned in `internal/modeldl` (181,454,871 bytes,
  SHA256 0f46ae7f…b8fa04) and verified end-to-end through the Go
  engine. It is not hosted at a public URL yet, so download stays
  fail-closed; operators place it manually, hash-verified, and it
  is never embedded in the binary/image or fetched silently.
  Measured resources: ~181 MB download, ~320 MB memory, ~40 ms
  per inference at seq 64 on one thread. Non-commercial-license
  models are excluded outright.

### Local model candidate: Qwen2.5-0.5B-Instruct (GGUF)

- Author / organization: Qwen (Alibaba Cloud)
- Repository: https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF
- License: Apache-2.0 (to be re-verified against the exact
  pinned checkpoint card before enabling)
- Candidate role: optional second opinion only — asynchronous
  re-check of sampled/escalated traffic, never on the synchronous
  request path. Qwen3-0.6B (GGUF, Apache-2.0) is an alternate of
  the same class; at most one of the two would be adopted, after
  a measured comparison.
- Status / enabling conditions: candidate registered in code but
  not pinned and not downloaded by default. Enabling requires
  the same pinning, checksum, opt-in download, and license
  re-verification as above, plus a separate GGUF engine decision
  (llama.cpp family); no GGUF engine is integrated either.

## Geolocation data sources (attack map)

Offline first: the default provider reads an operator-supplied
DB-IP Lite country CSV locally; no IP leaves the machine and the
database is neither bundled nor auto-downloaded. Online providers
are explicit operator opt-ins; YingShield ships no built-in key.

- DB-IP Lite (IP to Country Lite): DB-IP, CC BY 4.0, commercial
  use allowed with attribution (the panel attack map carries the
  DB-IP credit link). https://db-ip.com/db/download/ip-to-country-lite
- IPinfo Lite: IPinfo, CC BY-SA 4.0, commercial use allowed with
  attribution, unlimited requests, operator's own free token.
  https://ipinfo.io/lite
- FreeIPAPI: free plan allows commercial use, no account,
  60 requests/minute, HTTPS. https://freeipapi.com
- dklyIPdatabase: operator's own API key only.
  https://ipinfo.dkly.net

Evaluated and not adopted: ip-api.com (free endpoint is
HTTP-only and prohibits commercial use), ipapi.co (free tier is
a trial, not production), MaxMind GeoLite2 as the offline
default (account required, redistribution restricted).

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
