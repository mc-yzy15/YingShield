# YingShield-瀛盾

[English](README.md) | [简体中文](README-ZH.md)

**A self-hosted, open-source WAF that defends your assets against
AI-automated probing, scanning, and attacks.**

AI is being used to automate probing, scanning, and attacks against
websites, servers, APIs, admin panels, and cloud resources,
especially via 0-day vulnerabilities. Traditional WAFs rely on
static rules; a 0-day is not in the ruleset, and by the time a rule
ships, the asset may already be breached.

YingShield watches the **behavior chain**: an AI agent observes
responses, adjusts its next move, keeps probing admin panels and
APIs, enumerates permissions, and hunts for an exploitation path
through an unknown vulnerability. Linked together, those actions
have a recognizable shape. YingShield aims to identify and break
that chain before the exploit lands, instead of waiting for a
single rule to match. AI API key probing, quota abuse, and
registration abuse are one scenario, not the main purpose.

This README describes what YingShield is and where it is headed;
the [status table](#status-v01) states honestly how far each item
has gotten. When they differ, trust the status table for what
works today.

## Features

- **Built against AI-automated penetration testing**: an attacker
  probing, mutating, and bypassing with an AI agent should not get
  through just because no static rule matched (for example an XSS
  variant no ruleset has seen)
- **API endpoint inventory**: import an OpenAPI description and
  learn endpoints actually called from real traffic, including
  undocumented shadow APIs; requests outside the inventory are not
  trusted by default
- **Request classification**: static assets (HTML/CSS/JS) pass by
  default; known APIs are checked against the inventory and the
  rules; unknown, API-shaped, or otherwise weird requests escalate
  to stronger checks, including the AI inspection module
- **Local AI inspection**: a downloadable local small model
  (CPU inference, request data never leaves your server) is the
  design; see the status table for how far this has gotten
- **Rules based on the OWASP CRS**: the default ruleset is a
  filtered, high-confidence subset of the Core Rule Set plus
  original rules, so any website can be protected out of the box
  without default rules breaking it; signed rule updates with fast
  virtual patching for 0-days are the goal
- **Original proof-of-work human verification**, fully self-hosted,
  so visitor data is never handed to a third-party verification
  service; ALTCHA, Cap, and Anubis are design references only (see
  [credits](docs/CREDITS.md)), their code is not integrated
- **Reverse proxy** in Go: routes by Host to upstreams, with
  behavior-chain scoring, rate limiting, an event log, and a
  management panel; the result is a single self-hosted binary
- **Scope**: protects 1 zone (a registrable domain and its
  subdomains) with up to 10 hostnames under it. Over-limit
  creations (new zone / new site / wildcard) are rejected
  individually with a warning; already protected hostnames never
  go bare because of a limit
- **Coarse presets**: protection levels (low / medium / high /
  under attack) and switches, with defaults tuned by us

## Install from source

YingShield is distributed as source only: no prebuilt binaries and
no official prebuilt image are provided — you download the source
and compile and install it yourself. You need a Go toolchain
matching `go.mod` (currently Go 1.27; `go.mod` is authoritative).

- **Mainline branch**: major versions and hotfixes land here
  directly. Build from mainline for normal use
- **Development branch**: beta / test versions. Check it out and
  compile it the same way to try it; expect breakage, and do not
  run it as your only line of defense

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
# mainline is checked out by default; for beta/test versions,
# check out the development branch instead, then build:
go build -o yingshield ./cmd/yingshield
# or: make build   # produces bin/yingshield
```

Or build your own Docker image from the repository `Dockerfile`:

```sh
docker build -t yingshield:local .
```

## Quickstart

Write a config file `yingshield.json` (see
[Configuration](#configuration)), then run:

```sh
./yingshield -config yingshield.json
```

- The proxy listens on `listen` (default `:8080`); point the
  traffic of the domains you protect at it. Hosts not listed in
  `sites` currently get 404
- The management panel listens on `panel_listen` (default
  `127.0.0.1:8081`); open `http://127.0.0.1:8081/` for stats and
  recent events, `/credits` is the open-source credits page. Set
  `panel_token` before moving `panel_listen` off loopback
- Without `-config` and with no `yingshield.json` in the current
  directory, YingShield starts with default config (no protected
  sites); explicitly naming a nonexistent config file is an error

## Configuration

Fields match the `internal/config` schema; unknown fields are
rejected.

```json
{
  "listen": ":8080",
  "panel_listen": "127.0.0.1:8081",
  "level": "medium",
  "challenge_secret": "change-me-at-least-16-chars",
  "zones": [
    {
      "zone": "example.com",
      "sites": [
        { "host": "example.com", "upstream": "http://127.0.0.1:3000" },
        { "host": "www.example.com", "upstream": "http://127.0.0.1:3000" }
      ]
    }
  ]
}
```

- `level`: `low` / `medium` / `high` / `under_attack`
- `ruleset`: `filtered` (default: CRS filtered subset + original
  rules) or `off`
- `body_inspect_limit_kb`: request-body inspection cap (default
  64, max 1024)
- `challenge_secret`: at least 16 characters; if omitted, an
  ephemeral secret is generated and verified cookies stop working
  after a restart
- `panel_token`: bearer token for the management panel; set it
  before exposing `panel_listen` beyond loopback

## Documentation

- [Roadmap](ROADMAP.md) ·
  [Deployment](docs/DEPLOYMENT.md) ·
  [AI deployment](docs/DEPLOYMENT-AI.md) ·
  [Branching](docs/BRANCHING.md) ·
  [Development](docs/DEVELOPMENT.md) ·
  [Contributing](CONTRIBUTING.md)
- [AI defense](docs/AI-DEFENSE.md) ·
  [AI pentest threat model](docs/THREAT-MODEL-AI-PENTEST.md) ·
  [Threat model](docs/THREAT-MODEL.md) ·
  [Endpoint protection](docs/ENDPOINT-PROTECTION.md) ·
  [Model selection](docs/MODEL-SELECTION.md)
- [CRS strategy](docs/CRS-STRATEGY.md) ·
  [CRS coverage](docs/CRS-COVERAGE.md) ·
  [CRS import report](docs/CRS-IMPORT-REPORT.md) ·
  [Ruleset research](docs/RULESET-RESEARCH.md) ·
  [Rule update channel](docs/RULE-UPDATE-CHANNEL.md)
- [Challenge design](docs/CHALLENGE-DESIGN.md) ·
  [Hardening](docs/HARDENING.md) ·
  [Security](docs/SECURITY.md) ·
  [Credits](docs/CREDITS.md)

## Status (v0.1)

Early development (v0.1 skeleton), not production-ready yet.
✅ implemented / 🚧 in progress / 📋 planned.

| Capability | Status | Notes |
| --- | --- | --- |
| Reverse proxy (Host routing) | ✅ | HTTP; streaming passthrough; slowloris bounds and bounded gzip decompression for inspection |
| Rules engine and original base ruleset | ✅ | Sensitive files, traversal, scanner UAs, etc. |
| OWASP CRS filtered subset | ✅ | CRS 4.32.0 filtered subset (**124 rules**) wired in alongside the original rules. Internal corpus (63 attack + 62 benign requests): 42/63 blocked directly (**66.7%**), 17 more score-only, 4 missed; benign false positives 0/62. Small in-house sample, not representative of real traffic |
| Request-body inspection | ✅ | Body prefix inspected (64 KiB default, max 1 MiB), then restored in full for the upstream |
| AI defense: endpoint inventory & classification | 🚧 | Wired into the pipeline: OpenAPI import + traffic-learned shadow APIs; static pass-by-default / unknown-API challenge / schema validation |
| AI defense: AI inspection module | 🚧 | Module wired (budget, verdict cache, fail modes). Local inference engine is behind the **opt-in build tag `yingshield_ort`** (ONNX Runtime via cgo; default build has no cgo/ONNX and local mode runs a labelled heuristic fallback). Candidate model snapshot is pinned, but upstream ships FP32 safetensors only and **no ONNX file**, so **model download is not enabled** (~439 MB download / ~700 MB memory, both estimates, not measurements) |
| Behavior-chain scoring | 🚧 | Basic signals implemented, not tuned on real traffic; post-response chain feedback implemented but not yet wired in the main entrypoint |
| Rate limiting | ✅ | Token bucket, per-IP and per-IP+path |
| Human challenge (original PoW) | ✅ | Signed challenges, single-use redemption, replay protection, host-bound cookie |
| Browser-environment detection | 📋 | Automated-browser fingerprint detection planned, above the PoW |
| Management panel | ✅ | Read-only stats/events/credits pages (`internal/panel/web/`, embedded via `go:embed`); `panel_token` bearer auth wired in |
| Scope limits (1 zone / 10 hostnames) | ✅ | Over-limit creations rejected individually with a warning; existing protection unaffected |
| Zone subdomain auto-protection | 📋 | Hostnames must currently be listed individually in `sites`; unlisted hosts get 404 |
| Coarse switches | 🚧 | Protection-level presets and the `ruleset` switch implemented; per-item switches to come |
| TLS / ACME | ✅ | ACME issuance/renewal via Let's Encrypt or ZeroSSL (HTTP-01, explicit terms acceptance, allowlisted hostnames); HTTPS on `tls_listen`. DNS-01 reserved, not wired yet |
| TLS policy | ✅ | Every HTTPS site: **TLS 1.3 + X25519MLKEM768 post-quantum hybrid** key exchange and **HSTS** by default; self-signed/expired/hostname-mismatched certificates refused (explicit acknowledgement required to allow self-signed) |
| nginx migration | ✅ | `yingshield migrate nginx -from /etc/nginx/nginx.conf` previews then writes a YingShield config (panel preview endpoint too); 990-directive support matrix, unsupported directives reported with reasons, original config untouched. See [docs/NGINX-MIGRATION.md](docs/NGINX-MIGRATION.md) |
| nginx semantics | ✅ | Upstream LB (weighted/least_conn/ip_hash/random/hash, backup), locations, `proxy_*` family, gzip, cache, `auth_basic`, allow/deny, `limit_req`/`limit_conn`, static `root`/`try_files`, `return`/`rewrite`, `error_page` |
| Persistence (events/config) | 📋 | Events in an in-memory ring buffer, cleared on restart; config changes need a file edit + restart |
| Rule update channel | 📋 | Rules are embedded in the source; no signed update channel yet |

## License and credits

YingShield is licensed under **AGPL-3.0**; see [LICENSE](LICENSE).
For commercial licensing, contact the maintainers through this
repository.

Design references excellent open-source projects; the ruleset is
based on the OWASP CRS (Apache-2.0). See
[docs/CREDITS.md](docs/CREDITS.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

YingShield is a brand-new project written in Go. The predecessor
learning product biubo-rust is a reference only; this repository
contains none of the original WAF's code, assets, or branding.

---

Sponsored by Yingguang AI （瀛光 AI）.

本项目由瀛光 AI 赞助

[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)
