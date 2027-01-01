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

- **AI defense**: learns endpoints from traffic with probation, classifies
  requests, and checks known API schemas. Unknown API requests can be
  challenged or escalated. OpenAPI import exists as a library only.
- **Local AI inspection**: the default build uses a labelled heuristic;
  opt in to ONNX Runtime for CPU inference with manually installed files.
- **OWASP CRS plus original rules**: a filtered 149-rule CRS subset;
  signed packages are supported offline. Start in a test environment and check for
  false positives before deploying.
- **Original proof-of-work human verification**, fully self-hosted,
  so visitor data is never handed to a third-party verification
  service; ALTCHA, Cap, and Anubis are design references only (see
  [credits](docs/CREDITS.md)), their code is not integrated
- **Go reverse proxy**: Host routing, behavior scoring, rate limits, native
  ACME HTTPS, trusted-proxy support, and nginx configuration migration.
- **Management panel**: events, AI and endpoint views, attack map, certificate
  management, live config presets, authenticated Prometheus metrics, and JSONL export.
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

`master` is the current unreleased development line and the default
checkout. A separate `dev` branch is planned but does not exist yet.

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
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
  a token explicitly or retrieve the generated `state_dir/panel-token`.
  Sign in as `admin` with the token as password; keep the panel on loopback or use `panel_tls`.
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

See the [complete configuration reference](docs/DEPLOYMENT.md#21-配置项参考)
for all fields, including TLS, trusted proxies, Geo, AI, and nginx-style site options.
See the [operations guide](docs/OPERATIONS.md) for reload, secret rotation, alerts, and DNS-01.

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
| OWASP CRS filtered subset | ✅ | CRS 4.32.0, **149 rules**. Original rules + CRS directly blocked **51/63 (81.0%)** in the repository corpus; 10 score-only, 2 missed, 0/62 benign false positives. Not real traffic |
| Request-body inspection | ✅ | Inspects a bounded prefix (64 KiB default, 1 MiB max) and restores the body for upstream forwarding; optional `strict_body_inspection` rejects blind spots |
| AI defense: endpoint inventory & classification | 🚧 | Traffic learning with probation, classification, schema validation and panel inventory are wired; no user-facing OpenAPI importer |
| AI defense: AI inspection module | 🚧 | Pinned INT8 ONNX with a GitHub `model` release URL (~181 MB). Shared VM: ~320 MB peak process RSS (Python/ORT), ~40 ms at seq64. Real inference needs `yingshield_ort`, ONNX Runtime and manually installed model/vocab; automatic downloads are not wired. Default builds use a labelled heuristic in local mode |
| Behavior-chain scoring | 🚧 | Post-response feedback is wired; thresholds are not tuned on real traffic |
| Rate limiting | ✅ | Token bucket, per-IP and per-IP+path |
| Human challenge (original PoW) | ✅ | Signed challenges, single-use redemption, replay protection, host-bound cookie |
| Browser-environment signals | ✅ | Opt-in PoW risk input; four capability/automation bits, no raw fingerprint, not bot attestation |
| Management panel | ✅ | Token auth; metrics, JSONL export, live coarse settings, certificate requests, and nginx migration previews |
| Scope limits (1 zone / 10 hostnames) | ✅ | Over-limit creations rejected individually with a warning; existing protection unaffected |
| Zone hostname routing | ✅ | Only exact hosts listed in `sites` are protected and forwarded; unlisted hosts get 404, no Community wildcard routing |
| Protection settings | ✅ | Protection-level presets and `ruleset` selection in the panel |
| TLS / ACME | ✅ | HTTP-01 or DNS-01 (manual/webhook); operator-supplied serving certificates and optional panel TLS |
| TLS policy | ✅ | Every HTTPS site: **TLS 1.3 + X25519MLKEM768 post-quantum hybrid** key exchange and **HSTS** by default; self-signed/expired/hostname-mismatched certificates refused (explicit acknowledgement required to allow self-signed) |
| nginx migration | ✅ | CLI preview and config generation, plus panel preview. The 990-directive matrix flags workarounds and unsupported directives for manual review; nginx config is unchanged. See [migration guide](docs/NGINX-MIGRATION.md) |
| nginx semantics | ✅ | Upstream load balancing, backup, passive failover and optional active health checks with panel status; locations, `proxy_*`, gzip, cache, auth, limits and static routing |
| Persistence | 🚧 | Atomic config writes, persistent panel token, and bounded state; process metrics reset on restart |
| Attack map (Geo) | ✅ | Offline DB-IP Lite by default with an operator-supplied CSV; online lookups are opt-in |
| Trusted proxies | ✅ | Hop count and CIDR allowlists; forwarding headers are ignored by default |
| Cloud classifier | 🚧 | Not provisioned in Community builds; config rejects cloud mode unless a Yingguang channel was injected by the vendor |
| Signed rule updates | 🚧 | Offline Ed25519 verification/import, canary and one-version rollback; off without a key. No online polling |
| Public Suffix List | 🚧 | Load an official `.dat` file with wildcard/exception support; built-in subset remains the default, no full snapshot bundled |
| Small LLM | 📋 | Deferred research candidate; no model download or async inference |
| Out of scope for this batch | 📋 | HTTP/3, clustering, threat intelligence, CRS PL tiers and real-traffic validation |

## License and credits

YingShield is licensed under **AGPL-3.0**; see [LICENSE](LICENSE) and the [additional terms](docs/LICENSE-ADDITIONAL.md) (edition tiers, trademark, prohibited closed-source use).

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
