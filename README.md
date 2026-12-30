# YingShield-瀛盾

[English](README.md) | [简体中文](README-ZH.md)

**A self-hosted, open-source WAF that defends your assets against
AI-automated probing, scanning, and attacks.**

> This README is YingShield's **product definition** — development
> follows it. "Product definition" describes what YingShield is and
> will be; "Implementation status" states honestly how far each item
> has gotten. When they differ, trust the status table for what works
> today and the definition for where we are headed.

## Product definition

### What it defends

AI is being used to automate probing, scanning, and attacks against
assets: websites, servers, APIs, admin panels, and cloud resources
are all in range, especially via 0-day vulnerabilities. Traditional
WAFs rely on static rules; a 0-day is not in the ruleset, and by the
time a rule ships, the asset is already breached.

YingShield watches the **behavior chain**: an AI agent observes
responses, adjusts its next move, keeps probing admin panels and
APIs, enumerates permissions, and hunts for an exploitation path
through an unknown vulnerability. Linked together, those actions
have a recognizable shape. YingShield identifies and breaks that
chain before the exploit lands, instead of waiting for a single rule
to match.

AI API key probing, quota abuse, model/group enumeration, and
registration abuse are one scenario, not YingShield's main purpose.

### AI defense (the differentiator)

What separates YingShield from a plain WAF is that it is built
specifically to stop **AI-automated penetration testing**: the
attacker uses an AI agent to probe, mutate, and bypass relentlessly,
and attack shapes that no static ruleset contains (for example an
XSS variant no ruleset has seen) must not simply pass through.

- **API endpoint inventory and protection**: import an OpenAPI
  description and learn the endpoints actually called from real
  traffic (including undocumented shadow APIs) to build an endpoint
  inventory. Known endpoints are protected according to their
  expected shape; requests outside the inventory are not trusted
  by default
- **Request classification**: static assets (HTML/CSS/JS and the
  like) pass by default, so normal traffic pays no inspection cost;
  known APIs are checked against the inventory and the rules;
  unknown, API-shaped, or otherwise weird requests escalate to
  strong defense
- **AI inspection**: escalated requests go to the AI inspection
  module — an attack variant the ruleset has never seen still has
  to pass this gate instead of being waved through because "no rule
  matched"
- **Model sourcing**: a **local small model** by default
  (downloadable, CPU inference, request data never leaves your
  server); any cloud model is provided **only by Yingguang AI
  （瀛光 AI）** — user-supplied third-party cloud models are not
  accepted; **Enterprise customers can negotiate bringing their
  own model**, other tiers cannot

Estimated resource footprint of the local model (candidate: a
BERT-class classifier of roughly 110M parameters; the final model
is not yet pinned. The figures below are **estimates** derived from
parameter count and design targets, **not measurements**; they will
be replaced with measured numbers once the model is pinned):

| Item | Estimate |
| --- | --- |
| Model download size | ~110 MB (INT8-quantized) to ~440 MB (FP32) |
| Memory | Budget ~256 MB – 1 GB (including the inference runtime) |
| CPU | Inference capped at 1 core; no GPU required |
| Per-request latency | Design target: tens of milliseconds for short inputs, up to a few hundred milliseconds for long ones; only escalated requests pay this latency — static and known-good traffic never touches the model |

### Form factor

- Single Go binary, self-hosted, no external service dependency
  (the local AI model is an optional downloadable component, see
  the table above)
- Reverse proxy in front of your sites, terminating TLS and routing
  by Host to upstreams
- Original proof-of-work human verification, fully self-hosted, so
  visitor data is never handed to a third-party verification
  service; ALTCHA, Cap, and Anubis are design references only (see
  [credits](docs/CREDITS.md)), their code is not integrated
- Behavior-chain scoring, rules engine, rate limiting, event log,
  and a management panel
- Rules are based on the **OWASP CRS** (Core Rule Set): the
  Community Edition default ruleset is a filtered, high-confidence
  subset, so any website can be protected out of the box without
  default rules breaking it; the full ruleset and fine-grained
  tuning are commercial unlocks. How CRS paranoia levels are split
  between Community and commercial editions is **not yet decided**;
  it will be settled on the measured data from the CRS integration
- Signed rule updates, with fast virtual patching for 0-days

### Community vs. commercial

The Community and commercial editions relate like **CentOS and
RHEL**: one shared core; the Community Edition genuinely works and
carries distribution, while the commercial edition is the downstream
hardened line selling stable builds, long-term maintenance,
priority security patches, and support/SLA, **plus feature
unlocks**. The commercial edition forks from Community Edition
major versions; no commercial code lives in this repository.

**Community Edition** (this repository, AGPL-3.0, genuinely usable;
limits are on scale and control, not on whether it works):

- Protects **1 zone** only (a registrable domain and all its
  subdomains, in the
  [Cloudflare zone sense](https://www.cloudflare.com/learning/dns/glossary/dns-zone/)),
  with up to **10 hostnames** under it
- Default ruleset is a filtered subset of the OWASP CRS: only
  high-confidence, low-false-positive rules, aiming for any website
  to be protected by default. The full ruleset and exception tuning
  are commercial features; the paranoia-level (PL) split between
  tiers is not yet decided
- Coarse presets only: protection levels (low / medium / high /
  under attack) and switches, with defaults tuned by us.
  Fine-grained adjustment (thresholds, windows, rule exceptions,
  per-path policies, …) is a commercial feature
- Over-limit creations are rejected, existing protection never
  stops: new creations beyond the limits (new zone / new site /
  wildcard) are rejected individually with a warning, and already
  protected hostnames never go bare because of a limit
- Small and micro businesses can apply by email for a granted
  entry-level commercial tier after review

**Commercial edition**, sold in Cloudflare-style per-zone tiers
(Pro / Business / Enterprise), adds on top of the Community
Edition:

- Multiple zones, more hostnames, and wildcards
- All fine-grained settings: thresholds, windows, challenge
  difficulty, rule exceptions, per-path/UA/IP policies,
  false-positive allowlists, log retention and export, alerting
- Full AI attack-chain detection and browser-environment detection
- Cross-site threat intelligence and clustered deployment
- Stable builds, long-term maintenance, priority security patches,
  and support/SLA
- Enterprise tier: bringing your own AI inspection model is
  negotiable (other tiers: the local model, or the cloud model
  provided by Yingguang AI)

## Implementation status (v0.1)

Early development (v0.1 skeleton), not production-ready yet.
✅ implemented / 🚧 in progress / 📋 planned.

| Capability | Status | Notes |
| --- | --- | --- |
| Reverse proxy (Host routing) | ✅ | HTTP; streaming passthrough |
| Rules engine and original base ruleset | ✅ | Sensitive files, traversal, scanner UAs, etc. |
| OWASP CRS filtered subset | ✅ | A filtered subset of CRS 4.32.0 (**124 rules**) is integrated and wired in alongside the original rules. Internal corpus retest (63 attack + 62 benign requests): original rules + CRS subset block 42/63 directly (**66.7%**), 17 more score-only, 4 missed; benign false positives **0/62**. The corpus is a small in-house sample, not representative of real traffic |
| Request-body inspection | ✅ | A prefix of the request body enters the inspection context (64 KiB by default, adjustable via `body_inspect_limit_kb`, max 1 MiB); the body is then restored in full and passed to the upstream |
| AI defense: endpoint inventory & request classification | 🚧 | Wired into the pipeline: endpoint inventory (OpenAPI import + traffic-learned shadow APIs, multi-source promotion) and request classification (static pass-by-default / unknown-API challenge / schema validation) |
| AI defense: AI inspection module | 🚧 | Inspection module wired (budget, verdict cache, fail modes); **the local-model inference engine is not yet integrated and the model download version/hash is not yet pinned** — local mode currently runs a labelled heuristic fallback, cloud mode awaits the vendor-issued endpoint |
| Behavior-chain scoring | 🚧 | Basic signals implemented, not tuned on real traffic |
| Rate limiting | ✅ | Token bucket, per-IP and per-IP+path |
| Human challenge (original PoW) | ✅ | Original implementation: signed challenges, single-use redemption, replay protection, host-bound cookie; ALTCHA/Cap/Anubis are design references only, their code is not integrated |
| Browser-environment detection | 📋 | Automated-browser fingerprint detection planned, as a layer above the PoW |
| Management panel | ✅ | Read-only stats/events/credits pages; `panel_token` bearer auth is wired in |
| Community limits (1 zone / 10 hostnames) | ✅ | Over-limit creations are rejected individually with a warning; existing protection is unaffected |
| Automatic zone subdomain protection | 📋 | Hostnames must currently be listed individually in `sites`; unlisted hosts get 404 |
| Coarse switches | 🚧 | Protection-level presets and the ruleset switch (`ruleset`: `filtered` / `off`) are implemented; per-item switches still to come |
| TLS / ACME | 📋 | Plain HTTP only for now; terminate TLS in a front proxy |
| Persistence (events/config) | 📋 | Events live in an in-memory ring buffer, cleared on restart; config changes need a file edit + restart |
| Rule update channel | 📋 | Rules ship with the binary |
| Commercial edition (multi-zone, fine-grained settings, threat intel, clustering, SLA) | 📋 | Not released; no commercial code in this repository |

## Quickstart

Requires Go 1.27 (see `go.mod`).

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
go build -o yingshield ./cmd/yingshield
```

Write a config file `yingshield.json` (fields match the
`internal/config` schema; unknown fields are rejected):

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

```sh
./yingshield -config yingshield.json
```

- The proxy listens on `listen` (default `:8080`); point the traffic
  of the domains you protect at it. In the current version, hosts
  not listed in `sites` get 404
- The management panel listens on `panel_listen`
  (default `127.0.0.1:8081`); open `http://127.0.0.1:8081/` for
  stats and recent events, `/credits` is the open-source credits
  page. Set `panel_token` before moving `panel_listen` off loopback
- `level` is one of `low` / `medium` / `high` / `under_attack`
- `ruleset` is `filtered` (default: CRS filtered subset + original
  rules) or `off`; `body_inspect_limit_kb` caps request-body
  inspection (default 64, max 1024)
- `challenge_secret` must be at least 16 characters; if omitted, an
  ephemeral secret is generated and verified cookies stop working
  after a restart
- Without `-config` and with no `yingshield.json` in the current
  directory, YingShield starts with default config (no protected
  sites); explicitly naming a nonexistent config file is an error

## License

YingShield is licensed under **AGPL-3.0**; see [LICENSE](LICENSE).

If you need YingShield in a closed-source SaaS, embedded in a
proprietary product, or with commercial support and assurance, a
**commercial dual license** is available that lifts the AGPL
obligations. (Purchasing opens together with the commercial
edition; see the status table above.)

## Credits

YingShield's design references excellent open-source projects; the
ruleset is based on the OWASP CRS (Apache-2.0). See
[docs/CREDITS.md](docs/CREDITS.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.

## Code provenance

YingShield is a brand-new project written in Go. The predecessor
learning product biubo-rust is a reference only; this repository
contains none of the original WAF's code, assets, or branding.

---

Sponsored by Yingguang AI （瀛光 AI）.

本项目由瀛光 AI 赞助

[![由瀛光 AI 赞助 · OSS 开源赞助计划](https://aioss.yzy15.dpdns.org/sponsor-v2.svg)](https://ai.yzy15.dpdns.org)
