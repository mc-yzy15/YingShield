# YingShield AI defense — proposed configuration

> **Status: not wired up yet — do not put this in a live config.**
>
> The coarse preset type (`AIDefenseConfig`, in
> `internal/config/ai.go`) exists, but the top-level `ai_defense`
> field is **not yet wired into `Config`** (`internal/config/config.go`):
> it is not part of the config struct, `Defaults()`, `Load()` or
> validation. The loader rejects unknown fields
> (`DisallowUnknownFields`), so a config file containing `ai_defense`
> today fails to load with an unknown-field error instead of being
> silently ignored.
>
> For that reason there is deliberately **no `ai-defense.json` in this
> directory yet**: every shipped example is loaded through the real
> config loader by `examples_test.go`, and an example that cannot load
> would break the test suite and mislead operators. This file records
> the intended configuration so it can be dropped in unchanged once
> the wiring lands (add the field to `Config`, seed it from
> `DefaultAIDefense()` in `Defaults()`, validate it in `Load()`, then
> ship `ai-defense.json` and add it to the `examples_test.go` cases).

## What AI defense is for

YingShield's AI defense targets **AI-automated probing, scanning and
attacking** of a site — an automated agent enumerating endpoints,
fuzzing parameters and trying attack variants (including ones no
signature ruleset covers yet) — not ordinary rule matching, which the
ruleset already handles.

The intended flow:

1. **Known traffic passes by default.** Static assets
   (HTML/CSS/JS/images) and requests matching the known API endpoint
   inventory — imported from an OpenAPI description or learned from
   observed traffic, including shadow APIs — do not reach the model.
2. **Only unusual requests escalate.** A request that looks like an
   API call but matches no known endpoint, or is otherwise weird
   (for example an XSS variant present in no ruleset), is escalated
   to AI inspection instead of being decided by signatures alone.
3. **The policy decides the outcome** for those escalated requests:
   human-verification challenge (default), score-and-record only, or
   outright block.

Ordinary traffic therefore never pays the model's cost; only the
suspicious tail does.

## Proposed configuration

`ai_defense` is a coarse Community Edition preset: an on/off switch
and a few tier choices, nothing fine-grained. Thresholds,
per-endpoint rules, custom models and custom cloud endpoints are
commercial-edition features. Added to an otherwise ordinary config
(see `minimal.json`), the intended default form is:

```json
{
  "listen": ":8080",
  "panel_listen": "127.0.0.1:8081",
  "level": "medium",
  "challenge_secret": "replace-with-a-long-random-secret",
  "ai_defense": {
    "enabled": true,
    "mode": "local",
    "model_tier": "classifier",
    "endpoint_discovery": true,
    "unknown_api_policy": "challenge"
  },
  "zones": [
    {
      "zone": "example.com",
      "sites": [
        {
          "host": "example.com",
          "upstream": "http://127.0.0.1:3000"
        },
        {
          "host": "www.example.com",
          "upstream": "http://127.0.0.1:3000"
        }
      ]
    }
  ]
}
```

The values above are also the intended defaults
(`DefaultAIDefense()`), so once wired, omitting `ai_defense` — or
omitting individual fields inside it — should mean exactly this
preset. The two booleans (`enabled`, `endpoint_discovery`) take their
defaults from the preset being the decode base, the same way the rest
of the config defaults work in `Load()`.

## Fields

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `ai_defense.enabled` | `true` / `false` | `true` | Master switch. When `false`, no model is downloaded or run and no cloud calls are made, whatever the other fields say. |
| `ai_defense.mode` | `local` / `cloud` / `off` | `local` | Where inspection runs. `local`: a downloaded model on this machine, capped at 1 CPU core. `cloud`: the cloud model provided by Yingguang AI (瀛光AI) — see below. `off`: no AI inspection. |
| `ai_defense.model_tier` | `classifier` / `small-llm` | `classifier` | Local model size. Ignored in `cloud` and `off` modes. Larger or custom models are a commercial feature. |
| `ai_defense.endpoint_discovery` | `true` / `false` | `true` | Learn the API endpoint inventory from observed traffic, so unknown API-shaped requests can be told apart from known endpoints. Lightweight in-memory inventory only: no model inference, no extra download. |
| `ai_defense.unknown_api_policy` | `challenge` / `score` / `block` | `challenge` | Outcome for unknown API-shaped or otherwise unusual requests: human verification before proceeding, score-and-record only (request allowed through), or reject outright. Per-endpoint policies are a commercial feature. |
| `ai_defense.cloud_api_key` | string | — | API key for the Yingguang AI-provided cloud model. Required when `mode` is `cloud`; unused otherwise. |

Unknown fields — including any attempt to name a custom cloud
endpoint — are rejected at load time, like everywhere else in the
config.

## Resource estimates

These figures are **estimates**, shown so an operator can decide
before any model download or cloud billing starts (the config package
exposes the same wording via `ResourceSummary()`):

| Mode / tier | Estimated download | Estimated memory | CPU | Per inspection |
| --- | --- | --- | --- | --- |
| `local` + `classifier` (default) | ~100 MB, one time | ~300 MB while loaded | capped at 1 core | tens of milliseconds |
| `local` + `small-llm` | ~400 MB, one time | ~1 GB while loaded | capped at 1 core | ~0.5–2 seconds, run asynchronously off the request path |
| `cloud` | none | none locally | none locally | billed per call |
| `off`, or `enabled: false` | none | none | none | — |

In local modes nothing leaves the machine. In cloud mode, a summary
of each inspected (unusual or unknown-API) request leaves this
machine for the cloud model, and inspection is billed per call;
ordinary traffic is never sent.

## Cloud mode and bring-your-own model

There is deliberately **no cloud endpoint field**. In cloud mode the
model is the one provided by Yingguang AI (瀛光AI) and nowhere else;
`cloud_api_key` is the key for that service, not a
bring-your-own-model credential. Supplying your own third-party
cloud model is negotiable on Enterprise plans only — other tiers
cannot substitute a different cloud model, and a config naming a
custom endpoint is rejected as an unknown field.

Example cloud form (again, not loadable until the wiring lands):

```json
"ai_defense": {
  "enabled": true,
  "mode": "cloud",
  "endpoint_discovery": true,
  "unknown_api_policy": "challenge",
  "cloud_api_key": "replace-with-your-yingguang-ai-key"
}
```

To turn AI defense off entirely while keeping the rest of the config
unchanged:

```json
"ai_defense": {
  "enabled": false
}
```

(`"mode": "off"` has the same effect on inspection; `enabled: false`
is the master switch and wins regardless of the other fields.)
