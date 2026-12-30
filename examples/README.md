# YingShield example configurations

Copy one of these, replace `example.com` and the upstream addresses
with your own, add your own `challenge_secret` for production (see
the field table below — the examples omit it on purpose), then start
YingShield with it:

```sh
yingshield -config examples/minimal.json
```

Every example in this directory is loaded through the real config
loader (`internal/config`) by `examples_test.go`, so an example that
stops validating fails the test suite instead of failing on your
server.

## The examples

| File | Use it when |
| --- | --- |
| `minimal.json` | First run. YingShield listens on `:8080`, panel on loopback, `medium` protection, one zone with the apex and `www` hostnames. |
| `behind-nginx.json` | nginx (or another reverse proxy) terminates TLS in front of YingShield. YingShield binds loopback only, so it cannot be reached directly, bypassing nginx. |
| `acme-https.json` | YingShield terminates TLS itself: ACME (Let's Encrypt) issues/renews certificates for the configured hostnames via HTTP-01 on `:80`, HTTPS is served on `tls_listen` `:443`. Set your real email; `accept_terms: true` is your agreement to the CA's terms. For ZeroSSL set `"ca": "zerossl"` plus `eab_key_id`/`eab_hmac_key` from your ZeroSSL account. |
| `under-attack.json` | The site is actively being probed or flooded. Same shape as `minimal.json` but `level` is `under_attack`: stricter scoring, tighter rate limits, harder human-verification challenges. Expect more false positives; drop back to `high` or `medium` when the attack passes. |

## Fields

| Field | Meaning |
| --- | --- |
| `listen` | Address the WAF proxy listens on, `host:port`. `:8080` means all interfaces. |
| `panel_listen` | Management panel address. Keep it on `127.0.0.1` unless you deliberately expose it; it must differ from `listen`. |
| `level` | Coarse protection preset: `low`, `medium`, `high` or `under_attack`. Fine-grained tuning is a commercial-edition feature. |
| `challenge_secret` | Signs human-verification cookies; at least 16 characters. Optional: when omitted, an ephemeral secret is generated and verified cookies reset on restart. The shipped examples deliberately omit it — any value printed in documentation would be public, and known placeholder values (e.g. `replace-with-a-long-random-secret`) are rejected at load time so they cannot be shipped by accident. Set your own in production so restarts do not re-challenge every visitor, e.g. generate one with `openssl rand -hex 32` and add `"challenge_secret": "<that value>"`. Never copy a secret value from an example or document. |
| `tls_listen` | Optional HTTPS listen address, served with ACME-managed certificates. Requires `acme.enabled`. |
| `acme` | Certificate automation: `enabled`, `ca` (`letsencrypt` / `letsencrypt-staging` / `zerossl`), `email`, `accept_terms` (must be `true` — your agreement to the CA's terms), `cache_dir` (0700, holds private keys), `challenge` (`http-01`; `dns-01` reserved, not wired yet), `renew_before_days`. ZeroSSL additionally requires `eab_key_id` + `eab_hmac_key`. |
| `zones[].zone` | The registrable domain being protected, e.g. `example.com` or `example.com.cn`. A bare IP also works and occupies the zone slot. |
| `zones[].sites[].host` | One protected hostname inside the zone (the apex or a subdomain). Bare hostname only: no scheme, port or path. |
| `zones[].sites[].upstream` | Where clean traffic is proxied: an `http://` or `https://` URL with a host, no credentials, query or fragment. |

Unknown fields are rejected at load time, so a typo fails loudly
instead of being silently ignored.

## Community Edition limits

Enforced by config validation, not just documented:

- at most **1 zone**;
- at most **10 hostnames** in that zone;
- **no wildcard** zones or hostnames (`*.example.com` is a
  commercial-edition feature);
- every site host must be the zone itself or a subdomain of it.

## Behind nginx

`behind-nginx.json` assumes nginx terminates TLS and forwards to
YingShield on loopback, which then proxies clean traffic to your
application:

```nginx
server {
    listen 443 ssl;
    server_name example.com www.example.com api.example.com;

    # ssl_certificate ...; ssl_certificate_key ...;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

The `Host` header must be preserved (`proxy_set_header Host $host;`)
because YingShield routes by hostname.

Known limitation: the Community config has no trusted-proxy setting
yet, so behind nginx YingShield sees nginx's address as the client
IP for every request. Per-IP rate limiting and behaviour detection
therefore aggregate all visitors into one bucket in this topology.
Until a trusted-proxy option lands, prefer running YingShield as
the outermost listener (as in `minimal.json`) when per-IP accuracy
matters, or treat the behind-nginx setup as signature/challenge
protection only.
