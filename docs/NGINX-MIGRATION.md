# Migrating an existing nginx configuration

YingShield can import the nginx configuration already running on a
host. The migration is read-only against nginx: nothing in the
source tree is modified, and nothing is applied until you write a
YingShield config and start YingShield with it.

## CLI

```sh
# Preview only: accepted/rejected sites, directive support,
# certificate checks, quota rejections. Writes nothing.
yingshield migrate nginx -from /etc/nginx/nginx.conf

# Full report as JSON, including the complete 990-directive
# support matrix with occurrence counts for your configuration.
yingshield migrate nginx -from /etc/nginx/nginx.conf -json

# Write a new YingShield config (0600, atomic).
yingshield migrate nginx -from /etc/nginx/nginx.conf -out yingshield.json

# Merge into an existing YingShield config (diff preview printed).
yingshield migrate nginx -from /etc/nginx/nginx.conf -into yingshield.json
```

Flags:

- `-allow-cross-root` — by default `include` and `ssl_certificate`
  reads are confined to the directory containing `nginx.conf`
  (absolute paths, `..` and symlink escapes are refused and
  reported). A trusted local tree that legitimately includes files
  elsewhere (for example a BaoTa layout) can opt in; cross-root
  reads are still reported.
- `-allow-self-signed` — by default a self-signed, expired or
  hostname-mismatched `ssl_certificate` is rejected for enablement
  in the report (the site itself still migrates; ACME can issue a
  real certificate). This flag only changes the report verdict.

The panel exposes the same preview at
`POST /api/migrate/nginx/preview` (CSRF-guarded, includes confined
to the import root).

## Support matrix

The bundled catalog covers **990 nginx core/http directives across
74 modules**, each classified:

- **mapped** (221) — directly converted to YingShield
  configuration: server/location/upstream, `proxy_*` family,
  gzip, cache, `auth_basic`, allow/deny, `limit_req`/`limit_conn`,
  `return`/`rewrite`, `try_files`, `error_page`, realip, logging,
  upstream load balancing, and more.
- **equivalent** (3) — transformed into an equivalent setting.
- **workaround** (533) — not auto-mapped; the report gives the
  equivalent approach per directive (for example
  fastcgi/uwsgi/scgi/grpc: run the application behind an HTTP
  upstream or keep a local nginx for that location).
- **unsupported** (233) — cannot be supported, with the reason
  (Lua/Perl/njs, stream/mail/rtmp, third-party modules, nginx
  Plus features).

Every directive occurrence in your configuration appears in the
report as supported or unsupported with file and line — nothing is
silently dropped. Community Edition limits (1 zone, 10 hostnames,
no wildcards) reject over-limit sites individually in the report;
existing protection is never dropped to make room.

## Request and cache safeguards

Location matching resolves dot segments before access checks. Internal
redirects, index files and `try_files` targets cannot skip destination ACLs
or Basic authentication. Multiple `Authorization` or `Content-Type` header
lines are rejected as ambiguous. An invalid or incomplete trusted
forwarding suffix is not used as client identity.

The shared proxy cache isolates locations, and bypasses requests with
Authorization, `X-API-Key`, cookies or a body, and HEAD requests when HEAD conversion
is disabled. Under the default response-header policy, responses with
`Vary` are not cached. Header hiding does not disable cache safety checks.
Per-site stored data is capped at approximately 64 MiB, cache keys at
8 KiB, and concurrent background refreshes at 16. At most eight cache
fills run per site, each capturing up to 8 MiB. These are upper bounds;
smaller configured limits still apply. Admission counters are bounded and
may forget old misses.

## TLS defaults after migration

Regardless of the migrated `ssl_protocols` line, YingShield serves
every HTTPS site with **TLS 1.3 and the X25519MLKEM768
post-quantum hybrid key exchange**, injects **HSTS**
(`max-age=31536000; includeSubDomains`) by default, and refuses
self-signed certificates. Weakening any of these is explicit
configuration (`tls.disable_hsts`, `tls.allow_self_signed` plus
its acknowledgement phrase) and produces a startup warning.
