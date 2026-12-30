# CRS fetch

Downloads the pinned OWASP Core Rule Set (CRS) release that YingShield's
rules are based on, into `third_party/crs/`.

```sh
tools/crs-fetch/fetch.sh            # download + verify + unpack
tools/crs-fetch/fetch.sh --force    # replace an existing tree
CRS_VERIFY_GPG=1 tools/crs-fetch/fetch.sh   # also verify GPG signature
```

The CRS tree itself is **not committed** to this repository. Developers
and CI run this script; the conversion/filtering tooling then reads
`third_party/crs/rules/*.conf`. The Community Edition default ruleset is
a filtered, high-confidence subset of CRS so any website can be
protected without breakage.

## Pinned release

| Field | Value |
|---|---|
| Project | OWASP Core Rule Set (CRS) |
| Repository | https://github.com/coreruleset/coreruleset |
| Version | **4.32.0** (main branch, released 2026-12-22; fixes eleven security advisories) |
| Asset | `coreruleset-4.32.0-minimal.tar.gz` (305,426 bytes) |
| URL | https://github.com/coreruleset/coreruleset/releases/download/v4.32.0/coreruleset-4.32.0-minimal.tar.gz |
| SHA-256 | `becbc0aee4c02ef34916127292805b6cc0fcb3f6335dbf1cfa82dbf8e0576f9c` |
| License | Apache-2.0 |
| Signing key | `3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72` |

The SHA-256 was cross-checked against the asset digest GitHub publishes
in `GET /repos/coreruleset/coreruleset/releases/tags/v4.32.0`, and the
script fails closed on any mismatch. The tarball's `LICENSE` (Apache
License 2.0) is preserved in the unpacked tree, and the script refuses
to install a tree without it. A `.yingshield-provenance` file records
version, source URL, checksum, and license next to the rules.

The *minimal* asset is used: it carries `rules/` (rule `.conf` files
plus `.data` lists), `crs-setup.conf.example`, `plugins/`, `docs/`, and
`LICENSE` — everything conversion needs, without the upstream test
suite.

## Updating the pin

1. Pick the new release from https://github.com/coreruleset/coreruleset/releases
   (prefer a security-fix release; note the v4 LTS line exists alongside
   the main branch).
2. Get the asset digest:
   `curl -s https://api.github.com/repos/coreruleset/coreruleset/releases/tags/vX.Y.Z`
   and read `.assets[].digest` for the `-minimal.tar.gz` asset.
3. Update `CRS_VERSION` and `CRS_SHA256` in `fetch.sh` and the table
   above, in the same commit.
4. Run `tools/crs-fetch/fetch.sh --force`, re-run rule conversion, and
   review the converted-rules diff before shipping — CRS updates change
   detection behavior and can change false-positive rates.
