# Signed modules: slice 1 wire profile

## Release and verification

1. `PrepareManifest` derives the certificate fingerprints and sorted payload inventory. Give its exact bytes to the offline publishing signer (`modtrust.SignManifest`). `Pack` assembles those bytes, the detached signature, the two DER certificates and the payload. It does not confer trust. Reproduce the archive with the same Go toolchain and signed inputs.
2. The main binary injects the pinned, embedded production trust anchor. A zero anchor is `unwired` for unconfigured hosts and tests; production aborts on an invalid embedded anchor. Only public certificates are embedded. The host applies imported root revocations independently of release policy.
3. `VerifyPolicy` accepts the first snapshot against the bootstrap list and a successor against the last accepted snapshot, not against the candidate's new authorizations. Policy signing uses `YingShield/module-policy/v1\0`. A new policy leaf must be delegated before it signs a successor. Policy intermediates require trusted bootstrap provisioning; publishing intermediates can be added by policy. Publication requires an explicit current snapshot authorization even for a bootstrap publishing intermediate.
4. `Verify` checks a stream against the current snapshot and caller-supplied trusted clock. `Install` requires the policy head; `Load` admits only exact catalog entries still above the policy floor. The returned payload is the verified in-memory copy, not a path to reopen.

The host must serialize policy acceptance and preserve the accepted snapshot, policy/installation high-water marks and trusted clock lower bound. Passing `nil` as the previous snapshot is **only** for bootstrap, never recovery from missing or corrupt state. Restart recovery, deadlines/concurrency for untrusted readers, local rollback eligibility, host compatibility, dependency solving, permissions, use rights and payload execution are host responsibilities and not part of this slice.

## Concrete v1 choices

Both signed JSON objects are exact-name, required-member JSON profiles: no duplicate or unknown members, `null`, invalid UTF-8, lone surrogates, fractional/exponent integers or trailing values. Timestamps end in `Z`. Lists without entries use `[]`. Policy authorization names and certificate references are exact matches, not patterns. Revocation entries are cumulative; release floors cannot fall and a discarded release cannot be approved again under the same sequence.

- Entrypoints are objects keyed by `rules`, `model`/`vocabulary`/`labels`, `decoy` or `panel_schema` according to kind. Only `rules` can pass the slice 1 verification gate. Compatibility uses `{min,max}` intervals, `any` or the supported Linux/Darwin/Windows amd64/arm64 pairs, and an `onnx` engine with integer format version for models.
- Permission declarations use a kind-specific capability ID, `zone` or `hostname` scope, and `{max_bytes}`. The declaration is not a grant. `none` is the only entitlement recognized by the current verification gate; non-`none` commercial identifiers are not activated and no license is consulted.
- Source locations are opaque audit text. Revisions use a full lowercase commit/digest or a stable version. SBOM, provenance and license references are required and point to distinct inventory entries.
- The archive admits regular USTAR files only, plus the two end blocks and optional zero padding to the next standard tar record. Paths are limited to 100 ASCII bytes; the `certs` namespace and envelope names are reserved. The file-count limit is 256 payload entries, in addition to the four envelope files. Recognizable nested archives are rejected by path or signature; payloads are never recursively parsed here.
