# Branching and release model

YingShield uses a two-branch model: a **mainline branch** for
releases and a **development branch** for beta / test versions.
This document is the authoritative description of that model; see
[CONTRIBUTING.md](../CONTRIBUTING.md) for how to send changes.

## The two branches

| Branch | Role | Who should use it |
| --- | --- | --- |
| `master` (mainline) | Stable line. Major versions are released from here, and urgent hotfixes are merged here directly. | Everyone running YingShield in production; this is the default branch you get when you clone the repository. |
| `dev` (development) | Integration line for the next version. Beta / test versions live here before they are promoted to mainline. | Testers and contributors who want to try unreleased work and report problems early. Expect breakage. |

There are no long-lived release branches. A release is a tag
(`vX.Y.Z`) on `master`, published as a GitHub release by a
maintainer.

Short-lived working branches are named by purpose and deleted
after merging:

- `feature/<name>` — new work, branched from `dev`, merged back
  into `dev`.
- `fix/<name>` — non-urgent bug fixes, branched from `dev`,
  merged back into `dev`.
- `hotfix/<name>` — urgent production fixes, branched from
  `master`, merged directly into `master` (see below).
- `docs/<name>` — documentation-only changes, branched from the
  branch whose documentation they correct.

## How work flows

```text
feature/* ─┐
fix/* ─────┼─► dev ──(release preparation)──► master ──► tag vX.Y.Z ──► GitHub release
           │                                      ▲
hotfix/* ──┴──────────────────────────────────────┘
           └────────────(back-merge after a hotfix)──────────── dev
```

1. **Normal development** happens against `dev`. Features and
   ordinary fixes are reviewed and merged into `dev`, where they
   are exercised as beta / test versions.
2. **Release preparation** promotes `dev` to `master` when the
   next major version is ready: merge `dev` into `master`, make
   sure CI is green on `master`, then a maintainer tags
   `vX.Y.Z` and publishes a GitHub release.
3. **Publishing the release triggers delivery automation.**
   The `Release` workflow (`.github/workflows/release.yml`) runs
   on `release: published`, checks out the current `master`
   source, builds it with the Go version declared in `go.mod`,
   and attaches the build artifact (`yingshield-<tag>-linux-amd64.tar.gz`)
   plus its SHA-256 checksum to the release. Nothing is built or
   published from `dev` by automation.
4. After a release, `dev` continues as the integration line for
   the following version. If `master` received commits that `dev`
   does not have (release preparation or hotfixes), merge
   `master` back into `dev` promptly so the two lines do not
   drift apart.

## Hotfix flow (urgent production fixes)

A hotfix is for a defect that cannot wait for the next major
version: a security hole, a crash, or a protection bypass in the
released mainline.

1. Branch `hotfix/<name>` from `master` — not from `dev`, so the
   fix contains only the urgent change and nothing unreleased.
2. Keep the change minimal: the fix, a regression test, and any
   documentation the fix makes wrong. No refactoring, no drive-by
   features.
3. Open the pull request against `master`. Review may be
   expedited, but CI (gofmt, vet, tests, race detector, build)
   must pass; an urgent fix that breaks the build helps nobody.
4. Merge directly into `master`. Hotfixes never wait for, and
   never route through, the development branch.
5. A maintainer bumps the patch version, tags `vX.Y.(Z+1)` on
   `master`, and publishes a GitHub release; the `Release`
   workflow then builds the current `master` and attaches the
   artifact and checksum as usual.
6. **Back-merge immediately:** merge `master` into `dev` (or
   cherry-pick the hotfix commits if a merge is impractical) so
   the next major version does not reintroduce the defect. A
   hotfix is not done until `dev` contains it.

## Getting a beta / test version

Beta versions are **source-only and self-compiled**. There is no
prebuilt beta binary and no beta release channel; you check out
the development branch and build it yourself, exactly like a
mainline build:

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
git checkout dev
go build -o yingshield ./cmd/yingshield
# or: make build   # produces bin/yingshield
```

You need a Go toolchain matching `go.mod` (`go.mod` is
authoritative for the version). Prefer Docker? Build the image
yourself from the repository `Dockerfile` on the `dev` branch; no
official prebuilt image is published.

Beta builds are for testing. They may be unstable, their
configuration format may still change, and they carry no support
or security-patch commitment. When reporting a beta problem,
include the exact commit (`git rev-parse HEAD`) so maintainers
can reproduce it. Do not run a beta build as your only line of
production defense.

## Community source builds vs. the commercial package

The distribution boundary is deliberate and is not changed by the
release workflow:

- **Community Edition (this repository, AGPL-3.0)** is distributed
  as **source only**. Users download the source — `master` for
  normal use, `dev` for beta / test versions — and compile and
  install it themselves (`go build`, or a self-built Docker image
  from the repository `Dockerfile`). No prebuilt Community
  binaries and no official prebuilt container image are provided
  as a distribution channel. The artifact the `Release` workflow
  attaches to a GitHub release is the build output of that
  mainline release, compiled from the tagged `master` source; the
  supported way to obtain the Community Edition remains building
  the source yourself, on whatever platform you run.
- **Commercial edition** is the exception: it is delivered
  **prebuilt, as a single package for one fixed architecture**
  (architecture and package format details are decided by the
  commercial offering, not by this repository), together with the
  maintenance, priority security patches, support/SLA, and feature
  unlocks that define it. Commercial code never lives in this
  repository, and the commercial line forks from Community Edition
  major versions; nothing in this branching model gives the
  Community Edition a multi-platform prebuilt distribution, and
  nothing gives the commercial package a source-build requirement.

In short: community users compile; commercial customers receive
one prebuilt fixed-architecture package. The branches above govern
the Community Edition source, and the `Release` workflow only
automates building mainline when a maintainer publishes a release.
