# Contributing to YingShield

YingShield-瀛盾 is a self-hosted, open-source WAF that defends
assets against AI-automated probing, scanning, and attacks. This
repository is the **Community Edition** (AGPL-3.0). Contributions
are welcome; this document explains which branch to target, how to
build and test, and the boundaries that keep the Community and
commercial editions separate. The full branch and release model
is in [docs/BRANCHING.md](docs/BRANCHING.md).

## Branch model in brief

YingShield has two long-lived branches:

- **`master` — mainline.** Stable. Major versions are released
  from here, and urgent hotfixes are merged here directly.
- **`dev` — development.** Integration line for the next version;
  beta / test versions live here. Expect breakage.

Target your pull request accordingly:

| Change | Branch from | Pull request target |
| --- | --- | --- |
| Feature | `dev` | `dev` |
| Ordinary bug fix | `dev` | `dev` |
| Urgent production hotfix | `master` | `master` (then back-merge to `dev`) |
| Documentation | the branch it corrects | that branch |

Name working branches `feature/<name>`, `fix/<name>`,
`hotfix/<name>`, or `docs/<name>`, keep each one focused on a
single change, and delete it after merging. Do not push directly
to `master` or `dev`; everything lands through a reviewed pull
request with green CI.

Releases are cut by maintainers only: when a major version is
ready, `dev` is promoted to `master`, tagged `vX.Y.Z`, and
published as a GitHub release. Publishing the release triggers
the `Release` workflow (`.github/workflows/release.yml`), which
checks out the current `master`, builds it with the Go version
declared in `go.mod`, and attaches the build artifact and its
SHA-256 checksum to the release. Contributors never need to build
or upload release artifacts by hand.

## Hotfixes

If you find a defect in the released mainline that cannot wait
for the next major version (security hole, crash, protection
bypass):

1. Branch `hotfix/<name>` from `master`, not from `dev`.
2. Keep the change minimal — the fix, a regression test, and any
   documentation it invalidates. No refactoring or extra features.
3. Open the pull request against `master`. Review can be
   expedited; CI cannot be skipped.
4. After it merges, a maintainer tags a patch release
   (`vX.Y.(Z+1)`) and publishes it, which builds and attaches the
   artifact automatically.
5. Make sure the fix is back-merged into `dev` right away so the
   next major version does not reintroduce it. If you opened the
   hotfix, please open (or confirm) that back-merge too.

Security vulnerabilities in YingShield itself should **not** be
reported as public issues or pull requests first — follow
[docs/SECURITY.md](docs/SECURITY.md).

## Building and testing

You need a Go toolchain matching `go.mod`; `go.mod` is
authoritative for the version. The Community Edition is
source-only, so building it yourself is also how you run it:

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
git checkout dev        # for development / beta work
go build -o yingshield ./cmd/yingshield
# or: make build        # produces bin/yingshield
```

To try a beta / test version, check out `dev` and compile it the
same way (or build the repository `Dockerfile` yourself; no
official prebuilt image is published). Beta builds are unstable,
carry no support commitment, and bug reports against them should
include the exact commit (`git rev-parse HEAD`).

Before opening a pull request, run what CI runs:

```sh
gofmt -l .              # must print nothing
go vet ./...
go test -count=1 ./...
CGO_ENABLED=1 go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o /tmp/yingshield ./cmd/yingshield
```

New behavior needs tests. Prefer the standard library; a new
third-party dependency needs its license checked first and an
entry in `THIRD_PARTY_NOTICES.md` (and the credits page) in the
same pull request.

## Community / commercial boundary

Please respect the edition boundary when contributing:

- **Community Edition is distributed as source only.** Users
  download the source (`master` for normal use, `dev` for beta)
  and compile and install it themselves. Do not add prebuilt
  binaries, vendored build outputs, or a multi-platform binary
  distribution to this repository; the only automated build
  artifact is the one the `Release` workflow attaches to a
  maintainer-published mainline release.
- **The commercial edition is delivered prebuilt, as a single
  package for one fixed architecture**, with maintenance,
  priority security patches, support/SLA, and feature unlocks.
  Its code lives outside this repository and forks from Community
  Edition major versions. Commercial code, license keys, and
  customer material must never be committed here.
- YingShield is an original implementation. Do not copy code,
  assets, or branding from other WAF products into this
  repository; design references are credited in
  [docs/CREDITS.md](docs/CREDITS.md), and referenced projects'
  code is not integrated.

## Pull request checklist

- [ ] Branched from, and targeted at, the right branch
      (`dev` normally, `master` only for hotfixes).
- [ ] One focused change; unrelated cleanup split out.
- [ ] `gofmt`, `go vet`, tests, and race detector pass locally.
- [ ] Tests added or updated for the changed behavior.
- [ ] Documentation updated if behavior, configuration, or limits
      changed (README.md and README-ZH.md are kept in sync).
- [ ] New third-party material, if any, is license-checked and
      recorded in `THIRD_PARTY_NOTICES.md`.
- [ ] No commercial code, secrets, or copied third-party code.

By contributing, you agree that your contribution is licensed
under the repository's license, AGPL-3.0 (see `LICENSE`).
