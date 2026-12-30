# Contributing to YingShield

YingShield-瀛盾 is a self-hosted, open-source WAF that defends
assets against AI-automated probing, scanning, and attacks. This
repository is the **Community Edition** (AGPL-3.0). Contributions
are welcome; this document explains which branch to target, how to
build and test, and what belongs in this repository. The branch and release model
is in [docs/BRANCHING.md](docs/BRANCHING.md).

## Branch model in brief

`master` is the current unreleased development line. Create short-lived
branches from it and target `master` for pull requests, including fixes.
`dev` is planned but does not exist; the proposed release and hotfix flow
in [Branching](docs/BRANCHING.md) is not in effect.

## Building and testing

You need a Go toolchain matching `go.mod`; `go.mod` is
authoritative for the version. The Community Edition is
source-only, so building it yourself is also how you run it:

```sh
git clone https://github.com/mc-yzy15/YingShield.git
cd YingShield
go build -o yingshield ./cmd/yingshield
# or: make build        # produces bin/yingshield
```

To try an unreleased build, compile the checked-out commit on `master`
or build the repository `Dockerfile`. Include the exact commit
(`git rev-parse HEAD`) in bug reports.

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

## Repository scope

- **Community Edition is distributed as source only.** Users
  download the unreleased source from `master`
  and compile and install it themselves. Do not add prebuilt
  binaries, vendored build outputs, or a multi-platform binary
  distribution to this repository; the only automated build
  artifact is the one the `Release` workflow attaches to a
  maintainer-published mainline release.
- Do not commit private code, credentials, or customer material.
- YingShield is an original implementation. Do not copy code,
  assets, or branding from other WAF products into this
  repository; design references are credited in
  [docs/CREDITS.md](docs/CREDITS.md), and referenced projects'
  code is not integrated.

## Pull request checklist

- [ ] Branched from and targeted at `master`.
- [ ] One focused change; unrelated cleanup split out.
- [ ] `gofmt`, `go vet`, tests, and race detector pass locally.
- [ ] Tests added or updated for the changed behavior.
- [ ] Documentation updated if behavior, configuration, or limits
      changed (README.md and README-ZH.md are kept in sync).
- [ ] New third-party material, if any, is license-checked and
      recorded in `THIRD_PARTY_NOTICES.md`.
- [ ] No private code, secrets, or copied third-party code.

By contributing, you agree that your contribution is licensed
under the repository's license, AGPL-3.0 (see `LICENSE`).
