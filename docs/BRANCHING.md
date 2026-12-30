# Branching and release model

## Current development

`master` is the default branch and the current unreleased development
line. There is no `dev` branch or versioned YingShield release yet. The
`model` tag is for model artifacts, not a YingShield version.

Branch from `master` and target `master` in pull requests. Build from
source (or build the included Dockerfile yourself) and include the exact
commit (`git rev-parse HEAD`) when reporting a problem. See
[CONTRIBUTING.md](../CONTRIBUTING.md) for build and validation commands.

## Planned release flow

Once `dev` exists, it can serve as the integration line for unreleased
feature and fix branches. Release preparation would promote tested work to
`master`; a release would be identified by a `vX.Y.Z` tag on `master`, not
by a long-lived release branch. Urgent fixes to a released line would be
based on `master` and merged back to `dev` once that branch exists. This
flow is not in effect today.

The existing GitHub workflow runs on release publication to build and
attach an artifact and checksum. There is no published versioned delivery
channel or official prebuilt image today.
