# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the release tag.

## [Unreleased]

### Fixed

- Token-store load failures now fail startup closed instead of replacing the
  in-memory state with an empty issued/revocation/blacklist store that the next
  write could persist over the real file. Missing stores require explicit
  first-run opt-in (`TOKEN_STORE_ALLOW_INIT=1`); unreadable files, malformed
  JSON, and invalid schemas always abort startup without modifying the file.

## [0.1.15] - 2026-11-13

### Fixed

- A failed token-store write no longer surfaces as an unhandled rejection,
  which could terminate the process. The failure is logged, the in-memory
  state stays marked dirty, and the write is retried after five seconds.
  `flushStore()` now writes pending state immediately and is used by the tests
  so their temporary directories are removed deterministically.
- The secret-scan workflow saved the release archive under a different name
  than the checksum file referenced, so verification failed. The archive keeps
  its published name now, and both workflows use the current major versions of
  `actions/checkout` and `actions/setup-node`.

[0.1.15]: https://github.com/SciNetHPC/mcp-token-issuer/releases/tag/v0.1.15

## [0.1.14] - 2026-11-13

First public release. The code is the service that runs in SciNet production,
with small changes for external deployments. The production image at the time
of publication is `0.1.13` and predates this release; build `0.1.14` from this
tree before deploying the changes below.

### Added

- `BALAM_GROUP_CN` configuration variable, so the POSIX group used for the
  Balam access rule is not hard-coded. The default remains `lcl_balam`.
- `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE` (MIT), and this
  changelog.
- CI workflows for type-checking, tests, the bundle build, and secret
  scanning.

### Changed

- The process now refuses to start when the configured service list contains
  a cluster-gated entry and `LDAP_URL` is unset. Previously the gated services
  were silently hidden, which is indistinguishable from a permissions bug.
  Deployments without cluster gating are unaffected.
- The UI title and introduction are no longer branded with a site name or
  hostname, so another deployment does not inherit them. Both languages were
  updated.

### Fixed

- The admin-list test sets the required secrets itself, so the suite runs
  without a local `.env`.

### Removed

- Deployment manifests and the site-specific operations runbook. Those are
  maintained privately by SciNet; this repository contains service code only.

[0.1.14]: https://github.com/SciNetHPC/mcp-token-issuer/releases/tag/v0.1.14
