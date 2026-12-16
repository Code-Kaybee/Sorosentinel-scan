# Changelog

All notable changes to this repository. Versions follow [Semantic Versioning](https://semver.org/); `RULESET_VERSION` changes whenever an indicator's behavior changes.

## [Unreleased]

- Code of conduct and changelog.
- README and CONTRIBUTING: removed dead community links.
- `feat(scan)`: composite GitHub Action in `action/`. It downloads the named
  release archive, checks it against the release `SHA256SUMS` and the Sigstore
  build provenance attestation, scans every module matched by `paths`, and
  writes one merged SARIF 2.1.0 log; a missing match, a bad checksum or a bad
  attestation fails, a module over the 1 MiB cap or one Scan rejects becomes a
  `SCAN-UNANALYZABLE` SARIF result, and without `security-events` the log goes
  to a workflow artifact with a notice. Built under written approval dated
  2026-12-03 (BUILD_PLAN_3-10 item #7); it is the S-7 CI action, not Repo
  Guard, which ADR 0003 (owned by `sorosentinel-intel`) keeps parked. Every
  action it calls is pinned by commit SHA, and `make action-test` is part of
  `make verify`.
- `feat(scan-core)`: `S-CALL-INDIRECT`, an informational indicator for a module
  whose code section dispatches through a table with `call_indirect`. The
  operator is read from the bytecode, so the report says the static call graph
  is only partly visible; whether any dispatch is reached is not analyzed.
  `S-CREATES-CONTRACTS` now also covers `ledger.create_asset_contract`
  (`("l", "4")`), the host function that deploys a Stellar Asset Contract.
  `RULESET_VERSION` is `2026.12.0` because both change what a report emits.

## [0.1.0] - 2026-11-01

First release.

- WASM parser with size, section and name caps; `#![forbid(unsafe_code)]`.
- Seven indicators: `S-KNOWN-BAD-HASH`, `S-UPGRADEABLE`, `S-CREATES-CONTRACTS`, `S-CROSS-CALL`, `S-NO-SPEC`, `S-OLD-SDK`, `S-SEP41-DEVIATION`. Only `S-KNOWN-BAD-HASH` can raise a level.
- Deterministic `ScanReport` JSON validated against Intel's pinned schema, with `not_checked` always listed.
- `scan-cli` with JSON and SARIF 2.1.0 output.
- Sandbox image: no network, read-only, no capabilities, seccomp allowlist, resource limits, timeout.
- Fuzz targets for every parser path (`scan`, `parse`, `env_meta`, `spec`, `known_bad_hashes`).

[Unreleased]: https://github.com/SoroSentinel/Sorosentinel-scan/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/SoroSentinel/Sorosentinel-scan/releases/tag/v0.1.0
