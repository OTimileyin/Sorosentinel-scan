# Changelog

All notable changes to this repository. Versions follow [Semantic Versioning](https://semver.org/); `RULESET_VERSION` changes whenever an indicator's behavior changes.

## [Unreleased]

- `feat(scan-cli)`: `--output <path>` writes the report atomically; a failed scan or write leaves no partial file.
- `feat(scan-cli)`: `--version` prints the crate version and `ruleset_version`.
- `fix(scan-core)`: the `deviating_functions` fact of `S-SEP41-DEVIATION` stays
  within the schema's 512-character limit. A declared signature with many
  inputs could push it to several thousand, which made the report invalid. A
  cut value ends in `...`; `deviating_function_count` is always complete.
  `RULESET_VERSION` is `2026.12.5`.
- `fix(scan-core)`: `S-USES-PRNG` and `S-SEP41-NO-EVENTS`, already emitted since
  `2026.12.3`, are now in `IndicatorCode` and have SARIF rule metadata. The
  first reports imports of the host's pseudo-random functions, the second a
  token-like module that does not import `contract_event`. Both are
  informational.
- `feat(scan-cli)`: `--fail-on-indicator` for strict CI gating. The report is
  printed as before, and the exit status is 3 when it lists at least one
  indicator (0 when it lists none); errors still exit 1 and usage errors 2.
  Without the flag the exit status is unchanged. `--help` (or `-h`) alone now
  prints the usage, the flags and the exit statuses on stdout and exits 0.
- `test(scan-core)`: add `test_multiple_conflicting_envmeta_sections` covering
  conflicting `contractenvmetav0` sections in either order and with a third
  repeated section; the claim stays deterministic and reports no protocol.
- `fix(scan-core)`: merge multiple `contractspecv0` custom sections in module
  order instead of cancelling on more than one, with the shared byte, section,
  entry, and string caps still applied across the combined sections.
  `RULESET_VERSION` is `2026.12.6`.
- `fix(scan-core)`: parse `contractmetav0` key-value metadata with bounded section,
  byte, and entry caps, and surface a readable `rssdkver` value as
  `claimed_meta.sdk_version`. Malformed, oversized, flooded, or contradictory
  metadata is reported as no claim. `RULESET_VERSION` is `2026.12.4`.

- `feat(cli)`: `--pretty` prints the JSON or SARIF output indented by two spaces
  for reading. The default stays compact on one line, and both parse to the same
  value (#189).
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
- `feat(scan-core)`: `S-NO-AUTH-CHECK`, an informational indicator for a module
  that imports storage writes (`ledger.put_contract_data`,
  `ledger.del_contract_data`) while importing neither `address.require_auth` nor
  `address.require_auth_for_args`. The import list is the whole basis: a write can
  be reached through a cross-contract call and the signature check can live in the
  contract called, so the indicator over-reports by design, names the imports it
  saw in `storage_write_imports`, and leaves `NC-AUTH-CHECKS` in `not_checked`.
  `address.authorize_as_curr_contract` does not suppress it, because it authorizes
  as the contract rather than requiring a signer. `RULESET_VERSION` is `2026.12.1`.
- `test(scan-core)`: regression guards for the four wave-12 contract cases —
  `#![forbid(unsafe_code)]` read back from both crate roots and every source file
  under them, zero-length `contractspecv0` / `contractenvmetav0` sections, the
  per-import basis of `S-CREATES-CONTRACTS`, and the storage-write/auth matrix
  above.
- `feat(scan-core)`: `S-CREATES-CONTRACTS` now also covers `ledger.upload_wasm`
  (`("l", "5")`, exposed by `soroban-sdk` as `Deployer::upload_contract_wasm`)
  as part of the contract-deployment surface. `RULESET_VERSION` is `2026.12.2`.
- `test(scan-core)`: add `test_function_code_count_mismatch`,
  `test_upgradeable_indicator_positive_and_negative`, and
  `test_upload_contract_wasm_import`.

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
