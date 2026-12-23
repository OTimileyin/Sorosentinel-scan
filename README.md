![SoroSentinel Scan Banner](media/sorosentinel-scan.jpg)

# SoroSentinel Scan

[![CI](https://github.com/SoroSentinel/Sorosentinel-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/SoroSentinel/Sorosentinel-scan/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SoroSentinel/Sorosentinel-scan/badge)](https://scorecard.dev/viewer/?uri=github.com/SoroSentinel/Sorosentinel-scan)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-blue.svg)](https://sorosentinel.github.io/Sorosentinel-intel/)
![Rust](https://img.shields.io/badge/Rust-1.98-DEA584?logo=rust)
![Stellar](https://img.shields.io/badge/Stellar-Soroban-black)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Scan is a Rust library and CLI that inspects deployed Soroban contract bytecode without running it. It validates the WASM under strict size and count limits and checks it against a list of known-bad hashes. It also reports capability indicators:
- the contract can replace its own code;
- it can deploy other contracts;
- it calls other contracts;
- it writes its own storage while importing no signature check;
- it ships no interface spec;
- it claims an interface version older than anything currently deployed.

The output is those indicators plus a list of what was not checked. It never gives a verdict.

Scan runs in three places:
- Intel runs it as a one-shot job in a locked-down container.
- Guard's `sorosentinel contract C…` fetches a deployed contract's code and runs it.
- The [GitHub Action](#github-action) runs it on every pull request that builds a contract.

It is part of **SoroSentinel**, security tooling for the Stellar ecosystem. SoroSentinel advises. It never controls the network and never touches private keys.

## Watch it work

[![A 23-second film: the word "execute" struck through, then a ScanReport assembling field by field, then the six codes it always reports](media/sorosentinel-scan.jpg)](media/sorosentinel-scan.mp4)

No contract, module hash or endpoint appears in it. The `wasm_sha256` field is named but never filled, and the three indicators on screen are capability names with short explanations, not findings about anything deployed.

The caps are this repo's own (`crates/scan-core/src/limits.rs`), and only four of them come from measurement:
- The `MAX_SPEC_*` caps were set after sampling 61 distinct contract modules across 6,000 testnet ledgers.
- The env-meta shape and the `S-OLD-SDK` floor come from a separate 73-module sample, described under [Fuzz seeds](#fuzz-seeds).

The other caps are limits chosen for safety, not copied from the network. `MAX_MODULE_BYTES` carries a `TODO(verify)` against the network's maximum contract size. A section over its cap is dropped entirely, never truncated. Two indicators read a module's own claims instead of measuring it. Every SARIF result is `level: none`, because no Scan output is a determination.

Music: ["Business Moves Vol. 12"](https://www.ende.app) by Sascha Ende, used under CC BY 4.0.

## Maintainers

| Maintainer | GitHub | Contact |
|---|---|---|
| Allison | [@Teescom](https://github.com/Teescom) | [GitHub](https://github.com/Teescom) |

## Community

Ask questions and coordinate in [Issues](https://github.com/SoroSentinel/Sorosentinel-scan/issues). The documentation is on the [documentation site](https://sorosentinel.github.io/Sorosentinel-intel/).

## How the pieces fit

| Repo | Language | Role |
|---|---|---|
| [Sorosentinel-intel](https://github.com/SoroSentinel/Sorosentinel-intel) | Go | Evidence, detectors, signals, API, signed snapshot, allowance index, `toml-lint`, shared schemas |
| [Sorosentinel-guard](https://github.com/SoroSentinel/Sorosentinel-guard) | TypeScript | Pre-signing transaction analysis: SDK, `sorosentinel` CLI, MCP server, browser extension, [web playground](https://sorosentinel.github.io/Sorosentinel-guard/) |
| [Sorosentinel-scan](https://github.com/SoroSentinel/Sorosentinel-scan) | Rust | This repo: static triage of deployed Soroban WASM, plus a GitHub Action with SARIF output |

Data flows from Scan to Intel, then through the signed snapshot or API to Guard. The repos only talk through versioned schemas, and Intel owns those schemas.

## Status

The minimal library is complete. It has:
- the parser, with resource caps;
- capability and interface indicators;
- deterministic `ScanReport` JSON, validated against Intel's pinned schema;
- the CLI, with SARIF 2.1.0 output (see [Output formats](#output-formats));
- the [GitHub Action](#github-action);
- a sandbox image with no network, a read-only filesystem, no capabilities, a syscall allowlist, resource limits and a timeout;
- fuzz targets for every parser path.

Two indicators read a module's own claims instead of measuring it:
- `S-OLD-SDK` reports the protocol version a module writes in its `contractenvmetav0` section.
- `S-SEP41-DEVIATION` fires when a module declares three or more of the ten SEP-41 function names (enough to read as a token claim) and the signatures it declares differ from the interface.

`S-SPEC-EXPORT-MISMATCH` compares a fully readable spec with actual WASM
function exports in both directions. Only the exact standard names `_`,
`__constructor`, `__check_auth`, and `memory` are excluded. Absent, empty,
malformed or duplicate spec sections are not treated as an empty function list.
The complete `spec_only_function_count` and `wasm_only_function_count` accompany
`spec_only_names_hex` and `wasm_only_names_hex`: UTF-8 hexadecimal prefixes of
at most 64 bytes for the first three sorted names. Encoding prevents untrusted
export names from becoming public prose, control characters, or markup.

`S-SEP41-ADMIN-EXPORTS` names actual `clawback`, `mint`, `set_admin`, and
`set_authorized` exports when the spec or the actual export surface has at
least three SEP-41 interface names. Those optional names are informational;
their presence does not establish who can call them or how they behave.
Both findings retain every `not_checked` disclosure and never raise a level alone.

`S-USES-PRNG` names the host pseudo-random functions a module imports.
`S-SEP41-NO-EVENTS` fires when a module's spec reads as a token claim but the
module does not import `contract_event`. Both read the import list only and are
informational.

A module without `S-SEP41-DEVIATION` hasn't been shown to conform. A module that declares nothing token-like is never compared, and neither indicator looks at behaviour, events or what the declared types mean. So `NC-SEP41-CONFORMANCE` stays in `not_checked` even when the indicator fires.

`S-NO-AUTH-CHECK` measures the import list rather than a module's own claims, and it is coarse by the same reasoning: a write can be reached through a cross-contract call, and the signature check can live in the contract being called. It is informational, so it never raises a level on its own, and `NC-AUTH-CHECKS` stays in `not_checked` because auth logic itself is not analyzed.

Not built: what AGENTS.md §4 puts outside v1. That includes fuzzy similarity and dynamic analysis, which ADR 0007 approved as Phase 2 scope; their design still needs its own approval, and the work starts after the Phase 1 exit. The GitHub Action is the exception. It was built under written approval dated 2026-12-03, and it is the S-7 CI action, not Repo Guard, which ADR 0003 keeps parked.

## Quick start

You need Rust via rustup; the toolchain in `rust-toolchain.toml` installs itself. The sandbox also needs Docker.

```bash
git clone https://github.com/SoroSentinel/Sorosentinel-scan.git
cd Sorosentinel-scan
make deps
make verify
cargo run -p scan-cli -- path/to/contract.wasm
```

| Command | What it does |
|---|---|
| `make verify` | rustfmt check, clippy `-D warnings`, tests, contract test |
| `make test` | `cargo test` |
| `make test-contract` | Check pinned schema checksums, validate `ScanReport` output against Intel's pinned schema |
| `make action-test` | Test the composite action against a fake scanner and a local release mirror (no network) |
| `make pin-schemas` | Re-pin Intel's schemas at `INTEL_SCHEMAS_TAG` (needs network) |
| `make sandbox` | Build the sandbox image |
| `make fuzz` | Run each fuzz target for `FUZZ_SECONDS` (default 60) |

### Output formats

```bash
cargo run -p scan-cli -- path/to/contract.wasm                 # ScanReport JSON
cargo run -p scan-cli -- path/to/contract.wasm --format sarif  # the same report as SARIF 2.1.0
cargo run -p scan-cli -- path/to/contract.wasm --pretty        # either format, indented for reading
cargo run -p scan-cli -- path/to/contract.wasm --output report.json  # written whole or not at all
```

JSON is the default. It is the complete record, and it is what Intel reads.
`--format sarif` renders the same `ScanReport` for code-scanning tools: one
run, one artifact named `<wasm_sha256>.wasm`, and one result per indicator and
per `not_checked` code.

- Informational indicators are SARIF `kind: informational`. Everything else,
  including the `not_checked` codes, is `kind: review`.
- Every result is `level: none`, because no Scan output is a determination
  (§3.3).
- A rule carries only its `id`. Approved rule text needs an Intel template and
  a pin, which this repo doesn't have yet, so `message.text` is the code plus
  its `key=value` facts and nothing else (§5).

Failures still exit 1, with `{"error": "<code>"}` on stderr and nothing on
stdout.

`--known-bad-hashes <file>` works with either format.

### Exit status and CI gating

By default Scan is advisory: a printed report exits 0 whatever it lists.
`--fail-on-indicator` opts in to strict gating for CI. The report is still
printed in full on stdout, `not_checked` included, and only the exit status
changes:

| Exit | Meaning |
|---|---|
| `0` | Report printed, or written to `--output`. With `--fail-on-indicator`, the report lists no indicators |
| `1` | Scan error: `{"error": "<code>"}` on stderr, nothing on stdout |
| `2` | Usage error |
| `3` | `--fail-on-indicator` was given and the report lists at least one indicator |

```bash
cargo run -p scan-cli -- path/to/contract.wasm --fail-on-indicator
cargo run -p scan-cli -- --help
```

Every entry in `indicators[]` counts, informational ones included; the flag is
your own gate and changes no level in the report. `not_checked` codes never
count, because every report has them. Exit 0 means only that no indicator was
listed, not that the module was found to be without issues.

### GitHub Action

`action/` is a composite action for repositories that build Soroban contracts.
It downloads the release named by `version`, checks the archive against the
release's `SHA256SUMS` and its Sigstore build provenance attestation, scans
every module the `paths` globs match, and writes one SARIF 2.1.0 log. The scan
step opens no network connection; only the download and attestation steps do.

```yaml
permissions:
  contents: read
  security-events: write   # omit and the log is kept as a workflow artifact
steps:
  - uses: actions/checkout@<full commit SHA>
  - uses: SoroSentinel/Sorosentinel-scan/action@<full commit SHA>
    with:
      paths: target/wasm32*/release/*.wasm
```

| Input | Default | What it does |
|---|---|---|
| `version` | `v0.1.0` | Release tag to download and verify. A tag, never `latest`. |
| `paths` | `target/wasm32*/release/*.wasm` | Newline- or comma-separated globs relative to the workspace. `**` matches across directories; `..`, absolute paths and symlinks leaving the workspace are refused. |
| `sarif-file` | `sorosentinel-scan.sarif` | Workspace-relative path of the merged log. |
| `target` | detected | Release triple: `x86_64-unknown-linux-gnu` on Linux x86_64, `aarch64-apple-darwin` on macOS arm64. |
| `known-bad-hashes` | none | Local file of known-bad SHA-256 hashes, one per line. Never fetched. |
| `scan-repository` | `SoroSentinel/Sorosentinel-scan` | Repository publishing the verified release; change only to test a fork's release. |
| `upload-sarif` | `true` | Upload to code scanning, with an artifact fallback. |

Outputs: `sarif-file`, `files-scanned`, `unanalyzable`.

| Situation | What happens |
|---|---|
| No module matches `paths` | The step fails and prints the pattern and a build hint |
| The archive or attestation doesn't match | The step fails before anything is scanned |
| A module is over the 1 MiB cap, or Scan rejects it | It becomes a `SCAN-UNANALYZABLE` SARIF result, so it can't go missing |
| The workflow token can't write `security-events` (pull requests from forks) | The log is uploaded as the `sorosentinel-scan-sarif` artifact, and a notice says so |

The log follows the CLI's SARIF rules above. `SCAN-UNANALYZABLE` is the
action's one addition. `make action-test` covers every situation in the table
against a fake scanner.

The action was built under written approval dated 2026-12-03 (BUILD_PLAN_3-10,
item #7, recorded in ADR 0007).

### Fuzz seeds

`make fuzz` builds synthetic WASM seeds into the gitignored corpus, from the
same byte builders the unit tests use (`crates/scan-core/tests/fuzz_seeds.rs`).
Real deployed modules reach parser paths that synthetic seeds don't. Drop
`.wasm` files in `fuzz/seeds/scan/` and `make fuzz` passes that directory to
every WASM target (`scan`, `parse`, `env_meta`, `spec`, `meta`). The directory is
gitignored, so downloaded modules are never committed. Check the license of
anything you put there.

Intel fetches real modules, because it already has an HTTP client and the
Stellar XDR definitions. `scan-core` deliberately has neither; its dependencies
are `wasmparser`, `sha2` and `serde`. From an Intel checkout:

```sh
go run ./cmd/intel-fuzz-seeds -out ../Sorosentinel-scan/fuzz/seeds/scan -span 5000
```

On testnet on 2026-10-28, 3,000 ledgers yielded 73 distinct modules (1.1 MB),
so use a wide `-span`. Deployed contract bytecode is public ledger data, used
here only as parser input. Being public grants no license for anything else,
which is why the directory stays gitignored.

## Repository layout

| Path | What |
|---|---|
| `crates/scan-core/` | Parser, limits, indicators, `ScanReport` |
| `crates/scan-cli/` | `sorosentinel-scan` binary |
| `action/` | Composite GitHub Action: verified download, `SCAN-UNANALYZABLE`/SARIF mapping, tests |
| `sandbox/` | Container image, `run.sh` and the seccomp profile (see `sandbox/README.md`) |
| `intel-schemas/` | Intel's `ScanReport` schema pinned at a tag (generated by `scripts/pin-intel-schemas.sh`; do not edit) |
| `fuzz/` | cargo-fuzz targets and seeds |

## Contributing

Every issue is labelled by difficulty, type and area, and `good first issue` is the place to start. Comment on one to be assigned, then follow [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Every PR must pass `make verify`. AI coding agents must follow [AGENTS.md](AGENTS.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue. This code has **not been audited**.

## Contributors

[![Contributors](https://contrib.rocks/image?repo=SoroSentinel/Sorosentinel-scan)](https://github.com/SoroSentinel/Sorosentinel-scan/graphs/contributors)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
