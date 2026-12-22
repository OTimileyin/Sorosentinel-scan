//! Smoke tests verifying the `scan_core` public API surface compiles cleanly
//! as a lean, embeddable library with no CLI, HTTP client, or async runtime
//! dependencies.
#![forbid(unsafe_code)]

use scan_core::{
    ClaimedMeta, Indicator, IndicatorCode, KnownBadHashes, RULESET_VERSION, SarifRuleMetadata,
    ScanError, ScanLimits, ScanMetrics, ScanReport, rule_metadata, scan, scan_with_limits,
    to_sarif,
};

/// Minimal valid WASM binary: magic `\0asm` + version `1`.
const MINIMAL_WASM: &[u8] = b"\0asm\x01\0\0\0";

#[test]
fn public_api_minimal_scan_and_sarif_compile_and_run() {
    let known_bad = KnownBadHashes::default();
    let limits = ScanLimits::default();

    let report: ScanReport = scan(MINIMAL_WASM, &known_bad).expect("minimal wasm parses");
    let report_with_limits: ScanReport =
        scan_with_limits(MINIMAL_WASM, &known_bad, &limits).expect("minimal wasm parses");

    // Deterministic output for the same input and ruleset version.
    assert_eq!(report, report_with_limits);
    assert_eq!(report.ruleset_version, RULESET_VERSION);
    assert_eq!(report.wasm_sha256.len(), 64);

    // Never claim "safe"; always preserve not_checked[] disclosures.
    assert!(!report.not_checked.is_empty());

    // Exercise public types re-exported at the crate root.
    let _meta: &ClaimedMeta = &report.claimed_meta;
    let _metrics: &ScanMetrics = &report.metrics;
    let _indicators: &[Indicator] = &report.indicators;
    let _code: IndicatorCode = IndicatorCode::NoSpec;
    let _rule: SarifRuleMetadata = rule_metadata(_code);

    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
}

#[test]
fn public_api_rejects_hostile_non_wasm_input() {
    let err: ScanError = scan(b"not a wasm module", &KnownBadHashes::default())
        .expect_err("non-wasm input must fail");
    assert!(!err.to_string().is_empty());
}

#[test]
fn scan_core_manifest_has_no_cli_http_or_async_dependencies() {
    let manifest = include_str!("../Cargo.toml");
    let forbidden = [
        "clap",
        "reqwest",
        "hyper",
        "tokio",
        "async-std",
        "smol",
        "ureq",
        "surf",
        "isahc",
        "curl",
        "tonic",
        "axum",
        "warp",
        "actix",
    ];
    for crate_name in forbidden {
        assert!(
            !manifest.contains(crate_name),
            "scan-core Cargo.toml must not depend on `{crate_name}`"
        );
    }
}
