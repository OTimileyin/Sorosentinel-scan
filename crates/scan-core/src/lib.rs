//! Static triage of Soroban WASM. Produces indicators and a `not_checked`
//! list, never a verdict, and never executes the module.
#![forbid(unsafe_code)]

pub mod detectors;
pub mod limits;
pub mod meta;
pub mod parse;
pub mod report;
pub mod sarif;
pub mod spec;

pub use detectors::IndicatorCode;
pub use limits::ScanLimits;
pub use report::{
    ClaimedMeta, Indicator, KnownBadHashes, ScanError, ScanMetrics, ScanReport, scan,
    scan_with_limits,
};
pub use sarif::{SarifRuleMetadata, rule_metadata, to_sarif};

/// Stamped into every report. Change it whenever detectors or caps change.
pub const RULESET_VERSION: &str = "2026.12.4";
