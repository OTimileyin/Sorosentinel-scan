//! ScanReport, conforming to sorosentinel-intel schemas/jsonschema/ScanReport.json.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::RULESET_VERSION;
use crate::detectors::{SPEC_SECTION, detect};
use crate::limits::{MAX_KNOWN_BAD_HASHES, ScanLimits};
use crate::parse::parse_with_limits;

/// Always reported: what this ruleset does not examine.
pub const NOT_CHECKED: &[&str] = &[
    "NC-AUTH-CHECKS",
    "NC-RUNTIME-BEHAVIOR",
    "NC-SDK-VERSION",
    "NC-SEP41-CONFORMANCE",
    "NC-SOURCE-CODE",
    "NC-UPGRADE-AUTHORITY",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Indicator {
    pub code: &'static str,
    pub informational: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, String>,
}

/// Values read from the module's own custom sections: untrusted claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClaimedMeta {
    pub spec_present: bool,
    /// The raw SDK-version string claimed in `contractmetav0`, if readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdk_version: Option<String>,
    /// The protocol version the module claims to target. Omitted when the
    /// module made no readable claim, which is not the same as claiming zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
}

/// Deterministic structural counts of the scanned WASM module for Intel worker
/// telemetry. Omits wall-clock timings so outputs stay reproducible, and is
/// skipped when serializing `ScanReport` to preserve the pinned `ScanReport.json`
/// schema contract.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ScanMetrics {
    pub wasm_bytes: usize,
    pub section_count: usize,
    pub import_count: usize,
    pub export_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    pub wasm_sha256: String,
    pub ruleset_version: &'static str,
    pub indicators: Vec<Indicator>,
    pub not_checked: Vec<&'static str>,
    pub claimed_meta: ClaimedMeta,
    #[serde(skip)]
    pub metrics: ScanMetrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanError {
    TooLarge,
    Invalid,
    NotCoreModule,
    LimitExceeded(&'static str),
    BadHashList,
}

impl ScanError {
    /// Stable code for the CLI's error output. Intel maps any error to unanalyzable.
    pub fn code(&self) -> &'static str {
        match self {
            ScanError::TooLarge => "too_large",
            ScanError::Invalid => "invalid_wasm",
            ScanError::NotCoreModule => "not_core_module",
            ScanError::LimitExceeded(_) => "limit_exceeded",
            ScanError::BadHashList => "bad_hash_list",
        }
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::LimitExceeded(what) => write!(f, "limit_exceeded: {what}"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for ScanError {}

/// Known-bad WASM hashes supplied by Intel at run time (never baked in).
#[derive(Debug, Default)]
pub struct KnownBadHashes(BTreeSet<String>);

impl KnownBadHashes {
    /// One lowercase hex SHA-256 per line; blank lines ignored. Any other line is an error.
    pub fn parse(text: &str) -> Result<Self, ScanError> {
        let mut set = BTreeSet::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let valid =
                line.len() == 64 && line.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !valid || set.len() >= MAX_KNOWN_BAD_HASHES {
                return Err(ScanError::BadHashList);
            }
            set.insert(line.to_owned());
        }
        Ok(Self(set))
    }

    pub fn contains(&self, sha256_hex: &str) -> bool {
        self.0.contains(sha256_hex)
    }
}

/// Scans `bytes`. Deterministic for the same bytes, hash list and RULESET_VERSION.
pub fn scan(bytes: &[u8], known_bad: &KnownBadHashes) -> Result<ScanReport, ScanError> {
    scan_with_limits(bytes, known_bad, &ScanLimits::default())
}

/// Scans `bytes` under caller-supplied `limits`, clamped so no cap can exceed
/// [`ScanLimits::default`].
pub fn scan_with_limits(
    bytes: &[u8],
    known_bad: &KnownBadHashes,
    limits: &ScanLimits,
) -> Result<ScanReport, ScanError> {
    let module = parse_with_limits(bytes, limits)?;
    let wasm_sha256 = hex(&Sha256::digest(bytes));
    let claim = crate::meta::claim(&module.env_meta_bodies);
    let meta = crate::meta::contract_meta(&module.contract_meta_bodies);
    let functions = crate::spec::signatures(&module.spec_bodies);
    let token_like = functions.as_deref().is_some_and(crate::spec::is_token_like);
    let sep41 = functions.as_deref().and_then(crate::spec::sep41_claim);
    let spec_present = module.has_custom_section(SPEC_SECTION);
    let env_meta_present = module.has_custom_section(crate::meta::ENV_META_SECTION);
    let mut not_checked = NOT_CHECKED.to_vec();
    if !spec_present {
        not_checked.push("NC-SPEC-ABSENT");
    }
    if !env_meta_present {
        not_checked.push("NC-ENVMETA-ABSENT");
    }
    let indicators = detect(
        &module,
        known_bad.contains(&wasm_sha256),
        claim,
        sep41.as_ref(),
        token_like,
        functions.as_deref(),
    );
    Ok(ScanReport {
        claimed_meta: ClaimedMeta {
            spec_present,
            sdk_version: meta.and_then(|m| m.sdk_version),
            protocol_version: claim.map(|c| c.protocol),
        },
        wasm_sha256,
        ruleset_version: RULESET_VERSION,
        indicators,
        not_checked,
        metrics: ScanMetrics {
            wasm_bytes: module.wasm_bytes,
            section_count: module.section_count,
            import_count: module.import_count,
            export_count: module.export_count,
        },
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}
