//! Resource caps for hostile input. These are our own safety limits, not
//! network rules: TODO(verify) the network's maximum contract size and set
//! MAX_MODULE_BYTES no lower than it.

pub const MAX_MODULE_BYTES: usize = 1 << 20;
pub const MAX_PAYLOADS: usize = 256;
pub const MAX_CUSTOM_SECTIONS: usize = 32;
pub const MAX_IMPORTS: usize = 4096;
pub const MAX_EXPORTS: usize = 4096;
pub const MAX_NAME_BYTES: usize = 256;
pub const MAX_KNOWN_BAD_HASHES: usize = 1_000_000;
/// One `SCEnvMetaEntry` is 12 bytes; this leaves room for the arm and a
/// version. Anything larger is a hostile blob and is not retained at all.
pub const MAX_ENV_META_BYTES: usize = 128;
/// A claim is only read when exactly this many sections carry it.
pub const MAX_ENV_META_SECTIONS: usize = 2;
/// Retained size of one `contractmetav0` body. Contract metadata is a stream
/// of small key-value entries; a body larger than this is not retained, so a
/// flooded custom section can never make the scanner buffer unbounded bytes.
pub const MAX_CONTRACT_META_BYTES: usize = 4 << 10;
/// Maximum `SCMetaEntry` values read from the `contractmetav0` stream across
/// all retained sections. Metadata beyond this cap is treated as unreadable.
pub const MAX_CONTRACT_META_ENTRIES: u32 = 64;
/// Maximum `contractmetav0` sections retained. Extra sections are kept as an
/// empty marker so they cancel the claim instead of being ignored.
pub const MAX_CONTRACT_META_SECTIONS: usize = 8;
/// Retained size of one `contractspecv0` body. Measured 2026-10-29 across the
/// 61 distinct contract modules deployed in 6000 testnet ledgers: the largest
/// body was 28,056 bytes. This leaves room for a full token spec and stays
/// well under `MAX_MODULE_BYTES`, so a section can never be retained unbounded.
pub const MAX_SPEC_BYTES: usize = 64 << 10;
/// `SCSpecEntry` values read across all `contractspecv0` sections of one
/// module; the same sample peaked at 117.
pub const MAX_SPEC_ENTRIES: u32 = 512;
/// `SCSpecTypeDef` nesting depth. The same sample peaked at 3; beyond this the
/// body is not followed at all rather than guessed at.
pub const MAX_SPEC_DEPTH: u32 = 8;
/// Strings read across all `contractspecv0` sections of one module, so a
/// nesting-free but endless sequence of empty arrays cannot make the reader run.
pub const MAX_SPEC_STRINGS: u32 = 20_000;
/// Maximum `contractspecv0` sections retained. Valid sections are merged in
/// module order; extra sections are kept as an empty marker so they cancel the
/// claim instead of being ignored.
pub const MAX_SPEC_SECTIONS: usize = 8;

/// Configurable parser resource limits with safe built-in defaults.
///
/// Callers may tighten any limit for testing or sandbox tuning, but limits can
/// never exceed the built-in defaults: [`ScanLimits::clamped`] enforces the
/// upper bound on every field, and [`crate::parse::parse_with_limits`] /
/// [`crate::scan_with_limits`] always apply it before parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_module_bytes: usize,
    pub max_payloads: usize,
    pub max_custom_sections: usize,
    pub max_imports: usize,
    pub max_exports: usize,
    pub max_name_bytes: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_module_bytes: MAX_MODULE_BYTES,
            max_payloads: MAX_PAYLOADS,
            max_custom_sections: MAX_CUSTOM_SECTIONS,
            max_imports: MAX_IMPORTS,
            max_exports: MAX_EXPORTS,
            max_name_bytes: MAX_NAME_BYTES,
        }
    }
}

impl ScanLimits {
    /// Returns a copy of `self` with every field clamped to at most the
    /// corresponding built-in default cap so callers can tighten limits but
    /// never uncap them.
    pub fn clamped(self) -> Self {
        let d = Self::default();
        Self {
            max_module_bytes: self.max_module_bytes.min(d.max_module_bytes),
            max_payloads: self.max_payloads.min(d.max_payloads),
            max_custom_sections: self.max_custom_sections.min(d.max_custom_sections),
            max_imports: self.max_imports.min(d.max_imports),
            max_exports: self.max_exports.min(d.max_exports),
            max_name_bytes: self.max_name_bytes.min(d.max_name_bytes),
        }
    }
}
