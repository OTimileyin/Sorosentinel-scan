//! v1 indicators. Coarse by design: they describe capabilities present in the
//! bytecode, not intent, and informational ones never raise a level alone.
//!
//! Host imports are compact (module, function) codes. Verified against
//! soroban-env-common/env.json at rs-soroban-env v30.0.0:
//!   ledger.update_current_contract_wasm      = ("l", "6")
//!   ledger.create_contract                   = ("l", "3")
//!   ledger.create_contract_with_constructor  = ("l", "e")
//!   ledger.create_asset_contract             = ("l", "4")
//!   ledger.upload_wasm                       = ("l", "5")
//!   ledger.put_contract_data                 = ("l", "_")
//!   ledger.has_contract_data                 = ("l", "0")
//!   ledger.get_contract_data                 = ("l", "1")
//!   ledger.del_contract_data                 = ("l", "2")
//!   address.require_auth                     = ("a", "0")
//!   address.require_auth_for_args            = ("a", "_")
//!   address.authorize_as_curr_contract       = ("a", "3")
//!   call.call                                = ("d", "_")
//!   call.try_call                            = ("d", "0")
//!   context.contract_event                   = ("x", "1")
//!   prng.prng_reseed                         = ("p", "_")
//!   prng.prng_bytes_new                      = ("p", "0")
//!   prng.prng_u64_in_inclusive_range         = ("p", "1")
//!   prng.prng_vec_shuffle                    = ("p", "2")
//! `create_asset_contract` is the host function that deploys a Stellar Asset
//! Contract. The name `deploy_asset_contract` does not exist in any vendored
//! env.json (22.1.3 through 30.0.0), so nothing is detected under it.
//! `ledger.upload_wasm` (`("l", "5")`, exposed by `soroban-sdk` as
//! `Deployer::upload_contract_wasm`) stages new WASM bytecode on-chain and is
//! part of the contract-deployment surface (`S-CREATES-CONTRACTS`).
//! The storage-write and auth codes above are identical in env.json at
//! rs-soroban-env v22.1.3, v29.0.1 and v30.0.0, so one set of constants covers
//! modules built against any of them.
//! Custom section names verified against soroban-sdk v29.0.1 and
//! rs-soroban-env v30.0.0: contractspecv0, contractmetav0, contractenvmetav0.
//! `S-CALL-INDIRECT` is not an import: it is a table dispatch — the `0x11`
//! `call_indirect` or the `0x13` `return_call_indirect` operator — found in a
//! function body by `crate::parse`.
//!
//! Import-table indicators reflect declared imports (the static import surface)
//! rather than dynamic call reachability: a declared-but-uncalled host import
//! still emits its indicator, and call-reachability limits are disclosed in
//! `not_checked[]` (`NC-RUNTIME-BEHAVIOR`).

use std::collections::{BTreeMap, BTreeSet};

use crate::meta::EnvMetaClaim;
use crate::parse::Module;
use crate::report::Indicator;
use crate::spec::{self, Sep41Claim};

pub use crate::spec::SPEC_SECTION;

/// Canonical registry of every v1 indicator code emitted by `scan-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IndicatorCode {
    Upgradeable,
    CreatesContracts,
    CrossCall,
    CallIndirect,
    NoAuthCheck,
    NoSpec,
    OldSdk,
    Sep41Deviation,
    SpecExportMismatch,
    Sep41AdminExports,
    Sep41NoEvents,
    UsesPrng,
    KnownBadHash,
}

impl IndicatorCode {
    /// Every indicator code in the registry.
    pub const ALL: &'static [Self] = &[
        Self::Upgradeable,
        Self::CreatesContracts,
        Self::CrossCall,
        Self::CallIndirect,
        Self::NoAuthCheck,
        Self::NoSpec,
        Self::OldSdk,
        Self::Sep41Deviation,
        Self::SpecExportMismatch,
        Self::Sep41AdminExports,
        Self::Sep41NoEvents,
        Self::UsesPrng,
        Self::KnownBadHash,
    ];

    /// Canonical string identifier emitted in `ScanReport` and SARIF `ruleId`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upgradeable => "S-UPGRADEABLE",
            Self::CreatesContracts => "S-CREATES-CONTRACTS",
            Self::CrossCall => "S-CROSS-CALL",
            Self::CallIndirect => "S-CALL-INDIRECT",
            Self::NoAuthCheck => "S-NO-AUTH-CHECK",
            Self::NoSpec => "S-NO-SPEC",
            Self::OldSdk => "S-OLD-SDK",
            Self::Sep41Deviation => "S-SEP41-DEVIATION",
            Self::SpecExportMismatch => "S-SPEC-EXPORT-MISMATCH",
            Self::Sep41AdminExports => "S-SEP41-ADMIN-EXPORTS",
            Self::Sep41NoEvents => "S-SEP41-NO-EVENTS",
            Self::UsesPrng => "S-USES-PRNG",
            Self::KnownBadHash => "S-KNOWN-BAD-HASH",
        }
    }

    /// Parses a canonical indicator code string, returning `None` if unknown.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "S-UPGRADEABLE" => Some(Self::Upgradeable),
            "S-CREATES-CONTRACTS" => Some(Self::CreatesContracts),
            "S-CROSS-CALL" => Some(Self::CrossCall),
            "S-CALL-INDIRECT" => Some(Self::CallIndirect),
            "S-NO-AUTH-CHECK" => Some(Self::NoAuthCheck),
            "S-NO-SPEC" => Some(Self::NoSpec),
            "S-OLD-SDK" => Some(Self::OldSdk),
            "S-SEP41-DEVIATION" => Some(Self::Sep41Deviation),
            "S-SPEC-EXPORT-MISMATCH" => Some(Self::SpecExportMismatch),
            "S-SEP41-ADMIN-EXPORTS" => Some(Self::Sep41AdminExports),
            "S-SEP41-NO-EVENTS" => Some(Self::Sep41NoEvents),
            "S-USES-PRNG" => Some(Self::UsesPrng),
            "S-KNOWN-BAD-HASH" => Some(Self::KnownBadHash),
            _ => None,
        }
    }
}

/// `S-OLD-SDK` fires when the module claims an interface version below this.
/// The floor is a rule choice, not a network fact, so it is stated with its
/// evidence: measured 2026-10-28 across the 73 distinct contract modules
/// deployed in 3000 testnet ledgers, every claim was 21..=29. Anything under
/// 21 is older than anything live in that sample. Informational only, and it
/// never raises a level on its own.
pub const OLD_PROTOCOL_FLOOR: u32 = 21;

/// Export name used by Soroban custom-account (smart-wallet) contracts.
pub const CUSTOM_ACCOUNT_AUTH_EXPORT: &str = "__check_auth";

/// Returns `true` when the parsed module exports `__check_auth`, identifying
/// a Soroban custom-account contract.
pub fn is_custom_account(m: &Module) -> bool {
    m.exports(CUSTOM_ACCOUNT_AUTH_EXPORT)
}

const UPDATE_CURRENT_CONTRACT_WASM: (&str, &str) = ("l", "6");
const CREATE_CONTRACT: (&str, &str) = ("l", "3");
const CREATE_CONTRACT_WITH_CONSTRUCTOR: (&str, &str) = ("l", "e");
const CREATE_ASSET_CONTRACT: (&str, &str) = ("l", "4");
const UPLOAD_WASM: (&str, &str) = ("l", "5");
const PUT_CONTRACT_DATA: (&str, &str) = ("l", "_");
const HAS_CONTRACT_DATA: (&str, &str) = ("l", "0");
const GET_CONTRACT_DATA: (&str, &str) = ("l", "1");
const DEL_CONTRACT_DATA: (&str, &str) = ("l", "2");
const REQUIRE_AUTH: (&str, &str) = ("a", "0");
const REQUIRE_AUTH_FOR_ARGS: (&str, &str) = ("a", "_");
const AUTHORIZE_AS_CURR_CONTRACT: (&str, &str) = ("a", "3");
const CALL: (&str, &str) = ("d", "_");
const TRY_CALL: (&str, &str) = ("d", "0");
const CONTRACT_EVENT: (&str, &str) = ("x", "1");
const PRNG_RESEED: (&str, &str) = ("p", "_");
const PRNG_BYTES_NEW: (&str, &str) = ("p", "0");
const PRNG_U64_IN_INCLUSIVE_RANGE: (&str, &str) = ("p", "1");
const PRNG_VEC_SHUFFLE: (&str, &str) = ("p", "2");

/// Known Soroban host-function compact `(module, field)` codes mapped to
/// canonical `<module>.<function>` names, verified against
/// `soroban-env-common/env.json` at `rs-soroban-env` v30.0.0.
pub const HOST_IMPORTS: &[((&str, &str), &str)] = &[
    (PUT_CONTRACT_DATA, "ledger.put_contract_data"),
    (HAS_CONTRACT_DATA, "ledger.has_contract_data"),
    (GET_CONTRACT_DATA, "ledger.get_contract_data"),
    (DEL_CONTRACT_DATA, "ledger.del_contract_data"),
    (CREATE_CONTRACT, "ledger.create_contract"),
    (CREATE_ASSET_CONTRACT, "ledger.create_asset_contract"),
    (UPLOAD_WASM, "ledger.upload_wasm"),
    (
        UPDATE_CURRENT_CONTRACT_WASM,
        "ledger.update_current_contract_wasm",
    ),
    (
        CREATE_CONTRACT_WITH_CONSTRUCTOR,
        "ledger.create_contract_with_constructor",
    ),
    (REQUIRE_AUTH_FOR_ARGS, "address.require_auth_for_args"),
    (REQUIRE_AUTH, "address.require_auth"),
    (
        AUTHORIZE_AS_CURR_CONTRACT,
        "address.authorize_as_curr_contract",
    ),
    (CALL, "call.call"),
    (TRY_CALL, "call.try_call"),
    (CONTRACT_EVENT, "context.contract_event"),
    (PRNG_RESEED, "prng.prng_reseed"),
    (PRNG_BYTES_NEW, "prng.prng_bytes_new"),
    (
        PRNG_U64_IN_INCLUSIVE_RANGE,
        "prng.prng_u64_in_inclusive_range",
    ),
    (PRNG_VEC_SHUFFLE, "prng.prng_vec_shuffle"),
];

/// Resolves a compact Soroban WASM `(module, field)` import pair to its
/// canonical `<module>.<function>` host-function name, or `None` if unmapped.
pub fn host_import_name(module: &str, name: &str) -> Option<&'static str> {
    HOST_IMPORTS
        .iter()
        .find(|((m, n), _)| *m == module && *n == name)
        .map(|(_, canonical)| *canonical)
}

/// Host functions that write the contract's own storage, each with the name
/// reported as evidence. A delete is a write: it changes stored state.
const STORAGE_WRITES: [(&str, (&str, &str)); 2] = [
    ("ledger.put_contract_data", PUT_CONTRACT_DATA),
    ("ledger.del_contract_data", DEL_CONTRACT_DATA),
];

/// Soroban host PRNG imports, each with the canonical name reported as evidence.
const PRNG_IMPORTS: [(&str, (&str, &str)); 4] = [
    ("prng.prng_reseed", PRNG_RESEED),
    ("prng.prng_bytes_new", PRNG_BYTES_NEW),
    (
        "prng.prng_u64_in_inclusive_range",
        PRNG_U64_IN_INCLUSIVE_RANGE,
    ),
    ("prng.prng_vec_shuffle", PRNG_VEC_SHUFFLE),
];

/// Runs every detector. Output is sorted by code, so it is deterministic.
/// `claim` is what the module says about its own interface version, if anything.
/// Import-based indicators reflect declared imports (static surface); whether
/// an import is reachable at runtime is not analyzed and is disclosed via
/// `NC-RUNTIME-BEHAVIOR` in `not_checked[]`.
pub fn detect(
    m: &Module,
    known_bad: bool,
    claim: Option<EnvMetaClaim>,
    sep41: Option<&Sep41Claim>,
    token_like: bool,
    functions: Option<&[spec::FunctionSig]>,
) -> Vec<Indicator> {
    let mut out = Vec::new();
    let has = |(module, name): (&str, &str)| m.imports(module, name);

    if has(UPDATE_CURRENT_CONTRACT_WASM) {
        out.push(informational(IndicatorCode::Upgradeable));
    }
    if has(CREATE_CONTRACT)
        || has(CREATE_CONTRACT_WITH_CONSTRUCTOR)
        || has(CREATE_ASSET_CONTRACT)
        || has(UPLOAD_WASM)
    {
        out.push(informational(IndicatorCode::CreatesContracts));
    }
    if has(CALL) || has(TRY_CALL) {
        out.push(informational(IndicatorCode::CrossCall));
    }
    // Dynamic dispatch: the set of callees is not fixed by the imports, so the
    // static call graph is only partly visible. Presence of the operator is the
    // claim; whether it is ever reached is not analyzed.
    if m.has_table_dispatch {
        out.push(informational(IndicatorCode::CallIndirect));
    }
    // A module that writes its own storage but imports neither auth host function
    // never asked the host to verify a signature for the caller. This is an import
    // list, not a behaviour trace, so it over-reports on purpose: a write can be
    // reached through `call`, and the check can live in the called contract.
    // `address.authorize_as_curr_contract` deliberately does not suppress it —
    // that call authorizes as the contract itself, which is the opposite of
    // requiring a signer. Informational, so it never raises a level alone, and
    // `NC-AUTH-CHECKS` stays in `not_checked` because auth logic is not analyzed.
    let writes: Vec<&str> = STORAGE_WRITES
        .iter()
        .filter(|(_, import)| has(*import))
        .map(|(name, _)| *name)
        .collect();
    if !writes.is_empty() && !has(REQUIRE_AUTH) && !has(REQUIRE_AUTH_FOR_ARGS) {
        let mut facts = BTreeMap::new();
        facts.insert("storage_write_imports".to_owned(), writes.join(","));
        out.push(Indicator {
            code: IndicatorCode::NoAuthCheck.as_str(),
            informational: true,
            facts,
        });
    }
    if !m.has_custom_section(SPEC_SECTION) {
        out.push(informational(IndicatorCode::NoSpec));
    }
    if let Some(claim) = claim.filter(|c| c.protocol < OLD_PROTOCOL_FLOOR) {
        let mut facts = BTreeMap::new();
        facts.insert(
            "claimed_protocol_version".to_owned(),
            claim.protocol.to_string(),
        );
        facts.insert(
            "claimed_pre_release".to_owned(),
            claim.pre_release.to_string(),
        );
        out.push(Indicator {
            code: IndicatorCode::OldSdk.as_str(),
            informational: true,
            facts,
        });
    }
    let prng: Vec<&str> = PRNG_IMPORTS
        .iter()
        .filter(|(_, import)| has(*import))
        .map(|(name, _)| *name)
        .collect();
    if !prng.is_empty() {
        let mut facts = BTreeMap::new();
        facts.insert("prng_imports".to_owned(), prng.join(","));
        out.push(Indicator {
            code: IndicatorCode::UsesPrng.as_str(),
            informational: true,
            facts,
        });
    }
    if let Some(claim) = sep41 {
        out.push(sep41_indicator(claim));
    }
    if let Some(functions) = functions
        && let Some(indicator) = spec_export_mismatch(m, functions)
    {
        out.push(indicator);
    }
    let exports_token_like = spec::SEP41
        .iter()
        .filter(|(name, _, _)| m.exports(name))
        .count()
        >= spec::TOKEN_LIKE_MIN_NAMES;
    if token_like || exports_token_like {
        let admin: Vec<&str> = ["clawback", "mint", "set_admin", "set_authorized"]
            .into_iter()
            .filter(|name| m.exports(name))
            .collect();
        if !admin.is_empty() {
            let mut facts = BTreeMap::new();
            facts.insert("admin_exports".to_owned(), admin.join(","));
            facts.insert("admin_export_count".to_owned(), admin.len().to_string());
            out.push(Indicator {
                code: IndicatorCode::Sep41AdminExports.as_str(),
                informational: true,
                facts,
            });
        }
    }
    if token_like && !has(CONTRACT_EVENT) {
        let mut facts = BTreeMap::new();
        facts.insert(
            "missing_import".to_owned(),
            "context.contract_event".to_owned(),
        );
        out.push(Indicator {
            code: IndicatorCode::Sep41NoEvents.as_str(),
            informational: true,
            facts,
        });
    }
    if known_bad {
        out.push(Indicator {
            code: IndicatorCode::KnownBadHash.as_str(),
            informational: false,
            facts: BTreeMap::new(),
        });
    }
    out.sort_by(|a, b| a.code.cmp(b.code));
    out
}

/// At most this many deviations are named in one fact; the count is always
/// reported, so truncating the list never hides how much deviated.
const DEVIATION_FACT_LIMIT: usize = 3;

/// `ScanReport.json` caps a fact value at 512 characters. Counting bytes is
/// stricter for non-ASCII type names, never looser.
const MAX_FACT_BYTES: usize = 512;

/// The observed gap between what the module's own spec says and the SEP-41
/// interface. Names and signatures only: the contract's behaviour, events and
/// the meaning of its types are not examined, so `NC-SEP41-CONFORMANCE` stays
/// in `not_checked` even when this fires.
fn sep41_indicator(claim: &Sep41Claim) -> Indicator {
    let mut facts = BTreeMap::new();
    facts.insert(
        "declared_interface_functions".to_owned(),
        claim.declared.to_string(),
    );
    facts.insert("interface_required_functions".to_owned(), "10".to_owned());
    facts.insert(
        "required_function_names".to_owned(),
        spec::SEP41
            .iter()
            .map(|(name, _, _)| *name)
            .collect::<Vec<_>>()
            .join(","),
    );
    facts.insert(
        "missing_function_count".to_owned(),
        claim.missing.len().to_string(),
    );
    if !claim.missing.is_empty() {
        // At most ten names, all from the fixed baseline, so this list is
        // bounded by construction and never needs truncating.
        facts.insert("missing_functions".to_owned(), claim.missing.join(","));
    }
    let deviations: Vec<String> = claim
        .mismatched
        .iter()
        .map(|(name, expected, observed)| format!("{name}: expected {expected}, reads {observed}"))
        .collect();
    facts.insert(
        "deviating_function_count".to_owned(),
        deviations.len().to_string(),
    );
    if !deviations.is_empty() {
        facts.insert("deviating_functions".to_owned(), bounded_join(&deviations));
    }
    Indicator {
        code: IndicatorCode::Sep41Deviation.as_str(),
        informational: true,
        facts,
    }
}

/// Joins at most `DEVIATION_FACT_LIMIT` entries and says so, keeping the value
/// inside `MAX_FACT_BYTES`. A declared signature is attacker-sized, so three
/// entries alone can be far longer; a cut value ends in `...`.
fn bounded_join(items: &[String]) -> String {
    let shown = items
        .iter()
        .take(DEVIATION_FACT_LIMIT)
        .cloned()
        .collect::<Vec<_>>();
    let mut s = shown.join("; ");
    let suffix = if items.len() > shown.len() {
        format!("; ({} more)", items.len() - shown.len())
    } else {
        String::new()
    };
    if s.len() + suffix.len() > MAX_FACT_BYTES {
        const CUT: &str = "...";
        let mut end = MAX_FACT_BYTES - suffix.len() - CUT.len();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str(CUT);
    }
    s.push_str(&suffix);
    s
}

fn informational(code: IndicatorCode) -> Indicator {
    Indicator {
        code: code.as_str(),
        informational: true,
        facts: BTreeMap::new(),
    }
}

/// Compare only a fully readable spec with measured function exports. Host
/// entrypoints and memory are excluded by exact name, never by prefix.
fn spec_export_mismatch(m: &Module, functions: &[spec::FunctionSig]) -> Option<Indicator> {
    fn relevant(name: &str) -> bool {
        !matches!(name, "_" | "__constructor" | "__check_auth" | "memory")
    }
    let claimed: BTreeSet<&str> = functions
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| relevant(n))
        .collect();
    let exported: BTreeSet<&str> = m
        .function_exports
        .iter()
        .map(String::as_str)
        .filter(|n| relevant(n))
        .collect();
    let spec_only: Vec<&str> = claimed.difference(&exported).copied().collect();
    let wasm_only: Vec<&str> = exported.difference(&claimed).copied().collect();
    if spec_only.is_empty() && wasm_only.is_empty() {
        return None;
    }
    // Untrusted names are UTF-8 hex, so control/bidi bytes, prohibited wording
    // and markup cannot become public text. Counts remain complete; name lists
    // contain at most three 64-byte prefixes (<= 386 characters per fact).
    fn names_hex(names: &[&str]) -> String {
        names
            .iter()
            .take(3)
            .map(|name| {
                name.as_bytes()
                    .iter()
                    .take(64)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(",")
    }
    let mut facts = BTreeMap::new();
    facts.insert(
        "spec_only_function_count".to_owned(),
        spec_only.len().to_string(),
    );
    facts.insert(
        "wasm_only_function_count".to_owned(),
        wasm_only.len().to_string(),
    );
    facts.insert("spec_only_names_hex".to_owned(), names_hex(&spec_only));
    facts.insert("wasm_only_names_hex".to_owned(), names_hex(&wasm_only));
    facts.insert(
        "name_encoding".to_owned(),
        "utf8-hex:first-3:prefix-64-bytes".to_owned(),
    );
    Some(Indicator {
        code: IndicatorCode::SpecExportMismatch.as_str(),
        informational: true,
        facts,
    })
}
