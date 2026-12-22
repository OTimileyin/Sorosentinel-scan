//! Validates and parses a core WASM module with size and count caps.

use wasmparser::{
    Encoding, ExternalKind, Operator, Parser, Payload, TypeRef, Validator, WasmFeatures,
};

use crate::limits::{
    MAX_CONTRACT_META_BYTES, MAX_CONTRACT_META_SECTIONS, MAX_ENV_META_BYTES, MAX_ENV_META_SECTIONS,
    MAX_SPEC_BYTES, MAX_SPEC_SECTIONS, ScanLimits,
};
use crate::meta::{CONTRACT_META_SECTION, ENV_META_SECTION};
use crate::report::ScanError;
use crate::spec::SPEC_SECTION;

/// What the detectors need from a module. Custom-section contents are claims
/// made by the module's author; selected metadata/spec bytes are retained for
/// `crate::meta` and `crate::spec` to read.
#[derive(Debug, Default)]
pub struct Module {
    /// Function imports as (module, name).
    pub function_imports: Vec<(String, String)>,
    pub function_exports: Vec<String>,
    pub custom_sections: Vec<String>,
    /// Each `contractenvmetav0` body seen, in order, capped in count and size.
    /// An oversized body is kept as empty so it can never look like one
    /// readable claim.
    pub env_meta_bodies: Vec<Vec<u8>>,
    /// Each `contractmetav0` body seen, under the same retained-size policy.
    pub contract_meta_bodies: Vec<Vec<u8>>,
    /// Each `contractspecv0` body seen, under the same rule: oversized is
    /// kept as empty, because an unreadable spec must not read as no functions.
    pub spec_bodies: Vec<Vec<u8>>,
    /// Whether any function body dispatches through a table (`call_indirect` or
    /// `return_call_indirect`). This is read from the code section, so it is a
    /// measured property of the bytecode rather than an author claim, and it says
    /// only that the operator is present: which tables, functions and types take
    /// part is not resolved.
    pub has_table_dispatch: bool,
    /// Total byte length of the validated WASM input.
    pub wasm_bytes: usize,
    /// Total WASM sections in the module (excluding header, end marker, and
    /// individual code-section function body payloads).
    pub section_count: usize,
    /// Total entries in the module's import section (all import kinds).
    pub import_count: usize,
    /// Total entries in the module's export section (all export kinds).
    pub export_count: usize,
}

impl Module {
    pub fn imports(&self, module: &str, name: &str) -> bool {
        self.function_imports
            .iter()
            .any(|(m, n)| m == module && n == name)
    }

    pub fn exports(&self, name: &str) -> bool {
        self.function_exports.iter().any(|e| e == name)
    }

    pub fn has_custom_section(&self, name: &str) -> bool {
        self.custom_sections.iter().any(|s| s == name)
    }
}

pub fn parse(bytes: &[u8]) -> Result<Module, ScanError> {
    parse_with_limits(bytes, &ScanLimits::default())
}

/// Validates and parses a core WASM module under `limits`, clamped so no cap
/// can exceed [`ScanLimits::default`].
pub fn parse_with_limits(bytes: &[u8], limits: &ScanLimits) -> Result<Module, ScanError> {
    let limits = limits.clamped();
    if bytes.len() > limits.max_module_bytes {
        return Err(ScanError::TooLarge);
    }
    if is_component(bytes) {
        return Err(ScanError::NotCoreModule);
    }
    // TODO(verify): Soroban's exact enabled feature set; default features are a superset.
    Validator::new_with_features(WasmFeatures::default())
        .validate_all(bytes)
        .map_err(|_| ScanError::Invalid)?;

    let mut m = Module {
        wasm_bytes: bytes.len(),
        ..Module::default()
    };
    for (i, payload) in Parser::new(0).parse_all(bytes).enumerate() {
        if i >= limits.max_payloads {
            return Err(ScanError::LimitExceeded("sections"));
        }
        let payload = payload.map_err(|_| ScanError::Invalid)?;
        if !matches!(
            payload,
            Payload::Version { .. } | Payload::CodeSectionEntry(_) | Payload::End(_)
        ) {
            m.section_count += 1;
        }
        match payload {
            Payload::ImportSection(reader) => {
                // into_imports flattens the compact encodings, so no import is skipped.
                for import in reader.into_imports() {
                    let import = import.map_err(|_| ScanError::Invalid)?;
                    m.import_count += 1;
                    if matches!(import.ty, TypeRef::Func(_) | TypeRef::FuncExact(_)) {
                        if m.function_imports.len() >= limits.max_imports {
                            return Err(ScanError::LimitExceeded("imports"));
                        }
                        m.function_imports.push((
                            bounded(import.module, limits.max_name_bytes)?,
                            bounded(import.name, limits.max_name_bytes)?,
                        ));
                    }
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|_| ScanError::Invalid)?;
                    m.export_count += 1;
                    if export.kind == ExternalKind::Func {
                        if m.function_exports.len() >= limits.max_exports {
                            return Err(ScanError::LimitExceeded("exports"));
                        }
                        m.function_exports
                            .push(bounded(export.name, limits.max_name_bytes)?);
                    }
                }
            }
            Payload::CustomSection(reader) => {
                if m.custom_sections.len() >= limits.max_custom_sections {
                    return Err(ScanError::LimitExceeded("custom_sections"));
                }
                let name = bounded(reader.name(), limits.max_name_bytes)?;
                if name == ENV_META_SECTION {
                    let data = reader.data();
                    let retain = data.len() <= MAX_ENV_META_BYTES
                        && m.env_meta_bodies.len() < MAX_ENV_META_SECTIONS;
                    m.env_meta_bodies
                        .push(if retain { data.to_vec() } else { Vec::new() });
                }
                if name == CONTRACT_META_SECTION {
                    let data = reader.data();
                    let retain = data.len() <= MAX_CONTRACT_META_BYTES
                        && m.contract_meta_bodies.len() < MAX_CONTRACT_META_SECTIONS;
                    m.contract_meta_bodies
                        .push(if retain { data.to_vec() } else { Vec::new() });
                }
                if name == SPEC_SECTION {
                    let data = reader.data();
                    let retain =
                        data.len() <= MAX_SPEC_BYTES && m.spec_bodies.len() < MAX_SPEC_SECTIONS;
                    m.spec_bodies
                        .push(if retain { data.to_vec() } else { Vec::new() });
                }
                m.custom_sections.push(name);
            }
            Payload::CodeSectionEntry(body) => {
                // Reading the operators is bounded by `MAX_PAYLOADS` (one payload
                // per function body) and `MAX_MODULE_BYTES` (the whole input), and
                // stops at the first table dispatch. Only presence is recorded; the
                // table, type and function targets are not resolved. Both opcodes
                // dispatch through a table, so checking one would leave the other as
                // a way to hide the dispatch.
                let reader = body
                    .get_operators_reader()
                    .map_err(|_| ScanError::Invalid)?;
                for op in reader {
                    if matches!(
                        op.map_err(|_| ScanError::Invalid)?,
                        Operator::CallIndirect { .. } | Operator::ReturnCallIndirect { .. }
                    ) {
                        m.has_table_dispatch = true;
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(m)
}

fn bounded(s: &str, max_name_bytes: usize) -> Result<String, ScanError> {
    if s.len() > max_name_bytes {
        return Err(ScanError::LimitExceeded("name_length"));
    }
    Ok(s.to_owned())
}

/// Whether the header names a component rather than a core module. Only the
/// header is read: validation would reject both shapes the same way, and an
/// unsupported format is a different answer than corrupt data.
fn is_component(bytes: &[u8]) -> bool {
    matches!(
        Parser::new(0).parse_all(bytes).next(),
        Some(Ok(Payload::Version {
            encoding: Encoding::Component,
            ..
        }))
    )
}
