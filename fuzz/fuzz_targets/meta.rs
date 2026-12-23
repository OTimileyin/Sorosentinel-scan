//! The `contractmetav0` metadata reader, fed raw section bytes and raw modules.
//! Properties: never panics; only a printable ASCII value up to 64 bytes can
//! surface as `sdk_version`; section count and retained bytes stay bounded.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scan_core::limits::{
    MAX_CONTRACT_META_BYTES, MAX_CONTRACT_META_SECTIONS, MAX_CUSTOM_SECTIONS,
};
use scan_core::{meta, parse};

fuzz_target!(|data: &[u8]| {
    if let Some(claim) = meta::parse_contract_meta(data) {
        if let Some(v) = &claim.sdk_version {
            assert!(!v.is_empty() && v.len() <= 64);
            assert!(v.bytes().all(|b| b.is_ascii_graphic()));
        }
    }

    // Duplicated regions cancel only when they contradict; never panic.
    let _ = meta::contract_meta(&[data.to_vec(), data.to_vec()]);

    if let Ok(m) = parse::parse(data) {
        assert!(m.contract_meta_bodies.len() <= MAX_CUSTOM_SECTIONS);
        assert!(m.contract_meta_bodies.iter().all(|b| b.len() <= MAX_CONTRACT_META_BYTES));
        if m.contract_meta_bodies.len() > MAX_CONTRACT_META_SECTIONS {
            assert!(meta::contract_meta(&m.contract_meta_bodies).is_none());
        }
        if let Some(v) = meta::sdk_version(&m.contract_meta_bodies) {
            assert!(m.has_custom_section(meta::CONTRACT_META_SECTION));
            assert!(!v.is_empty() && v.len() <= 64);
            assert!(v.bytes().all(|b| b.is_ascii_graphic()));
        }
    }
});
