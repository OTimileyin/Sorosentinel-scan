//! Indicator and hostile-input tests over synthetic modules (see common/).

mod common;

use common::{
    Dispatch, SOROBAN_HOST_IMPORTS, SPEC_CUSTOM, env_meta_bytes, leb, module, module_dispatch,
    module_with_customs, module_with_exports, module_with_imports, name, realistic_200kb_module,
    section,
};
use scan_core::limits::{
    MAX_CONTRACT_META_BYTES, MAX_CONTRACT_META_ENTRIES, MAX_CONTRACT_META_SECTIONS,
    MAX_CUSTOM_SECTIONS, MAX_ENV_META_BYTES, MAX_ENV_META_SECTIONS, MAX_MODULE_BYTES,
    MAX_SPEC_BYTES, MAX_SPEC_ENTRIES, MAX_SPEC_SECTIONS,
};
use scan_core::parse::Module;
use scan_core::report::NOT_CHECKED;
use scan_core::{KnownBadHashes, RULESET_VERSION, ScanError, parse::parse, scan};
use sha2::{Digest, Sha256};

fn codes(bytes: &[u8]) -> Vec<&'static str> {
    scan(bytes, &KnownBadHashes::default())
        .unwrap()
        .indicators
        .iter()
        .map(|i| i.code)
        .collect()
}

fn expected_not_checked(spec_absent: bool, env_meta_absent: bool) -> Vec<&'static str> {
    let mut expected = NOT_CHECKED.to_vec();
    if spec_absent {
        expected.push("NC-SPEC-ABSENT");
    }
    if env_meta_absent {
        expected.push("NC-ENVMETA-ABSENT");
    }
    expected
}

const SPEC: (&str, &[u8]) = ("contractspecv0", b"");

#[test]
fn minimal_contract_reports_only_what_was_not_checked() {
    let r = scan(
        &module(&[], &["hello"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.indicators.is_empty());
    assert!(r.claimed_meta.spec_present);
    assert_eq!(r.ruleset_version, RULESET_VERSION);
    assert!(!r.not_checked.is_empty());
    assert_eq!(r.wasm_sha256.len(), 64);
}

#[test]
fn test_missing_spec_disclosed_in_not_checked() {
    let bytes = module(&[], &["hello"], &[]);
    assert_eq!(codes(&bytes), ["S-NO-SPEC"]);
    let report = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert!(!report.claimed_meta.spec_present);
    assert!(report.not_checked.contains(&"NC-SPEC-ABSENT"));
}

#[test]
fn test_missing_envmeta_disclosed_in_not_checked() {
    let report = scan(
        &module(&[], &["hello"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert_eq!(report.claimed_meta.protocol_version, None);
    assert!(report.not_checked.contains(&"NC-ENVMETA-ABSENT"));
}

#[test]
fn upgradeable() {
    assert_eq!(
        codes(&module(&[("l", "6")], &["f"], &[SPEC])),
        ["S-UPGRADEABLE"]
    );
}

#[test]
fn creates_contracts_either_host_function() {
    assert_eq!(
        codes(&module(&[("l", "3")], &[], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );
    assert_eq!(
        codes(&module(&[("l", "e")], &[], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );
}

#[test]
fn cross_call_either_host_function() {
    assert_eq!(
        codes(&module(&[("d", "_")], &[], &[SPEC])),
        ["S-CROSS-CALL"]
    );
    assert_eq!(
        codes(&module(&[("d", "0")], &[], &[SPEC])),
        ["S-CROSS-CALL"]
    );
}

#[test]
fn lookalike_imports_do_not_match() {
    // Same function code in a different module, and the module code with another name.
    assert!(codes(&module(&[("x", "6"), ("l", "7"), ("d", "1")], &[], &[SPEC])).is_empty());
}

#[test]
fn indicators_are_sorted_and_informational() {
    let r = scan(
        &module(&[("d", "_"), ("l", "6"), ("l", "3")], &[], &[]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let got: Vec<_> = r.indicators.iter().map(|i| i.code).collect();
    assert_eq!(
        got,
        [
            "S-CREATES-CONTRACTS",
            "S-CROSS-CALL",
            "S-NO-SPEC",
            "S-UPGRADEABLE"
        ]
    );
    assert!(r.indicators.iter().all(|i| i.informational));
}

#[test]
fn known_bad_hash_is_not_informational() {
    let bytes = module(&[], &[], &[SPEC]);
    let sha = scan(&bytes, &KnownBadHashes::default())
        .unwrap()
        .wasm_sha256;
    let list = KnownBadHashes::parse(&format!("\n{sha}\n")).unwrap();
    let r = scan(&bytes, &list).unwrap();
    assert_eq!(r.indicators.len(), 1);
    assert_eq!(r.indicators[0].code, "S-KNOWN-BAD-HASH");
    assert!(!r.indicators[0].informational);
}

#[test]
fn hash_list_rejects_malformed_lines() {
    for bad in ["xyz", &"A".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
        assert_eq!(
            KnownBadHashes::parse(bad).unwrap_err(),
            ScanError::BadHashList,
            "{bad}"
        );
    }
}

#[test]
fn spec_section_is_a_claim_not_inspected() {
    // Garbage inside contractspecv0 is still just "present".
    let r = scan(
        &module(&[], &[], &[("contractspecv0", &[0xff; 64])]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.claimed_meta.spec_present);
}

// ---- S-OLD-SDK: the contractenvmetav0 claim ----

const ENVMETA: &str = "contractenvmetav0";

fn env_meta(kind: u32, protocol: u32, pre_release: u32) -> Vec<u8> {
    [kind, protocol, pre_release]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
}

/// A module with a spec section and the given extra sections, scanned.
fn claim_of(customs: &[(&str, &[u8])]) -> scan_core::ScanReport {
    let mut sections: Vec<(&str, &[u8])> = vec![SPEC];
    sections.extend_from_slice(customs);
    scan(&module(&[], &["f"], &sections), &KnownBadHashes::default()).unwrap()
}

#[test]
fn a_current_claim_is_recorded_and_raises_nothing() {
    // 23 and 29 are both claims real testnet modules make today.
    for protocol in [23, 29] {
        let body = env_meta(0, protocol, 0);
        let r = claim_of(&[(ENVMETA, body.as_slice())]);
        assert_eq!(r.claimed_meta.protocol_version, Some(protocol));
        assert!(r.indicators.is_empty(), "{protocol}");
    }
}

#[test]
fn an_old_claim_is_informational_and_carries_the_number() {
    let body = env_meta(0, 20, 0);
    let r = claim_of(&[(ENVMETA, body.as_slice())]);
    assert_eq!(r.indicators.len(), 1);
    let i = &r.indicators[0];
    assert_eq!(i.code, "S-OLD-SDK");
    assert!(i.informational, "must never raise a level alone");
    assert_eq!(i.facts["claimed_protocol_version"], "20");

    // The floor itself is not old; one below it is.
    let at_floor = env_meta(0, scan_core::detectors::OLD_PROTOCOL_FLOOR, 0);
    assert_eq!(
        claim_of(&[(ENVMETA, at_floor.as_slice())]).indicators.len(),
        0
    );

    let pre_release = env_meta(0, 19, 3);
    let r = claim_of(&[(ENVMETA, pre_release.as_slice())]);
    assert_eq!(r.indicators[0].facts["claimed_pre_release"], "3");
    assert_eq!(r.claimed_meta.protocol_version, Some(19));
}

#[test]
fn an_unreadable_claim_is_absent_not_a_guess() {
    let truncated = env_meta(0, 23, 0);
    let wrong_arm = env_meta(1, 23, 0);
    let other = env_meta(0, 12, 0);
    let good = env_meta(0, 23, 0);
    let oversized = [0u8; 4096];
    let cases: Vec<Vec<(&str, &[u8])>> = vec![
        vec![],                                       // no section at all
        vec![(ENVMETA, &truncated.as_slice()[..11])], // cut short
        vec![(ENVMETA, wrong_arm.as_slice())],        // unknown union arm
        vec![(ENVMETA, &oversized)],                  // hostile blob
        // Two sections claiming different protocols.
        vec![(ENVMETA, good.as_slice()), (ENVMETA, other.as_slice())],
    ];
    for customs in cases {
        let r = claim_of(&customs);
        assert_eq!(r.claimed_meta.protocol_version, None, "{customs:?}");
        assert!(
            !r.indicators.iter().any(|i| i.code == "S-OLD-SDK"),
            "{customs:?}"
        );
    }
}

#[test]
fn test_adversarial_rssdkver_strings() {
    for version in [
        "21.0.0-rc.1+build.99",
        "999999999999999",
        "not-a-semver-version",
    ] {
        let metadata = [
            contract_meta_entry("rsver", "rustc-version"),
            contract_meta_entry("rssdkver", version),
        ]
        .concat();
        let report = scan(
            &module(
                &[],
                &["f"],
                &[(scan_core::meta::CONTRACT_META_SECTION, &metadata)],
            ),
            &KnownBadHashes::default(),
        )
        .unwrap();
        assert_eq!(report.claimed_meta.sdk_version.as_deref(), Some(version));
        assert_eq!(
            serde_json::to_value(report).unwrap()["claimed_meta"]["sdk_version"],
            version
        );
    }
}

#[test]
fn no_claim_omits_the_field_rather_than_emitting_null() {
    let json = serde_json::to_string(&claim_of(&[])).unwrap();
    assert!(!json.contains("protocol_version"), "{json}");
    assert!(json.contains("\"claimed_meta\":{\"spec_present\":true}"));
}

#[test]
fn deterministic_json() {
    let bytes = module(&[("l", "6"), ("d", "0")], &["a", "b"], &[]);
    let a = serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap();
    let b = serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap();
    assert_eq!(a, b);
}

// ---- hostile input ----

#[test]
fn rejects_oversized_module_before_parsing() {
    let mut bytes = module(&[], &[], &[]);
    bytes.resize(MAX_MODULE_BYTES + 1, 0);
    assert_eq!(
        scan(&bytes, &KnownBadHashes::default()),
        Err(ScanError::TooLarge)
    );
}

#[test]
fn rejects_garbage_and_truncation() {
    let valid = module(&[("l", "6")], &["f"], &[SPEC]);
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        b"not wasm at all".to_vec(),
        b"\0asm\x02\0\0\0".to_vec(),
        valid[..valid.len() / 2].to_vec(),
    ];
    for bytes in cases {
        assert!(
            scan(&bytes, &KnownBadHashes::default()).is_err(),
            "{bytes:?}"
        );
    }
}

#[test]
fn rejects_invalid_function_reference() {
    // Export points at function index 5, which does not exist.
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(7, vec![1, 1, b'f', 0x00, 5], &mut m);
    assert_eq!(
        scan(&m, &KnownBadHashes::default()),
        Err(ScanError::Invalid)
    );
}

/// Length-prefixed raw bytes, where the bytes are a name the WASM spec requires
/// to be UTF-8. `common::name` cannot express a name that is not a `&str`.
fn raw_name(bytes: &[u8], out: &mut Vec<u8>) {
    common::leb(bytes.len() as u32, out);
    out.extend_from_slice(bytes);
}

/// A module carrying one custom section whose name is `name`.
fn custom_named(name: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut body = Vec::new();
    raw_name(name, &mut body);
    section(0, body, &mut m);
    m
}

/// A module carrying one host function import under the given raw names.
fn import_named(module_name: &[u8], field_name: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    let mut body = vec![1];
    raw_name(module_name, &mut body);
    raw_name(field_name, &mut body);
    body.extend([0x00, 0x00]); // func, type 0
    section(2, body, &mut m);
    m
}

/// A module exporting its only function under the given raw name.
fn export_named(name: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    let mut body = vec![1];
    raw_name(name, &mut body);
    body.extend([0x00, 0x00]); // func, index 0
    section(7, body, &mut m);
    section(10, vec![1, 2, 0, 0x0b], &mut m);
    m
}

#[test]
fn test_invalid_utf8_names() {
    // Each name position is hostile in its own module, so a regression in one case
    // cannot hide behind another. wasmparser's validator pass is what refuses these
    // bytes (measured: "malformed UTF-8 encoding"), and it runs before our loop reads
    // the names, so this pins the contract Intel depends on (scan refuses rather than
    // mangles) rather than the layer that refuses. A panic fails the test either way,
    // which is the no-panic half of the requirement.
    let bad = [0xffu8, 0xfe];
    for (what, bytes) in [
        ("custom section", custom_named(&bad)),
        ("import module", import_named(&bad, b"6")),
        ("import field", import_named(b"l", &bad)),
        ("export", export_named(&bad)),
    ] {
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()),
            Err(ScanError::Invalid),
            "{what} name is not UTF-8"
        );
    }
}

#[test]
fn test_section_length_past_eof() {
    // A section header claiming more bytes than the file holds must be refused from
    // the header alone. If any buffer were sized to the claim, a file shorter than
    // the section it declares could price its own denial of service, so the 10 MB
    // claim and the 4 GB claim have to be the same failure.
    let claiming = |declared: u32| -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        m.push(0); // custom section: the declared length is the only thing that lies
        common::leb(declared, &mut m);
        m.extend_from_slice(b"tiny");
        m
    };
    for declared in [10_000_000u32, 1_000_000_000, u32::MAX] {
        assert_eq!(
            scan(&claiming(declared), &KnownBadHashes::default()),
            Err(ScanError::Invalid),
            "declared {declared}"
        );
    }

    // The same lie in a known section header, which the validator reads differently.
    let mut typed = claiming(10_000_000);
    typed[8] = 1; // type section instead of custom
    assert_eq!(
        scan(&typed, &KnownBadHashes::default()),
        Err(ScanError::Invalid)
    );

    // The failure is timely: 200 runs here measured 1 us fastest and 22 us slowest on
    // the debug profile. The bound is the regression guard against a parser that
    // starts satisfying the declared length instead of refusing it.
    let bytes = claiming(u32::MAX);
    scan(&bytes, &KnownBadHashes::default()).ok();
    let fastest = (0..200)
        .map(|_| {
            let start = std::time::Instant::now();
            scan(&bytes, &KnownBadHashes::default()).ok();
            start.elapsed()
        })
        .min()
        .unwrap();
    assert!(
        fastest < std::time::Duration::from_millis(5),
        "{fastest:?} for an 18-byte module claiming 4 GB"
    );
}

#[test]
fn caps_custom_section_count() {
    let many: Vec<(&str, &[u8])> = (0..=MAX_CUSTOM_SECTIONS).map(|_| ("x", &b""[..])).collect();
    assert_eq!(
        scan(&module(&[], &[], &many), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("custom_sections"))
    );
}

#[test]
fn caps_name_length() {
    let long = "a".repeat(300);
    assert_eq!(
        scan(
            &module(&[(&long, "6")], &[], &[]),
            &KnownBadHashes::default()
        ),
        Err(ScanError::LimitExceeded("name_length"))
    );
}

/// A module exporting `count` distinct names that all point at function 0.
/// `module` gives every export its own body and each body is one parser payload, so
/// that shape reaches `MAX_PAYLOADS` at 251 exports and can never arrive at the
/// export cap. Re-exporting one function keeps the payload count at seven, which is
/// the flooded export table the cap exists for.
fn module_reexporting(count: usize) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    let mut body = Vec::new();
    common::leb(count as u32, &mut body);
    for i in 0..count {
        raw_name(format!("f{i}").as_bytes(), &mut body);
        body.extend([0x00, 0x00]); // func, index 0
    }
    section(7, body, &mut m);
    section(10, vec![1, 2, 0, 0x0b], &mut m);
    m
}

#[test]
fn test_import_count_cap() {
    let max = scan_core::limits::MAX_IMPORTS;
    // At the cap the module still scans, so the error below is about the count and
    // not about the module being malformed.
    assert!(
        scan(
            &module(&vec![("l", "6"); max], &[], &[]),
            &KnownBadHashes::default()
        )
        .is_ok()
    );
    assert_eq!(
        scan(
            &module(&vec![("l", "6"); max + 1], &[], &[]),
            &KnownBadHashes::default()
        ),
        Err(ScanError::LimitExceeded("imports"))
    );

    // The flooding shape from the issue: tens of thousands of dummy imports. The
    // scan stops at the cap, so a 300 KB table never reaches indicator evaluation.
    assert_eq!(
        scan(
            &module(&vec![("l", "6"); 50_000], &[], &[]),
            &KnownBadHashes::default()
        ),
        Err(ScanError::LimitExceeded("imports"))
    );
}

#[test]
fn test_export_count_cap() {
    let max = scan_core::limits::MAX_EXPORTS;
    assert!(scan(&module_reexporting(max), &KnownBadHashes::default()).is_ok());
    assert_eq!(
        scan(&module_reexporting(max + 1), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("exports"))
    );
    assert_eq!(
        scan(&module_reexporting(20_000), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("exports"))
    );

    // Name length is the other half of the same table: `caps_name_length` covers an
    // import module name, so this covers the export side.
    let long = "e".repeat(scan_core::limits::MAX_NAME_BYTES + 1);
    assert_eq!(
        scan(&module(&[], &[&long], &[]), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("name_length"))
    );

    // And the limit that binds first for a realistic flood: one export per defined
    // function runs out of payloads long before it runs out of export slots.
    let owned: Vec<String> = (0..max).map(|i| format!("f{i}")).collect();
    let names: Vec<&str> = owned.iter().map(String::as_str).collect();
    assert_eq!(
        scan(&module(&[], &names, &[]), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("sections"))
    );
}

#[test]
fn never_panics_on_byte_mutations() {
    let valid = module(&[("l", "6"), ("d", "_")], &["f", "g"], &[SPEC]);
    let mut ok = 0;
    for i in 0..valid.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut m = valid.clone();
            m[i] ^= flip;
            if scan(&m, &KnownBadHashes::default()).is_ok() {
                ok += 1;
            }
        }
    }
    assert!(ok > 0);
}

/// A minimal deterministic xorshift64 PRNG so the 1,000 mutated inputs are
/// identical on every run without pulling in a `rand` dependency.
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0, "range must be non-empty");
        (self.next() % n as u64) as usize
    }
}

/// Flip one bit of a single byte.
fn mutate_bit_flip(base: &[u8], rng: &mut Prng) -> Vec<u8> {
    let mut m = base.to_vec();
    if m.is_empty() {
        return m;
    }
    let i = rng.below(m.len());
    m[i] ^= 1u8 << rng.below(8);
    m
}

/// Cut the module at a random length.
fn mutate_truncate(base: &[u8], rng: &mut Prng) -> Vec<u8> {
    base[..rng.below(base.len() + 1)].to_vec()
}

/// Join a random prefix and suffix (dropping a middle chunk) and append a short
/// deterministic tail, so the result is a real rearrangement of the input.
fn mutate_splice(base: &[u8], rng: &mut Prng) -> Vec<u8> {
    let cut = rng.below(base.len() + 1);
    let (head, tail) = base.split_at(cut);
    let skip = rng.below(tail.len() + 1);
    let mut m = Vec::with_capacity(head.len() + (tail.len() - skip) + 4);
    m.extend_from_slice(head);
    m.extend_from_slice(&tail[skip..]);
    for _ in 0..rng.below(5) {
        m.push(rng.below(256) as u8);
    }
    m
}

#[test]
fn test_deterministic_mutation_no_panics() {
    // 1,000 deterministic PRNG-driven mutations (bit flips, truncations and
    // splices) of a valid module. A panic anywhere below fails the test; a
    // malformed input must come back as `Err`, never unwind.
    let base = module(
        &[("l", "6"), ("l", "0"), ("d", "_"), ("x", "1")],
        &["transfer", "balance", "approve", "invoke"],
        &[SPEC],
    );
    assert!(scan(&base, &KnownBadHashes::default()).is_ok());

    let start = std::time::Instant::now();
    let mut rng = Prng(0x9E37_79B9_7F4A_7C15);
    let mut stayed_valid = 0usize;
    for _ in 0..1_000 {
        let mutated = match rng.below(3) {
            0 => mutate_bit_flip(&base, &mut rng),
            1 => mutate_truncate(&base, &mut rng),
            _ => mutate_splice(&base, &mut rng),
        };
        if scan(&mutated, &KnownBadHashes::default()).is_ok() {
            stayed_valid += 1;
        }
    }
    let elapsed = start.elapsed();

    // Some mutations keep the module valid and some corrupt it, so both the
    // accept and reject paths are exercised; 100% either way means the base
    // module is degenerate.
    assert!(
        stayed_valid > 0 && stayed_valid < 1_000,
        "only {stayed_valid} of 1,000 mutations stayed valid"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "mutation sweep took {elapsed:?} (budget: <2s)"
    );
    #[cfg(debug_assertions)]
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "mutation sweep took {elapsed:?} (debug budget: <5s)"
    );
}

/// Inputs shorter than the 8-byte preamble must reach a typed error rather than
/// a panic or a half-read module. The control matters as much as the rejections:
/// without a module that does parse, a fixture that never worked in the first
/// place would make every case below pass for free.
#[test]
fn test_truncated_and_invalid_magic() {
    let valid = module(&[], &["f"], &[SPEC]);
    assert_eq!(&valid[..8], b"\0asm\x01\0\0\0");
    assert!(parse(&valid).is_ok(), "the control module must parse");

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("0 bytes", vec![]),
        ("1 byte", b"\0".to_vec()),
        ("3 bytes of the magic", b"\0as".to_vec()),
        ("4 bytes, the magic alone", b"\0asm".to_vec()),
        ("4 bytes, wrong magic", b"wasm".to_vec()),
        ("7 bytes, preamble cut short", b"\0asm\x01\0\0".to_vec()),
        ("8 bytes, wrong magic", b"wasm\x01\0\0\0".to_vec()),
        ("8 bytes, text", b"not wasm".to_vec()),
    ];
    for (label, bytes) in cases {
        assert_eq!(parse(&bytes).err(), Some(ScanError::Invalid), "{label}");
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "{label}",
        );
    }
}

/// Only binary version 1 is a core module. Each case rewrites the version field
/// of one valid module, so the rejection can only come from the version.
#[test]
fn test_unsupported_wasm_version() {
    let valid = module(&[], &["f"], &[SPEC]);
    assert!(parse(&valid).is_ok(), "version 1 must parse");

    for version in [0u32, 2, 3, u32::MAX] {
        let mut bytes = valid.clone();
        bytes[4..8].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            parse(&bytes).err(),
            Some(ScanError::Invalid),
            "version {version:#x}",
        );
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "version {version:#x} via scan",
        );
    }
}
// ---- #161 wasm_sha256 format and vector ----

#[test]
fn test_wasm_sha256_vector() {
    // Known test vector: SHA-256 of the 8-byte empty core module preamble.
    let empty = b"\0asm\x01\0\0\0";
    let expected_empty = "93a44bbb96c751218e4c00d479e4c14358122a389acca16205b1e4d0dc5f9476";
    let r = scan(empty, &KnownBadHashes::default()).unwrap();
    assert_eq!(r.wasm_sha256, expected_empty);

    let fixtures: Vec<(&str, Vec<u8>)> = vec![
        ("empty module", empty.to_vec()),
        ("contract fixture", module(&[("l", "6")], &["f"], &[SPEC])),
        ("realistic 200KB module", realistic_200kb_module()),
    ];
    for (label, bytes) in fixtures {
        let report =
            scan(&bytes, &KnownBadHashes::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        let got = &report.wasm_sha256;
        assert_eq!(got.len(), 64, "{label}: wrong length");
        assert!(
            got.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{label}: {got:?} is not 64 lowercase hex chars"
        );
        assert_eq!(sha256_hex(&bytes), *got, "{label}: wrong SHA-256");
    }
}

// ---- #162 not_checked is always present ----

#[test]
fn test_not_checked_always_non_empty() {
    let old_claim = env_meta(0, 20, 0);
    let sep41_deviation: Vec<u8> = ["allowance", "approve", "balance"]
        .iter()
        .flat_map(|name| spec_function(name))
        .collect();
    let known_bad_bytes = module(&[("l", "6")], &[], &[SPEC]);
    let sha = scan(&known_bad_bytes, &KnownBadHashes::default())
        .unwrap()
        .wasm_sha256;
    let known_bad = KnownBadHashes::parse(&sha).unwrap();

    let fixtures: Vec<(&str, Vec<u8>, KnownBadHashes)> = vec![
        (
            "minimal contract",
            module(&[], &["hello"], &[SPEC]),
            KnownBadHashes::default(),
        ),
        (
            "missing spec",
            module(&[], &["hello"], &[]),
            KnownBadHashes::default(),
        ),
        (
            "all indicators",
            module(
                &[("l", "6"), ("l", "3"), ("d", "_"), ("p", "1")],
                &["f"],
                &[(ENVMETA, old_claim.as_slice()), SPEC],
            ),
            KnownBadHashes::default(),
        ),
        (
            "SEP-41 deviation",
            module(&[], &[], &[("contractspecv0", sep41_deviation.as_slice())]),
            KnownBadHashes::default(),
        ),
        ("known-bad hash", known_bad_bytes, known_bad),
        (
            "indirect dispatch",
            module_dispatch(&[("d", "_")], Dispatch::CallIndirect),
            KnownBadHashes::default(),
        ),
        (
            "realistic 200KB module",
            realistic_200kb_module(),
            KnownBadHashes::default(),
        ),
    ];

    for (label, bytes, hashes) in fixtures {
        let report = scan(&bytes, &hashes).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(
            !report.not_checked.is_empty(),
            "{label}: not_checked must never be empty"
        );
        assert!(
            report.not_checked.contains(&"NC-RUNTIME-BEHAVIOR"),
            "{label}: missing static-analysis-only disclosure: {:?}",
            report.not_checked
        );
        assert!(
            report.not_checked.contains(&"NC-SOURCE-CODE"),
            "{label}: missing source-code disclosure: {:?}",
            report.not_checked
        );
        let parsed = parse(&bytes).unwrap();
        let expected = expected_not_checked(
            !parsed
                .custom_sections
                .iter()
                .any(|s| *s == "contractspecv0"),
            !parsed
                .custom_sections
                .iter()
                .any(|s| *s == "contractenvmetav0"),
        );
        assert_eq!(report.not_checked, expected, "{label}");

        let json = serde_json::to_value(&report).unwrap();
        let disclosed = json["not_checked"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: not_checked missing from JSON"));
        assert!(!disclosed.is_empty(), "{label}: JSON not_checked is empty");
    }
}

// ---- parse and indicator contract tests ----

fn sha256_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in Sha256::digest(bytes).iter() {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

#[test]
fn test_trailing_garbage_rejected() {
    let valid = module(&[("l", "6")], &["f"], &[SPEC]);
    let cases: &[&[u8]] = &[
        b"\x00",
        b"\xde\xad\xbe\xef",
        b"trailing garbage after the last valid section",
    ];
    for garbage in cases {
        let mut bytes = valid.clone();
        bytes.extend_from_slice(garbage);
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()),
            Err(ScanError::Invalid),
            "trailing {garbage:?} must be rejected"
        );
    }
}

#[test]
fn test_no_imports_no_exports_wasm() {
    // Type () -> (), one internal function, one empty body; no import or export section.
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut bytes);
    section(3, vec![1, 0], &mut bytes);
    section(10, vec![1, 2, 0, 0x0b], &mut bytes);

    let r = scan(&bytes, &KnownBadHashes::default()).expect("valid module must scan");
    let codes: Vec<&str> = r.indicators.iter().map(|i| i.code).collect();
    assert_eq!(codes, ["S-NO-SPEC"]);
    assert!(r.indicators.iter().all(|i| i.informational));
    assert_eq!(
        r.not_checked,
        [
            "NC-AUTH-CHECKS",
            "NC-RUNTIME-BEHAVIOR",
            "NC-SDK-VERSION",
            "NC-SEP41-CONFORMANCE",
            "NC-SOURCE-CODE",
            "NC-UPGRADE-AUTHORITY",
            "NC-SPEC-ABSENT",
            "NC-ENVMETA-ABSENT",
        ]
    );
    assert!(!r.claimed_meta.spec_present);
    assert_eq!(r.claimed_meta.protocol_version, None);
}

#[test]
fn test_known_bad_hash_matching() {
    let bytes = module(&[("l", "6")], &["f"], &[("probe", b"a")]);
    let digest = sha256_hex(&bytes);
    let list = KnownBadHashes::parse(&digest).expect("valid lowercase hex hash");

    let r = scan(&bytes, &list).unwrap();
    assert_eq!(r.wasm_sha256, digest);
    let known_bad: Vec<_> = r
        .indicators
        .iter()
        .filter(|i| i.code == "S-KNOWN-BAD-HASH")
        .collect();
    assert_eq!(known_bad.len(), 1);
    assert!(!known_bad[0].informational);

    // Same module with one payload byte flipped: valid WASM, different SHA-256.
    let mutated = module(&[("l", "6")], &["f"], &[("probe", b"b")]);
    assert_eq!(bytes.len(), mutated.len());
    let diffs = bytes.iter().zip(&mutated).filter(|(a, b)| a != b).count();
    assert_eq!(diffs, 1);
    assert_ne!(sha256_hex(&mutated), digest);

    let r = scan(&mutated, &list).unwrap();
    assert!(
        r.indicators.iter().all(|i| i.code != "S-KNOWN-BAD-HASH"),
        "a 1-byte mutation must not match the known-bad hash"
    );
}

fn xdr_string(s: &str, out: &mut Vec<u8>) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.extend(std::iter::repeat_n(0u8, (4 - s.len() % 4) % 4));
}

fn contract_meta_entry(key: &str, value: &str) -> Vec<u8> {
    let mut entry = 0u32.to_be_bytes().to_vec();
    xdr_string(key, &mut entry);
    xdr_string(value, &mut entry);
    entry
}

/// One `SCSpecFunctionV0` entry with no inputs and no outputs.
fn spec_function(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(0u32.to_be_bytes()); // SC_SPEC_ENTRY_FUNCTION_V0
    xdr_string("", &mut b); // doc
    xdr_string(name, &mut b);
    b.extend(0u32.to_be_bytes()); // no inputs
    b.extend(0u32.to_be_bytes()); // no outputs
    b
}

fn spec_event_v0(name: &str) -> Vec<u8> {
    let mut b = 5u32.to_be_bytes().to_vec(); // SC_SPEC_ENTRY_EVENT_V0
    xdr_string("", &mut b); // doc
    xdr_string("", &mut b); // lib
    xdr_string(name, &mut b);
    b.extend(1u32.to_be_bytes()); // one topic
    xdr_string("changed", &mut b);
    b.extend(1u32.to_be_bytes()); // one parameter
    xdr_string("", &mut b); // doc
    xdr_string("who", &mut b);
    b.extend(19u32.to_be_bytes()); // SC_SPEC_TYPE_ADDRESS
    b.extend(0u32.to_be_bytes()); // SC_SPEC_EVENT_PARAM_LOCATION_EVENT
    b.extend(0u32.to_be_bytes()); // SC_SPEC_EVENT_DATA_FORMAT_SINGLE_VALUE
    b
}

#[test]
fn test_spec_event_v0_entries() {
    let spec = [spec_function("invoke"), spec_event_v0("Changed")].concat();
    assert_eq!(
        scan_core::spec::signatures(&[spec]),
        Some(vec![scan_core::spec::FunctionSig {
            name: "invoke".to_owned(),
            inputs: Vec::new(),
            output: None,
        }])
    );
}

fn blocked_terms() -> Vec<String> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../intel-schemas/blocklist.yaml");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let mut terms = Vec::new();
    let mut in_terms = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "terms:" {
            in_terms = true;
            continue;
        }
        if in_terms {
            match trimmed.strip_prefix("- ") {
                Some(term) => terms.push(term.trim().to_owned()),
                None => in_terms = false,
            }
        }
    }
    assert!(!terms.is_empty(), "no terms parsed from {path:?}");
    terms
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Mirrors Intel's blocklist regex: word-boundary anchored, case-insensitive,
/// with whitespace/`-`/`_` between words, one optional extra letter and a
/// simple suffix (`s`, `es`, `ed`, `ly`, `ing`, `er`, `ers`).
fn contains_blocked_term(text: &str, term: &str) -> bool {
    const SUFFIXES: [&str; 7] = ["ers", "ing", "es", "ed", "er", "ly", "s"];
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let words: Vec<&str> = term.split_whitespace().collect();
    let after_boundary = |i: usize| i >= bytes.len() || !is_word_byte(bytes[i]);
    for start in 0..bytes.len() {
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let mut i = start;
        let mut ok = true;
        for (n, word) in words.iter().enumerate() {
            if n > 0 {
                let sep = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_whitespace() || bytes[i] == b'-' || bytes[i] == b'_')
                {
                    i += 1;
                }
                if i == sep {
                    ok = false;
                    break;
                }
            }
            if !bytes[i..].starts_with(word.as_bytes()) {
                ok = false;
                break;
            }
            i += word.len();
        }
        if !ok {
            continue;
        }
        let mut bases = vec![i];
        if i < bytes.len() && bytes[i].is_ascii_lowercase() {
            bases.push(i + 1);
        }
        for base in bases {
            if after_boundary(base) {
                return true;
            }
            for suffix in SUFFIXES {
                let end = base + suffix.len();
                if end <= bytes.len()
                    && &bytes[base..end] == suffix.as_bytes()
                    && after_boundary(end)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Matches `/\bsafe\b/i` as written in AGENTS.md §3.1.
fn contains_safe_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("safe") {
        let start = from + pos;
        let end = start + 4;
        let before = start == 0 || !is_word_byte(bytes[start - 1]);
        let after = end >= bytes.len() || !is_word_byte(bytes[end]);
        if before && after {
            return true;
        }
        from = start + 1;
    }
    false
}

#[test]
fn test_indicator_descriptions_pass_blocklist() {
    let terms = blocked_terms();
    // Sanity-check the matcher so this test cannot pass vacuously.
    assert!(contains_blocked_term("a malicious contract", "malicious"));
    assert!(contains_blocked_term("scammed", "scam"));
    assert!(contains_blocked_term("tries  to", "tries to"));
    assert!(!contains_blocked_term("unsafe", "safe"));
    assert!(contains_safe_word("this is SAFE"));
    assert!(!contains_safe_word("unsafe"));

    // Fixture 1: import, no-spec, old-sdk and known-bad-hash indicators.
    let old_claim = env_meta(0, 20, 0);
    let bytes_a = module(
        &[("l", "6"), ("l", "3"), ("d", "_"), ("p", "1")],
        &["f"],
        &[(ENVMETA, old_claim.as_slice())],
    );
    let sha_a = scan(&bytes_a, &KnownBadHashes::default())
        .unwrap()
        .wasm_sha256;
    let known_bad = KnownBadHashes::parse(&sha_a).unwrap();
    let report_a = scan(&bytes_a, &known_bad).unwrap();

    // Fixture 2: a token-like spec that does not conform to SEP-41.
    let spec: Vec<u8> = ["allowance", "approve", "balance"]
        .iter()
        .flat_map(|name| spec_function(name))
        .collect();
    let report_b = scan(
        &module(&[], &["mint"], &[("contractspecv0", spec.as_slice())]),
        &KnownBadHashes::default(),
    )
    .unwrap();

    let mut emitted: Vec<&str> = Vec::new();
    for report in [&report_a, &report_b] {
        for indicator in &report.indicators {
            emitted.push(indicator.code);
            let mut strings = vec![indicator.code.to_owned()];
            for (key, value) in &indicator.facts {
                strings.push(key.clone());
                strings.push(value.clone());
            }
            for text in &strings {
                for term in &terms {
                    assert!(
                        !contains_blocked_term(text, term),
                        "{} emits blocked term {term:?} in {text:?}",
                        indicator.code
                    );
                }
                assert!(
                    !contains_safe_word(text),
                    "{} emits the word \"safe\" in {text:?}",
                    indicator.code
                );
            }
        }
    }
    emitted.sort_unstable();
    emitted.dedup();
    assert_eq!(
        emitted,
        [
            "S-CREATES-CONTRACTS",
            "S-CROSS-CALL",
            "S-KNOWN-BAD-HASH",
            "S-NO-SPEC",
            "S-OLD-SDK",
            "S-SEP41-ADMIN-EXPORTS",
            "S-SEP41-DEVIATION",
            "S-SEP41-NO-EVENTS",
            "S-SPEC-EXPORT-MISMATCH",
            "S-UPGRADEABLE",
            "S-USES-PRNG",
        ]
    );
}

// ---- nesting, section ids, and declared counts ----

const BLOCK: u8 = 0x02;
const LOOP: u8 = 0x03;

/// A module holding exactly one function `() -> ()` whose body is `instrs`, so
/// a test can vary the instruction sequence and nothing else.
fn one_function(instrs: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    let mut body = vec![0u8]; // zero local declarations
    body.extend_from_slice(instrs);
    body.push(0x0b); // closes the function body itself, on top of the blocks
    let mut code = Vec::new();
    leb(1, &mut code);
    leb(body.len() as u32, &mut code);
    code.extend(body);
    section(10, code, &mut m);
    m
}

/// `depth` nested `op` blocks, each closed again. `op` is 0x02 (block) or
/// 0x03 (loop); 0x04 is `if`, which needs a condition and is not nesting.
fn nest(op: u8, depth: u32) -> Vec<u8> {
    let d = depth as usize;
    let mut b = Vec::with_capacity(4 * d);
    for _ in 0..d {
        b.extend([op, 0x40]); // 0x40 = empty blocktype
    }
    b.extend(std::iter::repeat_n(0x0b, d));
    b
}

/// One declared memory, no data sections yet: the base every data case is built
/// on. Adding the section under test to a base that already has it would fail as
/// a duplicate rather than as an over-claimed count.
fn memory_only() -> Vec<u8> {
    let mut m = module(&[], &[], &[]);
    section(5, vec![1, 0x00, 0x01], &mut m); // memory 0, min one page
    m
}

/// An imported function plus one funcref table: an active element segment needs
/// both to exist, or it is rejected for reasons unrelated to its count.
fn table_and_func() -> Vec<u8> {
    let mut m = module(&[("l", "6")], &[], &[]);
    section(4, vec![1, 0x70, 0x00, 0x01], &mut m);
    m
}

/// One segment's payload: offset `i32.const 0` then a single item. Data carries a
/// byte, the element carries function index 0.
const ONE_DATA: &[u8] = &[0x00, 0x41, 0x00, 0x0b, 0x01, b'x'];
const ONE_ELEM: &[u8] = &[0x00, 0x41, 0x00, 0x0b, 0x01, 0x00];

/// A section body claiming `count` segments and then carrying `entries`.
fn claimed(count: u32, entries: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    leb(count, &mut b);
    b.extend_from_slice(entries);
    b
}

/// Deep control nesting is the shape a recursive parser overflows on, so the
/// assertion is that the call returns at all. The shallower fixture proves the
/// module really is a valid single function: a fixture that failed to build
/// would "survive" 2,000 levels by never reaching the parser.
#[test]
fn test_deeply_nested_blocks() {
    let shallow = one_function(&nest(BLOCK, 1));
    assert!(parse(&shallow).is_ok(), "one nested block must parse");

    for depth in [2_000, 20_000] {
        let bytes = one_function(&nest(BLOCK, depth));
        assert_eq!(
            parse(&bytes).err(),
            None,
            "{depth} nested blocks must not overflow",
        );

        // Surviving the nesting must not turn into a clean bill of health: the
        // report still names what it did not check.
        let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
        assert_eq!(codes(&bytes), ["S-NO-SPEC"]);
        assert!(!r.not_checked.is_empty());
    }

    let loops = one_function(&nest(LOOP, 2_000));
    assert_eq!(parse(&loops).err(), None);

    // The bound that does exist is the module-size cap. A billion blocks is a
    // 3 MB file, rejected by type before the validator walks it.
    let unbounded = one_function(&nest(BLOCK, 1_000_000));
    assert!(unbounded.len() > MAX_MODULE_BYTES);
    assert_eq!(parse(&unbounded).err(), Some(ScanError::TooLarge));
}

/// Section ids 0..=12 are the whole core set. The same bytes behind id 0 (a
/// custom section) and behind an illegal id separate "unknown section" from a
/// bad fixture, and the legal case proves the parser does not reject everything.
#[test]
fn test_unknown_section_id() {
    let legal = {
        let mut m = module(&[], &["f"], &[SPEC]);
        section(0, vec![0x01, b'A'], &mut m);
        m
    };
    assert!(
        parse(&legal).is_ok(),
        "id 0 with this body is a custom section",
    );

    // 13 and 127 encode as u7 ids that no core module defines; 200 and 255
    // cannot be a u7 id at all.
    for id in [13u8, 127, 200, 255] {
        let mut bytes = module(&[], &["f"], &[SPEC]);
        section(id, vec![0x01, b'A'], &mut bytes);
        assert_eq!(
            parse(&bytes).err(),
            Some(ScanError::Invalid),
            "section id {id}",
        );
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "section id {id} via scan",
        );

        // An empty unknown section is not skipped into a usable report either:
        // the payload loop ignores unknown payloads, so only the validator
        // standing in front of it keeps this from reading as a clean module.
        let mut empty = module(&[], &["f"], &[SPEC]);
        section(id, Vec::new(), &mut empty);
        assert_eq!(
            parse(&empty).err(),
            Some(ScanError::Invalid),
            "empty section id {id}",
        );
    }
}

/// The smallest legal module there is: eight bytes, no sections. Pinning the
/// hash from outside the crate proves the report describes those bytes and not
/// something the builder padded on the way.
#[test]
fn test_empty_valid_wasm_module() {
    let bytes = b"\0asm\x01\0\0\0".to_vec();
    let m = parse(&bytes).expect("the preamble alone is a module");
    assert!(m.function_imports.is_empty());
    assert!(m.function_exports.is_empty());
    assert!(m.custom_sections.is_empty());

    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert_eq!(
        r.wasm_sha256,
        "93a44bbb96c751218e4c00d479e4c14358122a389acca16205b1e4d0dc5f9476",
    );
    assert_eq!(r.ruleset_version, RULESET_VERSION);
    assert_eq!(r.not_checked, expected_not_checked(true, true));
    assert_eq!(codes(&bytes), ["S-NO-SPEC"]);
    assert!(!r.claimed_meta.spec_present);
    assert_eq!(r.claimed_meta.protocol_version, None);

    // Same bytes, same report: no wall clock, no iteration order in the output.
    assert_eq!(
        r,
        scan(&bytes, &KnownBadHashes::default()).unwrap(),
        "empty module report must be reproducible",
    );
    assert_eq!(
        serde_json::to_string(&r).unwrap(),
        serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap(),
    );
}

/// A section header can claim four billion segments in five bytes. Each claim is
/// anchored by the same section carrying one real segment, which parses, so the
/// rejection comes from the count. Reaching a typed error at all is the OOM
/// assertion: a `Vec::with_capacity(count)` would abort the test binary instead.
#[test]
fn test_huge_segment_count_no_oom() {
    for (label, id, build, one) in [
        ("data", 11u8, memory_only as fn() -> Vec<u8>, ONE_DATA),
        ("element", 9, table_and_func, ONE_ELEM),
    ] {
        let mut control = build();
        section(id, claimed(1, one), &mut control);
        assert!(
            parse(&control).is_ok(),
            "the one-segment {label} control must parse",
        );

        // Over-claiming by a single entry fails too, so a huge count cannot
        // simply read as an empty section and pass.
        for (count, carry) in [
            (2, one),
            (1_000, &[][..]),
            (500_000, &[][..]),
            (u32::MAX, &[][..]),
        ] {
            let mut bytes = build();
            section(id, claimed(count, carry), &mut bytes);
            assert!(
                bytes.len() < 64,
                "{label} count {count} is a {}-byte file",
                bytes.len(),
            );
            assert_eq!(
                parse(&bytes).err(),
                Some(ScanError::Invalid),
                "{label} count {count}",
            );
            assert_eq!(
                scan(&bytes, &KnownBadHashes::default()).err(),
                Some(ScanError::Invalid),
                "{label} count {count} via scan",
            );
        }
    }

    // The data count section (id 12) states how many segments follow, which is
    // the earliest place an allocation could be driven by a hostile number.
    for count in [1u32, 2, 100_000, u32::MAX] {
        let mut bytes = memory_only();
        section(12, claimed(count, &[]), &mut bytes);
        section(11, claimed(1, ONE_DATA), &mut bytes);
        let result = parse(&bytes);
        assert_eq!(
            result.is_ok(),
            count == 1,
            "data count {count} against one segment: {:?}",
            result.err().map(|e| e.code()),
        );
    }
}

// ---- #89-#92 memories and tables, start sections, components, spec size caps ----

// ---- #89 memories and tables beyond Soroban's one memory ----

/// One memory or table declaration: a minimum and an optional maximum.
type Limits = (u32, Option<u32>);

/// A module declaring `memories` memories and `tables` tables. Each limit
/// carries the flag byte its own encoding needs, so a rejection is about the
/// shape.
fn storage(memories: &[Limits], tables: &[Limits]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    if !tables.is_empty() {
        let mut b = Vec::new();
        leb(tables.len() as u32, &mut b);
        for (min, max) in tables {
            b.push(0x70); // funcref
            b.push(u8::from(max.is_some()));
            leb(*min, &mut b);
            if let Some(limit) = max {
                leb(*limit, &mut b);
            }
        }
        section(4, b, &mut m);
    }
    if !memories.is_empty() {
        let mut b = Vec::new();
        leb(memories.len() as u32, &mut b);
        for (min, max) in memories {
            b.push(u8::from(max.is_some()));
            leb(*min, &mut b);
            if let Some(limit) = max {
                leb(*limit, &mut b);
            }
        }
        section(5, b, &mut m);
    }
    section(10, vec![1, 3, 0, 0x01, 0x0b], &mut m);
    m
}

/// Bytes held for the detectors after the caps in `limits` are applied. This is
/// the amount a hostile module can make the scanner buffer, whatever it declares.
fn retained(module: &Module) -> usize {
    module.spec_bodies.iter().map(Vec::len).sum::<usize>()
        + module.env_meta_bodies.iter().map(Vec::len).sum::<usize>()
        + module
            .contract_meta_bodies
            .iter()
            .map(Vec::len)
            .sum::<usize>()
}

#[test]
fn test_multi_memory_and_table_wasm() {
    // The single-memory case is what a Soroban contract looks like, and it is
    // the reference for what any other storage shape is allowed to report.
    let base = scan(
        &storage(&[(1, None)], &[(1, None)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert_eq!(base.indicators.len(), 1, "only the missing spec claim");

    // Multiple memories and tables are accepted as-is: nothing about them is a
    // signal, so they must not add or suppress an indicator.
    let shapes: Vec<(&str, Vec<Limits>, Vec<Limits>)> = vec![
        (
            "two of each",
            vec![(1, None), (1, None)],
            vec![(1, None), (1, None)],
        ),
        (
            "shared memories with maxima",
            vec![(1, Some(2)), (1, Some(2))],
            vec![],
        ),
        ("eight of each", vec![(1, None); 8], vec![(1, None); 8]),
        ("no memory, one table", vec![], vec![(1, None)]),
        ("table minimum at u32::MAX", vec![], vec![(u32::MAX, None)]),
    ];
    for (label, memories, tables) in shapes {
        let bytes = storage(&memories, &tables);
        let r = scan(&bytes, &KnownBadHashes::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(r.indicators, base.indicators, "{label}");
        assert_eq!(r.claimed_meta, base.claimed_meta, "{label}");
        assert_eq!(r.not_checked, expected_not_checked(true, true), "{label}");
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap(),
            "{label} is deterministic",
        );
    }

    // A memory beyond the page ceiling may be rejected, but only as a typed
    // error with a stable code - never a panic and never a clean report.
    let oversize = storage(&[(65536, None)], &[]);
    if let Err(e) = scan(&oversize, &KnownBadHashes::default()) {
        assert!(
            [
                "too_large",
                "invalid_wasm",
                "not_core_module",
                "limit_exceeded"
            ]
            .contains(&e.code()),
            "{}",
            e.code()
        );
    }
}

// ---- #90 a start section is read, never run ----

/// type + func + export + optional start + the given code section + empty spec.
fn started(code: &[u8], start: Option<u32>) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    section(7, vec![1, 5, b'h', b'e', b'l', b'l', b'o', 0x00, 0], &mut m);
    if let Some(index) = start {
        let mut b = Vec::new();
        leb(index, &mut b);
        section(8, b, &mut m);
    }
    section(10, code.to_vec(), &mut m);
    let mut custom = Vec::new();
    name(SPEC.0, &mut custom);
    section(0, custom, &mut m);
    m
}

/// One exported function whose body traps at once (`unreachable`).
const TRAPPING_CODE: &[u8] = &[1, 4, 0, 0x00, 0x0f, 0x0b];
/// One exported function that never returns (`loop { br 0 }`).
const HANGING_CODE: &[u8] = &[1, 7, 0, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b];

#[test]
fn test_start_section_static_only() {
    // A start function runs on instantiation. Both bodies here would end the
    // process if anything executed them, so reaching a report at all is the
    // point: the scan is static.
    for (label, code) in [
        ("trapping", TRAPPING_CODE),
        ("non-terminating", HANGING_CODE),
    ] {
        let r = scan(&started(code, Some(0)), &KnownBadHashes::default())
            .unwrap_or_else(|e| panic!("{label} start: {e}"));
        assert!(r.indicators.is_empty(), "{label} start raised {r:?}");
        assert!(r.claimed_meta.spec_present);
        assert_eq!(r.ruleset_version, RULESET_VERSION);
        assert!(
            r.not_checked.contains(&"NC-RUNTIME-BEHAVIOR"),
            "{label} start: runtime behaviour is still declared unchecked"
        );
    }

    // Static only means the section changes nothing observable. The two reports
    // differ in the bytes they hash and nowhere else.
    let with = scan(&started(TRAPPING_CODE, Some(0)), &KnownBadHashes::default()).unwrap();
    let without = scan(&started(TRAPPING_CODE, None), &KnownBadHashes::default()).unwrap();
    assert_eq!(with.indicators, without.indicators);
    assert_eq!(with.claimed_meta, without.claimed_meta);
    assert_eq!(with.not_checked, without.not_checked);
    assert_ne!(with.wasm_sha256, without.wasm_sha256);

    // It is still read, not skipped: a start naming a function the module does
    // not have is a parse failure, not a silent pass.
    assert_eq!(
        scan(&started(TRAPPING_CODE, Some(7)), &KnownBadHashes::default()),
        Err(ScanError::Invalid),
    );
}

// ---- #91 component-model preamble ----

const COMPONENT_PREAMBLE: &[u8] = b"\0asm\x0d\x00\x01\x00";

#[test]
fn test_component_model_rejected_cleanly() {
    // A WASI component is a different format, not a damaged module. Intel maps
    // every error to unanalyzable, so the code has to say "not this format"
    // rather than borrow the code that means "these bytes are corrupt".
    let mut typed = COMPONENT_PREAMBLE.to_vec();
    typed.extend([0x01, 0x04, 0x01, 0x40, 0x00, 0x0b]); // a component type section

    let mut wraps_core = COMPONENT_PREAMBLE.to_vec();
    let inner = module(&[], &["hello"], &[SPEC]);
    section(0x00, inner, &mut wraps_core);

    let mut claims_spec = COMPONENT_PREAMBLE.to_vec();
    let mut custom = Vec::new();
    name(SPEC.0, &mut custom);
    section(0, custom, &mut claims_spec);

    let cases: Vec<&[u8]> = vec![COMPONENT_PREAMBLE, &typed, &wraps_core, &claims_spec];
    for bytes in cases {
        let err = scan(bytes, &KnownBadHashes::default())
            .expect_err("a component is never a scannable core module");
        assert_eq!(err, ScanError::NotCoreModule, "{bytes:?}");
        assert_eq!(err.code(), "not_core_module");
        assert_eq!(err.to_string(), "not_core_module");
    }

    // Embedding a valid Soroban module, or naming the spec section, does not
    // make a component scannable: no report is produced either way.
    assert!(parse(&claims_spec).is_err());

    // An unknown header is still corrupt input, distinguishable from a
    // component. None of these are a supported format we declined to analyse.
    for bytes in [
        b"\0asm\x0d\x00\x01\x01".as_slice(), // layer 0x0101 is not defined
        b"\0asm\x0e\x00\x01\x00".as_slice(), // the next version up, unknown here
        b"\0asm\x02\0\0\0".as_slice(),       // an unsupported module version
        b"\0asm".as_slice(),                 // cut short
        b"".as_slice(),
        b"not wasm at all".as_slice(),
    ] {
        assert_eq!(
            scan(bytes, &KnownBadHashes::default()),
            Err(ScanError::Invalid),
            "{bytes:?}"
        );
    }

    // The fix must not over-reject: a bare core module header still scans.
    assert!(scan(b"\0asm\x01\0\0\0", &KnownBadHashes::default()).is_ok());
}

// ---- #92 oversized claim sections ----

#[test]
fn test_custom_section_size_cap() {
    let bomb = vec![0xA5u8; MAX_SPEC_BYTES + 4096];
    let bound = MAX_SPEC_SECTIONS * MAX_SPEC_BYTES + MAX_ENV_META_SECTIONS * MAX_ENV_META_BYTES;

    // One oversized spec section, inside the whole-module cap: the section is
    // the author's claim and stays present, but none of its bytes are buffered
    // and nothing is decoded from it.
    let bytes = module(&[], &["f"], &[("contractspecv0", &bomb)]);
    assert!(
        bytes.len() < MAX_MODULE_BYTES,
        "the module cap alone does not stop this",
    );
    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert!(r.claimed_meta.spec_present);
    assert!(
        r.indicators.is_empty(),
        "no S-NO-SPEC, and nothing invented"
    );
    assert_eq!(r.not_checked, expected_not_checked(false, true));
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.spec_bodies, vec![Vec::<u8>::new()]);
    assert_eq!(retained(&parsed), 0);

    // The cap is inclusive, so a real large spec survives intact.
    let at_cap = vec![0u8; MAX_SPEC_BYTES];
    let bytes = module(&[], &["f"], &[("contractspecv0", &at_cap)]);
    assert_eq!(parse(&bytes).unwrap().spec_bodies, vec![at_cap]);
    // One byte more and it is dropped whole.
    let over = vec![0u8; MAX_SPEC_BYTES + 1];
    let bytes = module(&[], &["f"], &[("contractspecv0", &over)]);
    assert_eq!(parse(&bytes).unwrap().spec_bodies, vec![Vec::<u8>::new()]);

    // A metadata bomb of many oversized sections: still bounded, whatever the
    // count, and still a valid scan rather than an error.
    let many: Vec<(&str, &[u8])> = (0..8).map(|_| ("contractspecv0", &bomb[..])).collect();
    let bytes = module(&[], &["f"], &many);
    assert!(bytes.len() < MAX_MODULE_BYTES);
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.spec_bodies.len(), 8, "presence is per section");
    assert_eq!(retained(&parsed), 0);
    assert!(
        scan(&bytes, &KnownBadHashes::default())
            .unwrap()
            .indicators
            .is_empty()
    );

    // Both claim sections are capped, and an unreadable claim is an absent one:
    // a bomb placed before a legible `contractenvmetav0` cancels the claim
    // rather than letting whichever section happens to parse win.
    let readable = env_meta(0, 23, 0);
    let metas: Vec<(&str, &[u8])> = vec![
        ("contractenvmetav0", &bomb[..]),
        ("contractenvmetav0", &readable[..]),
        SPEC,
    ];
    let bytes = module(&[], &["f"], &metas);
    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    let parsed = parse(&bytes).unwrap();
    assert_eq!(
        r.claimed_meta.protocol_version, None,
        "{:?}",
        parsed.env_meta_bodies
    );
    assert!(r.indicators.is_empty());
    assert_eq!(
        retained(&parsed),
        readable.len(),
        "only the legible claim is buffered, and it is not the one that decides",
    );

    // Nothing a hostile module declares pushes retained bytes past the cap.
    let fat: Vec<(&str, &[u8])> = (0..6)
        .flat_map(|_| {
            [
                ("contractspecv0", &bomb[..]),
                ("contractenvmetav0", &bomb[..]),
            ]
        })
        .collect();
    let parsed = parse(&module(&[], &["f"], &fat)).unwrap();
    assert!(
        retained(&parsed) <= bound,
        "{} bytes retained, cap is {bound}",
        retained(&parsed)
    );
}

// ---- issues #101, #109, #110, #111 ----

#[test]
fn test_cross_contract_call_indicator() {
    // Either host call function, on its own, raises it.
    for import in [("d", "_"), ("d", "0")] {
        assert_eq!(
            codes(&module(&[import], &["f"], &[SPEC])),
            ["S-CROSS-CALL"],
            "{import:?}"
        );
    }
    // Having both is one capability, reported once.
    assert_eq!(
        codes(&module(&[("d", "_"), ("d", "0")], &["f"], &[SPEC])),
        ["S-CROSS-CALL"]
    );

    // A pure compute contract: no host calls, exports only, does not trigger it.
    let pure = module(&[], &["add"], &[SPEC]);
    assert!(codes(&pure).is_empty());

    // It describes a capability, so it never stands up as a finding on its own.
    let r = scan(
        &module(&[("d", "_")], &["f"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.indicators.iter().all(|i| i.informational));
    assert!(!r.not_checked.is_empty(), "disclosures are preserved");
}

#[test]
fn test_deploy_asset_contract_import() {
    // The issue names `deploy_asset_contract`. No vendored env.json (22.1.3 through
    // 30.0.0) defines it; the host function that deploys a Stellar Asset Contract is
    // `create_asset_contract`, whose compact code is ("l", "4") in all six. That is
    // the surface detected here, under its real name.
    assert_eq!(
        codes(&module(&[("l", "4")], &["f"], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );

    // Together with the other creation imports it is still one capability.
    assert_eq!(
        codes(&module(&[("l", "4"), ("l", "3")], &["f"], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );

    // Negative: neighbouring `ledger` codes are not contract creation. ("l","5") is
    // `upload_wasm` (covered by `test_upload_contract_wasm_import`) and ("l","6") is
    // upgradeability (covered by `upgradeable`), so neither is repeated here.
    for import in [("l", "0"), ("l", "7"), ("l", "9")] {
        assert!(
            codes(&module(&[import], &["f"], &[SPEC])).is_empty(),
            "{import:?} was treated as contract creation"
        );
    }
}

#[test]
fn test_non_soroban_host_imports() {
    // A module importing foreign host modules is parsed and reported, not rejected.
    let bytes = module(
        &[("wasi_snapshot_preview1", "fd_write"), ("env", "abort")],
        &["f"],
        &[SPEC],
    );
    let parsed = parse(&bytes).expect("foreign imports still parse");
    assert!(parsed.imports("wasi_snapshot_preview1", "fd_write"));
    assert!(parsed.imports("env", "abort"));

    // They surface in the parsed imports, and no indicator is invented for them:
    // the report stays silent about capabilities the module did not claim.
    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert!(r.indicators.is_empty(), "{:?}", r.indicators);
    assert_eq!(
        r.not_checked.len(),
        expected_not_checked(false, true).len(),
        "not_checked is never trimmed"
    );

    // Mixed imports: the Soroban call import is still detected next to a foreign one.
    assert_eq!(
        codes(&module(
            &[("wasi_snapshot_preview1", "fd_write"), ("d", "_")],
            &["f"],
            &[SPEC]
        )),
        ["S-CROSS-CALL"]
    );
}

#[test]
fn test_call_indirect_detection() {
    let indirect = module_dispatch(&[("d", "_")], Dispatch::CallIndirect);
    let direct = module_dispatch(&[("d", "_")], Dispatch::Direct);

    assert_eq!(
        codes(&indirect),
        ["S-CALL-INDIRECT", "S-CROSS-CALL"],
        "a table dispatch is reported alongside the host calls"
    );
    // The same module whose body ends instead of dispatching reports false.
    assert_eq!(codes(&direct), ["S-CROSS-CALL"]);
    assert_eq!(
        codes(&module_dispatch(&[], Dispatch::CallIndirect)),
        ["S-CALL-INDIRECT"]
    );

    // `return_call_indirect` dispatches through the same table, so a module that
    // swaps the opcode does not become less opaque.
    assert_eq!(
        codes(&module_dispatch(
            &[("d", "_")],
            Dispatch::ReturnCallIndirect
        )),
        ["S-CALL-INDIRECT", "S-CROSS-CALL"]
    );

    // Informational: presence of the operator limits static call-graph visibility,
    // it is not a finding about what the module does.
    let r = scan(&indirect, &KnownBadHashes::default()).unwrap();
    let found = r
        .indicators
        .iter()
        .find(|i| i.code == "S-CALL-INDIRECT")
        .expect("S-CALL-INDIRECT emitted");
    assert!(found.informational);

    // Operator traversal must survive hostile code sections.
    for i in 0..indirect.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut mutated = indirect.clone();
            mutated[i] ^= flip;
            let _ = scan(&mutated, &KnownBadHashes::default());
        }
    }
}

/// The seccomp profile is what turns "no network" from a flag into a kernel
/// refusal: anything not allowlisted fails with EPERM, so the syscalls that
/// would open a socket, connect out or trace a process must never appear on
/// the allow list. `execve` stays allowed on purpose: runc loads the filter
/// and then execs the static scanner binary (see sandbox/README.md).
#[test]
fn test_sandbox_seccomp_policy() {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sandbox/seccomp.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let profile: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?} is not valid JSON: {e}"));

    assert_eq!(
        profile["defaultAction"].as_str(),
        Some("SCMP_ACT_ERRNO"),
        "the sandbox profile must deny by default"
    );

    let groups = profile["syscalls"]
        .as_array()
        .unwrap_or_else(|| panic!("{path:?} has no syscalls array"));
    let mut allowed: Vec<&str> = Vec::new();
    for group in groups {
        if group["action"].as_str() != Some("SCMP_ACT_ALLOW") {
            continue;
        }
        let names = group["names"]
            .as_array()
            .unwrap_or_else(|| panic!("allow group without names in {path:?}"));
        for name in names {
            allowed.push(
                name.as_str()
                    .unwrap_or_else(|| panic!("syscall name is not a string in {path:?}")),
            );
        }
    }
    assert!(!allowed.is_empty(), "the profile allows no syscall at all");
    for banned in ["socket", "connect", "ptrace"] {
        assert!(
            !allowed.contains(&banned),
            "{banned} must not be allowed by the sandbox seccomp profile"
        );
    }
}

// ---- issues #93, #94, #100, #102 ----

/// Every `.rs` file under `dir`, walked depth-first and sorted so the order is
/// stable across runs and platforms.
fn rust_sources(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(&current).unwrap_or_else(|e| panic!("{current:?}: {e}"));
        for entry in entries {
            let path = entry.unwrap_or_else(|e| panic!("{current:?}: {e}")).path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

const FORBID_UNSAFE: &str = "#![forbid(unsafe_code)]";

#[test]
fn test_forbid_unsafe_code_across_workspace_crates() {
    // `forbid(unsafe_code)` covers only the crate whose root declares it, and an
    // `#[allow(unsafe_code)]` on one item reopens the hole the attribute exists to
    // close. Both crates parse hostile bytes, so the guarantee is read back from
    // the sources rather than assumed from a comment (AGENTS.md §7).
    let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut walked = 0;
    for (krate, root_file) in [("scan-core", "lib.rs"), ("scan-cli", "main.rs")] {
        let src = workspace.join(krate).join("src");
        let files = rust_sources(&src);
        assert!(!files.is_empty(), "no Rust sources under {src:?}");
        let root = src.join(root_file);
        let text = std::fs::read_to_string(&root).unwrap_or_else(|e| panic!("{root:?}: {e}"));
        assert!(
            text.lines()
                .map(str::trim)
                .any(|line| line == FORBID_UNSAFE),
            "{krate}: {root:?} does not enforce `{FORBID_UNSAFE}` on its crate root",
        );
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
            for (n, raw) in text.lines().enumerate() {
                // Text after `//` is prose about the rule; only code can break it.
                let code = raw.split("//").next().unwrap_or_default().trim();
                if code.contains("unsafe") && code != FORBID_UNSAFE {
                    panic!(
                        "{krate}: {}:{} reintroduces `unsafe`: {code}",
                        path.display(),
                        n + 1,
                    );
                }
            }
        }
        walked += files.len();
    }
    assert!(walked >= 2, "only {walked} sources were walked");
}

#[test]
fn test_empty_custom_sections() {
    let zero: &[u8] = b"";

    // A zero-length section is a claim with nothing behind it: still a section,
    // never a value. `contractenvmetav0` of zero bytes must not read as protocol
    // 0, and `contractspecv0` of zero bytes must not read as an empty interface.
    let bytes = module(&[], &["f"], &[SPEC, (ENVMETA, zero)]);
    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert!(r.claimed_meta.spec_present, "the empty section is present");
    assert_eq!(
        r.claimed_meta.protocol_version, None,
        "no bytes, so no claim",
    );
    assert!(r.indicators.is_empty(), "{:?}", r.indicators);
    assert_eq!(r.not_checked, NOT_CHECKED.to_vec());
    let parsed = parse(&bytes).unwrap();
    assert_eq!(
        parsed.custom_sections,
        ["contractspecv0", "contractenvmetav0"]
    );
    assert_eq!(parsed.spec_bodies, vec![Vec::<u8>::new()]);
    assert_eq!(parsed.env_meta_bodies, vec![Vec::<u8>::new()]);

    // An empty env-meta with no spec at all: the missing spec is still reported
    // and the empty claim adds nothing to it.
    assert_eq!(
        codes(&module(&[], &["f"], &[(ENVMETA, zero)])),
        ["S-NO-SPEC"]
    );

    // Two env-meta sections cancel however they are filled in, and an empty one
    // next to a legible claim cancels that claim too: a module that shouts is not
    // trusted with a guess (see `crate::meta::sole_body`).
    let readable = env_meta(0, 23, 0);
    for customs in [
        vec![(ENVMETA, zero), (ENVMETA, zero), SPEC],
        vec![(ENVMETA, &readable[..]), (ENVMETA, zero), SPEC],
    ] {
        let bytes = module(&[], &["f"], &customs);
        let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
        assert_eq!(r.claimed_meta.protocol_version, None, "{:?}", customs);
        assert!(r.indicators.is_empty(), "{:?}", r.indicators);
    }

    // A nameless, bodyless section is an ordinary custom section: it parses, and
    // no indicator is invented for it.
    let bytes = module(&[], &["f"], &[("", zero), SPEC]);
    assert!(codes(&bytes).is_empty(), "{:?}", codes(&bytes));
    assert_eq!(
        parse(&bytes).unwrap().custom_sections,
        ["", "contractspecv0"]
    );

    // The spec is only compared when it can be decoded. The same function list
    // behind a real body deviates; behind zero bytes it claims nothing, so the
    // module is left unjudged rather than judged empty.
    let tokenish: Vec<u8> = ["allowance", "approve", "balance"]
        .iter()
        .flat_map(|name| spec_function(name))
        .collect();
    assert_eq!(
        codes(&module(&[], &["f"], &[("contractspecv0", &tokenish)])),
        [
            "S-SEP41-DEVIATION",
            "S-SEP41-NO-EVENTS",
            "S-SPEC-EXPORT-MISMATCH"
        ],
    );
    assert!(codes(&module(&[], &["f"], &[SPEC])).is_empty());
}

#[test]
fn test_creates_contracts_indicator() {
    // Each contract-deployment host function raises it on its own. Names and
    // compact codes come from soroban-env-common/env.json at rs-soroban-env
    // v30.0.0 (identical at v22.1.3). The indicator carries no facts, so the
    // fixtures are one import each: that is how the exact import is pinned to the
    // indicator without inventing a report field.
    let creators = [
        ("ledger.create_contract", ("l", "3")),
        ("ledger.create_contract_with_constructor", ("l", "e")),
        ("ledger.create_asset_contract", ("l", "4")),
        ("ledger.upload_wasm", ("l", "5")),
    ];
    for (human, import) in creators {
        assert_eq!(
            codes(&module(&[import], &["deploy"], &[SPEC])),
            ["S-CREATES-CONTRACTS"],
            "{human}",
        );
    }

    // All four at once is one capability, reported once, informationally.
    let imports: Vec<(&str, &str)> = creators.iter().map(|(_, import)| *import).collect();
    let r = scan(
        &module(&imports, &["deploy"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let fired = r
        .indicators
        .iter()
        .filter(|i| i.code == "S-CREATES-CONTRACTS")
        .collect::<Vec<_>>();
    assert_eq!(fired.len(), 1, "{:?}", r.indicators);
    assert!(fired[0].informational, "never raises a level alone");
    assert!(
        fired[0].facts.is_empty(),
        "the code is the whole claim in this ruleset",
    );
    assert_eq!(r.not_checked, expected_not_checked(false, true));

    // Negative fixtures: reading and replacing are not creating, and a
    // matching code in a foreign module or with extra digits does not match.
    for import in [("l", "0"), ("l", "1"), ("l", "6"), ("x", "3"), ("l", "03")] {
        let got = codes(&module(&[import], &["deploy"], &[SPEC]));
        assert!(
            !got.contains(&"S-CREATES-CONTRACTS"),
            "{import:?} was read as contract creation: {got:?}",
        );
    }
    // A contract that only exports local functions creates nothing.
    assert!(codes(&module(&[], &["deploy"], &[SPEC])).is_empty());
}

#[test]
fn test_missing_auth_import_matrix() {
    // Codes verified against soroban-env-common/env.json at rs-soroban-env
    // v22.1.3, v29.0.1 and v30.0.0, where they are identical: writes are
    // `ledger.put_contract_data` ("l", "_") and `ledger.del_contract_data`
    // ("l", "2"); auth checks are `address.require_auth` ("a", "0") and
    // `address.require_auth_for_args` ("a", "_").
    // Each cell is (label, host imports, expected indicator codes in report order).
    type Cell = (
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static [&'static str],
    );
    let cells: [Cell; 9] = [
        ("write, no auth", &[("l", "_")], &["S-NO-AUTH-CHECK"]),
        ("delete, no auth", &[("l", "2")], &["S-NO-AUTH-CHECK"]),
        (
            "write and delete, no auth",
            &[("l", "_"), ("l", "2")],
            &["S-NO-AUTH-CHECK"],
        ),
        ("write plus require_auth", &[("l", "_"), ("a", "0")], &[]),
        (
            "delete plus require_auth_for_args",
            &[("l", "2"), ("a", "_")],
            &[],
        ),
        (
            "writes plus both auth functions",
            &[("l", "_"), ("l", "2"), ("a", "0"), ("a", "_")],
            &[],
        ),
        ("reads only, no auth", &[("l", "0"), ("l", "1")], &[]),
        ("no storage at all", &[("d", "_")], &["S-CROSS-CALL"]),
        (
            "write plus authorize_as_curr_contract",
            &[("l", "_"), ("a", "3")],
            &["S-NO-AUTH-CHECK"],
        ),
    ];
    for (label, imports, expected) in cells {
        assert_eq!(
            &codes(&module(imports, &["f"], &[SPEC])),
            expected,
            "{label}"
        );
    }

    // The evidence names the imports it saw, in a fixed order that the module's
    // own import order cannot change.
    let for_order = |imports: &[(&str, &str)]| {
        let r = scan(
            &module(imports, &["f"], &[SPEC]),
            &KnownBadHashes::default(),
        )
        .unwrap();
        r.indicators
            .iter()
            .find(|i| i.code == "S-NO-AUTH-CHECK")
            .and_then(|i| i.facts.get("storage_write_imports"))
            .cloned()
    };
    let forward = for_order(&[("l", "_"), ("l", "2")]);
    let reversed = for_order(&[("l", "2"), ("l", "_")]);
    assert_eq!(
        forward.as_deref(),
        Some("ledger.put_contract_data,ledger.del_contract_data"),
    );
    assert_eq!(
        forward, reversed,
        "report order follows the rule, not the bytes"
    );

    // It stays informational and keeps the disclosure: an import list says
    // nothing about the auth logic inside a called contract.
    let r = scan(
        &module(&[("l", "_"), ("l", "6")], &["f"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert_eq!(
        r.indicators.iter().map(|i| i.code).collect::<Vec<&str>>(),
        ["S-NO-AUTH-CHECK", "S-UPGRADEABLE"],
    );
    assert!(r.indicators.iter().all(|i| i.informational));
    assert!(
        r.not_checked.contains(&"NC-AUTH-CHECKS"),
        "{:?}",
        r.not_checked
    );

    // A spec that names `require_auth` is an author's claim, not an import, so it
    // does not silence the indicator (AGENTS.md §7: custom sections are claims).
    let claimed = spec_function("require_auth");
    assert_eq!(
        codes(&module(
            &[("l", "_")],
            &["require_auth"],
            &[("contractspecv0", &claimed)],
        )),
        ["S-NO-AUTH-CHECK"],
    );
}

// ---- issues #97, #99, #108 ----

/// Assembles a minimal core module with `fn_count` entries in the Function
/// section (id 3) and `body_count` empty bodies in the Code section (id 10).
/// When either count is `None`, that section is omitted entirely.
fn module_with_function_and_code_counts(
    fn_count: Option<usize>,
    body_count: Option<usize>,
) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    if let Some(count) = fn_count {
        let mut funcs = Vec::new();
        leb(count as u32, &mut funcs);
        funcs.extend(std::iter::repeat_n(0u8, count));
        section(3, funcs, &mut m);
    }
    if let Some(count) = body_count {
        let mut code = Vec::new();
        leb(count as u32, &mut code);
        for _ in 0..count {
            code.extend([2, 0, 0x0b]); // body size 2: 0 locals, end
        }
        section(10, code, &mut m);
    }
    m
}

// ---- #77 #78 #79 #81 module-size, section-count and hostile varints ----

/// A well-formed module whose total length is exactly `total` bytes: one trailing
/// custom section absorbs the remainder, so `total` is the only thing that varies
/// between the size-cap cases and nothing else about the bytes is hostile.
fn module_of_len(total: usize) -> Vec<u8> {
    let base = module(&[], &[], &[]);
    for skew in 0..8i64 {
        for sign in [1i64, -1] {
            let data = total as i64 - base.len() as i64 - 4 + sign * skew;
            if data < 0 {
                continue;
            }
            let mut body = Vec::new();
            name("x", &mut body);
            body.resize(body.len() + data as usize, b'p');
            let mut m = base.clone();
            section(0, body, &mut m);
            if m.len() == total {
                return m;
            }
        }
    }
    panic!("no well-formed module lands on exactly {total} bytes");
}

/// `count` custom sections carrying an empty name and no data: the section-flooding
/// shape from #78, at three bytes a section. Tens of thousands of them still fit well
/// inside the module-size cap, so only a count can stop them.
fn custom_flood(count: usize) -> Vec<u8> {
    let mut m = module(&[], &[], &[]);
    for _ in 0..count {
        let mut body = Vec::new();
        name("", &mut body);
        section(0, body, &mut m);
    }
    m
}

/// A module declaring `count` functions with empty bodies. `common::module` gives every
/// export its own body, so this holds the export table still while the body count
/// moves: the payload cap is reached without the export cap being in sight.
fn fn_bodies(count: usize) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    let mut funcs = Vec::new();
    leb(count as u32, &mut funcs);
    funcs.extend(std::iter::repeat_n(0u8, count));
    section(3, funcs, &mut m);
    let mut ex = Vec::new();
    leb(1u32, &mut ex);
    name("f", &mut ex);
    ex.push(0x00);
    leb(0u32, &mut ex);
    section(7, ex, &mut m);
    let mut code = Vec::new();
    leb(count as u32, &mut code);
    code.extend(std::iter::repeat_n([2u8, 0, 0x0b], count).flatten());
    section(10, code, &mut m);
    m
}

/// A module whose single section header is written by hand, so the length varint can be
/// hostile in ways `common::section` cannot express: that helper only ever writes the
/// minimal encoding of a length it computed itself.
fn custom_with_len(id: u8, len_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    m.push(id);
    m.extend_from_slice(len_bytes);
    m.extend_from_slice(payload);
    m
}

/// Names for the entries `spine` repeats, so two copies of a section never collide on a
/// name and a refusal cannot be blamed on a duplicate identifier.
const SPINE_NAMES: [&str; 4] = ["a", "b", "c", "d"];

/// The core sections, each with one fixed body, emitted in `order`. Repeating an id or
/// moving it earlier therefore changes the sequence and nothing else: the bodies are the
/// ones the legal order accepts, and the import fields and export names come from
/// `SPINE_NAMES`, so a repeated section is not also a repeated name.
fn spine(order: &[u8]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut imports = 0usize;
    let mut exports = 0usize;
    for id in order {
        let body: Vec<u8> = match id {
            1 => vec![1, 0x60, 0, 0], // one func type () -> ()
            2 => {
                let mut b = vec![1u8];
                name("l", &mut b);
                name(SPINE_NAMES[imports % SPINE_NAMES.len()], &mut b);
                imports += 1;
                b.extend([0x00, 0x00]); // func import of type 0
                b
            }
            3 => vec![1, 0],                            // one function of type 0
            4 => vec![1, 0x70, 0x00, 0x01],             // one funcref table, min 1
            6 => vec![1, 0x7f, 0x00, 0x41, 0x00, 0x0b], // one i32 global = 0
            7 => {
                let mut b = vec![1u8];
                name(SPINE_NAMES[exports % SPINE_NAMES.len()], &mut b);
                exports += 1;
                b.push(0x00);
                leb(0u32, &mut b); // func 0
                b
            }
            8 => vec![0],              // start at func 0
            10 => vec![1, 2, 0, 0x0b], // one body, no locals
            _ => Vec::new(),
        };
        section(*id, body, &mut m);
    }
    m
}

#[test]
fn test_function_code_count_mismatch() {
    // Control: matching counts (5 functions, 5 bodies) must parse and scan cleanly,
    // so the rejections below can only come from the count mismatch.
    let valid = module_with_function_and_code_counts(Some(5), Some(5));
    assert!(parse(&valid).is_ok(), "matching 5/5 module must parse");
    assert!(
        scan(&valid, &KnownBadHashes::default()).is_ok(),
        "matching 5/5 module must scan"
    );

    let cases: [(&str, Option<usize>, Option<usize>); 4] = [
        ("5 functions declared, 2 code bodies", Some(5), Some(2)),
        ("2 functions declared, 5 code bodies", Some(2), Some(5)),
        ("5 functions declared, no code section", Some(5), None),
        ("no function section, 2 code bodies", None, Some(2)),
    ];
    for (label, fn_count, body_count) in cases {
        let bytes = module_with_function_and_code_counts(fn_count, body_count);
        assert_eq!(parse(&bytes).err(), Some(ScanError::Invalid), "{label}");
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "{label}",
        );
    }
}

#[test]
fn test_upgradeable_indicator_positive_and_negative() {
    // `ledger.update_current_contract_wasm` has compact code ("l", "6") in
    // soroban-env-common/env.json (rs-soroban-env v22.1.3 through v30.0.0).
    // The indicator carries no facts in this ruleset, so a single-import fixture
    // pins the exact parsed host import to the emitted indicator.
    let positive = module(&[("l", "6")], &["upgrade"], &[SPEC]);
    let parsed = parse(&positive).expect("positive fixture must parse");
    assert_eq!(
        parsed.function_imports,
        vec![("l".to_owned(), "6".to_owned())],
        "exact host import recorded by parser"
    );
    let report = scan(&positive, &KnownBadHashes::default()).expect("positive fixture must scan");
    assert_eq!(
        report.indicators.iter().map(|i| i.code).collect::<Vec<_>>(),
        ["S-UPGRADEABLE"]
    );
    assert!(
        report.indicators[0].informational,
        "never raises a level alone"
    );
    assert!(
        report.not_checked.contains(&"NC-UPGRADE-AUTHORITY"),
        "{:?}",
        report.not_checked
    );
    assert_eq!(report.not_checked, expected_not_checked(false, true));

    // Negative fixtures: no imports, neighbouring `ledger` codes, foreign module
    // with the same function code, and extra-digit variants must not trigger it.
    assert!(codes(&module(&[], &["upgrade"], &[SPEC])).is_empty());
    for import in [
        ("l", "0"),
        ("l", "1"),
        ("l", "3"),
        ("l", "4"),
        ("l", "5"),
        ("l", "7"),
        ("l", "e"),
        ("x", "6"),
        ("l", "06"),
        ("l", "60"),
    ] {
        let got = codes(&module(&[import], &["upgrade"], &[SPEC]));
        assert!(
            !got.contains(&"S-UPGRADEABLE"),
            "{import:?} must not trigger S-UPGRADEABLE: {got:?}",
        );
    }

    // A custom spec naming `update_current_contract_wasm` is an author claim,
    // not a host import, so it must not trigger S-UPGRADEABLE.
    let claimed = spec_function("update_current_contract_wasm");
    assert!(
        codes(&module(
            &[],
            &["update_current_contract_wasm"],
            &[("contractspecv0", &claimed)]
        ))
        .is_empty(),
        "spec claim alone must not trigger S-UPGRADEABLE"
    );
}

#[test]
fn test_module_size_cap_boundary() {
    // #77 names `MAX_WASM_BYTES`. The cap that exists in `limits.rs` is
    // `MAX_MODULE_BYTES`, so the boundary is pinned against that constant; if it is
    // ever renamed or retuned, this test moves with it rather than with the issue text.
    //
    // At the cap the module is still accepted. The guard is `len > cap`, so a
    // well-formed 1 MiB module is legal and an off-by-one tightening would fail here.
    let at_cap = module_of_len(MAX_MODULE_BYTES);
    assert_eq!(at_cap.len(), MAX_MODULE_BYTES);
    assert_eq!(
        parse(&at_cap).err(),
        None,
        "exactly the cap must still parse",
    );
    assert!(
        scan(&at_cap, &KnownBadHashes::default()).is_ok(),
        "exactly the cap must produce a report",
    );

    // One byte more is refused, both through `parse` and through the `scan` entry point
    // Intel actually calls.
    let over = module_of_len(MAX_MODULE_BYTES + 1);
    assert_eq!(over.len(), MAX_MODULE_BYTES + 1);
    let err = parse(&over).expect_err("the cap plus one byte must be refused");
    assert_eq!(err, ScanError::TooLarge);
    assert_eq!(
        scan(&over, &KnownBadHashes::default()).err(),
        Some(ScanError::TooLarge),
    );

    // The error names the size limit as its own diagnosis rather than as generic
    // corruption: `too_large` is the stable code the CLI prints and Intel maps to
    // unanalyzable. It does not embed the byte count, so the limit it stands for is
    // pinned by the constant above instead of by the message.
    assert_eq!(err.code(), "too_large");
    assert_eq!(err.to_string(), "too_large");
    assert_ne!(err.code(), ScanError::Invalid.code());
    assert_ne!(err.code(), ScanError::NotCoreModule.code());
    assert_ne!(err, ScanError::LimitExceeded("sections"));

    // "Fails before the sections are parsed" is a claim about order, and an oversized
    // well-formed module cannot prove it: a parser that read sections first might still
    // happen to answer `TooLarge`. Each case below is oversized *and* would answer
    // differently if any section had been reached, so `TooLarge` here can only mean the
    // size gate ran ahead of them all.
    let ordering: Vec<(&str, Vec<u8>)> = vec![
        // A component header is `not_core_module` once the sniff runs.
        ("component header", {
            let mut bytes = COMPONENT_PREAMBLE.to_vec();
            bytes.resize(MAX_MODULE_BYTES + 1, 0);
            bytes
        }),
        // Bytes that are not WASM are `invalid_wasm` once the validator runs.
        ("wrong magic", {
            let mut bytes = module_of_len(MAX_MODULE_BYTES + 1);
            bytes[..4].copy_from_slice(b"XXXX");
            bytes
        }),
        // A section flood is a limit error once the payload loop runs.
        ("section flood", {
            let mut bytes = custom_flood(4000);
            bytes.resize(MAX_MODULE_BYTES + 1, 0);
            bytes
        }),
    ];
    for (label, bytes) in &ordering {
        assert_eq!(bytes.len(), MAX_MODULE_BYTES + 1, "{label}");
        assert_eq!(
            parse(bytes).err(),
            Some(ScanError::TooLarge),
            "{label} must be refused on size, not on its own defect",
        );
    }

    // And the control for that last case: the same flood under the cap is reported as
    // the section limit, so the size gate really did pre-empt it above.
    assert_eq!(
        parse(&custom_flood(4000)).err(),
        Some(ScanError::LimitExceeded("custom_sections")),
    );
}

#[test]
fn test_section_count_cap() {
    // #78 names `MAX_SECTIONS`. There is no such constant. Two count caps bind on a
    // section flood instead, and this pins both of them and which one answers first.
    let max_custom = scan_core::limits::MAX_CUSTOM_SECTIONS;
    let max_payloads = scan_core::limits::MAX_PAYLOADS;

    // The 0-byte custom-section bomb at the boundary: the cap itself still parses, so
    // the error below is about the count and not about the shape being unacceptable.
    assert_eq!(
        parse(&custom_flood(max_custom)).err(),
        None,
        "exactly {max_custom} empty custom sections must parse",
    );
    assert_eq!(
        scan(&custom_flood(max_custom), &KnownBadHashes::default()).err(),
        None,
    );
    assert_eq!(
        parse(&custom_flood(max_custom + 1)).err(),
        Some(ScanError::LimitExceeded("custom_sections")),
    );
    assert_eq!(
        scan(&custom_flood(max_custom + 1), &KnownBadHashes::default()).err(),
        Some(ScanError::LimitExceeded("custom_sections")),
    );

    // "Thousands of 0-byte custom sections", as the issue describes it: 12 KB and 600 KB
    // of file, both far under the 1 MiB module cap, so the count is the only thing that
    // can stop them. A big bomb must give the same answer as the boundary case, and must
    // not be laundered into `too_large`.
    for count in [4000usize, 200_000] {
        let bytes = custom_flood(count);
        assert!(
            bytes.len() < MAX_MODULE_BYTES,
            "{count} empty sections are a {}-byte file",
            bytes.len(),
        );
        let err = scan(&bytes, &KnownBadHashes::default())
            .err()
            .unwrap_or_else(|| panic!("{count} empty sections must not yield a report"));
        assert_eq!(err, ScanError::LimitExceeded("custom_sections"), "{count}");
        // The limit is named in the message, which is what Intel surfaces.
        assert_eq!(err.code(), "limit_exceeded", "{count}");
        assert_eq!(err.to_string(), "limit_exceeded: custom_sections");
    }

    // The general section-count cap is `MAX_PAYLOADS`, whose error is the one labelled
    // "sections". The payload ledger for `fn_bodies(n)` is version + type + function +
    // export + code-start + one payload per body + end, that is n + 6, so
    // n = MAX_PAYLOADS - 6 lands exactly on the cap and must still parse.
    let at = max_payloads - 6;
    let exact = fn_bodies(at);
    assert!(
        exact.len() < MAX_MODULE_BYTES,
        "the exact-cap module is {} bytes",
        exact.len(),
    );
    assert_eq!(
        parse(&exact).err(),
        None,
        "{at} bodies is {max_payloads} payloads, exactly the cap",
    );
    assert!(scan(&exact, &KnownBadHashes::default()).is_ok());

    let over = fn_bodies(at + 1);
    assert!(
        over.len() < MAX_MODULE_BYTES,
        "the payload bomb is {} bytes",
        over.len(),
    );
    let err = parse(&over).expect_err("one payload past the cap must be refused");
    assert_eq!(err, ScanError::LimitExceeded("sections"));
    assert_eq!(err.code(), "limit_exceeded");
    assert_eq!(err.to_string(), "limit_exceeded: sections");
    assert_eq!(
        scan(&over, &KnownBadHashes::default()).err(),
        Some(ScanError::LimitExceeded("sections")),
    );

    // Many payloads past it is the same refusal, not a slower or different one.
    assert_eq!(
        parse(&fn_bodies(max_payloads * 8)).err(),
        Some(ScanError::LimitExceeded("sections")),
    );

    // Which cap binds for the issue's exact shape. Custom sections run out of slots at
    // `MAX_CUSTOM_SECTIONS`, well before `MAX_PAYLOADS` payloads exist, so a flood of
    // *custom* sections can never produce `LimitExceeded("sections")`. The two limits
    // are not interchangeable, and asserting the "sections" message for this bomb would
    // pin a string the code cannot emit.
    assert!(max_custom < max_payloads);
    assert_eq!(
        parse(&custom_flood(max_payloads * 4)).err(),
        Some(ScanError::LimitExceeded("custom_sections")),
        "the custom-section cap binds first",
    );
}

#[test]
fn test_malformed_leb128_section_length() {
    // Control first: the same section with a minimal length varint parses, so every
    // refusal below is about the varint and not about a broken fixture.
    let body = [0x01u8, b'A', b'b', b'c'];
    assert_eq!(
        parse(&custom_with_len(0, &[0x04], &body)).err(),
        None,
        "a four-byte custom section must parse",
    );

    // varuint32 is bounded at five bytes by the format. Unterminated sequences, six-byte
    // encodings and values only reachable by wrapping a wider integer all have to come
    // back as a typed parse error rather than a panic, a truncation, or a clean report.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // Unterminated: the continuation bit is set and the input runs out.
        (
            "unterminated after 1 byte",
            custom_with_len(0, &[0x80], &body),
        ),
        (
            "unterminated after 3 bytes",
            custom_with_len(0, &[0x80, 0x80, 0x80], &body),
        ),
        (
            "unterminated after 5 bytes",
            custom_with_len(0, &[0x80; 5], &body),
        ),
        (
            "unterminated after 10 bytes",
            custom_with_len(0, &[0x80; 10], &body),
        ),
        // Six bytes for a u32 length. The value is legal in each case, the width is not,
        // which is the half of the requirement an over-claiming length test does not
        // cover: 4 and 0 are both representable, so only the sixth byte is objectionable.
        (
            "6-byte length, value 4",
            custom_with_len(0, &[0x84, 0x80, 0x80, 0x80, 0x80, 0x00], &body),
        ),
        (
            "6-byte length, value 0",
            custom_with_len(0, &[0x80, 0x80, 0x80, 0x80, 0x80, 0x00], &body),
        ),
        (
            "6-byte length, nonzero tail",
            custom_with_len(0, &[0x84, 0x80, 0x80, 0x80, 0x80, 0x01], &body),
        ),
        // Values above u32::MAX. Read modulo 2^32 these would be 0, 4 and a small number
        // again, so accepting them would turn a hostile varint into a silently truncated
        // length. Refusal is the assertion that no wrap happened.
        (
            "5 bytes for 2^32",
            custom_with_len(0, &[0x80, 0x80, 0x80, 0x80, 0x10], &body),
        ),
        (
            "5 bytes past u32::MAX",
            custom_with_len(0, &[0xff, 0xff, 0xff, 0xff, 0x7f], &body),
        ),
        (
            "10 bytes of 0xff then 1",
            custom_with_len(
                0,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
                &body,
            ),
        ),
        // A legal width whose value runs past the end of the file: an over-claim must
        // fail rather than be clamped to what happens to be there.
        (
            "u32::MAX declared, little behind it",
            custom_with_len(0, &[0xff, 0xff, 0xff, 0xff, 0x0f], &body),
        ),
        // The same hostiles in a standard section header, which the validator reaches by
        // a different path than a custom section.
        (
            "type section, unterminated",
            custom_with_len(1, &[0x80], &body),
        ),
        (
            "type section, 6-byte length",
            custom_with_len(
                1,
                &[0x84, 0x80, 0x80, 0x80, 0x80, 0x00],
                &[0x01, 0x60, 0x00, 0x00],
            ),
        ),
        // Mid-stream, after a module that already parsed, so the failure cannot be
        // blamed on the preamble.
        ("after a valid section", {
            let mut bytes = module(&[], &["f"], &[SPEC]);
            bytes.extend([0x00, 0x80]);
            bytes
        }),
        // A hostile varint where a name length lives, inside a section whose own declared
        // length is perfectly legal.
        (
            "name length unterminated",
            custom_with_len(0, &[0x04], &[0x80, b'a', b'b', b'c']),
        ),
        // A hostile varint where an entry count lives, inside a legal section length.
        ("entry count unterminated", {
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            section(1, vec![0x80, 0x80, 0x80, 0x80, 0x80], &mut bytes);
            bytes
        }),
    ];
    for (label, bytes) in &cases {
        // Every case is a handful of bytes, so size cannot be what rejects it and none of
        // them can be an allocation vector.
        assert!(bytes.len() < 64, "{label} is a {}-byte file", bytes.len(),);
        let err = parse(bytes)
            .err()
            .unwrap_or_else(|| panic!("{label} must not parse into a module"));
        assert_eq!(err, ScanError::Invalid, "{label}");
        assert_eq!(err.code(), "invalid_wasm", "{label}");
        assert_eq!(err.to_string(), "invalid_wasm", "{label}");
        assert_eq!(
            scan(bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "{label} via scan",
        );
    }

    // The bound is on width, not on canonicity: measured against this wasmparser, two-
    // and five-byte overlong encodings of the value 4 are accepted while the length stays
    // satisfiable. Pinning that here makes any future tightening a visible decision
    // instead of a silent change of parser behaviour.
    assert_eq!(
        parse(&custom_with_len(0, &[0x84, 0x00], &body)).err(),
        None,
        "a two-byte overlong encoding of 4 is inside the five-byte width bound",
    );
    assert_eq!(
        parse(&custom_with_len(0, &[0x84, 0x80, 0x80, 0x80, 0x00], &body)).err(),
        None,
        "a five-byte overlong encoding of 4 is inside the width bound",
    );
}

#[test]
fn test_upload_contract_wasm_import() {
    // `ledger.upload_wasm` ("l", "5") in soroban-env-common/env.json (exposed by
    // soroban-sdk as `Deployer::upload_contract_wasm`) stages arbitrary bytecode
    // on-chain and is part of the contract-deployment surface.
    let positive = module(&[("l", "5")], &["upload"], &[SPEC]);
    let parsed = parse(&positive).expect("positive fixture must parse");
    assert_eq!(
        parsed.function_imports,
        vec![("l".to_owned(), "5".to_owned())]
    );
    let report = scan(&positive, &KnownBadHashes::default()).expect("positive fixture must scan");
    assert_eq!(
        report.indicators.iter().map(|i| i.code).collect::<Vec<_>>(),
        ["S-CREATES-CONTRACTS"]
    );
    assert!(
        report.indicators[0].informational,
        "never raises a level alone"
    );
    assert_eq!(report.not_checked, expected_not_checked(false, true));

    // Combined with other contract-deployment imports, it still reports one
    // deduplicated S-CREATES-CONTRACTS capability.
    assert_eq!(
        codes(&module(&[("l", "5"), ("l", "3")], &["deploy"], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );

    // Negative fixtures: no imports, neighbouring non-deployment `ledger` codes,
    // foreign module with code "5", and extra-digit variants must not trigger it.
    assert!(codes(&module(&[], &["upload"], &[SPEC])).is_empty());
    for import in [
        ("l", "0"),
        ("l", "1"),
        ("l", "6"),
        ("l", "7"),
        ("l", "9"),
        ("x", "5"),
        ("l", "05"),
    ] {
        let got = codes(&module(&[import], &["upload"], &[SPEC]));
        assert!(
            !got.contains(&"S-CREATES-CONTRACTS"),
            "{import:?} must not trigger S-CREATES-CONTRACTS: {got:?}",
        );
    }
}

#[test]
fn test_duplicate_and_out_of_order_sections() {
    // Controls: the legal order parses, and so does the legal order with each single
    // optional section added. Without these, a fixture that never worked would make
    // every rejection below pass for free.
    let legal = spine(&[1, 2, 3, 4, 7, 10]);
    assert_eq!(parse(&legal).err(), None, "the legal order must parse");
    assert!(scan(&legal, &KnownBadHashes::default()).is_ok());
    let controls: &[(&str, &[u8])] = &[
        ("table after function", &[1, 3, 4, 7, 10]),
        ("one global", &[1, 3, 4, 6, 7, 10]),
        ("one start", &[1, 3, 4, 7, 8, 10]),
    ];
    for (label, order) in controls {
        assert_eq!(
            parse(&spine(order)).err(),
            None,
            "{label} must parse as a control",
        );
    }

    // Custom sections are the repeat the format does allow, so the rejections below are
    // about the standard-section rules and not about seeing any section twice.
    let mut twice_custom = module(&[], &["f"], &[]);
    for label in ["a", "b"] {
        let mut body = Vec::new();
        name(label, &mut body);
        section(0, body, &mut twice_custom);
    }
    assert_eq!(
        parse(&twice_custom).err(),
        None,
        "custom sections may repeat",
    );

    let cases: Vec<(&str, Vec<u8>)> = vec![
        // The two shapes #81 names.
        ("duplicate import section", spine(&[1, 2, 2, 3, 4, 7, 10])),
        ("export before type", spine(&[7, 1, 3, 4, 10])),
        // Every other single-occurrence section, repeated in place so the repetition is
        // the only thing that differs from the control.
        ("duplicate type section", spine(&[1, 1, 2, 3, 4, 7, 10])),
        ("duplicate function section", spine(&[1, 2, 3, 3, 4, 7, 10])),
        ("duplicate table section", spine(&[1, 2, 3, 4, 4, 7, 10])),
        (
            "duplicate global section",
            spine(&[1, 2, 3, 4, 6, 6, 7, 10]),
        ),
        ("duplicate export section", spine(&[1, 2, 3, 4, 7, 7, 10])),
        ("duplicate start section", spine(&[1, 2, 3, 4, 7, 8, 8, 10])),
        ("duplicate code section", spine(&[1, 2, 3, 4, 7, 10, 10])),
        // Out of order with no repetition to hide behind.
        ("export before function", spine(&[1, 7, 3, 4, 10])),
        ("function before type", spine(&[3, 1])),
        ("code before function", spine(&[1, 10])),
        ("import after function", spine(&[1, 3, 2, 4, 7, 10])),
        ("global after export", spine(&[1, 2, 3, 4, 7, 6, 10])),
        ("start after code", spine(&[1, 2, 3, 4, 7, 10, 8])),
        // Both wrong at once, in the position a hand-edited module would put them.
        (
            "import repeated at the tail",
            spine(&[1, 2, 3, 4, 7, 10, 2]),
        ),
    ];
    for (label, bytes) in &cases {
        assert!(bytes.len() < 128, "{label} is a {}-byte file", bytes.len(),);
        // A typed error, and the typed error that means "these bytes are not a module":
        // not a clean result, and not one of the resource-limit variants pretending the
        // module was well formed but too big (AGENTS.md §3.2, fail loud never fail clean).
        let err = parse(bytes)
            .err()
            .unwrap_or_else(|| panic!("{label} must not parse into a module"));
        assert_eq!(err, ScanError::Invalid, "{label}");
        assert_eq!(err.code(), "invalid_wasm", "{label}");
        assert_eq!(err.to_string(), "invalid_wasm", "{label}");
        assert_eq!(
            scan(bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "{label} via scan",
        );
    }

    // A refused module yields no report at all, so a duplicated import table cannot be
    // half-read and turned into indicators from whichever section came first.
    for (label, bytes) in [
        ("duplicate import", spine(&[1, 2, 2, 3, 4, 7, 10])),
        ("export before type", spine(&[7, 1, 3, 4, 10])),
    ] {
        assert!(
            scan(&bytes, &KnownBadHashes::default()).is_err(),
            "{label} must not produce indicators",
        );
    }
}

#[test]
fn test_realistic_200kb_wasm_scan() {
    let wasm = realistic_200kb_module();
    assert!(
        (195_000..=215_000).contains(&wasm.len()),
        "expected ~200KB fixture, got {} bytes",
        wasm.len()
    );
    // Generator must be deterministic across invocations.
    assert_eq!(wasm, realistic_200kb_module());

    let hashes = KnownBadHashes::default();
    let report = scan(&wasm, &hashes).expect("realistic 200KB module must scan cleanly");
    assert!(report.claimed_meta.spec_present);
    assert_eq!(report.claimed_meta.protocol_version, Some(23));
    assert_eq!(
        report.indicators.iter().map(|i| i.code).collect::<Vec<_>>(),
        ["S-CROSS-CALL"]
    );
    assert_eq!(report.not_checked, NOT_CHECKED.to_vec());
    assert_eq!(report, scan(&wasm, &hashes).unwrap());

    // Measure scan latency over 5 runs after warmup; target is <100ms in release.
    let fastest = (0..5)
        .map(|_| {
            let start = std::time::Instant::now();
            let _ = scan(&wasm, &hashes).unwrap();
            start.elapsed()
        })
        .min()
        .unwrap();

    #[cfg(not(debug_assertions))]
    assert!(
        fastest < std::time::Duration::from_millis(100),
        "release scan of ~200KB WASM took {fastest:?} (budget: <100ms)"
    );
    #[cfg(debug_assertions)]
    assert!(
        fastest < std::time::Duration::from_secs(2),
        "debug scan of ~200KB WASM took {fastest:?} (budget: <2s)"
    );
}

#[test]
fn test_structural_counts_accuracy() {
    let hashes = KnownBadHashes::default();

    // 1. Minimal 8-byte empty module: 0 sections, 0 imports, 0 exports.
    let empty = b"\0asm\x01\0\0\0";
    let r_empty = scan(empty, &hashes).unwrap();
    assert_eq!(r_empty.metrics.wasm_bytes, 8);
    assert_eq!(r_empty.metrics.section_count, 0);
    assert_eq!(r_empty.metrics.import_count, 0);
    assert_eq!(r_empty.metrics.export_count, 0);

    // 2. Standard module with 2 imports, 3 exports, 2 custom sections:
    // Type + Import + Function + Export + Code + 2 Custom = 7 sections.
    let bytes = module(
        &[("l", "6"), ("d", "_")],
        &["f", "g", "h"],
        &[SPEC, ("other", b"hi")],
    );
    let r_std = scan(&bytes, &hashes).unwrap();
    assert_eq!(r_std.metrics.wasm_bytes, bytes.len());
    assert_eq!(r_std.metrics.section_count, 7);
    assert_eq!(r_std.metrics.import_count, 2);
    assert_eq!(r_std.metrics.export_count, 3);
    assert_eq!(r_std.metrics, scan(&bytes, &hashes).unwrap().metrics);

    // 3. Realistic ~200KB module with memory export in addition to function exports:
    // Type + Import + Function + Memory + Export + Code + Data + 2 Custom = 9 sections,
    // 6 imports, 13 exports (12 funcs + 1 memory).
    let realistic = realistic_200kb_module();
    let r_real = scan(&realistic, &hashes).unwrap();
    assert_eq!(r_real.metrics.wasm_bytes, realistic.len());
    assert_eq!(r_real.metrics.section_count, 9);
    assert_eq!(r_real.metrics.import_count, 6);
    assert_eq!(r_real.metrics.export_count, 13);

    // 4. Metrics are skipped from ScanReport JSON (preserving the pinned schema)
    // and serialize cleanly on their own with deterministic integer fields.
    let report_json = serde_json::to_string(&r_std).unwrap();
    for key in [
        "metrics",
        "wasm_bytes",
        "section_count",
        "import_count",
        "export_count",
    ] {
        assert!(
            !report_json.contains(key),
            "ScanReport JSON must not emit {key}: {report_json}"
        );
    }
    let metrics_val = serde_json::to_value(r_std.metrics).unwrap();
    assert_eq!(
        metrics_val,
        serde_json::json!({
            "wasm_bytes": bytes.len(),
            "section_count": 7,
            "import_count": 2,
            "export_count": 3,
        })
    );
}

#[test]
fn test_custom_scan_limits() {
    use scan_core::{ScanLimits, scan_with_limits};

    let hashes = KnownBadHashes::default();
    let sample = module(
        &[("l", "6"), ("d", "_")],
        &["alpha", "beta"],
        &[SPEC, ("extra1", b"a"), ("extra2", b"b")],
    );

    // 1. Default ScanLimits matches scan() identically.
    assert_eq!(
        scan_with_limits(&sample, &hashes, &ScanLimits::default()).unwrap(),
        scan(&sample, &hashes).unwrap()
    );

    // 2. Tighter module size cap triggers TooLarge; exact size passes.
    let at_size = ScanLimits {
        max_module_bytes: sample.len(),
        ..ScanLimits::default()
    };
    assert!(scan_with_limits(&sample, &hashes, &at_size).is_ok());
    let too_small = ScanLimits {
        max_module_bytes: sample.len() - 1,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan_with_limits(&sample, &hashes, &too_small),
        Err(ScanError::TooLarge)
    );

    // 3. Tighter section/payload count cap triggers LimitExceeded("sections").
    let tight_payloads = ScanLimits {
        max_payloads: 3,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan_with_limits(&sample, &hashes, &tight_payloads),
        Err(ScanError::LimitExceeded("sections"))
    );

    // 4. Tighter custom section cap triggers LimitExceeded("custom_sections").
    let tight_custom = ScanLimits {
        max_custom_sections: 2,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan_with_limits(&sample, &hashes, &tight_custom),
        Err(ScanError::LimitExceeded("custom_sections"))
    );

    // 5. Tighter import, export, and name length caps trigger cleanly.
    let tight_imports = ScanLimits {
        max_imports: 1,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan_with_limits(&sample, &hashes, &tight_imports),
        Err(ScanError::LimitExceeded("imports"))
    );

    let tight_exports = ScanLimits {
        max_exports: 1,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan_with_limits(&sample, &hashes, &tight_exports),
        Err(ScanError::LimitExceeded("exports"))
    );

    let tight_name = ScanLimits {
        max_name_bytes: 4,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan_with_limits(&sample, &hashes, &tight_name),
        Err(ScanError::LimitExceeded("name_length"))
    );

    // 6. Callers can never uncap limits above built-in defaults.
    let uncapped = ScanLimits {
        max_module_bytes: usize::MAX,
        max_payloads: usize::MAX,
        max_custom_sections: usize::MAX,
        max_imports: usize::MAX,
        max_exports: usize::MAX,
        max_name_bytes: usize::MAX,
    };
    assert_eq!(uncapped.clamped(), ScanLimits::default());

    let mut oversized = module(&[], &[], &[]);
    oversized.resize(MAX_MODULE_BYTES + 1, 0);
    assert_eq!(
        scan_with_limits(&oversized, &hashes, &uncapped),
        Err(ScanError::TooLarge)
    );

    let too_many_custom: Vec<(&str, &[u8])> =
        (0..=MAX_CUSTOM_SECTIONS).map(|_| ("x", &b""[..])).collect();
    assert_eq!(
        scan_with_limits(&module(&[], &[], &too_many_custom), &hashes, &uncapped),
        Err(ScanError::LimitExceeded("custom_sections"))
    );
}

#[test]
fn test_large_export_surface_performance() {
    let export_names: Vec<String> = (0..150).map(|i| format!("export_fn_{i}")).collect();
    let export_refs: Vec<&str> = export_names.iter().map(String::as_str).collect();
    let bytes = module_with_exports(&export_refs);
    let hashes = KnownBadHashes::default();

    let start = std::time::Instant::now();
    let report = scan(&bytes, &hashes).expect("150-export module should scan");
    let elapsed = start.elapsed();

    assert_eq!(report.metrics.export_count, 150);
    assert!(report.indicators.is_empty());
    assert!(
        elapsed < std::time::Duration::from_millis(50),
        "150-export scan took {elapsed:?}, expected <50ms"
    );
}

#[test]
fn test_common_builders_cover_soroban_host_imports() {
    let hashes = KnownBadHashes::default();
    assert_eq!(SOROBAN_HOST_IMPORTS.len(), 12);

    // Every documented Soroban host import compiles to valid minimal WASM and scans cleanly.
    for &(mod_name, fn_name) in SOROBAN_HOST_IMPORTS {
        let bytes = module_with_imports(&[(mod_name, fn_name)]);
        let report = scan(&bytes, &hashes).expect("host-import fixture should scan");
        assert_eq!(report.metrics.import_count, 1);
        assert!(report.claimed_meta.spec_present);
    }

    // Combined fixture with all 12 host imports.
    let all_bytes = module_with_imports(SOROBAN_HOST_IMPORTS);
    let all_report = scan(&all_bytes, &hashes).expect("combined host-import fixture");
    assert_eq!(all_report.metrics.import_count, SOROBAN_HOST_IMPORTS.len());

    // Export and custom-section builders.
    let exported = module_with_exports(&["init", "transfer"]);
    let exp_report = scan(&exported, &hashes).expect("export builder");
    assert_eq!(exp_report.metrics.export_count, 2);
    assert!(exp_report.claimed_meta.spec_present);

    let meta = env_meta_bytes(0, 23, 0);
    let custom = module_with_customs(&[SPEC_CUSTOM, (ENVMETA, meta.as_slice())]);
    let custom_report = scan(&custom, &hashes).expect("custom section builder");
    assert!(custom_report.claimed_meta.spec_present);
    assert_eq!(custom_report.claimed_meta.protocol_version, Some(23));
}

#[test]
fn test_ruleset_version_present() {
    let bytes = module_with_exports(&["hello"]);
    let hashes = KnownBadHashes::default();
    let report_a = scan(&bytes, &hashes).expect("scan a");
    let report_b = scan(&bytes, &hashes).expect("scan b");

    assert!(!report_a.ruleset_version.is_empty());
    assert_eq!(report_a.ruleset_version, RULESET_VERSION);

    let parts: Vec<&str> = report_a.ruleset_version.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "expected major.minor.patch format, got {:?}",
        report_a.ruleset_version
    );
    assert!(
        parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        "non-numeric version segment in {:?}",
        report_a.ruleset_version
    );

    let json_a = serde_json::to_string(&report_a).expect("serialize a");
    let json_b = serde_json::to_string(&report_b).expect("serialize b");
    assert_eq!(json_a, json_b);

    // Bumping ruleset_version deterministically updates report JSON and SARIF driver metadata.
    let mut bumped = report_a.clone();
    bumped.ruleset_version = "9999.0.0";
    assert_ne!(
        serde_json::to_string(&bumped).expect("serialize bumped"),
        json_a
    );
    assert_eq!(bumped.wasm_sha256, report_a.wasm_sha256);
    assert_eq!(bumped.indicators, report_a.indicators);
    assert_eq!(bumped.not_checked, report_a.not_checked);

    let sarif_a = scan_core::to_sarif(&report_a);
    let sarif_bumped = scan_core::to_sarif(&bumped);
    assert_eq!(
        sarif_a["runs"][0]["tool"]["driver"]["version"],
        RULESET_VERSION
    );
    assert_eq!(
        sarif_bumped["runs"][0]["tool"]["driver"]["version"],
        "9999.0.0"
    );
}

#[test]
fn test_prng_import_extraction() {
    // Codes verified against soroban-env-common/env.json at rs-soroban-env v30.0.0.
    let prng_cases = [
        (("p", "_"), "prng.prng_reseed"),
        (("p", "0"), "prng.prng_bytes_new"),
        (("p", "1"), "prng.prng_u64_in_inclusive_range"),
        (("p", "2"), "prng.prng_vec_shuffle"),
    ];
    for (import, expected_name) in prng_cases {
        let r = scan(
            &module(&[import], &["roll"], &[SPEC]),
            &KnownBadHashes::default(),
        )
        .unwrap();
        assert_eq!(
            r.indicators.iter().map(|i| i.code).collect::<Vec<_>>(),
            ["S-USES-PRNG"],
            "{expected_name}"
        );
        let ind = &r.indicators[0];
        assert!(ind.informational, "never raises a level alone");
        assert_eq!(ind.facts["prng_imports"], expected_name);
    }

    // Multiple PRNG imports emit one deduplicated informational indicator.
    let all_imports: Vec<(&str, &str)> = prng_cases.iter().map(|(imp, _)| *imp).collect();
    let r = scan(
        &module(&all_imports, &["roll"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert_eq!(r.indicators.len(), 1);
    assert_eq!(r.indicators[0].code, "S-USES-PRNG");
    assert_eq!(
        r.indicators[0].facts["prng_imports"],
        "prng.prng_reseed,prng.prng_bytes_new,prng.prng_u64_in_inclusive_range,prng.prng_vec_shuffle"
    );

    // Negative fixtures: non-PRNG imports, unmapped PRNG codes, and no-import modules.
    for import in [("x", "1"), ("l", "0"), ("p", "3"), ("q", "1"), ("p", "01")] {
        let got = codes(&module(&[import], &["roll"], &[SPEC]));
        assert!(
            !got.contains(&"S-USES-PRNG"),
            "{import:?} must not emit S-USES-PRNG: {got:?}"
        );
    }
    assert!(codes(&module(&[], &["roll"], &[SPEC])).is_empty());
}

#[test]
fn test_declared_uncalled_import_behavior() {
    // Module declares `ledger.update_current_contract_wasm` ("l", "6") in its
    // import section, while its only exported function body returns immediately
    // without calling import index 0.
    let bytes = module(&[("l", "6")], &["noop"], &[SPEC]);
    let report = scan(&bytes, &KnownBadHashes::default()).unwrap();

    assert_eq!(
        report.indicators.iter().map(|i| i.code).collect::<Vec<_>>(),
        ["S-UPGRADEABLE"]
    );
    assert!(report.indicators[0].informational);
    assert_eq!(report.not_checked, expected_not_checked(false, true));
    assert!(report.not_checked.contains(&"NC-RUNTIME-BEHAVIOR"));
    assert!(report.not_checked.contains(&"NC-UPGRADE-AUTHORITY"));
}

#[test]
fn test_compact_soroban_host_import_codes() {
    use scan_core::detectors::{HOST_IMPORTS, host_import_name};

    // Every mapped compact Soroban (module, field) pair resolves to its canonical name.
    assert!(!HOST_IMPORTS.is_empty());
    for &((module, field), canonical) in HOST_IMPORTS {
        assert_eq!(
            host_import_name(module, field),
            Some(canonical),
            "({module:?}, {field:?})"
        );
    }
    assert_eq!(host_import_name("d", "_"), Some("call.call"));
    assert_eq!(host_import_name("l", "0"), Some("ledger.has_contract_data"));

    // Unmapped, swapped, empty, and non-ASCII codes return None without panicking.
    for (module, field) in [
        ("", ""),
        ("l", ""),
        ("", "6"),
        ("x", "6"),
        ("l", "zz"),
        ("l", "03"),
        ("6", "l"),
        ("🦀", "1"),
    ] {
        assert_eq!(
            host_import_name(module, field),
            None,
            "({module:?}, {field:?}) must be unmapped"
        );
    }
}

#[test]
fn test_hidden_wasm_exports_absent_from_spec() {
    let spec = spec_function("invoke");
    let known = KnownBadHashes::default();
    let clean = module(
        &[],
        &["invoke", "_", "__constructor", "__check_auth", "memory"],
        &[("contractspecv0", &spec)],
    );
    assert!(
        !scan(&clean, &known)
            .unwrap()
            .indicators
            .iter()
            .any(|i| i.code == "S-SPEC-EXPORT-MISMATCH")
    );
    let bytes = module(
        &[],
        &["invoke", "mint", "_private"],
        &[("contractspecv0", &spec)],
    );
    let r = scan(&bytes, &known).unwrap();
    let i = r
        .indicators
        .iter()
        .find(|i| i.code == "S-SPEC-EXPORT-MISMATCH")
        .expect("hidden exports must be reported");
    assert!(i.informational);
    assert_eq!(i.facts["wasm_only_function_count"], "2");
    assert_eq!(i.facts["wasm_only_names_hex"], "5f70726976617465,6d696e74");
    assert_eq!(i.facts["spec_only_function_count"], "0");
    assert_eq!(scan(&bytes, &known).unwrap(), r);
    assert_eq!(r.not_checked, expected_not_checked(false, true));
    for customs in [
        vec![],
        vec![("contractspecv0", &b""[..])],
        vec![("contractspecv0", &b"invalid"[..])],
    ] {
        let r = scan(&module(&[], &["invoke", "mint"], &customs), &known).unwrap();
        assert!(
            !r.indicators
                .iter()
                .any(|i| i.code == "S-SPEC-EXPORT-MISMATCH"),
            "unreadable claims cannot be compared"
        );
    }
}

#[test]
fn export_mismatch_names_are_bounded_encoded_and_order_independent() {
    let spec = spec_function("invoke");
    let long = "z".repeat(200);
    let names = [
        "invoke",
        "alpha",
        "b\u{202e}<tag>",
        "safe",
        long.as_str(),
        "mint",
    ];
    let first = scan(
        &module(&[], &names, &[("contractspecv0", &spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let mut reversed = names;
    reversed.reverse();
    let second = scan(
        &module(&[], &reversed, &[("contractspecv0", &spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let find = |r: &scan_core::ScanReport| {
        r.indicators
            .iter()
            .find(|i| i.code == "S-SPEC-EXPORT-MISMATCH")
            .cloned()
            .unwrap()
    };
    let i = find(&first);
    assert_eq!(i, find(&second));
    assert_eq!(i.facts["wasm_only_function_count"], "5");
    for value in i.facts.values() {
        assert!(value.len() <= 512);
        assert!(value.is_ascii());
        assert!(!value.contains("safe"));
        assert!(!value.contains('<'));
    }
    assert_eq!(i.facts["wasm_only_names_hex"].split(',').count(), 3);
}
#[test]
fn test_multiple_conflicting_envmeta_sections() {
    let old = env_meta(0, 19, 3);
    let current = env_meta(0, 29, 0);
    let orders = [
        [(ENVMETA, old.as_slice()), (ENVMETA, current.as_slice())],
        [(ENVMETA, current.as_slice()), (ENVMETA, old.as_slice())],
    ];
    let mut claimed = Vec::new();
    for customs in orders {
        let mut sections = vec![SPEC];
        sections.extend_from_slice(&customs);
        let bytes = module(&[], &["f"], &sections);
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.env_meta_bodies.len(), 2);
        assert_eq!(scan_core::meta::claim(&parsed.env_meta_bodies), None);

        let report = scan(&bytes, &KnownBadHashes::default()).unwrap();
        assert!(report.claimed_meta.spec_present);
        assert_eq!(report.claimed_meta.protocol_version, None);
        assert!(
            report.indicators.is_empty(),
            "conflict must not trust either version: {:?}",
            report.indicators
        );
        assert_eq!(report.not_checked, NOT_CHECKED.to_vec());
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("protocol_version"), "{json}");
        claimed.push(report.claimed_meta);
    }
    assert_eq!(
        claimed[0], claimed[1],
        "section order must not change output"
    );

    // Controls: one legible section is still reported, and an old one still
    // raises the informational S-OLD-SDK indicator.
    let old_report = claim_of(&[(ENVMETA, old.as_slice())]);
    assert_eq!(old_report.claimed_meta.protocol_version, Some(19));
    assert!(old_report.indicators.iter().any(|i| i.code == "S-OLD-SDK"));
    let current_report = claim_of(&[(ENVMETA, current.as_slice())]);
    assert_eq!(current_report.claimed_meta.protocol_version, Some(29));
    assert!(current_report.indicators.is_empty());

    // A third section, even repeating a version, still cancels the claim.
    let bytes = module(
        &[],
        &["f"],
        &[
            (ENVMETA, old.as_slice()),
            (ENVMETA, current.as_slice()),
            (ENVMETA, current.as_slice()),
            SPEC,
        ],
    );
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.env_meta_bodies.len(), 3);
    assert!(scan_core::meta::claim(&parsed.env_meta_bodies).is_none());
    let report = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert_eq!(report.claimed_meta.protocol_version, None);
    assert!(report.indicators.is_empty());
    assert_eq!(report.not_checked, NOT_CHECKED.to_vec());
}

#[test]
fn test_multiple_contractspec_sections() {
    fn spec_fn(name: &str, inputs: &[u32], output: Option<u32>) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(0u32.to_be_bytes()); // SC_SPEC_ENTRY_FUNCTION_V0
        xdr_string("", &mut b); // doc
        xdr_string(name, &mut b);
        b.extend((inputs.len() as u32).to_be_bytes());
        for tag in inputs {
            xdr_string("", &mut b); // input doc
            xdr_string("a", &mut b); // input name
            b.extend(tag.to_be_bytes());
        }
        match output {
            Some(tag) => {
                b.extend(1u32.to_be_bytes());
                b.extend(tag.to_be_bytes());
            }
            None => b.extend(0u32.to_be_bytes()),
        }
        b
    }

    // Two valid sections combine into one function list in module order.
    let first = spec_fn("transfer", &[19], None); // Address, wrong for SEP-41
    let mut second = Vec::new();
    second.extend(spec_fn("balance", &[19], Some(11))); // Address -> I128
    second.extend(spec_fn("symbol", &[], Some(16))); // () -> String
    let bytes = module(
        &[],
        &[],
        &[
            ("contractspecv0", first.as_slice()),
            ("contractspecv0", second.as_slice()),
        ],
    );
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.spec_bodies.len(), 2);
    let signatures = scan_core::spec::signatures(&parsed.spec_bodies).unwrap();
    let names: Vec<&str> = signatures.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["transfer", "balance", "symbol"]);
    assert_eq!(
        scan_core::spec::signatures(&parsed.spec_bodies).unwrap(),
        signatures,
        "merge must be deterministic"
    );

    let report = scan(&bytes, &KnownBadHashes::default()).unwrap();
    let deviation = report
        .indicators
        .iter()
        .find(|i| i.code == "S-SEP41-DEVIATION")
        .expect("functions from both sections must be compared");
    assert_eq!(deviation.facts["declared_interface_functions"], "3");
    assert!(deviation.facts["deviating_functions"].contains("transfer:"));
    assert!(report.not_checked.contains(&"NC-SEP41-CONFORMANCE"));
    assert_eq!(report.not_checked, expected_not_checked(false, true));
    assert_eq!(report, scan(&bytes, &KnownBadHashes::default()).unwrap());

    // More than two valid sections also merge in order.
    let third = spec_fn("allowance", &[19, 19], Some(11));
    let three = module(
        &[],
        &[],
        &[
            ("contractspecv0", first.as_slice()),
            ("contractspecv0", second.as_slice()),
            ("contractspecv0", third.as_slice()),
        ],
    );
    let parsed = parse(&three).unwrap();
    let names: Vec<String> = scan_core::spec::signatures(&parsed.spec_bodies)
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["transfer", "balance", "symbol", "allowance"]);

    // The entry cap is shared across sections: splitting a flood cannot bypass it.
    let max = MAX_SPEC_ENTRIES as usize;
    let half = max / 2;
    let entries = |n: usize| -> Vec<u8> {
        (0..n)
            .flat_map(|i| spec_fn(&format!("f{i}"), &[], None))
            .collect()
    };
    let a = entries(half);
    let b = entries(max - half);
    let at_cap = module(
        &[],
        &[],
        &[
            ("contractspecv0", a.as_slice()),
            ("contractspecv0", b.as_slice()),
        ],
    );
    let parsed = parse(&at_cap).unwrap();
    assert_eq!(
        scan_core::spec::signatures(&parsed.spec_bodies)
            .unwrap()
            .len(),
        max
    );

    let b_over = entries(max - half + 1);
    let over = module(
        &[],
        &[],
        &[
            ("contractspecv0", a.as_slice()),
            ("contractspecv0", b_over.as_slice()),
        ],
    );
    let parsed = parse(&over).unwrap();
    assert!(
        scan_core::spec::signatures(&parsed.spec_bodies).is_none(),
        "combined entry cap must reject the over-cap split"
    );
    let report = scan(&over, &KnownBadHashes::default()).unwrap();
    assert!(
        report
            .indicators
            .iter()
            .all(|i| i.code != "S-SEP41-DEVIATION")
    );
    assert_eq!(report.not_checked, expected_not_checked(false, true));

    // A section past the section cap cancels the whole claim.
    let one = spec_fn("f", &[], None);
    let too_many: Vec<(&str, &[u8])> =
        std::iter::repeat_n(("contractspecv0", one.as_slice()), MAX_SPEC_SECTIONS + 1).collect();
    let bytes = module(&[], &[], &too_many);
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.spec_bodies.len(), MAX_SPEC_SECTIONS + 1);
    assert!(scan_core::spec::signatures(&parsed.spec_bodies).is_none());
}

#[test]
fn test_contractmeta_bounds_and_extraction() {
    const CONTRACT_METADATA: &str = "contractmetav0";

    fn meta_entry(kind: u32, key: &str, val: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(kind.to_be_bytes());
        xdr_string(key, &mut b);
        xdr_string(val, &mut b);
        b
    }

    let run = |customs: &[(&str, &[u8])]| {
        let mut sections: Vec<(&str, &[u8])> = vec![SPEC];
        sections.extend_from_slice(customs);
        scan(&module(&[], &["f"], &sections), &KnownBadHashes::default()).unwrap()
    };

    // A valid stream extracts rssdkver and leaves rsver/cliver to tooling.
    let valid = [
        meta_entry(0, "rsver", "1.98.1"),
        meta_entry(0, "rssdkver", "22.0.4"),
        meta_entry(0, "cliver", "25.0.0"),
    ]
    .concat();
    let r = run(&[(CONTRACT_METADATA, valid.as_slice())]);
    assert_eq!(r.claimed_meta.sdk_version.as_deref(), Some("22.0.4"));
    assert!(r.indicators.is_empty());
    assert_eq!(r.not_checked, expected_not_checked(false, true));
    assert_eq!(
        scan_core::meta::parse_contract_meta(&valid)
            .unwrap()
            .sdk_version
            .as_deref(),
        Some("22.0.4")
    );
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("\"sdk_version\":\"22.0.4\""), "{json}");

    // Multiple sections form one stream in module order (SEP-0046).
    let first = meta_entry(0, "rsver", "1.98.1");
    let second = meta_entry(0, "rssdkver", "23.0.0");
    assert_eq!(
        run(&[
            (CONTRACT_METADATA, first.as_slice()),
            (CONTRACT_METADATA, second.as_slice())
        ])
        .claimed_meta
        .sdk_version
        .as_deref(),
        Some("23.0.0")
    );

    // Malformed, truncated, contradictory, unsafe, or empty metadata is no claim.
    let mut truncated = meta_entry(0, "rssdkver", "22.0.4");
    truncated.pop();
    let huge_len = {
        let mut b = 0u32.to_be_bytes().to_vec();
        b.extend(u32::MAX.to_be_bytes());
        b
    };
    let bad_cases: Vec<Vec<u8>> = vec![
        meta_entry(1, "rssdkver", "22.0.4"),
        truncated,
        huge_len,
        meta_entry(0, "rssdkver", "\u{202e}22.0.4"),
        meta_entry(0, "rssdkver", &"v".repeat(65)),
        meta_entry(0, "rssdkver", ""),
        [
            meta_entry(0, "rssdkver", "22.0.4"),
            meta_entry(0, "rssdkver", "23.0.0"),
        ]
        .concat(),
        Vec::new(),
    ];
    for body in &bad_cases {
        let r = run(&[(CONTRACT_METADATA, body.as_slice())]);
        assert_eq!(r.claimed_meta.sdk_version, None, "len {}", body.len());
    }

    // A flood inside the byte cap still hits the entry cap.
    let mut flood = meta_entry(0, "rssdkver", "22.0.4");
    for _ in 0..=MAX_CONTRACT_META_ENTRIES {
        flood.extend(meta_entry(0, "k", ""));
    }
    assert!(flood.len() <= MAX_CONTRACT_META_BYTES);
    assert_eq!(
        run(&[(CONTRACT_METADATA, flood.as_slice())])
            .claimed_meta
            .sdk_version,
        None
    );

    // An oversized section is dropped whole and marked empty, not buffered.
    let mut bomb = meta_entry(0, "rssdkver", "22.0.4");
    while bomb.len() <= MAX_CONTRACT_META_BYTES {
        bomb.extend(meta_entry(0, "k", ""));
    }
    let bytes = module(&[], &["f"], &[SPEC, (CONTRACT_METADATA, bomb.as_slice())]);
    assert!(bytes.len() < MAX_MODULE_BYTES);
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.contract_meta_bodies, vec![Vec::<u8>::new()]);
    assert_eq!(
        scan(&bytes, &KnownBadHashes::default())
            .unwrap()
            .claimed_meta
            .sdk_version,
        None
    );

    // More metadata sections than the cap are kept only as empty markers.
    let one = meta_entry(0, "rssdkver", "22.0.4");
    let many: Vec<(&str, &[u8])> = std::iter::repeat_n(
        (CONTRACT_METADATA, one.as_slice()),
        MAX_CONTRACT_META_SECTIONS + 1,
    )
    .collect();
    let bytes = module(&[], &["f"], &many);
    let parsed = parse(&bytes).unwrap();
    assert_eq!(
        parsed.contract_meta_bodies.len(),
        MAX_CONTRACT_META_SECTIONS + 1
    );
    assert!(
        parsed
            .contract_meta_bodies
            .iter()
            .map(Vec::len)
            .sum::<usize>()
            <= MAX_CONTRACT_META_SECTIONS * MAX_CONTRACT_META_BYTES
    );
    assert_eq!(
        scan(&bytes, &KnownBadHashes::default())
            .unwrap()
            .claimed_meta
            .sdk_version,
        None
    );
}
