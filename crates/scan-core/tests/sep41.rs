//! `S-SEP41-DEVIATION`: the contractspecv0 reader and the SEP-41 comparison.
//! Sections are assembled byte by byte as XDR, so every arm of `SCSpecEntry`
//! and `SCSpecTypeDef` is walked deliberately rather than by accident.

mod common;

use common::module;
use scan_core::{KnownBadHashes, ScanReport, scan};

fn not_checked_without_env_meta() -> Vec<&'static str> {
    let mut expected = scan_core::report::NOT_CHECKED.to_vec();
    expected.push("NC-ENVMETA-ABSENT");
    expected
}

const SPEC: &str = "contractspecv0";

fn u32_bytes(n: u32, out: &mut Vec<u8>) {
    out.extend(n.to_be_bytes());
}

/// XDR `string<max>`: length, bytes, zero padding to a 4-byte boundary.
fn xdr_string(s: &str, out: &mut Vec<u8>) {
    u32_bytes(s.len() as u32, out);
    out.extend(s.as_bytes());
    let pad = (4 - s.len() % 4) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
}

/// A `SCSpecTypeDef` with no payload, e.g. `Address` (19) or `I128` (11).
fn plain(tag: u32, out: &mut Vec<u8>) {
    u32_bytes(tag, out);
}

fn vec_of(inner: &[u8], out: &mut Vec<u8>) {
    u32_bytes(1002, out);
    out.extend(inner);
}

/// One `SCSpecFunctionV0` entry: doc, name, inputs, output if any.
fn function(sig: &str, inputs: &[&[u8]], output: Option<&[u8]>) -> Vec<u8> {
    let (name, _) = sig.split_once('(').unwrap_or((sig, ""));
    let mut b = Vec::new();
    xdr_string("", &mut b); // doc
    xdr_string(name, &mut b); // name: SCSymbol, string<32>
    u32_bytes(inputs.len() as u32, &mut b);
    for input in inputs {
        xdr_string("", &mut b); // parameter doc
        xdr_string("a", &mut b); // parameter name
        b.extend(*input);
    }
    match output {
        Some(o) => {
            u32_bytes(1, &mut b);
            b.extend(o);
        }
        None => u32_bytes(0, &mut b),
    }
    let mut out = Vec::new();
    u32_bytes(0, &mut out); // SC_SPEC_ENTRY_FUNCTION_V0
    out.extend(b);
    out
}

/// The ten `TokenInterface` functions exactly as SEP-41 v0.5.2 and the SDK's
/// `token::TokenInterface` both state them.
fn conforming_token() -> Vec<u8> {
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let muxed = {
        let mut v = Vec::new();
        plain(20, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let u32_ = {
        let mut v = Vec::new();
        plain(4, &mut v);
        v
    };
    let string_ = {
        let mut v = Vec::new();
        plain(16, &mut v);
        v
    };
    let mut out = Vec::new();
    out.extend(function("allowance", &[&address, &address], Some(&i128)));
    out.extend(function(
        "approve",
        &[&address, &address, &i128, &u32_],
        None,
    ));
    out.extend(function("balance", &[&address], Some(&i128)));
    out.extend(function("transfer", &[&address, &muxed, &i128], None));
    out.extend(function(
        "transfer_from",
        &[&address, &address, &address, &i128],
        None,
    ));
    out.extend(function("burn", &[&address, &i128], None));
    out.extend(function("burn_from", &[&address, &address, &i128], None));
    out.extend(function("decimals", &[], Some(&u32_)));
    out.extend(function("name", &[], Some(&string_)));
    out.extend(function("symbol", &[], Some(&string_)));
    out
}

fn report_of(spec: &[u8]) -> ScanReport {
    scan(
        &module(&[], &[], &[(SPEC, spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap()
}

fn deviation(r: &ScanReport) -> Option<&scan_core::Indicator> {
    r.indicators.iter().find(|i| i.code == "S-SEP41-DEVIATION")
}

#[test]
fn a_conforming_token_claim_raises_nothing() {
    let r = report_of(&conforming_token());
    assert!(r.claimed_meta.spec_present);
    assert!(
        deviation(&r).is_none(),
        "indicators: {:?}",
        r.indicators.iter().map(|i| i.code).collect::<Vec<_>>()
    );
}

#[test]
fn a_transfer_that_takes_a_plain_address_is_reported_as_a_deviation() {
    // The shape measured in a real testnet module on 2026-10-29: nine of the
    // ten interface functions match and `transfer` declares `to: Address`, so
    // the module cannot take a muxed destination.
    let mut spec = Vec::new();
    let mut address = Vec::new();
    plain(19, &mut address);
    let mut i128 = Vec::new();
    plain(11, &mut i128);
    let mut string_ = Vec::new();
    plain(16, &mut string_);
    spec.extend(function("transfer", &[&address, &address, &i128], None));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("symbol", &[], Some(&string_)));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert!(d.informational, "must never raise a level alone");
    assert_eq!(d.facts["deviating_function_count"], "1");
    assert_eq!(d.facts["missing_function_count"], "7");
    assert_eq!(d.facts["declared_interface_functions"], "3");
    let text = &d.facts["deviating_functions"];
    assert_eq!(
        text,
        "transfer: expected fn(Address, MuxedAddress, I128) -> void, reads fn(Address, Address, I128) -> void"
    );
    assert_eq!(
        d.facts["missing_functions"],
        "allowance,approve,burn,burn_from,decimals,name,transfer_from"
    );
}

#[test]
fn a_missing_interface_function_is_named() {
    // Six of the ten interface names, all conforming: the four absent ones are
    // the observation.
    let mut spec = Vec::new();
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let u32_ = {
        let mut v = Vec::new();
        plain(4, &mut v);
        v
    };
    let string_ = {
        let mut v = Vec::new();
        plain(16, &mut v);
        v
    };
    let muxed = {
        let mut v = Vec::new();
        plain(20, &mut v);
        v
    };
    spec.extend(function("allowance", &[&address, &address], Some(&i128)));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("transfer", &[&address, &muxed, &i128], None));
    spec.extend(function("decimals", &[], Some(&u32_)));
    spec.extend(function("name", &[], Some(&string_)));
    spec.extend(function("symbol", &[], Some(&string_)));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["declared_interface_functions"], "6");
    assert_eq!(d.facts["deviating_function_count"], "0");
    assert_eq!(
        d.facts["missing_functions"],
        "approve,burn,burn_from,transfer_from"
    );
    assert_eq!(d.facts["missing_function_count"], "4");
    // The baseline itself is reported, so the observation is checkable.
    assert!(d.facts["required_function_names"].contains("approve"));
}

#[test]
fn a_module_that_does_not_read_as_a_token_is_not_compared() {
    // Two interface names only. `name` and `symbol` are ordinary function
    // names elsewhere, so the claim needs the measured floor to trigger.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let mut spec = Vec::new();
    spec.extend(function("name", &[], Some(&address)));
    spec.extend(function("symbol", &[], None));
    spec.extend(function("withdraw", &[&address], None));
    let r = report_of(&spec);
    assert!(deviation(&r).is_none(), "2 of 10 names must not trigger");
}

#[test]
fn nested_type_arms_are_walked_and_rendered() {
    // `allowance(Address, Vec<Map<String, Option<Udt:Bal>>>) -> Result<I128,
    // Tuple<U32, BytesN<32>>)`: every parameterised arm in one signature, all
    // of which deviate from the interface.
    let mut inner = Vec::new();
    {
        let mut udt = Vec::new();
        u32_bytes(2000, &mut udt);
        xdr_string("Bal", &mut udt);
        let mut opt = Vec::new();
        u32_bytes(1000, &mut opt);
        opt.extend(udt);
        let mut string_ = Vec::new();
        plain(16, &mut string_);
        u32_bytes(1004, &mut inner);
        inner.extend(string_);
        inner.extend(opt);
    }
    let vec_ty = {
        let mut v = Vec::new();
        vec_of(&inner, &mut v);
        v
    };
    let mut result_ty = Vec::new();
    u32_bytes(1001, &mut result_ty);
    let mut i128 = Vec::new();
    plain(11, &mut i128);
    result_ty.extend(&i128);
    let mut tuple = Vec::new();
    u32_bytes(1005, &mut tuple);
    u32_bytes(2, &mut tuple);
    let mut u32_ = Vec::new();
    plain(4, &mut u32_);
    tuple.extend(&u32_);
    let mut bytesn = Vec::new();
    u32_bytes(1006, &mut bytesn);
    u32_bytes(32, &mut bytesn);
    tuple.extend(&bytesn);
    result_ty.extend(&tuple);

    let mut address = Vec::new();
    plain(19, &mut address);
    let mut spec = Vec::new();
    spec.extend(function(
        "allowance",
        &[&address, &vec_ty],
        Some(&result_ty),
    ));
    // Enough further names to clear the token-likeness floor.
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("symbol", &[], None));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    let text = &d.facts["deviating_functions"];
    assert!(
        text.contains("allowance: expected fn(Address, Address) -> I128, reads fn(Address, Vec<Map<String,Option<Udt:Bal>>>) -> Result<I128,Tuple<U32,BytesN<32>>>"),
        "{text}"
    );
}

#[test]
fn non_function_entries_are_skipped_without_losing_the_functions() {
    // A real spec is mostly UDT and event entries. If any of their bodies were
    // mis-measured the following functions would decode as garbage, so the
    // conforming token must still raise nothing when they come first.
    let mut spec = Vec::new();
    // struct (kind 1): doc, lib, name, fields (doc, name, type)
    let mut st = Vec::new();
    u32_bytes(1, &mut st);
    xdr_string("", &mut st);
    xdr_string("lib", &mut st);
    xdr_string("Config", &mut st);
    u32_bytes(2, &mut st);
    for field in ["owner", "paused"] {
        xdr_string("docs", &mut st);
        xdr_string(field, &mut st);
        if field == "owner" {
            plain(19, &mut st);
        } else {
            plain(1, &mut st); // Bool
        }
    }
    spec.extend(st);
    // enum (kind 3): doc, lib, name, cases (doc, name, value)
    let mut en = Vec::new();
    u32_bytes(3, &mut en);
    xdr_string("", &mut en);
    xdr_string("lib", &mut en);
    xdr_string("Mode", &mut en);
    u32_bytes(2, &mut en);
    for (case, value) in [("A", 0u32), ("B", 1)] {
        xdr_string("", &mut en);
        xdr_string(case, &mut en);
        u32_bytes(value, &mut en);
    }
    spec.extend(en);
    // error enum (kind 4)
    let mut ee = Vec::new();
    u32_bytes(4, &mut ee);
    xdr_string("", &mut ee);
    xdr_string("lib", &mut ee);
    xdr_string("Err", &mut ee);
    u32_bytes(1, &mut ee);
    xdr_string("", &mut ee);
    xdr_string("NotAllowed", &mut ee);
    u32_bytes(1, &mut ee);
    spec.extend(ee);
    // union (kind 2) with both case arms
    let mut un = Vec::new();
    u32_bytes(2, &mut un);
    xdr_string("", &mut un);
    xdr_string("lib", &mut un);
    xdr_string("Choice", &mut un);
    u32_bytes(2, &mut un);
    u32_bytes(0, &mut un); // void case
    xdr_string("", &mut un);
    xdr_string("None", &mut un);
    u32_bytes(1, &mut un); // tuple case
    xdr_string("", &mut un);
    xdr_string("Some", &mut un);
    u32_bytes(1, &mut un);
    plain(11, &mut un);
    spec.extend(un);
    // event (kind 5): doc, lib, name, prefix topics, params, data format
    let mut ev = Vec::new();
    u32_bytes(5, &mut ev);
    xdr_string("", &mut ev);
    xdr_string("lib", &mut ev);
    xdr_string("Transfer", &mut ev);
    u32_bytes(1, &mut ev);
    xdr_string("transfer", &mut ev);
    u32_bytes(1, &mut ev);
    xdr_string("", &mut ev);
    xdr_string("amount", &mut ev);
    plain(11, &mut ev);
    u32_bytes(0, &mut ev); // location: data
    u32_bytes(1, &mut ev); // dataFormat: vec
    spec.extend(ev);

    spec.extend(conforming_token());
    let r = report_of(&spec);
    assert!(
        deviation(&r).is_none(),
        "UDT and event entries broke the walk: {:?}",
        r.indicators.iter().map(|i| i.code).collect::<Vec<_>>()
    );
}

#[test]
fn a_malformed_spec_is_no_claim_rather_than_an_empty_one() {
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let mut good = conforming_token();
    // Truncate mid-entry: the walk cannot finish.
    good.truncate(good.len() - 3);
    let r = report_of(&good);
    assert!(r.claimed_meta.spec_present);
    assert!(deviation(&r).is_none(), "truncated spec must not compare");

    // A count that runs past the body.
    let mut inflated = function("symbol", &[&address], None);
    u32_bytes(0, &mut inflated);
    u32_bytes(4_000_000_000, &mut inflated); // array count, no bytes behind it
    let r = report_of(&inflated);
    assert!(deviation(&r).is_none());

    // An entry kind the pinned XDR does not define.
    let mut unknown = vec![0u8; 4];
    u32_bytes(99, &mut unknown);
    let mut spec = unknown;
    spec.extend(conforming_token());
    assert!(deviation(&report_of(&spec)).is_none());

    // A doc string longer than SCSPEC-DOC-LIMIT.
    let mut overlong = Vec::new();
    u32_bytes(0, &mut overlong); // function arm
    u32_bytes(5000, &mut overlong); // doc length
    overlong.extend(std::iter::repeat_n(b'x', 5000));
    let mut spec = overlong;
    spec.extend(conforming_token());
    assert!(deviation(&report_of(&spec)).is_none());

    // A name that is not an ASCII identifier cannot be shown to a user, so the
    // claim is dropped instead of escaping into a fact.
    let mut weird = Vec::new();
    u32_bytes(0, &mut weird);
    xdr_string("", &mut weird);
    xdr_string("sym\u{202e}ol", &mut weird);
    u32_bytes(0, &mut weird);
    u32_bytes(0, &mut weird);
    let mut spec = conforming_token();
    spec.extend(weird);
    assert!(
        deviation(&report_of(&spec)).is_none(),
        "bidi name must cancel the claim"
    );
}

#[test]
fn multiple_spec_sections_merge_in_module_order() {
    // Sections describe one function list in module order; both are read.
    let mut address = Vec::new();
    plain(19, &mut address);
    let mut i128 = Vec::new();
    plain(11, &mut i128);
    let deviating = function("transfer", &[&address, &address, &i128], None);
    let m = module(&[], &[], &[(SPEC, &conforming_token()), (SPEC, &deviating)]);
    let parsed = scan_core::parse::parse(&m).unwrap();
    assert_eq!(parsed.spec_bodies.len(), 2);
    let signatures = scan_core::spec::signatures(&parsed.spec_bodies).unwrap();
    assert_eq!(signatures.len(), 11);
    assert_eq!(signatures[10].name, "transfer");
    assert_eq!(
        signatures[10].inputs,
        [
            "Address".to_owned(),
            "Address".to_owned(),
            "I128".to_owned()
        ]
    );
    assert_eq!(
        scan_core::spec::signatures(&parsed.spec_bodies).unwrap(),
        signatures,
        "merge must be deterministic"
    );
}

#[test]
fn an_oversized_spec_is_retained_empty_and_never_compared() {
    let mut blob = vec![0u8; scan_core::limits::MAX_SPEC_BYTES + 1];
    blob.extend(conforming_token());
    let m = module(&[], &[], &[(SPEC, &blob)]);
    let parsed = scan_core::parse::parse(&m).unwrap();
    assert_eq!(parsed.spec_bodies, vec![Vec::<u8>::new()]);
    assert!(scan_core::spec::signatures(&parsed.spec_bodies).is_none());
    let r = scan(&m, &KnownBadHashes::default()).unwrap();
    assert!(r.claimed_meta.spec_present);
    assert!(deviation(&r).is_none());
}

#[test]
fn nesting_beyond_the_depth_cap_cancels_the_claim() {
    let mut deep = Vec::new();
    for _ in 0..scan_core::limits::MAX_SPEC_DEPTH {
        u32_bytes(1000, &mut deep); // Option<Option<...>>
    }
    plain(19, &mut deep);
    let mut spec = function("allowance", &[&deep], None);
    spec.extend(function("balance", &[], None));
    spec.extend(function("symbol", &[], None));
    assert!(deviation(&report_of(&spec)).is_none());
}

#[test]
fn the_indicator_code_matches_the_reported_shape() {
    // A deviation must not be the only thing that changes: the code, the
    // informational flag and the sorted order are part of the contract Intel
    // consumes.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let mut spec = function("transfer", &[&address], None);
    spec.extend(function("balance", &[&address], None));
    spec.extend(function("symbol", &[&address], None));
    let r = report_of(&spec);
    let codes: Vec<&str> = r.indicators.iter().map(|i| i.code).collect();
    assert!(codes.contains(&"S-SEP41-DEVIATION"), "{codes:?}");
    assert_eq!(
        codes,
        {
            let mut c = codes.clone();
            c.sort_unstable();
            c
        },
        "indicators must stay code-sorted"
    );
    let d = deviation(&r).unwrap();
    assert!(d.informational);
    for (key, value) in &d.facts {
        assert!(
            value.len() <= 512 && !value.is_empty(),
            "fact {key} is outside the schema limit: {}",
            value.len()
        );
    }
}

#[test]
fn facts_never_carry_a_name_that_is_not_an_interface_name() {
    // Function names are untrusted. Only the ten baseline names and the
    // rendered type words may reach a fact.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let mut spec = Vec::new();
    for name in [
        "allowance",
        "balance",
        "symbol",
        "__constructor",
        "withdraw",
    ] {
        spec.extend(function(name, &[&address], None));
    }
    let r = report_of(&spec);
    let d = deviation(&r).unwrap();
    let joined: String = d.facts.values().cloned().collect::<Vec<_>>().join("|");
    assert!(!joined.contains("__constructor"), "{joined}");
    assert!(!joined.contains("withdraw"), "{joined}");
}

#[test]
fn test_sep41_fully_compliant_no_deviation() {
    // All ten TokenInterface functions with matching signatures: no SEP-41
    // deviation indicator, and no other SEP-41 indicator either.
    let r = scan(
        &module(&[("x", "1")], &[], &[(SPEC, &conforming_token())]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(
        deviation(&r).is_none(),
        "indicators: {:?}",
        r.indicators.iter().map(|i| i.code).collect::<Vec<_>>()
    );
    assert!(
        r.indicators.iter().all(|i| !i.code.starts_with("S-SEP41")),
        "indicators: {:?}",
        r.indicators.iter().map(|i| i.code).collect::<Vec<_>>()
    );
}

#[test]
fn test_sep41_missing_methods() {
    // transfer + balance + decimals only: the three token names clear the
    // token-likeness floor, and the seven absent interface names are reported.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let muxed = {
        let mut v = Vec::new();
        plain(20, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let u32_ = {
        let mut v = Vec::new();
        plain(4, &mut v);
        v
    };
    let mut spec = Vec::new();
    spec.extend(function("transfer", &[&address, &muxed, &i128], None));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("decimals", &[], Some(&u32_)));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["declared_interface_functions"], "3");
    assert_eq!(d.facts["deviating_function_count"], "0");
    assert_eq!(d.facts["missing_function_count"], "7");
    assert_eq!(
        d.facts["missing_functions"],
        "allowance,approve,burn,burn_from,name,symbol,transfer_from"
    );

    // A non-token contract declares none of the ten interface names.
    let mut non_token = Vec::new();
    non_token.extend(function("withdraw", &[&address], None));
    assert!(
        deviation(&report_of(&non_token)).is_none(),
        "non-token must not trigger SEP-41 check"
    );
}

#[test]
fn test_sep41_arity_mismatch() {
    // `approve` with 3 parameters instead of 4, `transfer` with 2 instead of 3.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let u32_ = {
        let mut v = Vec::new();
        plain(4, &mut v);
        v
    };
    let mut spec = Vec::new();
    spec.extend(function("approve", &[&address, &address, &i128], None));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("decimals", &[], Some(&u32_)));
    spec.extend(function("transfer", &[&address, &i128], None));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["deviating_function_count"], "2");
    assert_eq!(
        d.facts["deviating_functions"],
        "approve: expected fn(Address, Address, I128, U32) -> void, reads fn(Address, Address, I128) -> void; \
         transfer: expected fn(Address, MuxedAddress, I128) -> void, reads fn(Address, I128) -> void"
    );
}

#[test]
fn test_sep41_return_type_deviation() {
    // `decimals() -> String` and `balance() -> u32` deviate from SEP-41's
    // `decimals() -> U32` and `balance() -> I128`.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let muxed = {
        let mut v = Vec::new();
        plain(20, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let u32_ = {
        let mut v = Vec::new();
        plain(4, &mut v);
        v
    };
    let string_ = {
        let mut v = Vec::new();
        plain(16, &mut v);
        v
    };
    let mut spec = Vec::new();
    spec.extend(function("balance", &[&address], Some(&u32_)));
    spec.extend(function("decimals", &[], Some(&string_)));
    spec.extend(function("transfer", &[&address, &muxed, &i128], None));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["deviating_function_count"], "2");
    assert_eq!(
        d.facts["deviating_functions"],
        "balance: expected fn(Address) -> I128, reads fn(Address) -> U32; \
         decimals: expected fn() -> U32, reads fn() -> String"
    );
}

#[test]
fn test_contract_event_import_extraction() {
    let spec = conforming_token();
    let exports: Vec<&str> = scan_core::spec::SEP41
        .iter()
        .map(|(name, _, _)| *name)
        .collect();

    // Conforming SEP-41 contract importing `context.contract_event` ("x", "1")
    // emits no event-missing indicator.
    let with_event = scan(
        &module(&[("x", "1")], &exports, &[(SPEC, &spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(
        with_event.indicators.is_empty(),
        "expected no indicators when contract_event is imported: {:?}",
        with_event.indicators
    );

    // Conforming SEP-41 contract without `context.contract_event` surfaces
    // `S-SEP41-NO-EVENTS` informationally.
    let without_event = report_of(&spec);
    let no_events = without_event
        .indicators
        .iter()
        .find(|i| i.code == "S-SEP41-NO-EVENTS")
        .expect("S-SEP41-NO-EVENTS should be emitted when contract_event is absent");
    assert!(no_events.informational);
    assert_eq!(no_events.facts["missing_import"], "context.contract_event");

    // A non-SEP-41 contract without `context.contract_event` does not emit it.
    let non_token = scan(
        &module(&[], &["ping"], &[(SPEC, b"")]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(
        !non_token
            .indicators
            .iter()
            .any(|i| i.code == "S-SEP41-NO-EVENTS")
    );
}

#[test]
fn test_sep41_spec_claims_missing_wasm_export() {
    let spec = conforming_token();
    let exports: Vec<&str> = scan_core::spec::SEP41
        .iter()
        .map(|(name, _, _)| *name)
        .collect();
    let complete = scan(
        &module(&[], &exports, &[(SPEC, &spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(
        !complete
            .indicators
            .iter()
            .any(|i| i.code == "S-SPEC-EXPORT-MISMATCH")
    );
    let missing: Vec<&str> = exports
        .iter()
        .copied()
        .filter(|name| *name != "transfer")
        .collect();
    let r = scan(
        &module(&[], &missing, &[(SPEC, &spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let i = r
        .indicators
        .iter()
        .find(|i| i.code == "S-SPEC-EXPORT-MISMATCH")
        .expect("missing transfer must be reported");
    assert!(i.informational);
    assert_eq!(i.facts["spec_only_function_count"], "1");
    assert_eq!(i.facts["spec_only_names_hex"], "7472616e73666572");
    assert_eq!(i.facts["wasm_only_function_count"], "0");
    assert_eq!(r.not_checked, not_checked_without_env_meta());
}

#[test]
fn test_sep41_non_token_no_false_positive() {
    for name in ["name", "balance"] {
        let spec = function(name, &[], None);
        let r = scan(
            &module(&[], &[name], &[(SPEC, &spec)]),
            &KnownBadHashes::default(),
        )
        .unwrap();
        assert!(
            deviation(&r).is_none(),
            "ordinary export {name} must not claim a token"
        );
        assert!(
            !r.indicators
                .iter()
                .any(|i| i.code == "S-SEP41-ADMIN-EXPORTS" || i.code == "S-SPEC-EXPORT-MISMATCH")
        );
        assert_eq!(r.not_checked, not_checked_without_env_meta());
    }
}

#[test]
fn test_sep41_admin_export_surface() {
    let token = conforming_token();
    let token_names: Vec<&str> = scan_core::spec::SEP41
        .iter()
        .map(|(name, _, _)| *name)
        .collect();
    for names in [
        vec![],
        vec!["mint"],
        vec!["set_admin", "mint", "clawback", "set_authorized"],
    ] {
        let mut spec = token.clone();
        let mut exports = token_names.clone();
        for name in &names {
            spec.extend(function(name, &[], None));
            exports.push(name);
        }
        let r = scan(
            &module(&[], &exports, &[(SPEC, &spec)]),
            &KnownBadHashes::default(),
        )
        .unwrap();
        let i = r
            .indicators
            .iter()
            .find(|i| i.code == "S-SEP41-ADMIN-EXPORTS");
        if names.is_empty() {
            assert!(i.is_none());
        } else {
            let i = i.expect("admin exports must be reported");
            assert!(i.informational);
            let mut expected = names.clone();
            expected.sort_unstable();
            assert_eq!(i.facts["admin_exports"], expected.join(","));
            assert_eq!(i.facts["admin_export_count"], names.len().to_string());
        }
        assert!(
            deviation(&r).is_none(),
            "admin functions are optional, not interface deviations"
        );
        assert_eq!(r.not_checked, not_checked_without_env_meta());
    }
    // A claimed admin method that is absent from bytecode is not a capability.
    let mut spec = token.clone();
    spec.extend(function("mint", &[], None));
    let r = scan(
        &module(&[], &token_names, &[(SPEC, &spec)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(
        !r.indicators
            .iter()
            .any(|i| i.code == "S-SEP41-ADMIN-EXPORTS")
    );
    // The actual token exports still disclose the capability without a readable spec.
    let mut exports = token_names;
    exports.push("mint");
    let r = scan(&module(&[], &exports, &[]), &KnownBadHashes::default()).unwrap();
    assert!(
        r.indicators
            .iter()
            .any(|i| i.code == "S-SEP41-ADMIN-EXPORTS")
    );
    // An unrelated contract with only an admin-named method is not a token.
    let r = scan(&module(&[], &["mint"], &[]), &KnownBadHashes::default()).unwrap();
    assert!(
        !r.indicators
            .iter()
            .any(|i| i.code == "S-SEP41-ADMIN-EXPORTS")
    );
}

#[test]
fn deviating_functions_fact_stays_within_the_schema_limit() {
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let many: Vec<&[u8]> = vec![&address; 100];
    let mut spec = Vec::new();
    for (name, _, _) in scan_core::spec::SEP41 {
        spec.extend(function(name, &many, None));
    }

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    let value = &d.facts["deviating_functions"];
    assert!(value.len() <= 512, "fact is {} bytes", value.len());
    assert!(value.ends_with("...; (7 more)"), "{value}");
    assert_eq!(d.facts["deviating_function_count"], "10");
}

#[test]
fn test_sep41_transfer_from_signature() {
    // `transfer_from(spender, from, to, amount)` is a four-arg `void` function:
    // the conforming shape is accepted, and a three-arg or wrongly-typed form
    // is reported as a deviation.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let string_ = {
        let mut v = Vec::new();
        plain(16, &mut v);
        v
    };

    // Wrong arity: three args instead of four.
    let mut spec = Vec::new();
    spec.extend(function(
        "transfer_from",
        &[&address, &address, &i128],
        None,
    ));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("symbol", &[], Some(&string_)));
    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["deviating_function_count"], "1");
    assert_eq!(
        d.facts["deviating_functions"],
        "transfer_from: expected fn(Address, Address, Address, I128) -> void, reads fn(Address, Address, I128) -> void"
    );

    // Wrong type: the amount must be I128, not Address.
    let mut spec = Vec::new();
    spec.extend(function(
        "transfer_from",
        &[&address, &address, &address, &address],
        None,
    ));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("symbol", &[], Some(&string_)));
    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["deviating_function_count"], "1");
    assert_eq!(
        d.facts["deviating_functions"],
        "transfer_from: expected fn(Address, Address, Address, I128) -> void, reads fn(Address, Address, Address, Address) -> void"
    );

    // Conforming: the four-arg form is not a deviation.
    let mut spec = Vec::new();
    spec.extend(function(
        "transfer_from",
        &[&address, &address, &address, &i128],
        None,
    ));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("symbol", &[], Some(&string_)));
    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["deviating_function_count"], "0");
    assert!(!d.facts.contains_key("deviating_functions"));
    assert!(!d.facts["missing_functions"].contains("transfer_from"));
}

#[test]
fn test_sep41_without_contractspec() {
    // A stripped, token-shaped module exports `transfer`/`balance`/`approve` as
    // WASM functions but carries no `contractspecv0`, so the parameter types
    // cannot be checked. The scan must not crash, and the skipped spec-level
    // type checks must be disclosed.
    let m = module(&[], &["transfer", "balance", "approve"], &[]);
    let r = scan(&m, &KnownBadHashes::default()).unwrap();
    assert!(!r.claimed_meta.spec_present);
    assert!(
        r.indicators.iter().any(|i| i.code == "S-NO-SPEC"),
        "a spec-less module reports S-NO-SPEC: {:?}",
        r.indicators.iter().map(|i| i.code).collect::<Vec<_>>()
    );
    assert!(
        r.not_checked.contains(&"NC-SEP41-CONFORMANCE"),
        "spec-level type checks are disclosed in not_checked"
    );
    assert!(deviation(&r).is_none());
}

#[test]
fn test_sep41_case_sensitive_symbols() {
    // Soroban function symbols are case-sensitive: exporting `Transfer` instead
    // of `transfer` does not satisfy SEP-41.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let muxed = {
        let mut v = Vec::new();
        plain(20, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let u32_ = {
        let mut v = Vec::new();
        plain(4, &mut v);
        v
    };
    let string_ = {
        let mut v = Vec::new();
        plain(16, &mut v);
        v
    };

    // The conforming token with `transfer` renamed to `Transfer`.
    let mut spec = Vec::new();
    spec.extend(function("allowance", &[&address, &address], Some(&i128)));
    spec.extend(function(
        "approve",
        &[&address, &address, &i128, &u32_],
        None,
    ));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("Transfer", &[&address, &muxed, &i128], None));
    spec.extend(function(
        "transfer_from",
        &[&address, &address, &address, &i128],
        None,
    ));
    spec.extend(function("burn", &[&address, &i128], None));
    spec.extend(function("burn_from", &[&address, &address, &i128], None));
    spec.extend(function("decimals", &[], Some(&u32_)));
    spec.extend(function("name", &[], Some(&string_)));
    spec.extend(function("symbol", &[], Some(&string_)));

    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(d.facts["declared_interface_functions"], "9");
    assert_eq!(d.facts["missing_function_count"], "1");
    assert_eq!(d.facts["missing_functions"], "transfer");
    // The decoy name never reaches a fact.
    let joined: String = d.facts.values().cloned().collect::<Vec<_>>().join("|");
    assert!(!joined.contains("Transfer"), "{joined}");
}

#[test]
fn test_sep41_evidence_sorted() {
    // Whatever order the module declares its functions in, the evidence lists
    // are sorted alphabetically so reports stay deterministic.
    let address = {
        let mut v = Vec::new();
        plain(19, &mut v);
        v
    };
    let i128 = {
        let mut v = Vec::new();
        plain(11, &mut v);
        v
    };
    let string_ = {
        let mut v = Vec::new();
        plain(16, &mut v);
        v
    };

    // Missing methods, declared in reverse-alphabetical order.
    let mut spec = Vec::new();
    spec.extend(function("symbol", &[], Some(&string_)));
    spec.extend(function("name", &[], Some(&string_)));
    spec.extend(function("balance", &[&address], Some(&i128)));
    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(
        d.facts["missing_functions"],
        "allowance,approve,burn,burn_from,decimals,transfer,transfer_from"
    );

    // Mismatched entries are sorted by name too: `burn` sorts before
    // `transfer` even though `transfer` is declared first.
    let mut spec = Vec::new();
    spec.extend(function("transfer", &[&address], None));
    spec.extend(function("burn", &[&address], None));
    spec.extend(function("balance", &[&address], Some(&i128)));
    spec.extend(function("symbol", &[], Some(&string_)));
    let r = report_of(&spec);
    let d = deviation(&r).expect("deviation reported");
    assert_eq!(
        d.facts["deviating_functions"],
        "burn: expected fn(Address, I128) -> void, reads fn(Address) -> void; transfer: expected fn(Address, MuxedAddress, I128) -> void, reads fn(Address) -> void"
    );
}
