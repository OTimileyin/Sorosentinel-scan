//! The contract's custom metadata sections: author-written claims that the
//! network does not check.
//!
//! Shape verified against two primary sources, not assumed:
//! - `contractmetav0` is a concatenated sequence of `SCMetaEntry` XDR values,
//!   verified against stellar-protocol CAP-46 and the `contractmeta!` macro in
//!   rs-soroban-sdk v29.0.1.
//! - `go-stellar-sdk` v0.7.3 `xdr.ScEnvMetaEntry`: a union on `kind` (int32,
//!   only arm 0 = interface version) carrying `{ uint32 protocol; uint32
//!   preRelease }`, so 12 bytes big-endian in total.
//! - 73 distinct contract modules deployed on testnet, read from ledger
//!   metadata on 2026-10-28: every one is exactly 12 bytes with kind 0, and
//!   `protocol` ranges 21..=29.

use crate::limits::MAX_CONTRACT_META_ENTRIES;

pub const ENV_META_SECTION: &str = "contractenvmetav0";

/// The `contractmetav0` custom section (SEP-0046): a stream of `SCMetaEntry`
/// values, each a union on `kind` whose only arm 0 is `SCMetaV0 { key, val }`.
/// Entries are appended with no count or frame, and multiple sections are read
/// as one stream in module order (an entry never spans sections).
pub const CONTRACT_META_SECTION: &str = "contractmetav0";
/// Key under which the Soroban SDK records its version.
pub const SDK_VERSION_KEY: &str = "rssdkver";

/// The only `SCMetaKind` arm in the pinned XDR.
const META_V0_KIND: u32 = 0;
/// Schema limit for `claimed_meta.sdk_version`.
const SDK_VERSION_MAX_BYTES: usize = 64;

/// The only `SCEnvMetaKind` arm in the pinned XDR.
const INTERFACE_VERSION_KIND: u32 = 0;
/// 4 bytes of union discriminant plus two `uint32`s.
const ENTRY_BYTES: usize = 12;

/// A protocol version claimed by the module itself. `pre_release` is the
/// XDR's second field: non-zero means a pre-release build of that protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvMetaClaim {
    pub protocol: u32,
    pub pre_release: u32,
}

/// Reads one claim from one section body. Anything that is not exactly one
/// well-formed interface-version entry — absent, truncated, oversized, trailing
/// bytes, an unknown union arm — is `None`: an unreadable claim is reported as
/// no claim, never guessed into a value.
pub fn parse(body: Option<&[u8]>) -> Option<EnvMetaClaim> {
    let body = body?;
    if body.len() != ENTRY_BYTES {
        return None;
    }
    let mut fixed = [0u8; ENTRY_BYTES];
    fixed.copy_from_slice(body);
    let kind = u32::from_be_bytes(fixed[0..4].try_into().ok()?);
    if kind != INTERFACE_VERSION_KIND {
        return None;
    }
    Some(EnvMetaClaim {
        protocol: u32::from_be_bytes(fixed[4..8].try_into().ok()?),
        pre_release: u32::from_be_bytes(fixed[8..12].try_into().ok()?),
    })
}

/// The bytes a claim would be read from, or `None` when the module made more
/// than one. Two `contractenvmetav0` sections can assert conflicting protocols,
/// and with no rule to choose between them, picking either is a guess. The
/// conflict is deterministic by omission: no protocol is reported.
pub fn sole_body(bodies: &[Vec<u8>]) -> Option<&[u8]> {
    match bodies {
        [one] => Some(one),
        _ => None,
    }
}

/// The one claim a module makes, if it makes exactly one that can be read.
pub fn claim(bodies: &[Vec<u8>]) -> Option<EnvMetaClaim> {
    parse(sole_body(bodies))
}

/// What the module claims in `contractmetav0`. `sdk_version` is `None` when no
/// readable `rssdkver` entry is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractMetaClaim {
    pub sdk_version: Option<String>,
}

/// Reads one `contractmetav0` body. Anything malformed, past the byte cap, or
/// past the entry cap is `None`: an unreadable claim is dropped, never guessed.
pub fn parse_contract_meta(body: &[u8]) -> Option<ContractMetaClaim> {
    let mut entries = 0u32;
    let mut out = ContractMetaClaim { sdk_version: None };
    read_contract_meta_into(body, &mut entries, &mut out)?;
    Some(out)
}

/// Reads the concatenated metadata stream from all retained sections.
/// Multiple sections are one stream per SEP-0046; any unreadable section makes
/// the whole metadata unreadable, so a hostile body cannot be skipped over.
pub fn contract_meta(bodies: &[Vec<u8>]) -> Option<ContractMetaClaim> {
    if bodies.is_empty() {
        return None;
    }
    let mut entries = 0u32;
    let mut out = ContractMetaClaim { sdk_version: None };
    for body in bodies {
        read_contract_meta_into(body, &mut entries, &mut out)?;
    }
    Some(out)
}

/// The SDK version a module claims, if its metadata is readable and names it.
pub fn sdk_version(bodies: &[Vec<u8>]) -> Option<String> {
    contract_meta(bodies).and_then(|c| c.sdk_version)
}

fn read_contract_meta_into(
    body: &[u8],
    entries: &mut u32,
    out: &mut ContractMetaClaim,
) -> Option<()> {
    // An empty body is either empty metadata or the oversized marker left by
    // `crate::parse`; both are treated as unreadable so a dropped section
    // cannot let a later section supply the claim alone.
    if body.is_empty() {
        return None;
    }
    let mut r = MetaReader { b: body, i: 0 };
    while r.i < body.len() {
        *entries = entries.checked_add(1)?;
        if *entries > MAX_CONTRACT_META_ENTRIES {
            return None;
        }
        if r.u32()? != META_V0_KIND {
            return None;
        }
        let key = r.string()?;
        let val = r.string()?;
        let key = std::str::from_utf8(key).ok()?;
        let val = std::str::from_utf8(val).ok()?;
        if key == SDK_VERSION_KEY {
            if !valid_sdk_version(val) {
                return None;
            }
            match &out.sdk_version {
                // Two entries naming different versions are contradictory.
                Some(prev) if prev != val => return None,
                Some(_) => {}
                None => out.sdk_version = Some(val.to_owned()),
            }
        }
    }
    Some(())
}

/// Only printable ASCII no longer than the schema's 64-character field can
/// reach `claimed_meta.sdk_version` (AGENTS.md §5).
fn valid_sdk_version(v: &str) -> bool {
    !v.is_empty() && v.len() <= SDK_VERSION_MAX_BYTES && v.bytes().all(|b| b.is_ascii_graphic())
}

struct MetaReader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> MetaReader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let end = self.i.checked_add(4)?;
        if end > self.b.len() {
            return None;
        }
        let n = u32::from_be_bytes(self.b[self.i..end].try_into().ok()?);
        self.i = end;
        Some(n)
    }

    /// A bounded XDR `string<>`: 4-byte big-endian length, bytes, zero padding
    /// to a 4-byte boundary. Never allocates and never trusts the length past
    /// the remaining body.
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let end = self.i.checked_add(len)?;
        if end > self.b.len() {
            return None;
        }
        let s = &self.b[self.i..end];
        let pad = (4 - len % 4) % 4;
        let next = end.checked_add(pad)?;
        if next > self.b.len() {
            return None;
        }
        self.i = next;
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: u32, protocol: u32, pre_release: u32) -> Vec<u8> {
        [kind, protocol, pre_release]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect()
    }

    #[test]
    fn reads_the_shape_real_modules_carry() {
        // The observed 12-byte body from a deployed testnet module.
        let body = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            parse(Some(&body)),
            Some(EnvMetaClaim {
                protocol: 23,
                pre_release: 0
            })
        );
    }

    #[test]
    fn absent_is_absent() {
        assert_eq!(parse(None), None);
    }

    #[test]
    fn every_malformed_form_is_no_claim() {
        for body in [
            vec![],
            entry(0, 23, 0)[..11].to_vec(), // truncated
            entry(0, 23, 0)[..8].to_vec(),
            [entry(0, 23, 0), vec![0xff]].concat(), // trailing byte
            vec![0xff; 12],                         // unknown arm, garbage
            entry(1, 23, 0),                        // unknown union arm
            entry(0, 23, 0).into_iter().cycle().take(4096).collect(), // oversized
        ] {
            assert_eq!(parse(Some(&body)), None, "len {}", body.len());
        }
    }

    #[test]
    fn an_explicit_zero_is_a_claim_not_an_absence() {
        // Well-formed but almost certainly false: it is still what the module
        // says, so it is surfaced as a claim rather than dropped.
        assert_eq!(
            parse(Some(&entry(0, 0, 0))),
            Some(EnvMetaClaim {
                protocol: 0,
                pre_release: 0
            })
        );
    }

    #[test]
    fn duplicated_sections_are_not_trusted() {
        assert!(sole_body(&[]).is_none());
        assert!(sole_body(&[entry(0, 23, 0), entry(0, 29, 0)]).is_none());
        assert_eq!(sole_body(&[entry(0, 23, 0)]).map(|b| b.len()), Some(12));
        // Parse keeps an empty body for an oversized or extra section, so a
        // module that shouts never produces a claim.
        assert_eq!(claim(&[Vec::new()]), None);
        assert_eq!(claim(&[entry(0, 23, 0), Vec::new()]), None);
        assert_eq!(
            claim(&[entry(0, 22, 0)]),
            Some(EnvMetaClaim {
                protocol: 22,
                pre_release: 0
            })
        );
    }

    #[test]
    fn conflicting_sections_never_pick_a_side() {
        let old = entry(0, 19, 3);
        let current = entry(0, 29, 0);
        for bodies in [
            vec![old.clone(), current.clone()],
            vec![current.clone(), old.clone()],
            vec![old.clone(), current.clone(), old.clone()],
        ] {
            assert!(sole_body(&bodies).is_none());
            assert!(claim(&bodies).is_none());
        }
    }
}
