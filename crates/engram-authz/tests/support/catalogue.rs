//! The security catalogue's row decoder, driven by one input, and what it
//! must keep whatever the input is: a boot reads every row back and a row
//! that does not decode refuses the boot, so a corrupt or crafted one is
//! refused — never a panic — and one that decodes is the row it says it is:
//! of the KIND it was read under, and the same row once encoded again.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `catalogue_row_decode` fuzz target includes this file by
//! path and calls [`catalogue_row_decode`], and `fuzz_seeds.rs` replays the
//! committed seeds through it. It answers `Err` naming the rule an input
//! broke; a panic in the decoder is a broken rule too.

#![allow(dead_code)]

use engram_authz::{CATALOGUE_KINDS, CatalogueRow};
use engram_key::Kind;

/// What the target made of its input: the KINDs it decoded under.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Each KIND the input decoded as a row of.
    pub kinds: Vec<Kind>,
}

/// The input is a row's value, read under every catalogue KIND.
pub fn catalogue_row_decode(data: &[u8]) -> Result<Outcome, String> {
    let mut got = Outcome::default();
    for kind in CATALOGUE_KINDS {
        let Ok(row) = CatalogueRow::decode(kind, data) else {
            continue;
        };
        if row.kind() != kind {
            return Err(format!("a row read under KIND 0x{:02X} decoded as one of 0x{:02X}", kind.byte(), row.kind().byte()));
        }
        if CatalogueRow::decode(kind, &row.encode()).as_ref() != Ok(&row) {
            return Err(format!("a row that does not round-trip: {row:?}"));
        }
        got.kinds.push(kind);
    }
    Ok(got)
}
