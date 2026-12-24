//! A key table's row decoder (`KeyRow::decode`), driven by one input, and
//! what it must keep whatever the input is (remediation plan V3): a row is
//! refused or decoded — never a panic — what decodes encodes back to the
//! same bytes, and a row decodes as `Destroyed` only from exactly a
//! tombstone's encoding. A tombstone is the positive record that a key is
//! gone, which a shred's proof and every refusal to rewrap or re-provision
//! the key stand on, so no other bytes may read as one.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `key_row_decode` fuzz target includes this file by path and
//! calls [`key_row_decode`], and `fuzz_seeds.rs` replays the committed seeds
//! and their near misses through it. It answers `Err` naming the rule an
//! input broke; a panic in the decoder is a broken rule too.

#![allow(dead_code)]

use engram_crypto::KeyRow;

/// What the target made of its input, for the seed suite to hold each seed
/// to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// It decoded as a live key's row.
    pub live: bool,
    /// It decoded as a tombstone.
    pub destroyed: bool,
}

/// The input is a row's value, as a durable key table stores it.
pub fn key_row_decode(data: &[u8]) -> Result<Outcome, String> {
    let Some(row) = KeyRow::decode(data) else {
        return Ok(Outcome::default());
    };
    if let KeyRow::Destroyed { destroyed_at_ms } = row {
        let tombstone = KeyRow::Destroyed { destroyed_at_ms }.encode();
        if data != tombstone.as_slice() {
            return Err(format!(
                "{} bytes that are not a tombstone decoded as a key destroyed at {destroyed_at_ms}",
                data.len()
            ));
        }
    }
    if row.encode() != data {
        return Err(format!("a key row that decodes encodes to other bytes: {row:?}"));
    }
    Ok(Outcome {
        live: matches!(row, KeyRow::Live { .. }),
        destroyed: matches!(row, KeyRow::Destroyed { .. }),
    })
}
