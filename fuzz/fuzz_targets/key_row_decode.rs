//! A key table's row, as a durable table reads one back (`KeyRow::decode`):
//! a live key's wrapping, or the tombstone `Destroyed` stands on. A table's
//! bytes are only as trustworthy as its disk: a row is refused or decoded —
//! never a panic — what decodes encodes back to the same bytes, and a row
//! decodes as destroyed only from exactly a tombstone's encoding, so no
//! crafted or corrupt row reads as the positive record a shred's proof is.
//!
//! The rules are `crates/engram-crypto/tests/support/key_row.rs`, which this
//! includes. Seeds: `corpus/key_row_decode/*.seed`, the rows a key ring's
//! table holds — live, a namespace's, rewrapped, destroyed — written by
//! `write_the_key_row_fuzz_seeds` in `crates/engram-crypto/tests/fuzz_seeds.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-crypto/tests/support/key_row.rs"]
mod key_row;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = key_row::key_row_decode(data) {
        panic!("{why}");
    }
});
