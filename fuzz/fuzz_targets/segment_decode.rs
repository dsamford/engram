//! A segment file, read whole as a store reads one back (`sst::read_segment_with`),
//! without keys and with a store's keys. Every part of it a reader acts on is
//! hashed, and in a store that seals every hash is keyed: a crafted or corrupt
//! file must be refused — never a panic — and what decodes must write back to
//! a file that reads as the same segment. What a writer without keys
//! re-hashed must never decode with them.
//!
//! The input's first byte says whether to recompute every unkeyed hash first,
//! as a writer without keys can, so a mutation reaches the decoder behind
//! them. The rules are `crates/engram-store/tests/support/decoders.rs`, which
//! this includes. Seeds: `corpus/segment_decode/*.seed`, segments stores
//! spilled, written by `write_the_store_fuzz_seeds` in
//! `crates/engram-store/tests/fuzz_seeds.rs`; a crash becomes a case in
//! `crates/engram-store/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-store/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::segment_decode(data) {
        panic!("{why}");
    }
});
