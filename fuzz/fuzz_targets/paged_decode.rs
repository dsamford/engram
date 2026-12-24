//! A segment file, opened as a paged store opens one — its footer and index
//! read from the file, each block read, verified and decoded through the block
//! cache — without keys and with a store's keys. A crafted or corrupt file
//! must be refused — never a panic, and never an allocation the file cannot
//! hold — and where the resident reader decodes it too, the two must read the
//! same segment. What a writer without keys re-hashed must never open with
//! them.
//!
//! The input's first byte says whether to recompute every unkeyed hash first.
//! The rules are `crates/engram-store/tests/support/decoders.rs`, which this
//! includes. Seeds: `corpus/paged_decode/*.seed`, segments stores spilled,
//! written by `write_the_store_fuzz_seeds` in
//! `crates/engram-store/tests/fuzz_seeds.rs`; a crash becomes a case in
//! `crates/engram-store/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-store/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::paged_decode(data) {
        panic!("{why}");
    }
});
