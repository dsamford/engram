//! A sealed index sidecar, as a store that seals adopts one at boot: what
//! follows the file's magic, the sealed set it claims, that set's parts and
//! the envelope bound to its name, that set and those parts, opened through
//! `AtRest::open_sidecar` under a key ring made from a constant seed. Its
//! bytes may be anything: it must be refused — never a panic — and never
//! opened as another graph's: under another graph's name or key, under
//! another token's name, or through a key view that does not name its
//! graph; nor as written over another set or other parts.
//!
//! The rules are `crates/engram-store/tests/support/decoders.rs`, which this
//! includes. Seeds: `corpus/sealed_sidecar_open/*.seed`, sidecars the store
//! sealed under the same ring, which a fuzzer could not forge, written by
//! `write_the_store_fuzz_seeds` in `crates/engram-store/tests/fuzz_seeds.rs`;
//! a crash becomes a case in `crates/engram-store/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-store/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::sealed_sidecar_open(data) {
        panic!("{why}");
    }
});
