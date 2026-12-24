//! A record, as the graph reads one from a value: `Record::decode`,
//! `Record::decode_projected`, the borrowed `RecordWalk` and `get_property`.
//! A value read back from disk may be anything, so each must refuse rather
//! than panic, and they must agree: what the full decode takes the projected
//! one takes with the asked-for properties exactly, and it encodes back to a
//! record that decodes the same.
//!
//! The input's first byte picks which properties the projected decode asks
//! for. The rules are `crates/engram-store/tests/support/decoders.rs`, which
//! this includes. Seeds: `corpus/record_decode/*.seed`, written by
//! `write_the_store_fuzz_seeds` in `crates/engram-store/tests/fuzz_seeds.rs`;
//! a crash becomes a case in `crates/engram-store/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-store/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::record_decode(data) {
        panic!("{why}");
    }
});
