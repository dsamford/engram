//! The key encoding's decoders (`engram_key`): a variable-length component,
//! the fixed prefix, the inverted commit timestamp, and a whole key split
//! into the three. Every key the store reads back, from its log, its
//! segments and its indexes, goes through them: an input is refused or
//! decoded — never a panic — no decoder says it consumed more than it was
//! given, and what decodes encodes back to the bytes it was read from.
//!
//! The rules are `crates/engram-key/tests/support/codecs.rs`, which this
//! includes. Seeds: `corpus/key_codecs/*.seed`, keys and components as the
//! encoders write them, written by `write_the_key_codec_fuzz_seeds` in
//! `crates/engram-key/tests/fuzz_seeds.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-key/tests/support/codecs.rs"]
mod codecs;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = codecs::key_codecs(data) {
        panic!("{why}");
    }
});
