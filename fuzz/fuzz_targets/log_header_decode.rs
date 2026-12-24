//! A log record's routing header, as replay, a replica and a change feed decode
//! it (`engram_log::RoutingHeader::decode`). It is read from a file or a
//! stream, so its bytes may be anything: refused rather than a panic, and what
//! decodes must encode back to the same bytes — an op is the instruction a
//! replayer executes, so a header that decodes as other than it was written
//! would replay as another write.
//!
//! The rules are `crates/engram-store/tests/support/decoders.rs`, which this
//! includes. Seeds: `corpus/log_header_decode/*.seed`, the headers of a log a
//! store wrote, written by `write_the_store_fuzz_seeds` in
//! `crates/engram-store/tests/fuzz_seeds.rs`; a crash becomes a case in
//! `crates/engram-store/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-store/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::log_header_decode(data) {
        panic!("{why}");
    }
});
