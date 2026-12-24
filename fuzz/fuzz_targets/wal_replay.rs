//! The write-ahead log, as a store replays it at boot. It is a file on disk, so
//! its bytes may be anything, and its hash chain is unkeyed: whoever can write
//! the file can recompute it. Opened through the store's own replay, without
//! keys and with them, a corrupt or crafted log must be refused or trimmed to
//! what of it is whole — never a panic — and a log the store opened must open
//! again, over what that open left, as the same log. A store that seals
//! replays no record a keyed beacon does not cover: a log re-chained without
//! its keys opens there only cut back to what its beacons cover.
//!
//! The input's first byte says whether to recompute the chain first, as a
//! writer without keys would, and whether to open it as a paged directory's
//! log, which a checkpoint may have rotated. The rules are
//! `crates/engram-store/tests/support/decoders.rs`, which this includes.
//! Seeds: `corpus/wal_replay/*.seed`, logs stores wrote, written by
//! `write_the_store_fuzz_seeds` in `crates/engram-store/tests/fuzz_seeds.rs`;
//! a crash becomes a case in `crates/engram-store/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-store/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::wal_replay(data) {
        panic!("{why}");
    }
});
