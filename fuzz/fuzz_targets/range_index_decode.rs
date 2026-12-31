//! A persisted range index, as read back from `idx-<realm><ns>-<token>.idx` at
//! open. The file is on disk, so its bytes are only as trustworthy as the disk:
//! a corrupt or crafted sidecar must be REFUSED (a rebuild), never trusted and
//! never a panic at open. Every length read must be checked against bytes that
//! exist.
//!
//! Seeds: `corpus/range_index_decode/*.seed`, sidecars `RangeIndex::to_bytes`
//! wrote, written by `write_the_range_index_fuzz_seeds` in
//! `crates/engram-store/tests/range_index_fuzz_seeds.rs`; a crash becomes a
//! case in `crates/engram-store/tests/hostile.rs`.
#![no_main]

use engram_store::{IndexDef, RangeIndex};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let def = IndexDef::new(7, engram_store::record::PropertyId(7));
    let rewritten = def.clone();
    if let Some(idx) = RangeIndex::from_bytes(data, def) {
        // Whatever decodes is what the encoder writes: a sidecar of today's
        // format (v5) that loads writes itself back byte for byte (ledger
        // L-1714), so a decoder that accepts a layout the encoder never
        // writes — entries out of order, bytes past the last, a zoned
        // datetime's key that is a plain one's — fails here, not only one
        // that panics. A v1 file loads only when it skipped nothing and a
        // v2 file only when it holds no time and no datetime (ledger
        // L-2254); each, and a v3 or v4 file, is written back as v5, which loads and
        // writes itself back in turn.
        let again = idx.to_bytes();
        if data.starts_with(b"ENGRIDX5") {
            assert_eq!(again, data, "a v5 sidecar that loads does not write itself back byte for byte");
        } else {
            let back = RangeIndex::from_bytes(&again, rewritten).expect("an earlier sidecar's v5 rewrite loads");
            assert_eq!(back.to_bytes(), again, "an earlier sidecar's v5 rewrite does not write itself back");
        }
    }
});
