//! WHAT LORE MAIN 522 AND BEFORE SEALED STILL OPENS WITH ITS KEYS, AND IS
//! REFUSED WITHOUT THEM (ledger L-2613).
//!
//! L-2613 changed where a key ring's sealer starts its counter, and with it
//! the bytes of six committed seeds: the `wal_replay` target's two sealed
//! logs, a whole history and a paged directory's log rotated behind a spill;
//! the sealed segment the `segment_decode` and `paged_decode` targets share,
//! one file read by both; and the `sealed_sidecar_open` target's two sealed
//! range index sidecars, one of them empty. The seeds are written again as
//! the store writes now (`fuzz_seeds.rs`). What Lore main 522 and every
//! revision before it wrote is kept here byte for byte, in `tests/fixtures/`:
//! a store that sealed with an older revision opens with a newer one. Each
//! is opened through its target's own rules (`support/decoders.rs`): with
//! the seeded key ring it opens, and without keys, as a store that does not
//! seal, it is refused.

#[path = "support/decoders.rs"]
mod decoders;

use decoders::Outcome;

/// A target's rules, which open a fixture without keys and with them.
type Target = fn(&[u8]) -> Result<Outcome, String>;

/// Each fixture as Lore main 522 and before wrote it, and each target that
/// opens it: its file name under `tests/fixtures/`, its length and its
/// FNV-1a hash ([`fnv1a`]), the target's name, and its rules.
const WRITTEN_BY_MAIN_522: [(&str, usize, u64, &str, Target); 6] = [
    ("sealed-log-main-522.seed", 3_216, 0xd21e_6c8e_0e9e_a80a, "wal_replay", decoders::wal_replay),
    ("rotated-sealed-log-main-522.seed", 1_583, 0xda91_b564_994c_a3f2, "wal_replay", decoders::wal_replay),
    ("sealed-segment-main-522.seed", 20_302, 0x0980_43db_cdcb_f3ca, "segment_decode", decoders::segment_decode),
    ("sealed-segment-main-522.seed", 20_302, 0x0980_43db_cdcb_f3ca, "paged_decode", decoders::paged_decode),
    ("range-index-main-522.seed", 217, 0xf242_d190_bf56_46b9, "sealed_sidecar_open", decoders::sealed_sidecar_open),
    ("empty-range-index-main-522.seed", 142, 0x62c5_ce01_f70c_396d, "sealed_sidecar_open", decoders::sealed_sidecar_open),
];

/// The 64-bit FNV-1a hash of `bytes`: what pins a fixture to the bytes
/// main 522 wrote.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

#[test]
fn what_main_522_sealed_opens_with_its_keys_and_is_refused_without() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (name, len, hash, target, open) in WRITTEN_BY_MAIN_522 {
        let bytes = std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!((bytes.len(), fnv1a(&bytes)), (len, hash), "{name} is not what main 522 wrote");
        let opened = open(&bytes).unwrap_or_else(|e| panic!("{name}, through {target}: the target's rules: {e}"));
        assert!(opened.keyed, "{name}, through {target}: what main 522 sealed no longer opens with its keys");
        assert!(!opened.plain, "{name}, through {target}: what main 522 sealed opened without its keys");
    }
}
