//! Crafted on-disk bytes the store must refuse by name, never panic on: the
//! inputs the fuzz lane's store targets found (`fuzz/fuzz_targets`), each
//! replayed through its target's own rules (`support/decoders.rs`) and
//! through the reader it crashed.
//!
//! Every input here is one a writer without keys can make in a store that
//! does not seal: the log's chain and such a store's segment hashes are
//! unkeyed, so whoever can write the file can recompute them, and the
//! decoders behind them read whatever that writer chose.

use std::path::Path;

#[path = "support/decoders.rs"]
mod decoders;

use decoders::{ANCHORED, REHASH, Scratch};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::paged::{BlockCache, PagedSegment};
use engram_store::{Store, StoredValue, sst};

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// One key's chain as a block holds it, claiming `versions` versions and
/// holding one: `k`, written at `ts`, holding `v`.
fn entry(versions: u64, ts: u64) -> Vec<u8> {
    let mut e = Vec::new();
    put_varint(&mut e, 1);
    e.push(b'k');
    put_varint(&mut e, versions);
    e.extend_from_slice(&ts.to_le_bytes());
    e.push(0b001);
    put_varint(&mut e, 1);
    e.push(b'v');
    e
}

/// A format 5 segment of one data block, `payload`, at offset 0, written as a
/// store that does not seal writes one — every hash recomputed — whose index
/// says it holds `blocks` blocks and names the first `len` bytes long, and
/// whose footer numbers it 1 and says its newest version was committed at 1.
fn crafted(payload: &[u8], blocks: u64, len: u64) -> Vec<u8> {
    crafted_counting(payload, blocks, len, 1, 1)
}

/// [`crafted`], with its footer numbering it `seq` and saying its newest
/// version was committed at `max_commit_ts`.
fn crafted_counting(payload: &[u8], blocks: u64, len: u64, seq: u64, max_commit_ts: u64) -> Vec<u8> {
    let mut file = payload.to_vec();
    file.extend_from_slice(&[0; 32]);
    let index_offset = file.len() as u64;
    let mut index = Vec::new();
    put_varint(&mut index, blocks);
    put_varint(&mut index, 1);
    index.push(b'k');
    index.extend_from_slice(&0u64.to_le_bytes());
    index.extend_from_slice(&len.to_le_bytes());
    // The segment's maximum key.
    put_varint(&mut index, 1);
    index.push(b'k');
    file.extend_from_slice(&index);
    // index_offset, index_len, seq, entry_count, max_commit_ts, tombstones,
    // versions; the index's hash, the flags, the format version, the magic and
    // the footer's hash.
    for field in [index_offset, index.len() as u64, seq, 1, max_commit_ts, 0, 1] {
        file.extend_from_slice(&field.to_le_bytes());
    }
    file.extend_from_slice(&[0; 32]);
    file.extend_from_slice(&0u32.to_le_bytes());
    file.extend_from_slice(&5u32.to_le_bytes());
    file.extend_from_slice(b"ENGRSEG1");
    file.extend_from_slice(&[0; 32]);
    decoders::rehash_segment(&file)
}

/// `file` read whole and paged: `Err` from each, by name.
fn refused_both_ways(file: &[u8]) -> (String, String) {
    let whole = sst::read_segment(file).map(|_| ()).expect_err("read whole, the crafted segment decoded");
    let dir = Scratch::new("hostile-paged");
    let path = dir.path().join("seg-1.seg");
    std::fs::write(&path, file).expect("write");
    let paged = PagedSegment::open_with(&path, BlockCache::new(1 << 20), None)
        .map_err(|e| e.to_string())
        .and_then(|s| s.to_resident().map(|_| ()).map_err(|e| e.to_string()))
        .expect_err("read paged, the crafted segment decoded");
    (whole.to_string(), paged)
}

/// A segment whose index or block claims more than its bytes hold: the
/// index claiming 2^62 blocks, a block's chain claiming 2^62 versions, and
/// a block 2^63 bytes long. Each count and length was taken as the size of
/// an allocation before a byte behind it was read — a capacity overflow, a
/// panic, read whole or paged — and a length a little shorter than that, an
/// allocation the process cannot make, which aborts it. And a block holding
/// a version newer than the newest its footer names: a store opened from the
/// file advances its clock past the footer's, so its next commit would sort
/// before that version; it decoded, and wrote back to a file the reader
/// refused. Each is refused by name, as a truncated or corrupt file; and the
/// same file holding what it claims decodes.
#[test]
fn a_crafted_segment_is_refused_never_a_panic() {
    let sane = entry(1, 1);
    let control = crafted(&sane, 1, sane.len() as u64);
    assert_eq!(sst::read_segment(&control).expect("the control decodes").len(), 1);
    assert!(decoders::paged_decode(&[&[0u8][..], &control].concat()).expect("its rules").plain);

    let many_blocks = crafted(&sane, 1 << 62, sane.len() as u64);
    let (whole, paged) = refused_both_ways(&many_blocks);
    assert!(whole.contains("truncated") && paged.contains("truncated"), "{whole}; {paged}");

    let many_versions = entry(1 << 62, 1);
    let many_versions = crafted(&many_versions, 1, many_versions.len() as u64);
    let (whole, paged) = refused_both_ways(&many_versions);
    assert!(whole.contains("truncated") && paged.contains("truncated"), "{whole}; {paged}");

    let newer = entry(1, 5);
    let newer = crafted(&newer, 1, newer.len() as u64);
    let (whole, paged) = refused_both_ways(&newer);
    assert!(whole.contains("newest its footer names") && paged.contains("newest its footer names"), "{whole}; {paged}");

    for len in [1u64 << 63, 1 << 40] {
        let (whole, paged) = refused_both_ways(&crafted(&sane, 1, len));
        assert!(whole.contains("data block") && paged.contains("data block"), "{len}: {whole}; {paged}");
    }

    // And through the targets' own rules, with their re-hash.
    for file in [&many_blocks, &many_versions, &newer, &crafted(&sane, 1, 1 << 63)] {
        let input = [&[REHASH][..], file].concat();
        assert_eq!(decoders::segment_decode(&input).expect("its rules"), decoders::Outcome::default());
        assert_eq!(decoders::paged_decode(&input).expect("its rules"), decoders::Outcome::default());
    }
}

/// A segment whose footer counts past any a store reaches: its newest
/// version committed at the last timestamp a `u64` holds, or at the limit
/// the log's counters share, or the segment numbered there. A paged
/// directory's open advances the store's clock past the newest version its
/// segments hold, which was arithmetic past the end of a `u64` — a panic in
/// a build that checks, a clock wrapped to zero in one that does not — and a
/// segment numbered at the end of the range leaves no number past it for the
/// next one the store writes. Each is refused by name, as a paged
/// directory's segment, read whole and read paged.
#[test]
fn a_segment_whose_footer_counts_past_any_a_store_reaches_is_refused() {
    let sane = entry(1, 1);
    let limit = engram_log::COUNTER_LIMIT;
    for (seq, max_commit_ts) in [(1, u64::MAX), (1, limit), (u64::MAX, 1), (limit, 1)] {
        let file = crafted_counting(&sane, 1, sane.len() as u64, seq, max_commit_ts);
        let what = format!("numbered {seq}, newest version at {max_commit_ts}");
        let dir = Scratch::new("hostile-counted");
        std::fs::write(dir.path().join("seg-1.seg"), &file).expect("write");
        let opened = Store::open_paged_dir(dir.path(), 1 << 20).map(|_| ()).expect_err(&format!("{what}: opened"));
        let (whole, paged) = refused_both_ways(&file);
        for refused in [opened.to_string(), whole, paged] {
            assert!(refused.contains("past any a store reaches"), "{what}: {refused}");
        }
        let input = [&[REHASH][..], &file].concat();
        assert_eq!(decoders::segment_decode(&input).expect("its rules"), decoders::Outcome::default());
        assert_eq!(decoders::paged_decode(&input).expect("its rules"), decoders::Outcome::default());
    }
}

/// A paged directory holding, beside a segment a store wrote, a file whose
/// name numbers it past any segment a store writes: a full compaction's
/// output at the limit the log's counters share, and a spill's or a full
/// compaction's at the last `u64`. A full compaction's output supersedes
/// every segment numbered below it, so the open removed every real segment
/// from the directory and only then refused the file by its name. Each is
/// refused by name before anything is removed; the real segment is still
/// there, and opens once the crafted file is gone.
#[test]
fn a_segment_named_past_any_a_store_writes_is_refused_and_removes_nothing() {
    let sane = entry(1, 1);
    let real = crafted(&sane, 1, sane.len() as u64);
    let limit = engram_log::COUNTER_LIMIT;
    for name in [format!("seg-{limit}-full.seg"), format!("seg-{}.seg", u64::MAX), format!("seg-{}-full.seg", u64::MAX)] {
        let dir = Scratch::new("hostile-named");
        let kept = dir.path().join("seg-1.seg");
        std::fs::write(&kept, &real).expect("write");
        std::fs::write(dir.path().join(&name), &real).expect("write");
        let refused = Store::open_paged_dir(dir.path(), 1 << 20).map(|_| ()).expect_err(&format!("{name}: opened"));
        let refused = refused.to_string();
        assert!(refused.contains(&name) && refused.contains("numbered past any a store writes"), "{name}: {refused}");
        let still = std::fs::read(&kept).ok();
        assert!(still.as_ref() == Some(&real), "{name}: the open removed a segment a store wrote");
        std::fs::remove_file(dir.path().join(&name)).expect("remove the crafted file");
        Store::open_paged_dir(dir.path(), 1 << 20).map(|_| ()).expect("the directory opens as it was");
    }
}

fn node() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(0),
    }
}

/// A log of `n` records a store wrote, to its logical end.
fn a_log(dir: &Path, n: u8) -> Vec<u8> {
    let wal = dir.join("written.wal");
    {
        let store = Store::open_wal(&wal).expect("open");
        for i in 0..n {
            store.put(&node(), &[i], StoredValue::Plain(vec![i])).expect("put");
        }
    }
    let end = engram_log::Wal::logical_len(&wal).expect("a log") as usize;
    std::fs::read(&wal).expect("read")[..end].to_vec()
}

/// Where record `i` of `log` starts.
fn record(log: &[u8], i: usize) -> usize {
    let mut at = engram_log::WAL_HEADER_LEN;
    for _ in 0..i {
        let len_at = at + 8 + engram_log::HEADER_LEN;
        let len = u32::from_be_bytes(log[len_at..len_at + 4].try_into().expect("4")) as usize;
        at = len_at + 4 + len + 32;
    }
    at
}

/// A log whose chain holds, crafted where the store's clock or the log's
/// sequence has no room left: a record committed at the last timestamp
/// there is, after which the store's clock would have to pass it; and a
/// rotated log whose first record carries the last sequence number there
/// is, after which no record can follow it. Each was arithmetic past the
/// end of a `u64` at the open — a panic in a build that checks, a clock or
/// a sequence wrapped to zero in one that does not. Each is refused by
/// name, with keys and without.
#[test]
fn a_crafted_log_is_refused_never_a_panic() {
    let dir = Scratch::new("hostile-log");
    let mut late = a_log(dir.path(), 2);
    // The second record's commit timestamp: its header's last eight bytes.
    let ts = record(&late, 1) + 8 + 14;
    late[ts..ts + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    let late = decoders::rechain(&late);
    let wal = dir.path().join("late.wal");
    std::fs::write(&wal, &late).expect("write");
    let refused = Store::open_wal(&wal).map(|_| ()).expect_err("a log committed at the last timestamp opened");
    assert!(refused.to_string().contains("timestamp"), "{refused}");

    let mut last = a_log(dir.path(), 2);
    // The header's first sequence, and the first record's.
    last[12..20].copy_from_slice(&u64::MAX.to_be_bytes());
    let first = record(&last, 0);
    last[first..first + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    let last = decoders::rechain(&last);
    let paged = dir.path().join("paged");
    std::fs::create_dir_all(&paged).expect("a directory");
    let wal = paged.join("engram.wal");
    std::fs::write(&wal, &last).expect("write");
    let refused = Store::open_paged_dir_with_wal(&paged, 1 << 20, &wal)
        .map(|_| ())
        .expect_err("a log at the last sequence number opened");
    assert!(refused.to_string().contains("sequence"), "{refused}");

    // And through the target's own rules, with keys and without.
    for (mode, file) in [(REHASH, &late), (REHASH | ANCHORED, &last)] {
        let input = [&[mode][..], file].concat();
        assert_eq!(decoders::wal_replay(&input).expect("its rules"), decoders::Outcome::default());
    }
}

/// A log whose last two commits were each cut short: records whose header
/// says more of their commit follows, and nothing of it does. A crash cuts at
/// most one commit short, so a file never ends so unless it was written so or
/// damaged; the fuzzer wrote one. Only the last cut commit was dropped, so
/// the one before it — half a transaction — was replayed by a paged
/// directory's open and dropped again by the next, and a whole history's
/// open, which dropped it, kept it in the file, where the next write landed
/// after it and the open after that replayed it. Neither commit is replayed
/// now, by any open, before or after a write.
#[test]
fn a_log_ending_in_two_cut_commits_replays_neither() {
    let dir = Scratch::new("hostile-cut");
    let mut log = a_log(dir.path(), 3);
    // The op byte of the second and third records: they say their commits
    // continue.
    for i in [1, 2] {
        let op = record(&log, i) + 8 + 13;
        log[op] |= 0x80;
    }
    let log = decoders::rechain(&log);

    let paged = dir.path().join("paged");
    std::fs::create_dir_all(&paged).expect("a directory");
    let wal = paged.join("engram.wal");
    std::fs::write(&wal, &log).expect("write");
    for open in ["the first", "the next"] {
        let (store, _) = Store::open_paged_dir_with_wal(&paged, 1 << 20, &wal).expect("opens");
        assert_eq!(store.get(&node(), &[0]), Some(vec![0]), "{open} open");
        assert_eq!(store.get(&node(), &[1]), None, "{open} open replayed half a commit");
        assert_eq!(store.log_len(), 1, "{open} open");
    }

    let wal = dir.path().join("whole.wal");
    std::fs::write(&wal, &log).expect("write");
    {
        let store = Store::open_wal(&wal).expect("opens");
        assert_eq!(store.get(&node(), &[1]), None, "the open replayed half a commit");
        store.put(&node(), &[9], StoredValue::Plain(vec![9])).expect("a write after it");
    }
    let store = Store::open_wal(&wal).expect("opens again");
    assert_eq!(store.get(&node(), &[9]), Some(vec![9]));
    assert_eq!(store.get(&node(), &[1]), None, "a write after a cut commit made it replay");

    let input = [&[REHASH | ANCHORED][..], &log].concat();
    assert!(decoders::wal_replay(&input).expect("its rules").plain);
}

/// What the bounded run of every fuzz target found in `range_index_decode`
/// (ledger L-332): a range index sidecar whose entry count is past any its
/// bytes could hold panicked the reader at `Vec::with_capacity` (capacity
/// overflow) — a plain store's index is adopted at open, so a crafted file
/// stopped the boot. Its BLAKE3 is no barrier: it is unkeyed, so whoever can
/// write the file recomputes it, and the fuzzer read it off the comparison.
/// Such a file, and the one the fuzzer wrote, are refused.
#[test]
fn a_range_index_sidecar_counting_past_its_bytes_is_refused_never_a_panic() {
    let def = engram_store::IndexDef::new(7, engram_store::record::PropertyId(7));
    let hashed = |body: Vec<u8>| [body.clone(), blake3::hash(&body).as_bytes().to_vec()].concat();
    let mut counted = b"ENGRIDX2".to_vec();
    counted.extend_from_slice(&106u64.to_le_bytes()); // as of
    counted.extend_from_slice(&0u64.to_le_bytes()); // unindexable
    for n in [0x2525_2525_2525_2525u64, u64::MAX, 1 << 40] {
        let mut body = counted.clone();
        body.extend_from_slice(&n.to_le_bytes());
        body.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0]);
        assert!(
            engram_store::RangeIndex::from_bytes(&hashed(body), def.clone()).is_none(),
            "a sidecar counting {n:#x} entries was adopted"
        );
    }
    // The fuzzer's own input, byte for byte.
    let found: [u8; 97] = [
        0x45, 0x4e, 0x47, 0x52, 0x49, 0x44, 0x58, 0x32, 0x6a, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x9, 0x0, 0x25,
        0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x0, 0x25, 0x25, 0x25, 0x25,
        0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x0, 0x0, 0x0, 0x0, 0x0,
        0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0xc8, 0xbf, 0x9, 0x71, 0x81, 0xce, 0x6e, 0xab, 0xbd, 0x95, 0xb2,
        0xa7, 0x54, 0x71, 0x74, 0xe9, 0x1d, 0xcc, 0xdc, 0x4b, 0xba, 0xde, 0xed, 0x72, 0xc5, 0x8d, 0x5a, 0xac, 0x63,
        0x69, 0xe9, 0x11,
    ];
    assert!(engram_store::RangeIndex::from_bytes(&found, def).is_none());
}

/// A range index sidecar's entries are read in the order the file holds
/// them, and the index it loads answers range lookups and membership by
/// that order (`Base::from_sorted`, `sorted_holds`). The reader trusted it
/// on the grounds that a tampered file with a valid hash could not occur,
/// and its BLAKE3 is unkeyed: whoever can write the file writes its
/// entries out of order under a hash that verifies, as the fuzzer derived
/// valid hashes itself (ledger L-332). Adopted, such a file answered a
/// plain store's lookups wrongly. A sidecar whose entries are out of order,
/// or that holds one pair twice, is refused, and one in order loads (ledger
/// L-1613).
#[test]
fn a_range_index_sidecar_whose_entries_are_out_of_order_is_refused() {
    let def = engram_store::IndexDef::new(7, engram_store::record::PropertyId(7));
    // One entry as the writer lays it out: an integer key, then its body.
    let entry = |key: i64, body: &[u8]| {
        let mut e = vec![0u8];
        e.extend_from_slice(&key.to_le_bytes());
        e.extend_from_slice(&(body.len() as u64).to_le_bytes());
        e.extend_from_slice(body);
        e
    };
    let file = |entries: &[Vec<u8>]| {
        let mut body = b"ENGRIDX2".to_vec();
        body.extend_from_slice(&106u64.to_le_bytes()); // as of
        body.extend_from_slice(&0u64.to_le_bytes()); // unindexable
        body.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for e in entries {
            body.extend_from_slice(e);
        }
        let hash = blake3::hash(&body);
        [body, hash.as_bytes().to_vec()].concat()
    };
    let in_order = file(&[entry(3, b"a"), entry(3, b"b"), entry(5, b"a")]);
    assert!(
        engram_store::RangeIndex::from_bytes(&in_order, def.clone()).is_some(),
        "a sidecar in order was refused"
    );
    for (what, entries) in [
        ("its keys descending", vec![entry(5, b"a"), entry(3, b"a")]),
        ("one key's bodies descending", vec![entry(3, b"b"), entry(3, b"a")]),
        ("one pair held twice", vec![entry(3, b"a"), entry(3, b"a")]),
        ("its last entry below the rest", vec![entry(3, b"a"), entry(5, b"a"), entry(4, b"a")]),
    ] {
        assert!(
            engram_store::RangeIndex::from_bytes(&file(&entries), def.clone()).is_none(),
            "a sidecar with {what}, its hash valid, was adopted: its lookups would answer by an order it does not have"
        );
    }
}

/// A range index sidecar that loads is one the writer could have written:
/// it re-encodes byte for byte (ledger L-1714). The reader stopped at its
/// last entry and never asked whether bytes were left before the hash, so a
/// file with more after its entries, under a hash that verifies — its BLAKE3
/// is unkeyed, so whoever writes the file writes the hash — was adopted, and
/// written back without them. Such a file is refused; one the writer wrote,
/// with an entry of every key class, an empty body and an empty string
/// among them, and one with no entries, load and write themselves back.
#[test]
fn a_range_index_sidecar_that_loads_writes_itself_back_byte_for_byte() {
    use engram_store::{IndexKey, RangeIndex};
    let def = engram_store::IndexDef::new(7, engram_store::record::PropertyId(7));
    let keys = [
        IndexKey::Int(-3),
        IndexKey::Float(2.5),
        IndexKey::Str(Vec::new()),
        IndexKey::Str(b"a key".to_vec()),
        IndexKey::Date(19_000),
        IndexKey::Time(3_600, -7_200),
        IndexKey::LocalTime(60),
        IndexKey::DateTime(1_700_000_000, 5),
        IndexKey::datetime(1_700_000_000, 5, 3_600, None),
        IndexKey::datetime(1_700_000_000, 5, 3_600, Some("Europe/Paris")),
        IndexKey::LocalDateTime(1_700_000_000, 999_999_999),
    ];
    let entries: Vec<(IndexKey, Vec<u8>)> =
        keys.iter().enumerate().map(|(n, k)| (k.clone(), if n == 2 { Vec::new() } else { vec![n as u8; n] })).collect();
    for written in [entries, Vec::new()] {
        let bytes = RangeIndex::from_entries(def.clone(), 106, written, 2).to_bytes();
        let loaded = RangeIndex::from_bytes(&bytes, def.clone()).expect("a sidecar the writer wrote loads");
        assert_eq!(loaded.to_bytes(), bytes, "a sidecar the writer wrote did not write itself back byte for byte");

        let body = &bytes[..bytes.len() - 32];
        let padded = [body, &[0, 1, 2][..]].concat();
        let file = [padded.clone(), blake3::hash(&padded).as_bytes().to_vec()].concat();
        if let Some(adopted) = RangeIndex::from_bytes(&file, def.clone()) {
            panic!(
                "a sidecar with three bytes after its entries, its hash valid, was adopted, and writes back {} \
                 bytes of its {}",
                adopted.to_bytes().len(),
                file.len()
            );
        }
    }
}

/// The other finding of that run, in `sealed_sidecar_open`, was the
/// target's rule and not the store: a sidecar whose claimed set was changed
/// in one bit is refused under the set it claims, as a store refuses it, and
/// still opens under the set it was written over — which the rule, asking
/// whether it opens under `set ^ 1`, took for a sidecar opened as written
/// over another set. It is refused, and the rule holds: a sidecar may open
/// over no set but the one it claims only when it opens over that one. Its
/// parts are then not the set's, which refuses it before anything is opened.
#[test]
fn a_sealed_sidecar_claiming_a_set_it_was_not_written_over_is_refused() {
    let seed = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/sealed_sidecar_open/a-range-index.seed"),
    )
    .expect("the committed seed");
    assert!(decoders::sealed_sidecar_open(&seed).expect("its rules").keyed, "the seed itself opens");
    let mut claimed = seed;
    claimed[0] ^= 1;
    let got = decoders::sealed_sidecar_open(&claimed).expect("its rules: refused, opened over no other set");
    assert!(!got.keyed, "a sidecar opened over a set it was not written over");
}

/// A log cut back to its header, the header's anchor naming sequence 0 and a
/// chain head that is not the chain's beginning. The file's chain was
/// verified from the header's head, and the store's log started from
/// genesis, which a header at sequence 0 was taken to mean whatever it
/// named: the open took the file, a write after it was acknowledged and
/// synced, and the next open cut that write as a torn tail — every write
/// after the open lost. A damaged or crafted header is refused by name,
/// through either open, and through the target's own rules, which now
/// write after the open and hold the reopen to keeping the write.
#[test]
fn a_log_header_at_sequence_zero_naming_another_head_is_refused_by_name() {
    let dir = Scratch::new("hostile-anchor");
    let mut log = a_log(dir.path(), 1);
    log.truncate(engram_log::WAL_HEADER_LEN);
    // The header's prev_hash: bytes 20..52, after magic, version and first
    // sequence.
    log[20..52].copy_from_slice(&[0xAB; 32]);
    let wal = dir.path().join("whole.wal");
    std::fs::write(&wal, &log).expect("write");
    let refused = Store::open_wal(&wal).map(|_| ()).expect_err("a header naming another chain's head opened");
    assert!(refused.to_string().contains("sequence 0"), "refused by name: {refused}");
    let paged = dir.path().join("paged");
    std::fs::create_dir_all(&paged).expect("a directory");
    let wal = paged.join("engram.wal");
    std::fs::write(&wal, &log).expect("write");
    let refused = Store::open_paged_dir_with_wal(&paged, 1 << 20, &wal)
        .map(|_| ())
        .expect_err("a header naming another chain's head opened");
    assert!(refused.to_string().contains("sequence 0"), "refused by name: {refused}");
    for mode in [0, ANCHORED] {
        let input = [&[mode][..], &log].concat();
        assert_eq!(decoders::wal_replay(&input).expect("its rules"), decoders::Outcome::default(), "mode {mode}");
    }
}
