//! The seeds the store's fuzz targets start from — `wal_replay`,
//! `segment_decode`, `paged_decode`, `record_decode`, `log_header_decode` and
//! `sealed_sidecar_open` — committed as `fuzz/corpus/<target>/*.seed`, and
//! the targets' own rules (`support/decoders.rs`) held over each of them.
//!
//! Every seed is a real encoding: a log a store wrote over a few commits, a
//! segment a store spilled, the records and headers a store writes, a
//! sidecar a store sealed. A fuzzer cannot forge a keyed hash or an AEAD
//! tag, so from no seed it never reaches what a sealed store reads past
//! them; from these it mutates logs, segments and sidecars that do. A store
//! clock that starts at one and a key ring from a seeded generator make the
//! writes deterministic, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "support/decoders.rs"]
mod decoders;

use decoders::{ANCHORED, NS, OTHER_NS, REALM, REHASH, SIDECAR_PARTS, SIDECAR_TOKEN, Scratch};
use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::Wal;
use engram_store::index::{IndexDef, IndexKey, RangeIndex};
use engram_store::{AtRest, PropertyId, Record, Store, StoredValue};

/// A seed: the target it is for, its file name without `.seed`, its bytes.
struct Seed {
    target: &'static str,
    name: &'static str,
    bytes: Vec<u8>,
}

/// The prefix of the graph `(realm, ns)`'s rows of `kind`.
fn prefix(realm: Realm, ns: Namespace, kind: Kind) -> KeyPrefix {
    KeyPrefix {
        realm,
        namespace: ns,
        kind,
        partition: Partition(0),
    }
}

/// Commits of every shape a log carries, to the graph `(realm, ns)`: a
/// value, a structural row's empty value, an overwrite, a delete, and a
/// transaction of three writes, whose first two say more of it follows.
fn commit(store: &Store, realm: Realm, ns: Namespace) {
    let (node, row) = (prefix(realm, ns, Kind::NODE), prefix(realm, ns, Kind::INDEX_ENTRY));
    store.put(&node, b"alice", StoredValue::Plain(b"name: alice".to_vec())).expect("a value");
    store.put(&row, b"Lalice", StoredValue::Plain(Vec::new())).expect("a structural row");
    store.put(&node, b"alice", StoredValue::Plain(b"name: alice, age: 30".to_vec())).expect("an overwrite");
    store.put(&node, b"bob", StoredValue::Plain(b"name: bob".to_vec())).expect("a value");
    store.delete(&node, b"bob");
    let mut tx = store.begin();
    tx.put(&node, b"carol", StoredValue::Plain(b"name: carol".to_vec())).expect("a write");
    tx.put(&row, b"Lcarol", StoredValue::Plain(Vec::new())).expect("a write");
    tx.put(&node, b"dave", StoredValue::Plain(b"name: dave".to_vec())).expect("a write");
    tx.commit().expect("a transaction");
}

/// The log at `path` up to its logical end: the zero-filled space a log
/// writes ahead of its end is no part of what it holds.
fn log_of(path: &Path) -> Vec<u8> {
    let end = Wal::logical_len(path).expect("a log") as usize;
    std::fs::read(path).expect("read the log")[..end].to_vec()
}

/// The one segment file in `dir`.
fn segment_in(dir: &Path) -> Vec<u8> {
    let segs: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read the directory")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    assert_eq!(segs.len(), 1, "one segment file: {segs:?}");
    std::fs::read(&segs[0]).expect("read the segment")
}

/// What a store writes, with keys or without.
struct Written {
    /// A whole history's log, two graphs' commits.
    log: Vec<u8>,
    /// A paged directory's log, rotated behind a spill.
    rotated: Vec<u8>,
    /// The segment that spill wrote: two data blocks.
    segment: Vec<u8>,
    /// Each distinct routing header the whole log's records carry.
    headers: Vec<[u8; engram_log::HEADER_LEN]>,
}

fn write(keys: Option<Arc<AtRest>>) -> Written {
    let dir = Scratch::new("store-seeds");
    let whole = dir.path().join("whole.wal");
    {
        let store = Store::open_wal_with(&whole, keys.clone()).expect("open a log");
        commit(&store, REALM, NS);
        commit(&store, REALM, OTHER_NS);
    }
    let mut headers = Vec::new();
    for e in Wal::read(&whole).expect("read the log back").1 {
        let h = e.header.encode();
        if !headers.contains(&h) {
            headers.push(h);
        }
    }
    let paged = dir.path().join("paged");
    std::fs::create_dir_all(&paged).expect("a paged directory");
    let wal = paged.join("engram.wal");
    {
        let (store, cache) =
            Store::open_paged_dir_with_wal_with(&paged, 1 << 20, &wal, keys).expect("open a paged directory");
        commit(&store, REALM, NS);
        // Enough rows that the spilled segment holds two data blocks.
        let node = prefix(REALM, NS, Kind::NODE);
        for i in 0..36u8 {
            store.put(&node, &[b'r', i], StoredValue::Plain(vec![i; 480])).expect("a row");
        }
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&paged, &cache).expect("spill");
        store.checkpoint_wal(upto.expect("a checkpoint boundary")).expect("checkpoint");
        commit(&store, REALM, OTHER_NS);
    }
    Written {
        log: log_of(&whole),
        rotated: log_of(&wal),
        segment: segment_in(&paged),
        headers,
    }
}

/// A tagged value of `tag` with `payload` after it, length-prefixed.
fn prefixed(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A tagged value of a fixed-width `tag`.
fn fixed(tag: Tag, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![tag.byte()];
    v.extend_from_slice(payload);
    v
}

/// Records of every value shape the skip rule walks: fixed-width,
/// length-prefixed, a packed list, a tag this build never assigned, and an
/// escaped one.
fn records() -> Vec<(&'static str, Record)> {
    let mut list = vec![Tag::LIST.byte()];
    list.extend_from_slice(&3u32.to_le_bytes());
    list.push(Tag::INT64.byte());
    for n in [1i64, 2, 3] {
        list.extend_from_slice(&n.to_le_bytes());
    }
    let mut escaped = vec![0xFF];
    escaped.extend_from_slice(&0x1234u16.to_le_bytes());
    escaped.extend_from_slice(&2u32.to_le_bytes());
    escaped.extend_from_slice(&[9, 9]);
    let mut every = Record::new();
    every.set(PropertyId(0), fixed(Tag::NULL, &[]));
    every.set(PropertyId(1), fixed(Tag::BOOL, &[1]));
    every.set(PropertyId(2), fixed(Tag::INT64, &42i64.to_le_bytes()));
    every.set(PropertyId(3), fixed(Tag::FLOAT64, &1.5f64.to_le_bytes()));
    every.set(PropertyId(4), prefixed(Tag::STRING.byte(), b"alice"));
    every.set(PropertyId(5), prefixed(Tag::BYTES.byte(), &[0, 1, 2]));
    every.set(PropertyId(6), list);
    every.set(PropertyId(7), fixed(Tag::POINT_2D, &[0; 20]));
    every.set(PropertyId(8), prefixed(0xE4, &[7, 7, 7]));
    every.set(PropertyId(9), escaped);
    every.set(PropertyId(300), prefixed(Tag::VECTOR_F32.byte(), &[0; 8]));
    let mut one = Record::new();
    one.set(PropertyId(1), prefixed(Tag::STRING.byte(), b"name"));
    vec![("a-record-of-every-shape", every), ("a-record-of-one-property", one), ("an-empty-record", Record::new())]
}

/// A real range index's sidecar, sealed by the store's own writer under
/// `keys` over the graph's sealed set of the parts [`SIDECAR_PARTS`], as
/// what follows the file's magic: the set, its parts, then the envelope
/// bound to the file's name, the set and the parts.
fn sidecar(keys: &AtRest, entries: &[i64]) -> Vec<u8> {
    let dir = Scratch::new("sidecar-seed");
    let entries = entries
        .iter()
        .map(|n| {
            let tagged = fixed(Tag::INT64, &n.to_le_bytes());
            (IndexKey::from_tagged(&tagged).expect("an index key"), n.to_be_bytes().to_vec())
        })
        .collect();
    let index = RangeIndex::from_entries(IndexDef::new(1, PropertyId(2)), 5, entries, 0);
    let bulk = Store::new().bulk_write();
    Store::write_index_sidecar(dir.path(), REALM, NS, SIDECAR_TOKEN, &index, &SIDECAR_PARTS, Some(keys), &bulk)
        .expect("write a sidecar");
    let file = std::fs::read(dir.path().join(decoders::sidecar_name(REALM, NS, SIDECAR_TOKEN))).expect("read it");
    file.strip_prefix(b"ENGRIDYQ".as_slice()).expect("a sealed sidecar").to_vec()
}

/// `sidecar`, one [`sidecar`] wrote of integers, with its index as the file of
/// an earlier `version` holds it, sealed under the same keys, name, set and
/// parts: what a store an earlier build wrote has. That file says nothing of a
/// zone table, for which today's has a byte 0 here.
fn sidecar_of_version(keys: &AtRest, sidecar: &[u8], version: u8) -> Vec<u8> {
    let head = 8 + 4 + 16 * SIDECAR_PARTS.len();
    let set = u64::from_le_bytes(sidecar[..8].try_into().expect("the set"));
    let bound = decoders::sealed_sidecar_binding(&decoders::sidecar_name(REALM, NS, SIDECAR_TOKEN), set, &SIDECAR_PARTS);
    let image = keys.open_sidecar(REALM, NS, &bound, &sidecar[head..]).expect("it opens").expect("its keys stand");
    assert_eq!((&image[..8], image[24]), (&b"ENGRIDX5"[..], 0));
    let mut earlier = [&b"ENGRIDX"[..], &[version], &image[8..24], &image[25..image.len() - 32]].concat();
    let hash = blake3::hash(&earlier);
    earlier.extend_from_slice(hash.as_bytes());
    let index = RangeIndex::from_bytes(&earlier, IndexDef::new(1, PropertyId(2))).expect("an earlier version's index is read");
    assert_eq!(index.len(), RangeIndex::from_bytes(&image, IndexDef::new(1, PropertyId(2))).expect("today's").len());
    let sealed = keys.seal_sidecar(REALM, NS, &bound, &earlier).expect("it is sealed");
    [&sidecar[..head], &sealed].concat()
}

/// `bytes` behind a first byte of `mode`.
fn moded(mode: u8, bytes: &[u8]) -> Vec<u8> {
    [&[mode], bytes].concat()
}

/// Every seed, written by stores of their own over a fresh ring.
fn seeds() -> Vec<Seed> {
    let keys = decoders::fresh_at_rest();
    let plain = write(None);
    let sealed = write(Some(Arc::clone(&keys)));
    let seed = |target, name, bytes| Seed { target, name, bytes };
    let mut out = vec![
        // A log is re-chained before it is read: a no-op on a log whose
        // chain holds, and what lets a mutation of it reach the replay.
        seed("wal_replay", "a-log", moded(REHASH, &plain.log)),
        seed("wal_replay", "a-sealed-log", moded(REHASH, &sealed.log)),
        seed("wal_replay", "a-rotated-log", moded(REHASH | ANCHORED, &plain.rotated)),
        seed("wal_replay", "a-rotated-sealed-log", moded(REHASH | ANCHORED, &sealed.rotated)),
        // A plain segment is re-hashed likewise; a sealed one is read as it
        // is, since a re-hash is what its keys refuse.
        seed("segment_decode", "a-segment", moded(REHASH, &plain.segment)),
        seed("segment_decode", "a-sealed-segment", moded(0, &sealed.segment)),
        seed("paged_decode", "a-segment", moded(REHASH, &plain.segment)),
        seed("paged_decode", "a-sealed-segment", moded(0, &sealed.segment)),
        seed("sealed_sidecar_open", "a-range-index", sidecar(&keys, &[1, 2, 3])),
        seed("sealed_sidecar_open", "an-empty-range-index", sidecar(&keys, &[])),
    ];
    let written = |name: &str| out.iter().find(|s| s.name == name).expect("a sidecar's seed").bytes.clone();
    let (some, none) = (written("a-range-index"), written("an-empty-range-index"));
    for (name, of, version) in [
        ("a-range-index-v3", &some, b'3'),
        ("an-empty-range-index-v3", &none, b'3'),
        ("a-range-index-v4", &some, b'4'),
        ("an-empty-range-index-v4", &none, b'4'),
    ] {
        out.push(seed("sealed_sidecar_open", name, sidecar_of_version(&keys, of, version)));
    }
    for (name, record) in records() {
        out.push(seed("record_decode", name, moded(0b0101_0101, &record.encode())));
    }
    let header_name = |h: &[u8; engram_log::HEADER_LEN]| {
        let h = engram_log::RoutingHeader::decode(h).expect("a header");
        match (engram_log::is_beacon(&h), h.op, h.continues, h.kind) {
            (true, ..) => "a-beacon",
            (_, engram_log::Op::Delete, ..) => "a-delete",
            (_, _, true, _) => "a-write-more-of-whose-commit-follows",
            (_, _, _, k) if k == Kind::INDEX_ENTRY => "a-structural-row",
            _ => "a-value",
        }
    };
    let mut named = BTreeSet::new();
    for h in plain.headers.iter().chain(&sealed.headers) {
        let name = header_name(h);
        if named.insert(name) {
            out.push(seed("log_header_decode", name, h.to_vec()));
        }
    }
    out
}

/// Where the fuzz lane is.
fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz")
}

/// The targets the seeds are for.
const TARGETS: [&str; 6] =
    ["wal_replay", "segment_decode", "paged_decode", "record_decode", "log_header_decode", "sealed_sidecar_open"];

/// The `.seed` files committed for `target`, by name.
fn committed(target: &str) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(fuzz_dir().join("corpus").join(target)) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds each target starts from are the ones written here, name for
/// name and byte for byte, and each target is the one that runs the rule of
/// its name. Otherwise the fuzzer would start from logs and segments nothing
/// here writes, or check another rule than the one this suite holds.
#[test]
fn the_committed_store_fuzz_seeds_are_the_ones_written_here() {
    let seeds = seeds();
    for target in TARGETS {
        let written: BTreeMap<String, Vec<u8>> =
            seeds.iter().filter(|s| s.target == target).map(|s| (s.name.to_string(), s.bytes.clone())).collect();
        assert!(!written.is_empty(), "no seed is written for {target}");
        let committed = committed(target);
        let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
        let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
        assert!(
            differ.is_empty(),
            "fuzz/corpus/{target} and the seeds written here disagree on {differ:?}; rewrite them with \
             `cargo test -p engram-store --test fuzz_seeds -- --ignored write_the_store_fuzz_seeds`"
        );
        let source = fuzz_dir().join("fuzz_targets").join(format!("{target}.rs"));
        let text = std::fs::read_to_string(&source).expect("the target's source");
        assert!(
            text.contains("crates/engram-store/tests/support/decoders.rs") && text.contains(&format!("decoders::{target}(")),
            "{} does not run decoders::{target}, the rule its seeds are held to here",
            source.display()
        );
    }
}

/// Every seed keeps its target's rules, and reaches what the target is for:
/// a log replays, without keys or with them as it was written; a segment
/// decodes, whole and paged; a record and a header decode; a sidecar opens.
/// A seed that is refused would leave the fuzzer starting from the refusal.
#[test]
fn every_store_fuzz_seed_keeps_its_rules_and_reaches_its_decoder() {
    for seed in seeds() {
        let what = format!("{}/{}", seed.target, seed.name);
        let sealed = seed.name.contains("sealed") || seed.target == "sealed_sidecar_open";
        let run = match seed.target {
            "wal_replay" => decoders::wal_replay,
            "segment_decode" => decoders::segment_decode,
            "paged_decode" => decoders::paged_decode,
            "record_decode" => decoders::record_decode,
            "log_header_decode" => decoders::log_header_decode,
            "sealed_sidecar_open" => decoders::sealed_sidecar_open,
            other => panic!("a seed for an unknown target {other}"),
        };
        let got = run(&seed.bytes).unwrap_or_else(|why| panic!("{what}: {why}"));
        let reached = match seed.target {
            // A sealed log's values are refused in the clear by nothing
            // without keys, which replays them as ciphertext it cannot read.
            "wal_replay" if sealed => got.keyed,
            "wal_replay" => got.plain,
            _ if sealed => got.keyed,
            _ => got.plain,
        };
        assert!(reached, "{what} was refused where it was written to be read: {got:?}");
    }
}

/// What a writer without keys changed and re-hashed reaches the decoders of
/// a store that does not seal — which is what lets a mutated seed reach them
/// — and never opens in a store that seals: a segment's value changed and
/// its hashes recomputed reads back changed without keys and is refused with
/// them, and a sealed log's record changed and its chain recomputed is
/// refused with the keys at its beacon.
#[test]
fn a_keyless_writers_rehash_reaches_a_plain_store_and_never_a_sealed_one() {
    let keys = decoders::fresh_at_rest();
    let (plain, sealed) = (write(None), write(Some(keys)));
    // A byte of the last row's value, in the second data block.
    let mut segment = plain.segment.clone();
    let at = segment.windows(480).rposition(|w| w.iter().all(|b| *b == 35)).expect("the last row's value");
    segment[at] = 36;
    let forged = decoders::rehash_segment(&segment);
    let read = engram_store::sst::read_segment(&forged).expect("a re-hashed segment reads without keys");
    assert_eq!(read.len(), engram_store::sst::read_segment(&plain.segment).expect("the segment").len());
    assert!(decoders::segment_decode(&moded(REHASH, &segment)).expect("its rules").plain);
    let mut sealed_segment = sealed.segment.clone();
    sealed_segment[0] ^= 1;
    let forged = decoders::rehash_segment(&sealed_segment);
    assert!(engram_store::sst::read_segment_with(&forged, Some(&decoders::at_rest())).is_err());
    // The last byte of a sealed log's first value record, changed.
    let mut log = sealed.log.clone();
    let (mut at, fixed) = (engram_log::WAL_HEADER_LEN, 8 + engram_log::HEADER_LEN + 4);
    loop {
        let header = engram_log::RoutingHeader::decode(&log[at + 8..at + 8 + engram_log::HEADER_LEN]).expect("a header");
        let len = u32::from_be_bytes(log[at + fixed - 4..at + fixed].try_into().expect("4")) as usize;
        if !engram_log::is_beacon(&header) {
            log[at + fixed + len - 1] ^= 1;
            break;
        }
        at += fixed + len + 32;
    }
    let dir = Scratch::new("forged-log");
    let wal = dir.path().join("engram.wal");
    std::fs::write(&wal, decoders::rechain(&log)).expect("write");
    let refused = Store::open_wal_with(&wal, Some(decoders::at_rest())).map(|_| ()).expect_err("a forged log opened");
    assert!(refused.to_string().contains("beacon"), "{refused}");
}

/// `log` with a record after its last, as a writer without the keys can
/// append one: a copy of its last row, committed after it and numbered next,
/// its hash left for [`decoders::rechain`] to compute. And the length of the
/// log before it: what its beacons cover.
fn appended(log: &[u8]) -> (Vec<u8>, u64) {
    let dir = Scratch::new("appended");
    let path = dir.path().join("engram.wal");
    std::fs::write(&path, log).expect("write");
    let (_, records) = Wal::read(&path).expect("a log");
    let last = records.last().expect("a record");
    assert!(engram_log::is_beacon(&last.header), "the log ends with a beacon");
    let row = records.iter().rev().find(|e| !engram_log::is_beacon(&e.header)).expect("a row");
    let mut header = row.header;
    header.commit_ts += 1;
    header.continues = false;
    let record = [
        &(last.seq + 1).to_be_bytes()[..],
        &header.encode(),
        &(row.payload.len() as u32).to_be_bytes(),
        &row.payload,
        &[0; 32],
    ]
    .concat();
    ([log, &record].concat(), last.seq + 1)
}

/// A sealed log, whole or rotated, that a writer without its keys appended
/// a record to after its last beacon, the chain recomputed: a store with
/// the keys opens it cut back to what its beacons cover, and drops the
/// record. The target's rule reads the log back from the file that open
/// left and holds it to that: no record, or a last one that is a beacon
/// authenticating under the keys. So an open that replayed a record no
/// keyed beacon covers breaks the rule, and so does one that took a beacon
/// that does not authenticate: such a writer's change to a beacon, which is
/// refused with the keys.
#[test]
fn a_sealed_store_replays_no_record_its_beacons_do_not_cover() {
    let sealed = write(Some(decoders::fresh_at_rest()));
    for (mode, log) in [(REHASH, &sealed.log), (REHASH | ANCHORED, &sealed.rotated)] {
        let (forged, covered) = appended(log);
        let got = decoders::wal_replay(&moded(mode, &forged)).expect("its rules");
        assert!(got.keyed, "{mode}: a sealed log with a record after its last beacon was refused with the keys");
        let dir = Scratch::new("unbeaconed");
        let wal = dir.path().join("engram.wal");
        std::fs::write(&wal, decoders::rechain(&forged)).expect("write");
        let store = if mode & ANCHORED != 0 {
            Store::open_paged_dir_with_wal_with(dir.path(), 1 << 20, &wal, Some(decoders::at_rest()))
                .map(|(s, _)| s)
                .map_err(|e| e.to_string())
        } else {
            Store::open_wal_with(&wal, Some(decoders::at_rest())).map_err(|e| e.to_string())
        }
        .expect("a sealed log with a record after its last beacon opens");
        assert_eq!((store.log_len(), store.unbeaconed_records_dropped()), (covered, 1), "{mode}");
    }
    // The last byte of the last beacon's MAC, before its chain hash, changed.
    let mut log = sealed.log.clone();
    let at = log.len() - 32 - 1;
    log[at] ^= 1;
    assert!(!decoders::wal_replay(&moded(REHASH, &log)).expect("its rules").keyed, "a forged beacon opened with the keys");
}

/// Writes `fuzz/corpus/<target>/*.seed` from the seeds above, and removes any
/// `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-store --test fuzz_seeds -- --ignored write_the_store_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_store_fuzz_seeds() {
    let seeds = seeds();
    for target in TARGETS {
        let dir = fuzz_dir().join("corpus").join(target);
        std::fs::create_dir_all(&dir).expect("the corpus directory");
        for stale in committed(target).into_keys().filter(|n| !seeds.iter().any(|s| s.target == target && s.name == n)) {
            std::fs::remove_file(dir.join(format!("{stale}.seed"))).expect("remove a seed no longer written");
        }
    }
    for seed in &seeds {
        let path = fuzz_dir().join("corpus").join(seed.target).join(format!("{}.seed", seed.name));
        std::fs::write(path, &seed.bytes).expect("write a seed");
    }
}
