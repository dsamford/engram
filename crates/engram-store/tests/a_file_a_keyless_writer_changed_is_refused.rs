#![allow(clippy::disallowed_methods)]
//! The store's half of the integrity model (remediation plan D4, M20 and
//! NEW-4): what a writer without keys changes in a directory that seals at
//! rest is refused where the store reads it.
//!
//! - **A segment file** is authenticated whole: each block, the sparse index
//!   that locates the blocks (first keys, offsets, lengths, the maximum key)
//!   and the footer that locates the index. In a store that seals, each hash
//!   is keyed, so recomputing one with no key does not make a block, an index
//!   or a footer verify. In a store that does not seal they are unkeyed and
//!   catch damage, not a writer — which is all a store with no key can ask.
//! - **The write-ahead log** is a hash chain anyone can recompute. In a store
//!   that seals, each batch of records ends in a keyed beacon over the chain
//!   so far: a record inserted before one makes it fail to authenticate and
//!   the open is refused by name, and a record after the last is one no
//!   beacon covers — never acknowledged, so it is dropped, as a torn tail is.
//! - **A value in the clear** is refused in a sealed store wherever it is
//!   read back: only the empty value of a structural row is ever written in
//!   the clear there (remediation plan M20).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Entry, Op, RoutingHeader, Wal};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-keyless-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn at_rest(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    AtRest::new(Arc::clone(ring), Arc::new(|| 1_000))
}

fn values() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(0),
    }
}

fn rows() -> KeyPrefix {
    KeyPrefix {
        kind: Kind::INDEX_ENTRY,
        ..values()
    }
}

fn open(dir: &Path, keys: Option<&Arc<KeyRing>>) -> Result<(Store, Arc<BlockCache>), String> {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), keys.map(at_rest))
        .map_err(|e| e.to_string())
}

/// Values and structural rows, written, sealed into a segment file, and the
/// log checkpointed behind it; then one more of each left in the log.
fn populate(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    for i in 0..200u32 {
        store
            .put(&values(), &i.to_be_bytes(), StoredValue::Plain(format!("value-{i}").into_bytes()))
            .expect("put");
        store.put(&rows(), &[b"L".as_slice(), &i.to_be_bytes()].concat(), StoredValue::Plain(Vec::new())).expect("row");
    }
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    store.put(&values(), b"in-the-log", StoredValue::Plain(b"logged".to_vec())).expect("put");
    store.put(&rows(), b"Lin-the-log", StoredValue::Plain(Vec::new())).expect("row");
}

fn segment(dir: &Path) -> PathBuf {
    let mut segs: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    assert_eq!(segs.len(), 1, "one segment file: {segs:?}");
    segs.pop().expect("one")
}

fn read_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8"))
}

fn uvarint(b: &[u8], at: &mut usize) -> u64 {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let byte = b[*at];
        *at += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

/// The segment's footer length, by the format version it declares.
fn footer_len(file: &[u8]) -> usize {
    let at = file.len() - 44;
    match u32::from_le_bytes(file[at..at + 4].try_into().expect("4")) {
        2 => 84,
        3 | 4 => 100,
        5 => 136,
        v => panic!("a segment format this test does not know: {v}"),
    }
}

/// `(index_offset, index_len)` from the footer.
fn index_region(file: &[u8]) -> (usize, usize) {
    let footer = file.len() - footer_len(file);
    (read_u64(file, footer) as usize, read_u64(file, footer + 8) as usize)
}

/// Each block's `(offset, len)`, from the index.
fn blocks(file: &[u8]) -> Vec<(usize, usize)> {
    let (io, _) = index_region(file);
    let mut at = io;
    let n = uvarint(file, &mut at);
    (0..n)
        .map(|_| {
            let klen = uvarint(file, &mut at) as usize;
            at += klen;
            let b = (read_u64(file, at) as usize, read_u64(file, at + 8) as usize);
            at += 16;
            b
        })
        .collect()
}

/// The two tamperings of an index: a byte of block 0's first key, and the
/// last byte of the segment's maximum key — each a change a reader would act
/// on (where a key is looked for, and what lies above the file), and neither
/// covered by a hash before the index was hashed.
#[derive(Clone, Copy, Debug)]
enum IndexEdit {
    FirstKey,
    MaxKey,
}

/// The format version a segment file declares.
fn version(file: &[u8]) -> u32 {
    let at = file.len() - 44;
    u32::from_le_bytes(file[at..at + 4].try_into().expect("4"))
}

/// The unkeyed hash of a format 5 file's part under `domain`, as a writer
/// without keys computes it.
fn unkeyed(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Tamper with the index; with `rehash`, then recompute every hash that
/// covers it — the index's, kept in the footer, and the footer's — under the
/// format's unkeyed rule, as a writer without keys can.
fn tamper_index(path: &Path, edit: IndexEdit, rehash: bool) {
    let mut file = std::fs::read(path).expect("read");
    let (io, il) = index_region(&file);
    let at = match edit {
        IndexEdit::FirstKey => {
            let mut at = io;
            let _blocks = uvarint(&file, &mut at);
            let klen = uvarint(&file, &mut at) as usize;
            at + klen - 1
        }
        IndexEdit::MaxKey => io + il - 1,
    };
    file[at] ^= 0x01;
    if rehash {
        assert_eq!(version(&file), 5, "a file with an index hash");
        let footer = file.len() - footer_len(&file);
        let seq = file[footer + 16..footer + 24].to_vec();
        let index = unkeyed(b"engram-segment-index-v5\0", &[&seq, &file[io..io + il]]);
        file[footer + 56..footer + 88].copy_from_slice(&index);
        let hashed = footer_len(&file) - 32;
        let footer_hash = unkeyed(b"engram-segment-footer-v5\0", &[&file[footer..footer + hashed]]);
        file[footer + hashed..].copy_from_slice(&footer_hash);
    }
    std::fs::write(path, &file).expect("write");
}

/// Remediation plan NEW-4 (f): a paged segment's index region — the first
/// key, offset and length of each block, and the maximum key — had no hash,
/// and the footer hashed only where the index was. A tampered index opened,
/// and every read through it trusted it. It is now hashed through the one
/// digest a segment writer has, its digest is in the hashed footer, and the
/// open verifies it: in a store that does not seal, with the unkeyed hash;
/// in one that does, with the keyed one.
#[test]
fn a_segment_with_a_tampered_index_entry_or_max_key_is_refused() {
    let ring = ring();
    // A plaintext store's hashes are unkeyed and catch damage; a sealed
    // store's are keyed, and catch a writer who recomputes every unkeyed
    // hash after the change too.
    for (sealed, rehash) in [(false, false), (true, false), (true, true)] {
        for edit in [IndexEdit::FirstKey, IndexEdit::MaxKey] {
            let arm = format!(
                "{} store, {edit:?}{}",
                if sealed { "a sealed" } else { "a plaintext" },
                if rehash { ", every unkeyed hash recomputed" } else { "" }
            );
            let d = Dir::new("index");
            let keys = sealed.then_some(&ring);
            let (store, cache) = open(&d.0, keys).expect("a fresh directory");
            populate(&store, &d.0, &cache);
            drop(store);
            let (control, _) = open(&d.0, keys).unwrap_or_else(|e| panic!("{arm}: the control: {e}"));
            assert_eq!(control.get(&values(), &7u32.to_be_bytes()), Some(b"value-7".to_vec()), "{arm}: the control");
            drop(control);

            if rehash && version(&std::fs::read(segment(&d.0)).expect("read")) < 5 {
                // Before the index was hashed there is no index hash to
                // recompute: the plain tampering above is the whole attack.
                tamper_index(&segment(&d.0), edit, false);
            } else {
                tamper_index(&segment(&d.0), edit, rehash);
            }
            match open(&d.0, keys) {
                Err(e) => eprintln!("[index] {arm}: refused at the open: {e}"),
                Ok(_) => panic!("{arm}: a segment whose index was tampered with opened"),
            }
        }
    }
}

/// Remediation plan NEW-4: a sealed store's blocks are hashed under its
/// integrity key, so a block a keyless writer edited and re-hashed the only
/// way it can — BLAKE3 of the bytes — is refused at the read that meets it,
/// and the store never answers from it.
#[test]
fn a_sealed_stores_reader_rejects_a_block_hashed_without_its_key() {
    let ring = ring();
    let d = Dir::new("block");
    let (store, cache) = open(&d.0, Some(&ring)).expect("a fresh directory");
    populate(&store, &d.0, &cache);
    drop(store);
    let (control, _) = open(&d.0, Some(&ring)).expect("the control: as it was written");
    assert!(!control.scan_bodies_prefix(&rows(), b"L").is_empty(), "the control: the rows are read");
    drop(control);
    let path = segment(&d.0);
    let mut file = std::fs::read(&path).expect("read");
    // A structural row moved to another node: its key is in the clear, so
    // the writer knows exactly which bytes to change.
    let from = [b"L".as_slice(), &9u32.to_be_bytes()].concat();
    let hit = file.windows(from.len()).position(|w| w == from.as_slice()).expect("the row is in a block");
    let (offset, len) = blocks(&file).into_iter().find(|(o, l)| (*o..o + l).contains(&hit)).expect("a block");
    file[hit + 4] = 0xEE;
    // The block's hash recomputed under the format's own unkeyed rule.
    let hash = if version(&file) < 5 {
        *blake3::hash(&file[offset..offset + len]).as_bytes()
    } else {
        let footer = file.len() - footer_len(&file);
        let seq = file[footer + 16..footer + 24].to_vec();
        unkeyed(
            b"engram-segment-block-v5\0",
            &[&seq, &(offset as u64).to_le_bytes(), &file[offset..offset + len]],
        )
    };
    file[offset + len..offset + len + 32].copy_from_slice(&hash);
    std::fs::write(&path, &file).expect("write");

    let (store, _) = open(&d.0, Some(&ring)).expect("the footer and index are untouched, so it opens");
    let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.scan_bodies_prefix(&rows(), b"L")));
    match read {
        Err(_) => {}
        Ok(bodies) => panic!(
            "a block re-hashed without the key was read: {} row(s), the moved one {}",
            bodies.len(),
            if bodies.iter().any(|b| b.len() == 5 && b[4] == 0xEE) { "among them" } else { "not among them" }
        ),
    }
}

// ─── The log ────────────────────────────────────────────────────────────────

/// A data-directory store: its whole history in its log.
fn durable(path: &Path, ring: &Arc<KeyRing>) -> Result<Store, String> {
    Store::open_wal_with(path, Some(at_rest(ring))).map_err(|e| format!("{e:?}"))
}

fn rewrite(path: &Path, records: Vec<(RoutingHeader, Vec<u8>)>) {
    let (anchor, _) = Wal::read(path).expect("read");
    std::fs::remove_file(path).expect("remove");
    let mut log = CommitLog::new();
    log.seed_anchor(anchor);
    log.attach_sink(Wal::create_anchored(path, anchor).expect("create"));
    for (h, p) in records {
        log.append(h, p);
    }
    log.sync_now().expect("sync");
}

/// A structural row's record in the clear — what a keyless writer can make,
/// and what the store itself logs for a row that holds no value.
fn planted_row(after: u64) -> (RoutingHeader, Vec<u8>) {
    let body = b"Lplanted";
    let mut payload = (body.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(body);
    (
        RoutingHeader {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::INDEX_ENTRY,
            partition: Partition(0),
            op: Op::Put,
            commit_ts: after + 1,
            continues: false,
        },
        payload,
    )
}

fn honest_log(path: &Path, ring: &Arc<KeyRing>) -> Vec<Entry> {
    let store = durable(path, ring).expect("a fresh log");
    for i in 0..20u32 {
        store.put(&values(), &i.to_be_bytes(), StoredValue::Plain(b"v".to_vec())).expect("put");
        store.put(&rows(), &[b"L".as_slice(), &i.to_be_bytes()].concat(), StoredValue::Plain(Vec::new())).expect("row");
    }
    drop(store);
    Wal::read(path).expect("read").1
}

/// Remediation plan NEW-4: a record a keyless writer appended after the log's
/// end is one no beacon covers. It was never acknowledged — a record the
/// server acknowledged is followed by the beacon its sync wrote — so it is
/// dropped, as a torn tail is, and nothing of it is served.
#[test]
fn a_record_appended_after_the_last_beacon_is_not_replayed() {
    let ring = ring();
    let d = Dir::new("wal-append");
    let path = d.0.join("engram.wal");
    let entries = honest_log(&path, &ring);
    let after = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let mut records: Vec<_> = entries.into_iter().map(|e| (e.header, e.payload)).collect();
    records.push(planted_row(after));
    rewrite(&path, records);
    let store = durable(&path, &ring).expect("the honest log opens");
    assert!(
        !store.scan_bodies_prefix(&rows(), b"Lplanted").iter().any(|b| b == b"Lplanted"),
        "a structural row appended to the log by a keyless writer was replayed"
    );
    assert_eq!(store.scan_bodies_prefix(&rows(), b"L").len(), 20, "the honest rows replay");
    // And the next writes land where the honest log ended.
    store.put(&values(), b"after", StoredValue::Plain(b"later".to_vec())).expect("put");
    drop(store);
    let store = durable(&path, &ring).expect("reopens");
    assert_eq!(store.get(&values(), b"after"), Some(b"later".to_vec()), "a write after the drop survives");
}

/// Remediation plan NEW-4: a record inserted before the log's last record
/// changes the chain under every beacon after it, and a beacon that does not
/// authenticate refuses the open by name.
#[test]
fn a_record_inserted_before_a_beacon_refuses_the_open() {
    let ring = ring();
    let d = Dir::new("wal-insert");
    let path = d.0.join("engram.wal");
    let entries = honest_log(&path, &ring);
    let after = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let mut records: Vec<_> = entries.into_iter().map(|e| (e.header, e.payload)).collect();
    let last = records.pop().expect("a record");
    records.push(planted_row(after));
    records.push((RoutingHeader { commit_ts: after + 2, ..last.0 }, last.1));
    rewrite(&path, records);
    match durable(&path, &ring) {
        Err(e) => assert!(e.to_lowercase().contains("beacon"), "refused, but not by its beacon: {e}"),
        Ok(store) => panic!(
            "a log with a record inserted by a keyless writer opened ({} row(s) replayed)",
            store.scan_bodies_prefix(&rows(), b"L").len()
        ),
    }
}

/// A replica holding the keys checks each beacon the stream carries against
/// its own chain, as a store's open checks its log's (L-1778): a record a
/// keyless writer changed before a beacon, the chain recomputed from it on,
/// is refused at the beacon that no longer authenticates, and nothing that
/// beacon would cover is applied — what the beacons before it cover is. The
/// replica checked the chain alone, which anyone can recompute, and applied
/// the planted structural row, whose value is empty and in the clear,
/// unauthenticated.
#[test]
fn a_replica_holding_the_keys_refuses_a_record_a_keyless_writer_changed_before_a_beacon() {
    let ring = ring();
    let d = Dir::new("replica-forged");
    let path = d.0.join("engram.wal");
    let honest = honest_log(&path, &ring);
    let mut control = engram_store::Replica::with_at_rest(at_rest(&ring));
    control.apply(&honest).expect("the control: the honest stream applies");
    // The last structural row before a beacon, its body changed.
    let beacon = honest.iter().rposition(|e| engram_log::is_beacon(&e.header)).expect("a beacon");
    let at = honest[..beacon].iter().rposition(|e| e.header.kind == Kind::INDEX_ENTRY).expect("a row before it");
    let covered = honest[..at].iter().rposition(|e| engram_log::is_beacon(&e.header)).map_or(0, |b| b + 1);
    let mut forged = honest.clone();
    forged[at].payload = planted_row(0).1;
    let mut prev = forged[..at].last().map_or_else(CommitLog::genesis_hash, |e| e.hash);
    for e in &mut forged[at..] {
        e.hash = CommitLog::chain_hash(&prev, e.seq, &e.header, &e.payload);
        prev = e.hash;
    }
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let applied = replica.apply(&forged);
    let planted = replica.store().scan_bodies_prefix(&rows(), b"Lplanted").iter().any(|b| b == b"Lplanted");
    match applied {
        Err(e) => assert!(
            e.to_string().contains("beacon") && e.to_string().contains(&forged[beacon].seq.to_string()),
            "refused, but not at the beacon that no longer authenticates (entry {}): {e}",
            forged[beacon].seq
        ),
        Ok(report) => panic!(
            "a replica holding the keys applied a stream a keyless writer changed before a beacon ({} entries applied)",
            report.applied
        ),
    }
    assert!(!planted, "the structural row a keyless writer planted before the beacon was applied");
    assert_eq!(replica.next_seq(), covered as u64, "what the authentic beacons cover is applied, and nothing after it");
}

/// `records` as a log of their own from its first record: renumbered, and
/// the hash chain computed over them, as anyone can compute it.
fn chained(records: Vec<(RoutingHeader, Vec<u8>)>) -> Vec<Entry> {
    let mut log = CommitLog::new();
    records.into_iter().map(|(h, p)| log.append(h, p).clone()).collect()
}

/// A keyless writer can recompute the hash chain, so it can drop a sealed
/// primary's beacons as well as change what they covered (L-1778): every
/// beacon left out, a structural row planted, the records renumbered from the
/// first and the chain computed over them. A replica holding the keys found
/// no beacon to check in that stream and applied every record of it on the
/// chain alone, the planted row with its empty value in the clear among them.
/// A sealed log begins with a beacon, so a stream from its first record that
/// does not, and that holds a value marked sealed at rest, is refused by
/// name, and nothing of it is applied. (One whose marks were cleared too is
/// held, never applied:
/// `a_replica_holding_the_keys_holds_and_never_applies_a_first_batch_with_no_beacon_and_nothing_marked_sealed`.)
#[test]
fn a_replica_holding_the_keys_applies_nothing_of_a_stream_whose_beacons_were_stripped() {
    let ring = ring();
    let d = Dir::new("replica-stripped");
    let path = d.0.join("engram.wal");
    let honest = honest_log(&path, &ring);
    assert!(engram_log::is_beacon(&honest[0].header), "the control: a sealed log begins with a beacon");
    let after = honest.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let mut records: Vec<_> =
        honest.iter().filter(|e| !engram_log::is_beacon(&e.header)).map(|e| (e.header, e.payload.clone())).collect();
    records.push(planted_row(after));
    let stripped = chained(records);
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let applied = replica.apply(&stripped);
    let planted = replica.store().scan_bodies_prefix(&rows(), b"Lplanted").iter().any(|b| b == b"Lplanted");
    match applied {
        Err(e) => assert!(e.to_string().contains("beacon"), "refused, but not for the beacon it lacks: {e}"),
        Ok(report) => panic!(
            "a replica holding the keys applied a stream whose beacons a keyless writer stripped ({} of {} entries applied)",
            report.applied,
            stripped.len()
        ),
    }
    assert!(!planted, "the structural row a keyless writer planted in a stream stripped of its beacons was applied");
    assert_eq!(replica.next_seq(), 0, "records no beacon covers were applied");
}

/// A batch of a sealed primary's stream can end between a record and the
/// beacon that covers it (L-1778): the records after the batch's last beacon
/// are ones no beacon has authenticated yet. A replica holding the keys
/// applied them at once, so a record a keyless writer changed there — the
/// chain recomputed from it on — was served to the replica's readers, and
/// caught only when the next batch brought its beacon. They are held: the
/// batch is applied as far as its last beacon, the replica asks for the rest
/// again from there, and the next batch, which brings their beacon, applies
/// them — or refuses the changed one at that beacon, with nothing of it ever
/// applied.
#[test]
fn a_replica_holding_the_keys_applies_a_batch_only_as_far_as_its_last_beacon() {
    let ring = ring();
    let d = Dir::new("replica-held");
    let path = d.0.join("engram.wal");
    let honest = honest_log(&path, &ring);
    // A batch that ends on a structural row, its beacon left for the next.
    let last_beacon = honest.iter().rposition(|e| engram_log::is_beacon(&e.header)).expect("a beacon");
    let row = honest[..last_beacon].iter().rposition(|e| e.header.kind == Kind::INDEX_ENTRY).expect("a row before it");
    assert!(engram_log::is_beacon(&honest[row + 1].header), "the control: the row's beacon follows it");
    let covered = honest[..row].iter().rposition(|e| engram_log::is_beacon(&e.header)).expect("a beacon before it") + 1;
    let body = |e: &Entry| e.payload[4..4 + u32::from_be_bytes(e.payload[..4].try_into().expect("4")) as usize].to_vec();
    let held = body(&honest[row]);

    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let report = replica.apply(&honest[..=row]).expect("a batch ending before a beacon");
    assert_eq!(
        (report.applied, replica.next_seq()),
        (covered, covered as u64),
        "a batch was applied past its last beacon, over records no beacon had authenticated"
    );
    // What the caller is told is waiting for its beacon: every record after
    // the batch's last one, and only those.
    assert_eq!(report.held, row + 1 - covered, "the report miscounts the records held for their beacon");
    assert!(replica.store().scan_bodies_prefix(&rows(), &held).is_empty(), "the record no beacon covered yet is served");
    let report = replica.apply(&honest[covered..]).expect("the rest of the stream, its beacons with it");
    assert_eq!(report.applied, honest.len() - covered, "the held records were not applied once their beacon came");
    assert_eq!(report.held, 0, "a batch that ends on its beacon reports records still held");
    assert_eq!(replica.store().scan_bodies_prefix(&rows(), b"L").len(), 20, "every honest row is applied");

    // The same row changed by a keyless writer, the chain recomputed from it
    // on: never applied, and refused at the beacon that covers it.
    let mut forged = honest.clone();
    forged[row].payload = planted_row(0).1;
    let mut prev = forged[row - 1].hash;
    for e in &mut forged[row..] {
        e.hash = CommitLog::chain_hash(&prev, e.seq, &e.header, &e.payload);
        prev = e.hash;
    }
    let planted = |replica: &engram_store::Replica| {
        replica.store().scan_bodies_prefix(&rows(), b"Lplanted").iter().any(|b| b == b"Lplanted")
    };
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let report = replica.apply(&forged[..=row]).expect("a batch ending before a beacon");
    assert_eq!(report.held, row + 1 - covered, "the changed record is held for its beacon, and said to be");
    assert!(!planted(&replica), "a record a keyless writer changed after a batch's last beacon was served before any beacon covered it");
    let refused = replica.apply(&forged[covered..]).expect_err("the beacon over a changed record authenticated");
    assert!(refused.to_string().contains("beacon"), "refused, but not at the beacon: {refused}");
    assert!(!planted(&replica), "a record a keyless writer changed was applied");
    assert_eq!(replica.next_seq(), covered as u64, "what no authentic beacon covers was applied");
}

/// A replica holding the keys checks a stream's beacons under the store's
/// integrity key. When its key table cannot produce that key, the batch is
/// refused by that name, fail-closed, with nothing of it applied (L-1857):
/// it was refused as the batch's next entry's value not opening, which named
/// an entry nothing was wrong with.
#[test]
fn a_replica_that_cannot_get_its_integrity_key_refuses_the_batch_by_that_name() {
    let ring = ring();
    let d = Dir::new("replica-no-integrity-key");
    let path = d.0.join("engram.wal");
    let honest = honest_log(&path, &ring);
    // The replica's keys, their table unable to answer.
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(MemoryKeyTable::new());
    let keys = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    table.set_offline(true);
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&keys));
    match replica.apply(&honest) {
        Err(e @ engram_store::ApplyError::IntegrityKeyUnavailable { .. }) => {
            let said = e.to_string();
            assert!(
                said.contains("integrity key") && said.contains("beacons") && !said.contains("did not open"),
                "refused, but not said as the integrity key the beacons are checked with: {said}"
            );
        }
        other => panic!("a replica that could not get its integrity key was not refused by that name: {other:?}"),
    }
    assert_eq!(replica.next_seq(), 0, "a batch whose beacons could not be checked was applied");
}

/// A data directory that held plaintext, opted in to encryption at rest, and
/// written to sealed since: its log from its first record — the records it
/// adopted, in the clear, the adoption beacon after them, and what was
/// written sealed with the beacons of its syncs — and what the store
/// answers.
fn opted_in_log(path: &Path, ring: &Arc<KeyRing>) -> (Vec<Entry>, Everything) {
    let plain = Store::open_wal(path).expect("a plaintext log");
    for i in 0..5u32 {
        plain.put(&values(), &i.to_be_bytes(), StoredValue::Plain(format!("adopted-{i}").into_bytes())).expect("put");
        plain.put(&rows(), &[b"L".as_slice(), &i.to_be_bytes()].concat(), StoredValue::Plain(Vec::new())).expect("row");
    }
    drop(plain);
    let ar = at_rest(ring);
    ar.set_opting_in(true);
    let store = Store::open_wal_with(path, Some(Arc::clone(&ar))).expect("the opt-in adopts what the log holds");
    ar.set_opting_in(false);
    for i in 5..10u32 {
        store.put(&values(), &i.to_be_bytes(), StoredValue::Plain(format!("sealed-{i}").into_bytes())).expect("put");
        store.put(&rows(), &[b"L".as_slice(), &i.to_be_bytes()].concat(), StoredValue::Plain(Vec::new())).expect("row");
    }
    let answers = everything(&store);
    drop(store);
    (Wal::read(path).expect("read").1, answers)
}

/// A log opted in to encryption at rest begins with the records it adopted,
/// in the clear, and its first beacon is the adoption beacon after them
/// (L-1855). A replica holding the keys refused a first batch of it that
/// ends before that beacon as a stream stripped of its beacons, so the
/// sender had to begin again in a batch that reached the beacon. Such a
/// batch is held, as any record no beacon covers yet is: it holds no value
/// sealed at rest, which what an opt-in adopts never does. The batch that
/// brings the adoption beacon applies the adopted records, their values in
/// the clear with them, as a store's open admits them, and the replica
/// answers as its primary does. An adopted record a keyless writer changed,
/// the chain recomputed, is refused at the adoption beacon, never applied.
#[test]
fn a_replica_holding_the_keys_holds_an_opted_in_logs_first_batch_until_its_adoption_beacon() {
    let ring = ring();
    let d = Dir::new("replica-opted-in");
    let path = d.0.join("engram.wal");
    let (stream, answers) = opted_in_log(&path, &ring);
    let adoption = stream.iter().position(|e| engram_log::is_beacon(&e.header)).expect("a beacon");
    assert!(adoption > 0, "the control: an opted-in log begins with the records it adopted");
    assert!(stream.len() > adoption + 1, "the control: the log was written to after its opt-in");

    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let report = replica
        .apply(&stream[..adoption])
        .unwrap_or_else(|e| panic!("an opted-in log's first batch, ending before its adoption beacon, was refused: {e}"));
    assert_eq!(
        (report.applied, report.held, replica.next_seq()),
        (0, adoption, 0),
        "the adopted records were applied before their beacon, or not said to be held for it"
    );
    let report = replica
        .apply(&stream)
        .unwrap_or_else(|e| panic!("an opted-in log, its adoption beacon with it, was refused: {e}"));
    assert_eq!((report.applied, report.held), (stream.len(), 0), "the opted-in log was not applied whole");
    assert_eq!(everything(replica.store()), answers, "the replica answers otherwise than its primary");

    // An adopted value changed by a writer without the keys — in the clear,
    // so anyone can — and the chain recomputed from it on.
    let mut forged = stream.clone();
    let at = forged[..adoption].iter().position(|e| e.header.kind == Kind::NODE).expect("an adopted value");
    let last = forged[at].payload.len() - 1;
    forged[at].payload[last] ^= 1;
    let mut prev = forged[..at].last().map_or_else(CommitLog::genesis_hash, |e| e.hash);
    for e in &mut forged[at..] {
        e.hash = CommitLog::chain_hash(&prev, e.seq, &e.header, &e.payload);
        prev = e.hash;
    }
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let report = replica.apply(&forged[..adoption]).expect("held, as the honest batch was");
    assert_eq!((report.applied, report.held), (0, adoption), "the changed adopted record was applied before its beacon");
    let refused = replica.apply(&forged).expect_err("the adoption beacon over a changed record authenticated");
    assert!(refused.to_string().contains("beacon"), "refused, but not at the adoption beacon: {refused}");
    assert_eq!(replica.next_seq(), 0, "an adopted record a keyless writer changed was applied");
}

/// One part of a stream from its first record: a record, or a beacon over
/// the chain before it.
enum Item {
    Record(RoutingHeader, Vec<u8>),
    Beacon(engram_log::BeaconKind),
}

/// `items` as a stream from its first record, each beacon MACed with `mac`,
/// the store's integrity key's: what only a holder of the keys can write.
fn under_the_keys(mac: engram_log::BeaconMac, items: Vec<Item>) -> Vec<Entry> {
    let mut log = CommitLog::new();
    log.set_beacons(mac);
    for item in items {
        match item {
            Item::Record(h, p) => {
                log.append(h, p);
            }
            Item::Beacon(kind) => assert!(log.append_beacon(kind), "a log that writes beacons"),
        }
    }
    log.tail(0).to_vec()
}

/// A value's record in the clear, as a store that does not seal logs it.
fn planted_value(after: u64) -> (RoutingHeader, Vec<u8>) {
    let body = b"planted";
    let mut payload = (body.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(body);
    payload.extend_from_slice(b"in the clear");
    (RoutingHeader { kind: Kind::NODE, ..planted_row(after).0 }, payload)
}

/// A replica holding the keys admits a value in the clear only where an
/// authentic adoption beacon covers it, as a store's open admits it
/// (remediation plan M20, L-1855): the records an opt-in adopted, and no
/// others. A batch beacon attests only that the records before it are the
/// store's own, and a store that seals writes no value in the clear, so one
/// a batch beacon covers was written by a store without the keys: a
/// plaintext primary's log under beacons written with them, or a value put
/// after an opt-in's adoption beacon, the beacons after it written again.
/// Each is refused at that value, by name, with what comes before it applied
/// and nothing after it. Admitting a value in the clear under any authentic
/// beacon, or anywhere, failed no other test.
#[test]
fn a_replica_holding_the_keys_admits_a_value_in_the_clear_only_where_an_adoption_beacon_covers_it() {
    let ring = ring();
    let mac = at_rest(&ring).beacon_mac().expect("the store's integrity key");
    let refused_at = |replica: &mut engram_store::Replica, stream: &[Entry], seq: u64, case: &str| {
        match replica.apply(stream) {
            Err(e) => {
                let said = e.to_string();
                assert!(
                    matches!(e, engram_store::ApplyError::InTheClear { seq: at } if at == seq)
                        && said.contains("in the clear")
                        && said.contains(&format!("entry {seq} ")),
                    "{case}: refused, but not as the value in the clear at entry {seq}: {said}"
                );
            }
            Ok(report) => panic!(
                "{case}: a replica holding the keys applied a value in the clear no adoption beacon covers ({} of {} \
                 entries applied)",
                report.applied,
                stream.len()
            ),
        }
        assert_eq!(replica.next_seq(), seq, "{case}: the replica did not stop at the value in the clear");
        assert_eq!(replica.store().get(&values(), b"planted"), None, "{case}: the value in the clear is served");
    };

    // A primary that holds no keys, its log under batch beacons written
    // with them: a beacon at its start, as a sealed log begins, and one
    // after its last record.
    let plain = Store::new();
    plain.put(&values(), b"planted", StoredValue::Plain(b"in the clear".to_vec())).expect("put");
    plain.put(&rows(), b"Lplanted", StoredValue::Plain(Vec::new())).expect("row");
    let mut items = vec![Item::Beacon(engram_log::BeaconKind::Batch)];
    items.extend(plain.log_tail(0).into_iter().map(|e| Item::Record(e.header, e.payload)));
    items.push(Item::Beacon(engram_log::BeaconKind::Batch));
    let stream = under_the_keys(Arc::clone(&mac), items);
    let at = stream.iter().position(|e| e.header.kind == Kind::NODE).expect("the value") as u64;
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    refused_at(&mut replica, &stream, at, "a plaintext log under batch beacons");
    assert!(
        replica.store().scan_bodies_prefix(&rows(), b"Lplanted").is_empty(),
        "a plaintext log under batch beacons: a record after the value in the clear was applied"
    );

    // An opted-in log, a value in the clear put just after its adoption
    // beacon, and every beacon written again under the keys.
    let d = Dir::new("replica-clear-limit");
    let path = d.0.join("engram.wal");
    let (stream, _) = opted_in_log(&path, &ring);
    let adoption = stream.iter().position(|e| engram_log::is_beacon(&e.header)).expect("a beacon");
    let after = stream[..adoption].iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let rebeaconed = |planted: bool| {
        let mut items = Vec::new();
        for (i, e) in stream.iter().enumerate() {
            if !engram_log::is_beacon(&e.header) {
                items.push(Item::Record(e.header, e.payload.clone()));
            } else if i == adoption {
                items.push(Item::Beacon(engram_log::BeaconKind::Adoption));
                if planted {
                    let (h, p) = planted_value(after);
                    items.push(Item::Record(h, p));
                }
            } else {
                items.push(Item::Beacon(engram_log::BeaconKind::Batch));
            }
        }
        under_the_keys(Arc::clone(&mac), items)
    };
    let control = rebeaconed(false);
    assert_eq!(
        control.last().map(|e| e.hash),
        stream.last().map(|e| e.hash),
        "the control: the opted-in log, its beacons written again under the keys, is not its primary's own"
    );
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    refused_at(&mut replica, &rebeaconed(true), adoption as u64 + 1, "a value in the clear after an adoption beacon");
    assert_eq!(
        replica.store().get(&values(), &0u32.to_be_bytes()),
        Some(b"adopted-0".to_vec()),
        "what the adoption beacon covers was not applied, its values in the clear with it"
    );
}

/// `stream` with its record `at` changed by `change`, and the hash chain
/// recomputed from there up to the record `end`, which keeps the hash its
/// primary gave it — the hash the beacon after `end` was made over. Anyone
/// can recompute a chain; this one breaks only at `end`, where the hash a
/// record carries no longer follows from the record before it.
fn broken_before(stream: &[Entry], at: usize, end: usize, change: impl FnOnce(&mut Vec<u8>)) -> Vec<Entry> {
    assert!(at < end, "the control: a record changed before the one the chain breaks at");
    let mut forged = stream.to_vec();
    change(&mut forged[at].payload);
    let mut prev = forged[..at].last().map_or_else(CommitLog::genesis_hash, |e| e.hash);
    for e in &mut forged[at..end] {
        e.hash = CommitLog::chain_hash(&prev, e.seq, &e.header, &e.payload);
        prev = e.hash;
    }
    let e = &forged[end];
    assert_eq!(e.hash, stream[end].hash, "the control: the record the chain breaks at keeps its primary's hash");
    assert_ne!(
        CommitLog::chain_hash(&prev, e.seq, &e.header, &e.payload),
        e.hash,
        "the control: the chain breaks at the record before the beacon"
    );
    forged
}

/// A beacon's MAC covers the hash the record before it carries, so a
/// replica that checks the stream's beacons against its own chain (L-1778)
/// must have recomputed that chain first: `engram_log::walk_beacons` takes a
/// `VerifiedRun`, whose chain was recomputed (ledger L-2045). The replica checked the beacons over the hashes the
/// batch said its records had, and recomputed the chain only record by
/// record as it applied them. A keyless writer who changed a record, then
/// recomputed the chain from it up to the record before a beacon and left
/// that one's hash as the primary wrote it, had the beacon authenticate,
/// and every record before the break was applied and served before the
/// break refused the batch: a structural row planted under a batch beacon,
/// and an adopted value in the clear changed under an opt-in's adoption
/// beacon, which admitted it in the clear (L-1855). The chain of what the
/// batch brings is recomputed from the replica's own head before any beacon
/// is checked against it, and a break anywhere in it refuses the batch
/// there, by name, with nothing of it applied; the honest batch applies
/// after it.
#[test]
fn a_replica_holding_the_keys_applies_nothing_of_a_batch_whose_chain_breaks_before_an_authentic_beacon() {
    let ring = ring();
    let refused_at = |replica: &mut engram_store::Replica, batch: &[Entry], seq: u64, case: &str| {
        let (next, served) = (replica.next_seq(), everything(replica.store()));
        match replica.apply(batch) {
            Err(engram_store::ApplyError::ChainMismatch { seq: at }) => {
                assert_eq!(at, seq, "{case}: refused at another record than the one the chain breaks at")
            }
            other => panic!("{case}: a batch whose chain breaks before an authentic beacon was not refused at the break: {other:?}"),
        }
        assert_eq!(
            replica.next_seq(),
            next,
            "{case}: records of a batch whose chain breaks before an authentic beacon were applied, the beacon checked \
             over the hashes the batch carried and not the chain its records make"
        );
        assert_eq!(everything(replica.store()), served, "{case}: the replica serves a record of a batch refused for a break in its chain");
    };

    // A sealed primary that commits in groups: its log begins with a beacon,
    // and each sync's beacon closes three records.
    let mac = at_rest(&ring).beacon_mac().expect("the store's integrity key");
    let primary = Store::with_at_rest(at_rest(&ring));
    for i in 0..3u32 {
        primary.put(&rows(), &[b"L".as_slice(), &i.to_be_bytes()].concat(), StoredValue::Plain(Vec::new())).expect("row");
        primary.put(&values(), &i.to_be_bytes(), StoredValue::Plain(format!("value-{i}").into_bytes())).expect("put");
    }
    let records = primary.log_tail(0);
    assert_eq!(records.len(), 6, "the control: a record a put");
    let mut items = vec![Item::Beacon(engram_log::BeaconKind::Batch)];
    for (i, e) in records.into_iter().enumerate() {
        items.push(Item::Record(e.header, e.payload));
        if i % 3 == 2 {
            items.push(Item::Beacon(engram_log::BeaconKind::Batch));
        }
    }
    let stream = under_the_keys(Arc::clone(&mac), items);
    let first = stream.iter().skip(1).position(|e| engram_log::is_beacon(&e.header)).expect("a second beacon") + 2;
    let row = stream[first..].iter().position(|e| e.header.kind == Kind::INDEX_ENTRY).expect("a row in the batch") + first;
    let end = stream.len() - 2;
    assert!(engram_log::is_beacon(&stream[end + 1].header), "the control: the batch is closed by its beacon");
    // The second batch, a structural row in it planted and the chain broken
    // at its last record, to a replica that applied the first.
    let forged = broken_before(&stream, row, end, |p| *p = planted_row(0).1);
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    replica.apply(&stream[..first]).expect("the first batch");
    assert_eq!(replica.next_seq(), first as u64, "the control: the first batch is applied whole");
    refused_at(&mut replica, &forged[first..], end as u64, "a structural row planted under a batch beacon");
    assert!(
        replica.store().scan_bodies_prefix(&rows(), b"Lplanted").is_empty(),
        "a structural row planted under a batch beacon was applied"
    );
    let report = replica.apply(&stream[first..]).expect("the honest second batch, after the refused one");
    assert_eq!((report.applied, report.held), (stream.len() - first, 0), "the honest second batch was not applied whole");
    assert_eq!(everything(replica.store()), everything(&primary), "the replica answers otherwise than its primary");

    // An opted-in log, an adopted value changed in the clear and the chain
    // broken at the last record the adoption beacon covers.
    let d = Dir::new("replica-broken-chain");
    let path = d.0.join("engram.wal");
    let (stream, answers) = opted_in_log(&path, &ring);
    let adoption = stream.iter().position(|e| engram_log::is_beacon(&e.header)).expect("a beacon");
    let at = stream[..adoption].iter().position(|e| e.header.kind == Kind::NODE).expect("an adopted value");
    let forged = broken_before(&stream, at, adoption - 1, |p| {
        let last = p.len() - 1;
        p[last] ^= 1;
    });
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    refused_at(&mut replica, &forged, adoption as u64 - 1, "an adopted value changed under an adoption beacon");
    let report = replica.apply(&stream).expect("the honest opted-in log, after the refused one");
    assert_eq!((report.applied, report.held), (stream.len(), 0), "the honest opted-in log was not applied whole");
    assert_eq!(everything(replica.store()), answers, "the replica answers otherwise than its primary");
}

/// A stream from its first record that does not begin with a beacon, that
/// no beacon covers, and that holds no value marked sealed at rest cannot be
/// told from the first batch of a log opted in to encryption at rest, which
/// a replica holding the keys holds for its adoption beacon (L-1855). Two
/// such streams never bring one: a primary's that holds no keys, and a
/// sealed primary's with its beacons taken out and each value's mark of
/// sealed at rest cleared, which is a bit of the payload's first word under
/// a chain anyone can recompute. Each is held at every batch, said in
/// `held`, and nothing of it is ever applied; it is not refused by name, as
/// a stream holding a value marked sealed at rest is.
#[test]
fn a_replica_holding_the_keys_holds_and_never_applies_a_first_batch_with_no_beacon_and_nothing_marked_sealed() {
    let ring = ring();
    let d = Dir::new("replica-held-whole");
    let path = d.0.join("engram.wal");
    // A primary that holds no keys.
    let plain = Store::new();
    for i in 0..5u32 {
        plain.put(&values(), &i.to_be_bytes(), StoredValue::Plain(b"v".to_vec())).expect("put");
        plain.put(&rows(), &[b"L".as_slice(), &i.to_be_bytes()].concat(), StoredValue::Plain(Vec::new())).expect("row");
    }
    let keyless = plain.log_tail(0);
    // A sealed primary's, its beacons taken out, its values' marks cleared,
    // a structural row planted, and the chain computed over what is left.
    let honest = honest_log(&path, &ring);
    let marked = |e: &Entry| !engram_log::is_beacon(&e.header) && e.payload[0] & 0x80 != 0;
    assert!(honest.iter().any(marked), "the control: a sealed primary's values are marked sealed at rest");
    let after = honest.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let mut records: Vec<_> = honest
        .iter()
        .filter(|e| !engram_log::is_beacon(&e.header))
        .map(|e| {
            let mut p = e.payload.clone();
            p[0] &= 0x7F;
            (e.header, p)
        })
        .collect();
    records.push(planted_row(after));
    let stripped = chained(records);
    assert!(!stripped.iter().any(marked), "the control: no mark of sealed at rest is left");

    for (case, stream) in [("a primary that holds no keys", &keyless), ("a stream stripped of its beacons and marks", &stripped)] {
        let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
        for batch in 1..=2 {
            let report = replica
                .apply(stream)
                .unwrap_or_else(|e| panic!("{case}: batch {batch} was refused, though it cannot be told from an opted-in log's first: {e}"));
            assert_eq!(
                (report.applied, report.held, replica.next_seq()),
                (0, stream.len(), 0),
                "{case}: batch {batch} was applied, or not said to be held whole"
            );
        }
        assert_eq!(everything(replica.store()), Everything::default(), "{case}: the replica serves what no beacon covers");
    }
}

/// A sealed store's whole log, from its first record, that holds records and
/// not one beacon — what a build before beacons wrote, or a writer without
/// the keys — is refused by name: dropping it all would
/// start the store from nothing, which looks like an empty database rather
/// than a refused open. Only records AFTER a beacon are dropped.
#[test]
fn a_sealed_log_with_records_and_no_beacon_at_all_is_refused_not_emptied() {
    let ring = ring();
    let d = Dir::new("wal-no-beacon");
    let path = d.0.join("engram.wal");
    // Sealed records, as a store with the keys wrote them, but logged with
    // no beacon after them.
    let sealed = Store::with_at_rest(at_rest(&ring));
    for i in 0..5u32 {
        sealed.put(&values(), &i.to_be_bytes(), StoredValue::Plain(b"v".to_vec())).expect("put");
    }
    let (_, wal) = Wal::open(&path).expect("a fresh log");
    let mut log = CommitLog::new();
    log.attach_sink(wal);
    for e in sealed.log_tail(0) {
        log.append(e.header, e.payload);
    }
    log.sync_now().expect("sync");
    drop(log);
    match durable(&path, &ring) {
        Err(e) => assert!(e.contains("Unbeaconed"), "refused, but not for want of a beacon: {e}"),
        Ok(s) => panic!(
            "a sealed log with no beacon opened, holding {} value(s)",
            s.scan_body_prefix(&values(), b"").len()
        ),
    }
    assert!(
        Wal::read(&path).expect("read").1.len() == 5,
        "the refused log was left as it was found"
    );
}

/// The other half of the refusal above: a fresh sealed log is begun with a
/// beacon over its empty chain, made durable before the open returns, so a
/// crash during the store's first batch leaves records AFTER a beacon —
/// never acknowledged, and dropped as any unsynced batch is — not a whole
/// history with no beacon, which would refuse every later boot. The batch is
/// larger than the log's write buffer, so its bytes reach the file before
/// any sync, as they would before a kill.
#[test]
fn a_fresh_sealed_logs_first_batch_cut_short_by_a_crash_is_dropped_not_refused() {
    let ring = ring();
    for paged in [false, true] {
        let arm = if paged { "a paged directory" } else { "a data directory" };
        let d = Dir::new("wal-first-batch");
        let path = d.0.join("engram.wal");
        let reopen = || -> Result<Store, String> {
            if paged {
                open(&d.0, Some(&ring)).map(|(s, _)| s)
            } else {
                durable(&path, &ring)
            }
        };
        let store = reopen().unwrap_or_else(|e| panic!("{arm}: a fresh log: {e}"));
        store.set_group_commit(true);
        store
            .put(&values(), b"big", StoredValue::Plain(vec![0x5A; 16 << 10]))
            .expect("put");
        store.put(&rows(), b"Lbig", StoredValue::Plain(Vec::new())).expect("row");
        // The crash: no `sync_pending`, so no beacon follows the batch.
        drop(store);
        let unsynced = Wal::read(&path).expect("read").1;
        assert!(
            unsynced.iter().any(|e| !engram_log::is_beacon(&e.header)),
            "{arm}: the batch reached the file before any sync, as a large one does"
        );
        let store = reopen().unwrap_or_else(|e| panic!("{arm}: a crash in a fresh log's first batch refused the boot: {e}"));
        assert_eq!(store.get(&values(), b"big"), None, "{arm}: a batch no sync covered was replayed");
        assert!(store.scan_bodies_prefix(&rows(), b"L").is_empty(), "{arm}: a row no sync covered was replayed");
        assert_eq!(store.unbeaconed_records_dropped(), 2, "{arm}: the dropped batch is counted");
        // And the store carries on from there.
        store.put(&values(), b"after", StoredValue::Plain(b"later".to_vec())).expect("put");
        drop(store);
        let store = reopen().unwrap_or_else(|e| panic!("{arm}: reopens: {e}"));
        assert_eq!(store.get(&values(), b"after"), Some(b"later".to_vec()), "{arm}: a write after the drop survives");
        assert_eq!(store.unbeaconed_records_dropped(), 0, "{arm}: nothing more was dropped");
    }
}

/// Remediation plan M20: a sealed store refuses a value in the clear where a
/// log is replayed, by name, rather than serving it as its own.
#[test]
fn a_value_in_the_clear_is_refused_by_a_store_that_seals() {
    let ring = ring();
    let plain = Store::new();
    plain.put(&values(), b"k", StoredValue::Plain(b"in the clear".to_vec())).expect("put");
    plain.put(&rows(), b"Lk", StoredValue::Plain(Vec::new())).expect("row");
    match Store::recover_with(&plain.log_tail(0), Some(at_rest(&ring))) {
        Err(e) => assert!(format!("{e}").contains("in the clear"), "refused, but not as a value in the clear: {e}"),
        Ok(s) => panic!("a sealed store replayed a value in the clear: {:?}", s.get(&values(), b"k")),
    }
    // A structural row holds no value, and is the one thing a sealed store
    // writes in the clear: a stream of rows alone replays.
    let rows_only = Store::new();
    rows_only.put(&rows(), b"Lk", StoredValue::Plain(Vec::new())).expect("row");
    let s = Store::recover_with(&rows_only.log_tail(0), Some(at_rest(&ring))).expect("rows replay");
    assert_eq!(s.scan_bodies_prefix(&rows(), b"L"), vec![b"Lk".to_vec()]);
}

/// Remediation plan NEW-4, on the paths that reach the device in pieces: a
/// spill is one bulk write synced at its end, and a compaction hands its
/// output to the store's pacer and syncs it on the background cadence. Pacing
/// and syncing change when the bytes reach the file, never which bytes, so
/// each file a sealed store writes that way is keyed: a reader with no keys
/// refuses it by name, and the store's own keys read it back.
#[test]
fn a_paced_compaction_and_a_bulk_spill_of_a_sealed_store_write_keyed_segments() {
    let ring = ring();
    let d = Dir::new("paced");
    let (store, cache) = open(&d.0, Some(&ring)).expect("a fresh directory");
    // Pieces of 4 KiB, and a pacer told every one of them.
    store.set_background_sync_bytes(4 << 10);
    let paced = Arc::new(AtomicU64::new(0));
    let p = Arc::clone(&paced);
    store.set_write_pacer(Some(Arc::new(move |n: u64| {
        p.fetch_add(n, Ordering::Relaxed);
    })));
    for round in 0..3u32 {
        for i in 0..200u32 {
            let k = round * 1_000 + i;
            store
                .put(&values(), &k.to_be_bytes(), StoredValue::Plain(vec![(k % 251) as u8; 64]))
                .expect("put");
        }
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill");
    }
    let spilled = segment_files(&d.0);
    assert!(spilled.len() >= 3, "the fixture spills a segment a round: {spilled:?}");
    for path in &spilled {
        let file = std::fs::read(path).expect("read");
        assert_eq!(version(&file), 5, "{}: a spilled segment is format 5", path.display());
        assert!(
            matches!(engram_store::sst::read_segment(&file), Err(engram_store::sst::SstError::Keyed)),
            "{}: a reader without keys took a sealed store's spilled segment",
            path.display()
        );
    }
    // Read before the compaction: the spills above are paced too, so a count
    // read from zero says nothing of it.
    let before = paced.load(Ordering::Relaxed);
    let compaction_paced = engram_store::COMPACTION_PACED_BYTES.load(Ordering::Relaxed);
    let (_, trace) = engram_observe::with_trace(|| store.compact_paged_to_dir(&d.0, &cache).expect("compaction"));
    assert!(paced.load(Ordering::Relaxed) > before, "the compaction was not paced");
    assert!(
        engram_store::COMPACTION_PACED_BYTES.load(Ordering::Relaxed) > compaction_paced,
        "the compaction's own pacer was not handed its bytes"
    );
    // The merged segment is streamed, and synced on the 4 KiB cadence as it
    // is written, before the sync at its end.
    assert!(
        trace.counters().get("store.streamed segment synced a chunk").copied().unwrap_or(0) > 0,
        "the compaction synced none of its 4 KiB pieces: {:?}",
        trace.counters()
    );
    let merged: Vec<PathBuf> = segment_files(&d.0)
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().ends_with("-full.seg")))
        .collect();
    assert_eq!(merged.len(), 1, "one merged segment: {:?}", segment_files(&d.0));
    let file = std::fs::read(&merged[0]).expect("read");
    assert_eq!(version(&file), 5, "the merged segment is format 5");
    assert!(
        matches!(engram_store::sst::read_segment(&file), Err(engram_store::sst::SstError::Keyed)),
        "a reader without keys took a sealed store's paced, piece-synced compaction"
    );
    drop(store);
    // And the keys read back what the paced files hold.
    let (store, _) = open(&d.0, Some(&ring)).expect("the sealed directory reopens");
    for k in [0u32, 199, 1_000, 2_199] {
        assert_eq!(
            store.get(&values(), &k.to_be_bytes()),
            Some(vec![(k % 251) as u8; 64]),
            "value {k} after a paced compaction"
        );
    }
}

// ─── The opt-in ─────────────────────────────────────────────────────────────

/// Every value a store holds, `(body, value)`, and every structural row's body.
type Everything = (Vec<(Vec<u8>, Vec<u8>)>, Vec<Vec<u8>>);

/// What a store answers, read whole: every value and every structural row.
fn everything(store: &Store) -> Everything {
    (store.scan_body_prefix(&values(), b""), store.scan_bodies_prefix(&rows(), b""))
}

fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    v.sort();
    v
}

/// Remediation plan M20, the positive control of the refusals above: a paged
/// directory that held plaintext and is opted in to encryption at rest is
/// adopted at that one open — its log closed off with an adoption beacon,
/// every segment file rewritten under the keys — and from the next open on
/// it is a sealed directory like any other: it answers what it held, its
/// segments are keyed (a store without keys refuses them), and a value
/// planted in the clear afterwards is refused.
#[test]
fn an_opted_in_paged_directory_is_adopted_once_and_reopens_sealed() {
    let ring = ring();
    let d = Dir::new("opt-in");
    let (store, cache) = open(&d.0, None).expect("a plaintext directory");
    populate(&store, &d.0, &cache);
    let before = everything(&store);
    drop(store);
    assert!(!segment_files(&d.0).is_empty(), "the plaintext directory has a segment file");

    // A sealed open without the opt-in refuses the plaintext directory: its
    // segment files were written without the keys.
    match open(&d.0, Some(&ring)) {
        Err(e) => assert!(e.contains("without a key"), "{e}"),
        Ok(_) => panic!("a sealed store adopted segment files written without its keys"),
    }

    // The opt-in.
    let ar = at_rest(&ring);
    ar.set_opting_in(true);
    let (store, _) = Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &d.0.join("engram.wal"), Some(Arc::clone(&ar)))
        .expect("the opt-in adopts what the directory holds");
    assert_eq!(everything(&store), before, "the opt-in changed an answer");
    drop(store);
    ar.set_opting_in(false);

    // Sealed from here on: the same answers, and no file a keyless store
    // could have written.
    let (store, _) = open(&d.0, Some(&ring)).expect("the adopted directory opens sealed");
    assert_eq!(everything(&store), before, "the adopted directory answered differently");
    drop(store);
    match Store::open_paged_dir(&d.0, 1 << 20) {
        Err(e) => assert!(e.to_string().contains("sealed at rest"), "{e}"),
        Ok(_) => panic!("after the opt-in, a segment file opened without the keys"),
    }

    // And a value in the clear planted now is refused: appended after the
    // log's last beacon it is dropped; the plaintext records from before the
    // opt-in, covered by the adoption beacon, still replay.
    let path = d.0.join("engram.wal");
    let (_, entries) = Wal::read(&path).expect("read");
    let after = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let mut records: Vec<_> = entries.into_iter().map(|e| (e.header, e.payload)).collect();
    let mut payload = 7u32.to_be_bytes().to_vec();
    payload.extend_from_slice(b"planted");
    payload.extend_from_slice(b"a value in the clear");
    records.push((
        RoutingHeader {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(0),
            op: Op::Put,
            commit_ts: after + 1,
            continues: false,
        },
        payload,
    ));
    rewrite(&path, records);
    let (store, _) = open(&d.0, Some(&ring)).expect("opens");
    assert_eq!(store.get(&values(), b"planted"), None, "a value planted in the clear after the opt-in was served");
    assert_eq!(everything(&store), before);
}

/// A RECORD PAST A HOLE IS REFUSED AS A GAP ON A REPLICA HOLDING THE KEYS
/// (ledger L-2044), as a replica without them refuses it. The keyed apply
/// took every record past its last beacon's cover for held, so a batch that
/// ran to a beacon and then skipped a record answered `held: 0` and named no
/// hole, and one that led with a record past the hole applied nothing and
/// said nothing either.
#[test]
fn a_replica_holding_the_keys_refuses_a_record_past_a_hole_as_a_gap() {
    let ring = ring();
    let d = Dir::new("replica-gap");
    let path = d.0.join("engram.wal");
    let honest = honest_log(&path, &ring);
    let beacon = honest
        .iter()
        .position(|e| engram_log::is_beacon(&e.header) && e.seq > 0)
        .expect("a beacon past the first record");
    assert!(beacon + 2 < honest.len(), "the fixture: records after the beacon");
    // The run to the beacon, then the record after the next: a hole.
    let mut batch: Vec<Entry> = honest[..=beacon].to_vec();
    batch.push(honest[beacon + 2].clone());
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let refused = replica.apply(&batch).expect_err("a record past a hole was taken for held");
    assert_eq!(
        refused,
        engram_store::ApplyError::Gap {
            expected: honest[beacon + 1].seq,
            found: honest[beacon + 2].seq,
        }
    );
    assert_eq!(replica.next_seq(), honest[beacon + 1].seq, "the run to the beacon is applied, the replica at the hole");
    // A record past the hole first in the batch: refused at once, nothing applied.
    let mut batch: Vec<Entry> = vec![honest[beacon + 2].clone()];
    batch.extend(honest[..=beacon].iter().cloned());
    let mut replica = engram_store::Replica::with_at_rest(at_rest(&ring));
    let refused = replica.apply(&batch).expect_err("a record past a hole led the batch and was not refused");
    assert_eq!(
        refused,
        engram_store::ApplyError::Gap {
            expected: 0,
            found: honest[beacon + 2].seq,
        }
    );
    assert_eq!(replica.next_seq(), 0, "a record of a batch refused at its start was applied");
}
