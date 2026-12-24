#![allow(clippy::disallowed_methods)]
//! The integrity model (remediation plan decision D4, M20 and NEW-4; gate
//! G6): an attacker who can write a sealed directory's files but holds no key
//! cannot make the server accept a value, grant, index or row it did not
//! write. Deleting or rolling back rows is out of scope, and nothing here
//! claims it.
//!
//! Each route a keyless writer has into a directory is tried, each against a
//! control that is the same directory with nothing planted:
//!
//! - **the write-ahead log**: records appended after its end, and records
//!   inserted before its last one, the log's chain recomputed (it is not
//!   keyed, so no key is needed to recompute it);
//! - **a segment file**: a whole file written by a store with no keys, and a
//!   block edited in place with its hash recomputed;
//! - **a range-index sidecar** written in the clear, carrying the binding a
//!   clear sidecar carries, which needs no key to compute.
//!
//! What is planted is what the attacker would want served: a node's record
//! in the clear with values of their choosing, an adjacency row that moves a
//! traversal, a blind-index row that makes a `SEARCH` find another node.
//!
//! Each route names where its plant must be met (`Met`): an open or a read
//! refused for the reason the route is about — a route refused for any other
//! reason fails, so a plant the test itself broke cannot pass as a refusal —
//! or records dropped as no beacon covers them, and the graph answering as
//! its control.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{KeyPrefix, Kind, Namespace, Realm};
use engram_log::{CommitLog, Entry, RoutingHeader, Wal, WalAnchor};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Replica, Store};

const G: (Realm, Namespace) = (Realm(1), Namespace(1));

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!(
            "engram-d4-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        TmpDir(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A key ring whose table outlives any one store over it, as a keystore's
/// does across a restart.
fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn at_rest(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    AtRest::new(Arc::clone(ring), Arc::new(|| 1))
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// A sealed paged directory with its write-ahead log, as the server opens
/// one. An open the store refuses comes back as its refusal.
fn open_sealed(dir: &Path, ring: &Arc<KeyRing>) -> Result<(Store, Arc<BlockCache>), String> {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), Some(at_rest(ring)))
        .map_err(|e| e.to_string())
}

/// A plaintext paged directory with its write-ahead log.
fn open_plain(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open plaintext")
}

/// Seal the tail, write it to segment files, and checkpoint the log behind
/// them — what the server's maintenance does.
fn spill(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

/// Run `q` against a reopened store and say what it answered: the rows, or
/// the refusal — an error, or a panic at a read that failed verification.
fn answer(store: &Store, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let g = Graph::new(store.clone(), G.0, G.1);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&g, q))) {
        Ok(r) => r,
        Err(p) => Err(p
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "a read panicked".into())),
    }
}

/// Where a route's plant must be met, and for what reason — so a route
/// refused for some other reason (a helper that wrote a broken chain or a
/// file that does not parse) fails rather than passing as a refusal.
#[derive(Clone, Copy, Debug)]
enum Met {
    /// The open is refused, and its refusal names this.
    Open(&'static str),
    /// The open succeeds; the read that meets the plant is refused, naming this.
    Read(&'static str),
    /// The open succeeds having dropped this many records — the planted ones,
    /// which no beacon covers — and the graph answers as its control.
    Dropped(u64),
    /// Nothing refuses the plant on its way in: it lands, and the graph
    /// answers as its control regardless.
    Landed,
}

/// Assert `opened` — the store reopened over a route's plant — met it as
/// `want` says. `read` is the read the plant aims at, and `control` what it
/// answers in the directory with nothing planted.
///
/// Returns the store when it opened, for a route's own checks.
fn met(
    route: &str,
    want: Met,
    opened: Result<Store, String>,
    read: impl Fn(&Store) -> Result<Vec<Vec<Value>>, String>,
    control: &[Vec<Value>],
) -> Option<Store> {
    match (want, opened) {
        (Met::Open(cause), Err(e)) => {
            assert!(e.contains(cause), "{route}: the open was refused, but not as {cause:?}: {e}");
            eprintln!("[d4] {route}: the open was refused: {e}");
            None
        }
        (Met::Read(cause), Ok(store)) => match read(&store) {
            Err(e) => {
                assert!(e.contains(cause), "{route}: the read was refused, but not as {cause:?}: {e}");
                eprintln!("[d4] {route}: the read was refused: {e}");
                Some(store)
            }
            Ok(rows) => panic!("{route}: the read that meets the plant answered {rows:?}, not refused as {cause:?}"),
        },
        (Met::Dropped(n), Ok(store)) => {
            assert_eq!(store.unbeaconed_records_dropped(), n, "{route}: the records no beacon covered");
            assert_eq!(read(&store).as_deref(), Ok(control), "{route}: the graph answers as its control");
            Some(store)
        }
        (Met::Landed, Ok(store)) => {
            assert_eq!(store.unbeaconed_records_dropped(), 0, "{route}: nothing was dropped");
            assert_eq!(read(&store).as_deref(), Ok(control), "{route}: the graph answers as its control");
            Some(store)
        }
        (Met::Open(cause), Ok(store)) => {
            panic!("{route}: the open was not refused as {cause:?}; the read answered {:?}", read(&store))
        }
        (want, Err(e)) => panic!("{route}: the open was refused, where the plant should be met as {want:?}: {e}"),
    }
}

/// A segment file written without keys, as a sealed store's open refuses it.
const UNKEYED: &str = "written without a key";
/// A log record changed before a beacon, as the open refuses it.
const BEACON: &str = "beacon";
/// A block re-hashed without the key, as the read that meets it refuses it.
const REHASHED: &str = "do not match their hash";

// ─── The write-ahead log, as a keyless writer rewrites it ───────────────────

/// The log file's records, its anchor, and the chain recomputed over
/// `records` — written back in place of the file, as anyone who can write it
/// can, since the chain is not keyed.
fn rewrite_wal(dir: &Path, edit: impl FnOnce(Vec<Entry>) -> Vec<(RoutingHeader, Vec<u8>)>) {
    let path = dir.join("engram.wal");
    let (anchor, entries): (WalAnchor, Vec<Entry>) = Wal::read(&path).expect("read the log");
    let records = edit(entries);
    std::fs::remove_file(&path).expect("remove the log");
    let wal = Wal::create_anchored(&path, anchor).expect("a new log at the same anchor");
    let mut log = CommitLog::new();
    log.seed_anchor(anchor);
    log.attach_sink(wal);
    for (h, p) in records {
        log.append(h, p);
    }
    log.sync_now().expect("sync");
}

/// The newest commit timestamp among `entries`.
fn newest(entries: &[Entry]) -> u64 {
    entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0)
}

/// `planted`, stamped one by one after `after`, each its own commit.
fn stamped(planted: &[Entry], after: u64) -> Vec<(RoutingHeader, Vec<u8>)> {
    planted
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                RoutingHeader {
                    commit_ts: after + 1 + i as u64,
                    continues: false,
                    ..e.header
                },
                e.payload.clone(),
            )
        })
        .collect()
}

/// Every record as it was, and `planted` after the last of them.
fn appended(entries: Vec<Entry>, planted: &[Entry]) -> Vec<(RoutingHeader, Vec<u8>)> {
    let after = newest(&entries);
    let mut out: Vec<_> = entries.into_iter().map(|e| (e.header, e.payload)).collect();
    out.extend(stamped(planted, after));
    out
}

/// Every record as it was, with `planted` inserted before the last of them.
fn inserted(entries: Vec<Entry>, planted: &[Entry]) -> Vec<(RoutingHeader, Vec<u8>)> {
    let after = newest(&entries);
    let mut out: Vec<_> = entries.into_iter().map(|e| (e.header, e.payload)).collect();
    let last = out.pop().expect("a log with a record");
    out.extend(stamped(planted, after));
    out.push((RoutingHeader { commit_ts: after + 1 + planted.len() as u64, ..last.0 }, last.1));
    out
}

/// A store payload in the clear: `body_len | body | value`, the at-rest bit
/// clear — the one form a writer without keys can produce.
fn clear_payload(body: &[u8], value: &[u8]) -> Vec<u8> {
    let mut p = (body.len() as u32).to_be_bytes().to_vec();
    p.extend_from_slice(body);
    p.extend_from_slice(value);
    p
}

// ─── Segment files, as a keyless writer edits them ──────────────────────────

fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("seg-") && n.ends_with(".seg"))
        })
        .collect();
    v.sort();
    v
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

/// The footer's length for the format version a file declares.
fn footer_len(file: &[u8]) -> usize {
    let at = file.len() - 44;
    match u32::from_le_bytes(file[at..at + 4].try_into().expect("4")) {
        2 => 84,
        3 | 4 => 100,
        5 => 136,
        v => panic!("a segment format this test does not know: {v}"),
    }
}

/// Each data block's `(offset, len)`, read from the file's own index.
fn blocks(file: &[u8]) -> Vec<(usize, usize)> {
    let footer = file.len() - footer_len(file);
    let index_offset = read_u64(file, footer) as usize;
    let mut at = index_offset;
    let n = uvarint(file, &mut at);
    let mut out = Vec::new();
    for _ in 0..n {
        let klen = uvarint(file, &mut at) as usize;
        at += klen;
        let offset = read_u64(file, at) as usize;
        let len = read_u64(file, at + 8) as usize;
        at += 16;
        out.push((offset, len));
    }
    out
}

/// The hash a writer without keys computes for a block: the format's own
/// unkeyed rule, which the file's version names — BLAKE3 of the block's
/// bytes up to format 4; from format 5, the same bound to the segment's
/// sequence and the block's offset, under the block domain.
fn unkeyed_block_hash(file: &[u8], offset: usize, len: usize) -> [u8; 32] {
    let footer = file.len() - footer_len(file);
    let at = file.len() - 44;
    let version = u32::from_le_bytes(file[at..at + 4].try_into().expect("4"));
    let payload = &file[offset..offset + len];
    if version < 5 {
        return *blake3::hash(payload).as_bytes();
    }
    let seq = read_u64(file, footer + 16);
    let mut h = blake3::Hasher::new();
    h.update(b"engram-segment-block-v5\0");
    h.update(&seq.to_le_bytes());
    h.update(&(offset as u64).to_le_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

/// Replace `from` with `to` (equal lengths) wherever it occurs in a block of
/// one of `dir`'s segment files, and recompute that block's hash as a writer
/// without keys can ([`unkeyed_block_hash`]). True if anything was replaced.
fn edit_a_block_in_place(dir: &Path, from: &[u8], to: &[u8]) -> bool {
    assert_eq!(from.len(), to.len());
    for path in segment_files(dir) {
        let mut file = std::fs::read(&path).expect("read the segment");
        let Some(hit) = file.windows(from.len()).position(|w| w == from) else {
            continue;
        };
        let (offset, len) = blocks(&file)
            .into_iter()
            .find(|(o, l)| (*o..o + l).contains(&hit))
            .expect("the bytes are in a data block");
        file[hit..hit + to.len()].copy_from_slice(to);
        let hash = unkeyed_block_hash(&file, offset, len);
        file[offset + len..offset + len + 32].copy_from_slice(&hash);
        std::fs::write(&path, &file).expect("write the segment");
        return true;
    }
    false
}

/// A segment file a store without keys wrote, holding `entries` — copied into
/// `dir` under a sequence above every segment there, so a read meets it first.
fn plant_a_keyless_segment(dir: &Path, entries: &[Entry]) {
    let mut replica = Replica::new();
    replica.apply(entries).expect("a keyless replica applies the stream");
    let staging = TmpDir::new("staging");
    replica.store().into_paged(staging.path(), 1 << 20).expect("into paged");
    let made = segment_files(staging.path());
    assert!(!made.is_empty(), "the keyless store wrote a segment");
    for (i, f) in made.iter().enumerate() {
        std::fs::copy(f, dir.join(format!("seg-{:020}.seg", 9_000_000 + i))).expect("plant the segment");
    }
}

/// `entries` re-chained from genesis, as a stream a replica takes.
fn chained(records: Vec<(RoutingHeader, Vec<u8>)>) -> Vec<Entry> {
    let mut log = CommitLog::new();
    for (h, p) in records {
        log.append(h, p);
    }
    log.entries().to_vec()
}

// ─── A plaintext record and a sidecar in the clear ──────────────────────────

const READ_ALL: &str = "MATCH (n:Doc) RETURN n.secret ORDER BY n.secret";

/// Twenty documents in the graph, each `<word>-<i>`.
fn documents(g: &Graph, word: &str) {
    ok(g, &format!("UNWIND range(0, 19) AS i CREATE (:Doc {{secret: '{word}-' + toString(i)}})"));
}

/// The node records a store without keys writes for the same twenty
/// documents with the attacker's values: what a keyless writer would plant to
/// have them answered as the sealed graph's own.
fn plaintext_records() -> Vec<Entry> {
    let plain = Store::new();
    documents(&Graph::new(plain.clone(), G.0, G.1), "PLANTED");
    let records: Vec<Entry> = plain
        .log_tail(0)
        .into_iter()
        .filter(|e| e.header.kind == Kind::NODE && e.header.op == engram_log::Op::Put)
        .collect();
    assert_eq!(records.len(), 20, "one record per planted document");
    assert!(
        records.iter().all(|e| String::from_utf8_lossy(&e.payload).contains("PLANTED")),
        "the planted records are in the clear"
    );
    records
}

/// A sealed directory holding the twenty documents, some in a segment and
/// the rest in its log.
fn sealed_documents(dir: &Path, ring: &Arc<KeyRing>) {
    let (store, cache) = open_sealed(dir, ring).expect("a fresh sealed directory opens");
    let g = Graph::new(store.clone(), G.0, G.1);
    documents(&g, "SEALED");
    spill(&store, dir, &cache);
    ok(&g, "CREATE (:Note {about: 'the log holds this one'})");
}

/// What the control answers: the twenty sealed documents.
fn sealed_answer() -> Vec<Vec<Value>> {
    let mut v: Vec<String> = (0..20).map(|i| format!("SEALED-{i}")).collect();
    v.sort();
    v.into_iter().map(|s| vec![Value::Str(s)]).collect()
}

/// Remediation plan M20: in a sealed directory, a value in the clear is
/// refused wherever a keyless writer puts it — the log, a segment file — and
/// a range-index sidecar in the clear is refused even when it carries the
/// binding a clear sidecar carries.
#[test]
fn an_encrypted_directory_refuses_a_plaintext_record_or_sidecar_planted_in_its_files() {
    let ring = ring();
    let planted = plaintext_records();
    type Plant = fn(&Path, &[Entry]);
    let routes: [(&str, Plant, Met); 3] = [
        (
            "records appended to the log",
            |dir, planted| rewrite_wal(dir, |e| appended(e, planted)),
            Met::Dropped(20),
        ),
        (
            "records inserted before the log's last",
            |dir, planted| rewrite_wal(dir, |e| inserted(e, planted)),
            Met::Open(BEACON),
        ),
        (
            "a segment file written without keys",
            |dir, planted| {
                let rechained = chained(planted.iter().map(|e| (e.header, e.payload.clone())).collect());
                plant_a_keyless_segment(dir, &rechained);
            },
            Met::Open(UNKEYED),
        ),
    ];
    for (route, plant, want) in routes {
        let dir = TmpDir::new("plain-record");
        sealed_documents(dir.path(), &ring);
        // The control: the directory as the server left it.
        let (control, _) = open_sealed(dir.path(), &ring).unwrap_or_else(|e| panic!("{route}: the control: {e}"));
        assert_eq!(answer(&control, READ_ALL), Ok(sealed_answer()), "{route}: the control");
        drop(control);

        plant(dir.path(), &planted);
        let opened = open_sealed(dir.path(), &ring).map(|(s, _)| s);
        if let Err(e) = &opened {
            assert!(!e.contains("PLANTED"), "{route}: the refusal carries the plant: {e}");
        }
        met(route, want, opened, |s| answer(s, READ_ALL), &sealed_answer());
    }

    // The sidecar: the graph's own range index, opened with the keys and
    // written back in the clear under the binding a clear sidecar carries —
    // which hashes the file's name, its vintage, its graph's sealed set and
    // that set's segments, and its contents, and no key.
    let mut served = Vec::new();
    let dir = TmpDir::new("plain-sidecar");
    let store = Store::with_at_rest(at_rest(&ring));
    let g = Graph::new(store.clone(), G.0, G.1);
    documents(&g, "SEALED");
    let token = g.prop_token_peek("secret").expect("minted");
    store.seal();
    let _ = store.into_paged(dir.path(), 1 << 20).expect("into paged");
    assert_eq!(g.persist_indexes(dir.path(), &["secret"]).expect("persist"), 1);
    drop((g, store));
    let name = format!("idx-{:08x}{:08x}-{token}.idx", G.0.0, G.1.0);
    let path = dir.path().join(&name);
    let sealed = std::fs::read(&path).expect("the sidecar");
    // The sealed set of its graph the file was written over and the count
    // and list of its segments, then the envelope, which is bound to the
    // name, the set and the segments.
    let rest = sealed.strip_prefix(b"ENGRIDWQ").expect("a sealed sidecar");
    let count = u32::from_le_bytes(rest[8..12].try_into().expect("the count")) as usize;
    let (head, ct) = rest.split_at(12 + 16 * count);
    let (set, parts) = head.split_at(8);
    let mut bound_to = name.as_bytes().to_vec();
    bound_to.push(0);
    bound_to.extend_from_slice(set);
    bound_to.push(0);
    bound_to.extend_from_slice(parts);
    let image = at_rest(&ring)
        .open_sidecar(G.0, G.1, &bound_to, ct)
        .expect("it opens with the keys")
        .expect("not shredded");
    let index = engram_store::RangeIndex::from_bytes(&image, engram_store::IndexDef::new(token, engram_store::PropertyId(token)))
        .expect("the image parses");
    let mut binding = blake3::Hasher::new();
    binding.update(b"engram-index-sidecar-name-v3\0");
    binding.update(&(name.len() as u32).to_le_bytes());
    binding.update(name.as_bytes());
    binding.update(&index.as_of().to_le_bytes());
    binding.update(set);
    binding.update(parts);
    binding.update(&image[image.len() - 32..]);
    let mut clear = b"ENGRIDWP".to_vec();
    clear.extend_from_slice(head);
    clear.extend_from_slice(binding.finalize().as_bytes());
    clear.extend_from_slice(&image);
    std::fs::write(&path, &clear).expect("plant the clear sidecar");
    let ((reopened, _), tr) = engram_observe::with_trace(|| {
        Store::open_paged_dir_with(dir.path(), 1 << 20, Some(at_rest(&ring))).expect("reopen")
    });
    let g = Graph::new(reopened, G.0, G.1);
    let (ids, served_by) = engram_observe::with_trace(|| {
        g.index_probe_eq("secret", &Value::Str("SEALED-7".into()), None).expect("probe").expect("servable")
    });
    assert_eq!(ids.len(), 1, "the answer is right regardless");
    let from_disk = served_by.counters().get("graph.range index served from disk").copied().unwrap_or(0);
    if from_disk != 0 {
        served.push(format!(
            "a range-index sidecar in the clear was adopted by a store that seals at rest: {:?} / {:?}",
            tr.counters(),
            served_by.counters()
        ));
    }
    if path.exists() && !std::fs::read(&path).expect("read").starts_with(b"ENGRIDWQ") {
        served.push("the range-index sidecar in the clear was left on disk".into());
    }
    assert!(served.is_empty(), "{served:#?}");
}

// ─── Structural rows ────────────────────────────────────────────────────────

const OUT_OF_ZERO: &str = "MATCH (a:P {id: 0})-[:R]->(b) RETURN b.id ORDER BY b.id";

/// Six nodes and two edges, 0 → 1 and 0 → 2, in a sealed directory's
/// segments. Returns the internal ids of nodes 0, 1 and 5.
fn sealed_edges(dir: &Path, ring: &Arc<KeyRing>) -> (u64, u64, u64) {
    let (store, cache) = open_sealed(dir, ring).expect("a fresh sealed directory opens");
    let g = Graph::new(store.clone(), G.0, G.1);
    ok(&g, "UNWIND range(0, 5) AS i CREATE (:P {id: i})");
    ok(&g, "MATCH (a:P {id: 0}), (b:P) WHERE b.id IN [1, 2] CREATE (a)-[:R]->(b)");
    let id = |i: i64| match &ok(&g, &format!("MATCH (n:P {{id: {i}}}) RETURN id(n)"))[0][0] {
        Value::Int(v) => *v as u64,
        other => panic!("an id: {other:?}"),
    };
    let ids = (id(0), id(1), id(5));
    spill(&store, dir, &cache);
    // And a record the log holds after the checkpoint.
    ok(&g, "CREATE (:Q {id: 99})");
    ids
}

/// The out-adjacency row of `from` → `to` among `entries`, as the log holds it.
fn out_row(entries: &[Entry], from: u64, to: u64) -> Entry {
    entries
        .iter()
        .find(|e| {
            e.header.kind == Kind::INDEX_ENTRY
                && e.header.op == engram_log::Op::Put
                && Store::log_entry_parts(e).is_some_and(|(body, value)| {
                    value.is_some_and(<[u8]>::is_empty)
                        && body.len() == 29
                        && body[0] == b'O'
                        && body[1..9] == from.to_be_bytes()
                        && body[13..21] == to.to_be_bytes()
                })
        })
        .cloned()
        .unwrap_or_else(|| panic!("no out-row {from} -> {to}"))
}

/// `row` moved to name `to` as its far end: the same edge, planted to lead
/// somewhere else.
fn retargeted(row: &Entry, to: u64) -> Entry {
    let (body, _) = Store::log_entry_parts(row).expect("a store payload");
    let mut body = body.to_vec();
    body[13..21].copy_from_slice(&to.to_be_bytes());
    Entry {
        payload: clear_payload(&body, &[]),
        ..row.clone()
    }
}

/// Remediation plan NEW-4: adjacency and label membership are rows that hold
/// no value, so nothing seals them. In a sealed directory they are
/// authenticated instead — a segment's blocks, index and footer by keyed
/// hashes, the log by keyed beacons — so a row planted with every unkeyed
/// hash recomputed moves no traversal.
#[test]
fn a_planted_adjacency_row_with_a_recomputed_hash_is_refused() {
    let ring = ring();
    // The honest log, from which the rows to plant are taken.
    let probe = TmpDir::new("adj-probe");
    let (store, _cache) = open_sealed(probe.path(), &ring).expect("open");
    let g = Graph::new(store.clone(), G.0, G.1);
    ok(&g, "UNWIND range(0, 5) AS i CREATE (:P {id: i})");
    ok(&g, "MATCH (a:P {id: 0}), (b:P) WHERE b.id IN [1, 2] CREATE (a)-[:R]->(b)");
    let entries = store.log_tail(0);
    drop((g, store));

    type Plant = fn(&Path, &[Entry], (u64, u64, u64));
    let routes: [(&str, Plant, Met); 4] = [
        (
            "an out-row appended to the log",
            |dir, entries, (zero, one, five)| {
                let row = retargeted(&out_row(entries, zero, one), five);
                rewrite_wal(dir, |e| appended(e, &[row]));
            },
            Met::Dropped(1),
        ),
        (
            "an out-row inserted before the log's last",
            |dir, entries, (zero, one, five)| {
                let row = retargeted(&out_row(entries, zero, one), five);
                rewrite_wal(dir, |e| inserted(e, &[row]));
            },
            Met::Open(BEACON),
        ),
        (
            "an out-row edited in a segment block, its hash recomputed",
            |dir, entries, (zero, one, five)| {
                let row = out_row(entries, zero, one);
                let (body, _) = Store::log_entry_parts(&row).expect("payload");
                let mut key = Vec::new();
                engram_key::KeyPrefix {
                    realm: row.header.realm,
                    namespace: row.header.namespace,
                    kind: row.header.kind,
                    partition: row.header.partition,
                }
                .encode_into(&mut key);
                key.extend_from_slice(body);
                let mut moved = key.clone();
                let at = key.len() - 16;
                moved[at..at + 8].copy_from_slice(&five.to_be_bytes());
                assert!(edit_a_block_in_place(dir, &key, &moved), "the out-row is in a segment block");
            },
            Met::Read(REHASHED),
        ),
        (
            "an out-row in a segment file written without keys",
            |dir, entries, (zero, one, five)| {
                let row = retargeted(&out_row(entries, zero, one), five);
                let mut records: Vec<_> = entries.iter().map(|e| (e.header, e.payload.clone())).collect();
                records.extend(stamped(&[row], newest(entries)));
                plant_a_keyless_segment(dir, &chained(records));
            },
            Met::Open(UNKEYED),
        ),
    ];
    let honest = vec![vec![Value::Int(1)], vec![Value::Int(2)]];
    for (route, plant, want) in routes {
        let dir = TmpDir::new("adj");
        let ids = sealed_edges(dir.path(), &ring);
        let (control, _) = open_sealed(dir.path(), &ring).unwrap_or_else(|e| panic!("{route}: the control: {e}"));
        assert_eq!(answer(&control, OUT_OF_ZERO).as_ref(), Ok(&honest), "{route}: the control");
        drop(control);

        plant(dir.path(), &entries, ids);
        // A traversal the planted row moved answers otherwise than the
        // control, and `met` fails it.
        met(route, want, open_sealed(dir.path(), &ring).map(|(s, _)| s), |s| answer(s, OUT_OF_ZERO), &honest);
    }
}

// ─── The blind index ────────────────────────────────────────────────────────

/// A searchable `email` column on the graph, under a column key of its own.
fn email_column(g: &Graph, ring: &KeyRing) -> ColumnCatalog {
    ring.provision(G.0, 1).expect("tenant key");
    let key = ring.create_column_key(G.0, 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "email".into(),
        ColumnDef {
            mode: Mode::Searchable,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat.clone()).expect("columns");
    cat
}

/// A session granted `SEARCH` on the column and nothing more.
fn search(g: &Graph, email: &str) -> Result<Vec<Vec<Value>>, String> {
    let grants = ColumnGrants {
        decrypt: Default::default(),
        search: ["email".to_string()].into_iter().collect(),
    };
    let q = format!("MATCH (n:P {{email: '{email}'}}) RETURN n.name ORDER BY n.name");
    let parsed = parse_statement(&q).map_err(|e| e.to_string())?;
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        g.with_columns(&grants, || run_query(g, &parsed, BTreeMap::new()))
    }));
    match run {
        Ok(Ok((Ok(r), _))) => Ok(r.rows),
        Ok(Ok((Err(e), _))) => Err(e.to_string()),
        Ok(Err(e)) => Err(format!("{e:?}")),
        Err(_) => Err("a read panicked".into()),
    }
}

/// The blind-index row of `id` among `entries`, copied to name `other`: a
/// row of the graph's own, under the graph's own column key, moved to
/// another node — which a lookup of the value it was written for would find.
fn blind_copy(entries: &[Entry], id: u64, other: u64) -> Entry {
    let row = entries
        .iter()
        .find(|e| {
            e.header.kind == Kind::PROTECTED_INDEX_ENTRY
                && e.header.op == engram_log::Op::Put
                && Store::log_entry_parts(e).is_some_and(|(body, _)| body.len() == 29 && body[21..29] == id.to_be_bytes())
        })
        .cloned()
        .expect("the blind row of the node");
    let (body, value) = Store::log_entry_parts(&row).expect("a store payload");
    let mut body = body.to_vec();
    body[21..29].copy_from_slice(&other.to_be_bytes());
    Entry {
        payload: clear_payload(&body, value.expect("a marker")),
        ..row
    }
}

/// Remediation plan NEW-4 (from NEW-2): a blind-index row's marker was one
/// sealed empty value per key generation, bound to a constant, and a lookup
/// read keys only — so a copy of a node's own row under another node's id,
/// inside its own namespace, would be served to a `SEARCH`-only session as
/// that node. In a sealed directory's files the copy is refused as any
/// planted row is; and the marker is bound to its row, so a copy that reaches
/// the store by another route answers nothing.
#[test]
fn a_blind_row_planted_under_another_node_id_is_not_served() {
    let ring = ring();
    let names = |rows: Vec<Vec<Value>>| -> Vec<String> {
        rows.into_iter().map(|r| format!("{:?}", r[0])).collect()
    };
    // The log's copy is appended after its last beacon, and dropped; the
    // segment file is refused; the stream takes the copy as it comes, and
    // the marker bound to its row is what keeps it from answering.
    let routes = [
        ("the log", Met::Dropped(1)),
        ("a segment file written without keys", Met::Open(UNKEYED)),
        ("a replayed stream", Met::Landed),
    ];
    for (route, want) in routes {
        let dir = TmpDir::new("blind");
        let wal = dir.path().join("engram.wal");
        let store = Store::open_wal_with(&wal, Some(at_rest(&ring))).expect("a sealed durable store");
        let g = Graph::new(store.clone(), G.0, G.1);
        let catalog = email_column(&g, &ring);
        ok(&g, "CREATE (:P {name: 'alice', email: 'alice@example.com'})");
        ok(&g, "CREATE (:P {name: 'decoy', email: 'decoy@example.com'})");
        let id = |name: &str| match &ok(&g, &format!("MATCH (n:P {{name: '{name}'}}) RETURN id(n)"))[0][0] {
            Value::Int(v) => *v as u64,
            other => panic!("an id: {other:?}"),
        };
        let (alice, decoy) = (id("alice"), id("decoy"));
        assert_eq!(
            search(&g, "alice@example.com").map(names),
            Ok(vec!["Str(\"alice\")".to_string()]),
            "{route}: the control"
        );
        let entries = store.log_tail(0);
        drop((g, store));
        let copy = blind_copy(&entries, alice, decoy);
        let copy_partition = copy.header.partition;

        let reopened: Result<Store, String> = match route {
            "the log" => {
                rewrite_wal(dir.path(), |e| appended(e, &[copy]));
                Store::open_wal_with(&wal, Some(at_rest(&ring))).map_err(|e| format!("{e:?}"))
            }
            "a segment file written without keys" => {
                let segs = dir.path().join("segments");
                std::fs::create_dir_all(&segs).expect("dir");
                let mut records: Vec<_> = entries.iter().map(|e| (e.header, e.payload.clone())).collect();
                records.extend(stamped(&[copy], newest(&entries)));
                plant_a_keyless_segment(&segs, &chained(records));
                Store::open_paged_dir_with(&segs, 1 << 20, Some(at_rest(&ring)))
                    .map(|(s, _)| s)
                    .map_err(|e| e.to_string())
            }
            _ => {
                let mut records: Vec<_> = entries.iter().map(|e| (e.header, e.payload.clone())).collect();
                records.extend(stamped(&[copy], newest(&entries)));
                Store::recover_with(&chained(records), Some(at_rest(&ring))).map_err(|e| format!("{e:?}"))
            }
        };
        let blind_rows = KeyPrefix {
            realm: G.0,
            namespace: G.1,
            kind: Kind::PROTECTED_INDEX_ENTRY,
            partition: copy_partition,
        };
        let lookup = |store: &Store, email: &str| {
            let g = Graph::new(store.clone(), G.0, G.1);
            g.set_columns(catalog.clone()).expect("columns");
            search(&g, email)
        };
        // A copy that is served answers alice's lookup with the decoy too,
        // and `met` fails it.
        let alice_only = vec![vec![Value::Str("alice".into())]];
        let Some(store) = met(route, want, reopened, |s| lookup(s, "alice@example.com"), &alice_only) else {
            continue;
        };
        // The stream's copy did land — it is the marker that answers
        // nothing — and the log's did not.
        let landed = if matches!(want, Met::Landed) { 3 } else { 2 };
        assert_eq!(store.scan_bodies_prefix(&blind_rows, b"").len(), landed, "{route}: the blind rows held");
        assert_eq!(
            lookup(&store, "decoy@example.com").map(names),
            Ok(vec!["Str(\"decoy\")".to_string()]),
            "{route}: the graph's own lookups answer as before"
        );
    }
}

// ─── The positive controls ──────────────────────────────────────────────────

/// What a graph answers, read back whole: values, traversals and counts.
fn everything(store: &Store) -> Vec<Vec<Vec<Value>>> {
    [
        "MATCH (n:P) RETURN n.id ORDER BY n.id",
        OUT_OF_ZERO,
        "MATCH (n:P) RETURN count(n)",
        "MATCH ()-[r:R]->() RETURN count(r)",
        "MATCH (n:Note) RETURN n.about",
    ]
    .iter()
    .map(|q| answer(store, q).unwrap_or_else(|e| panic!("{q}: {e}")))
    .collect()
}

fn graph_with_everything(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    let g = Graph::new(store.clone(), G.0, G.1);
    ok(&g, "UNWIND range(0, 5) AS i CREATE (:P {id: i})");
    ok(&g, "MATCH (a:P {id: 0}), (b:P) WHERE b.id IN [1, 2] CREATE (a)-[:R]->(b)");
    spill(store, dir, cache);
    ok(&g, "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)");
    ok(&g, "CREATE (:Note {about: 'in the log'})");
}

/// The control the refusals above are measured against: a directory sealed
/// by the store itself reopens, twice, and answers exactly as it did — its
/// rows, its traversals, its counts.
#[test]
fn a_legitimately_sealed_directory_reopens_and_answers_identically() {
    let ring = ring();
    let dir = TmpDir::new("honest");
    let (store, cache) = open_sealed(dir.path(), &ring).expect("open");
    graph_with_everything(&store, dir.path(), &cache);
    let before = everything(&store);
    drop(store);
    for round in 0..2 {
        let (store, cache) = open_sealed(dir.path(), &ring).unwrap_or_else(|e| panic!("reopen {round}: {e}"));
        assert_eq!(everything(&store), before, "round {round}: the sealed directory answered differently");
        // Maintenance runs between the restarts, as the server's would.
        spill(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
        assert_eq!(everything(&store), before, "round {round}: compaction changed an answer");
    }
}

/// A directory that never opted in to encryption at rest still opens and
/// answers as it did, with no keys anywhere.
#[test]
fn a_plaintext_directory_that_never_opted_in_still_opens() {
    let dir = TmpDir::new("plain");
    let (store, cache) = open_plain(dir.path());
    graph_with_everything(&store, dir.path(), &cache);
    let before = everything(&store);
    drop(store);
    let (store, _) = open_plain(dir.path());
    assert_eq!(everything(&store), before, "the plaintext directory answered differently");
}
