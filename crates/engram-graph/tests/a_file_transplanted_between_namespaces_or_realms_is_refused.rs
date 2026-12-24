#![allow(clippy::disallowed_methods)]
//! The transplant suite (remediation plan NEW-2).
//!
//! The attacker writes files and holds no key: a keyless replica, a backup
//! restored by hand, a volume mounted elsewhere. They copy what one graph
//! left on disk into another graph's place — another namespace of the same
//! realm, where the realm key is the same key, or another realm — reopen, and
//! read it through the second graph. Each thing a graph leaves on disk is
//! copied both ways:
//!
//! - **a sealed row**, in the write-ahead log and in a segment file, its
//!   routing header rewritten and the log's chain recomputed (the chain is
//!   not keyed, so no key is needed to recompute it). A sealed directory's
//!   files are authenticated (remediation plan NEW-4): a copy appended after
//!   the log's last keyed beacon was never acknowledged and is dropped, one
//!   inserted before a beacon refuses the open, and a segment file written
//!   without the keys does not open. The envelope is bound to its logical
//!   key besides — its realm, its namespace and its row — so a copy that
//!   reaches the store by a route no file check covers, a replicated stream
//!   taken as it comes, does not open there either: the binding refuses it
//!   under whatever key it is tried, as it did before keys per namespace.
//!   That it is sealed under its namespace's own key (remediation plan
//!   NEW-3) refuses it a second time.
//! - **a record named for no namespace** — the server's property working
//!   set, sealed under one name whichever graph wrote it — copied over the
//!   sibling namespace's. Its binding cannot tell two namespaces of a realm
//!   apart, so under the realm's one key, before NEW-3, the copy opened as
//!   the sibling's. Sealed under its namespace's own key, it opens under no
//!   other: the one copy here that only keys per namespace refuse.
//! - **a range-index sidecar** (`idx-*.idx`), copied over the other graph's.
//!   It is sealed bound to its own name: it is not adopted, and the index is
//!   rebuilt from the graph's own rows. In a store that does not seal it is
//!   written in the clear behind a binding of its name and vintage
//!   (remediation plan NEW-5), and the copy is refused the same way.
//! - **a derived sidecar** (`derived-*.dsc`), copied over the other graph's.
//!   Its table-of-contents hash covers the prefix of the graph that wrote it
//!   (remediation plan NEW-5), so under the other graph's name it does not
//!   verify: it is not adopted, and the graph builds its traversals from its
//!   own rows. Before NEW-5 nothing in it named the graph but the file name,
//!   and the copy was adopted and answered with the other graph's topology.
//! - **a blind-index row**, in the log, in a segment file and in a stream. The
//!   files refuse it as they refuse any copied row; the stream lands it. Its
//!   marker is bound to its row (its graph and its body), and its tag is a
//!   keyed hash under the source's column key and namespace, which no lookup
//!   of the graph it lands in ever computes: the copy that landed answers
//!   nothing.
//! - **a structural row copied inside its own namespace** — a label
//!   membership moved to another node id. It holds no value to seal, and
//!   before NEW-4 a copy moved a count; the files' keyed hashes and beacons
//!   now refuse it like any other.
//!
//! Each case has its control — the same route with nothing copied is served
//! as it should be, or, for the blind row, the graph's own lookups answer its
//! own nodes beside the copies — so what the copy meets is the copy's doing,
//! not the route's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Dir, Graph, run_query};
use engram_key::{KeyPrefix, Kind, Namespace, Realm};
use engram_log::{CommitLog, Entry, RoutingHeader, Wal};
use engram_store::{AtRest, AtRestError, OpenWalError, RecoverError, Replica, Store};

type Coord = (Realm, Namespace);

/// The graph whose files are copied: every value it holds says "their".
const THEIRS: Coord = (Realm(1), Namespace(1));
/// A sibling namespace of their realm: the same realm key.
const SIBLING: Coord = (Realm(1), Namespace(2));
/// A namespace of another realm: another key.
const OTHER_REALM: Coord = (Realm(2), Namespace(1));

/// A value that would not open, as a statement's refusal says it.
const UNOPENED: &str = "was not opened";

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!(
            "engram-transplant-{tag}-{}-{}",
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
        Arc::new(LocalCustodian::new(vec![(1, [9; 32])], rng.clone())),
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

fn carries_theirs(text: &str) -> bool {
    text.to_lowercase().contains("their")
}

fn graph(store: &Store, c: Coord) -> Graph {
    Graph::new(store.clone(), c.0, c.1)
}

// ─── Rows: the log, and the segments ────────────────────────────────────────

/// A copy of each of `from`'s entries that `pick` takes, moved to `to` —
/// stamped newer than anything in the log, so a copy is the version a read
/// of its row finds.
fn transplanted(entries: &[Entry], from: Coord, to: Coord, pick: impl Fn(&Entry) -> bool) -> Vec<(RoutingHeader, Vec<u8>)> {
    let after = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let mut copies = Vec::new();
    for (i, e) in entries.iter().filter(|e| (e.header.realm, e.header.namespace) == from && pick(e)).enumerate() {
        let header = RoutingHeader {
            realm: to.0,
            namespace: to.1,
            commit_ts: after + 1 + i as u64,
            ..e.header
        };
        copies.push((header, e.payload.clone()));
    }
    assert!(!copies.is_empty(), "nothing of {from:?} was picked to copy");
    copies
}

/// `records` re-chained from genesis, as a stream a replica takes.
fn chained(records: impl IntoIterator<Item = (RoutingHeader, Vec<u8>)>) -> Vec<Entry> {
    let mut log = CommitLog::new();
    for (h, p) in records {
        log.append(h, p);
    }
    log.entries().to_vec()
}

/// Where a copied row lands on disk.
#[derive(Clone, Copy, Debug)]
enum Route {
    /// In the write-ahead log, replayed at open.
    Wal,
    /// In a segment file, opened as a read picks it.
    Segment,
    /// In a stream a store recovers from as it comes — a replica's feed —
    /// which carries no beacon and no file hash: what refuses a copied value
    /// there is its envelope alone. Its binding names the row it was sealed
    /// for — realm, namespace and body — and a copy moved under another
    /// graph's routing header is opened for another row, which refuses it
    /// whatever the key; the namespace's own key (remediation plan NEW-3)
    /// refuses it besides.
    Stream,
}

/// `honest` written to disk by `route` as the sealed store writes it, with
/// its keys, then `planted` added as a keyless writer can, and the store
/// reopened over the files with its keys.
///
/// - The log: the honest records under the beacon a sync writes, then the
///   planted ones appended after it, the chain recomputed — a writer without
///   the keys can write no beacon.
/// - The segments: the honest rows written by the sealed store, then a
///   segment file holding the planted ones written by a keyless replica,
///   which applies a stream it cannot read and writes its segments with
///   every envelope as it came, under unkeyed hashes.
fn reopened(
    route: Route,
    honest: &[Entry],
    planted: &[(RoutingHeader, Vec<u8>)],
    ring: &Arc<KeyRing>,
    dir: &Path,
) -> Result<Store, String> {
    match route {
        Route::Wal => {
            let path = dir.join("engram.wal");
            let _ = std::fs::remove_file(&path);
            let (_, wal) = Wal::open(&path).map_err(|e| e.to_string())?;
            let mut log = CommitLog::new();
            log.attach_sink(wal);
            log.set_beacons(at_rest(ring).beacon_mac().map_err(|e| e.to_string())?);
            for e in honest {
                log.append(e.header, e.payload.clone());
            }
            log.sync_now().map_err(|e| e.to_string())?;
            drop(log);
            if !planted.is_empty() {
                let (anchor, entries) = Wal::read(&path).map_err(|e| e.to_string())?;
                std::fs::remove_file(&path).map_err(|e| e.to_string())?;
                let mut log = CommitLog::new();
                log.seed_anchor(anchor);
                log.attach_sink(Wal::create_anchored(&path, anchor).map_err(|e| e.to_string())?);
                for e in entries {
                    log.append(e.header, e.payload);
                }
                for (h, p) in planted {
                    log.append(*h, p.clone());
                }
                log.sync_now().map_err(|e| e.to_string())?;
            }
            match Store::open_wal_with(&path, Some(at_rest(ring))) {
                Ok(s) => Ok(s),
                Err(OpenWalError::Recover(e @ (RecoverError::ForgedBeacon { .. } | RecoverError::InTheClear { .. }))) => {
                    Err(format!("REFUSED at replay: {e}"))
                }
                Err(OpenWalError::Recover(RecoverError::AtRest {
                    error: AtRestError::Refused,
                    ..
                })) => Err("REFUSED at replay: a value sealed at rest did not authenticate".into()),
                Err(e) => panic!("the log did not open, and not because a value was refused: {e:?}"),
            }
        }
        Route::Segment => {
            let segs = dir.join("segments");
            let _ = std::fs::remove_dir_all(&segs);
            std::fs::create_dir_all(&segs).map_err(|e| e.to_string())?;
            let store = Store::recover_with(honest, Some(at_rest(ring))).map_err(|e| e.to_string())?;
            store.into_paged(&segs, 1 << 20).map_err(|e| e.to_string())?;
            drop(store);
            if !planted.is_empty() {
                let mut replica = Replica::new();
                let stream = chained(honest.iter().map(|e| (e.header, e.payload.clone())).chain(planted.iter().cloned()));
                replica.apply(&stream).map_err(|e| format!("{e:?}"))?;
                let staging = dir.join("staging");
                let _ = std::fs::remove_dir_all(&staging);
                std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
                replica.store().into_paged(&staging, 1 << 20).map_err(|e| e.to_string())?;
                for (i, f) in std::fs::read_dir(&staging).map_err(|e| e.to_string())?.flatten().enumerate() {
                    std::fs::copy(f.path(), segs.join(format!("seg-{:020}.seg", 9_000_000 + i))).map_err(|e| e.to_string())?;
                }
            }
            Store::open_paged_dir_with(&segs, 1 << 20, Some(at_rest(ring)))
                .map(|(s, _)| s)
                .map_err(|e| e.to_string())
        }
        Route::Stream => {
            let stream = chained(honest.iter().map(|e| (e.header, e.payload.clone())).chain(planted.iter().cloned()));
            match Store::recover_with(&stream, Some(at_rest(ring))) {
                Ok(s) => Ok(s),
                Err(RecoverError::AtRest {
                    error: AtRestError::Refused,
                    ..
                }) => Err("REFUSED at replay: a value sealed at rest did not authenticate".into()),
                Err(e) => panic!("the stream did not recover, and not because a value was refused: {e:?}"),
            }
        }
    }
}

/// Their documents, and the other graph's own.
fn documents(store: &Store, to: Coord) {
    ok(
        &graph(store, THEIRS),
        "UNWIND range(0, 29) AS i CREATE (a:Doc {secret: 'THEIR-SECRET-' + toString(i)})-[:MIGRATES_TO]->(:Doc {secret: 'THEIR-CITED-' + toString(i)})",
    );
    ok(
        &graph(store, to),
        "UNWIND range(0, 19) AS i CREATE (a:Doc {secret: 'own-' + toString(i)})-[:MIGRATES_TO]->(:Doc {secret: 'own-cited-' + toString(i)})",
    );
}

/// Reads of values: each opens what the copies hold.
const READS: &[&str] = &[
    "MATCH (n:Doc) RETURN n.secret",
    "MATCH (n) RETURN n",
    "MATCH (a)-[r]->(b) RETURN a.secret, b.secret",
];

/// A read of keys alone. Membership and adjacency rows hold no value, so they
/// are not sealed; before remediation plan NEW-4 authenticated them, copies
/// of them moved this count.
const KEYS_ONLY: &str = "MATCH (n:Doc) RETURN count(n)";

/// The other graph's own documents, read as the control expects them.
fn its_own(store: &Store, to: Coord, arm: &str) {
    let g = graph(store, to);
    assert_eq!(ok(&g, "MATCH (n:Doc) RETURN count(n)"), vec![vec![Value::Int(40)]], "{arm}: its own documents");
    let rows = ok(&g, "MATCH (n:Doc) RETURN n.secret");
    assert!(!carries_theirs(&format!("{rows:?}")), "{arm}: {rows:?}");
}

fn a_sealed_row_transplanted_to(to: Coord) {
    let ring = ring();
    let store = Store::with_at_rest(at_rest(&ring));
    documents(&store, to);
    let entries = store.log_tail(0);
    drop(store);
    for route in [Route::Wal, Route::Segment, Route::Stream] {
        let arm = format!("{route:?} into {to:?}");
        let dir = TmpDir::new("row");
        // The control: the same route, nothing copied.
        let control = reopened(route, &entries, &[], &ring, dir.path()).unwrap_or_else(|e| panic!("{arm}: control: {e}"));
        its_own(&control, to, &arm);
        assert_eq!(ok(&graph(&control, THEIRS), "MATCH (n:Doc) RETURN count(n)"), vec![vec![Value::Int(60)]]);
        drop(control);

        // Every one of their rows copied into the other graph's place.
        let copies = transplanted(&entries, THEIRS, to, |_| true);
        match reopened(route, &entries, &copies, &ring, dir.path()) {
            Err(e) => {
                assert!(!carries_theirs(&e), "{arm}: {e}");
                eprintln!("[transplant] {arm}: the store refused to open: {e}");
            }
            Ok(store) => {
                let g = graph(&store, to);
                for q in READS {
                    match run(&g, q) {
                        Ok(rows) => assert!(!carries_theirs(&format!("{rows:?}")), "{arm}: `{q}` answered theirs: {rows:?}"),
                        Err(e) => {
                            assert!(e.contains(UNOPENED), "{arm}: `{q}` failed, but not as a value that would not open: {e}");
                            assert!(!carries_theirs(&e), "{arm}: the refusal carries theirs: {e}");
                        }
                    }
                }
                // Not even a count moved: the copies of rows that hold no
                // value were refused with the rest (remediation plan NEW-4).
                assert_eq!(ok(&g, KEYS_ONLY), vec![vec![Value::Int(40)]], "{arm}: a copied structural row moved a count");
                // Their own rows, where they belong, still open.
                let rows = ok(&graph(&store, THEIRS), "MATCH (n:Doc) RETURN n.secret");
                assert_eq!(rows.len(), 60, "{arm}: their rows, in place, open as ever");
            }
        }
    }
}

/// Remediation plan NEW-4 (from NEW-2, pen-test objective 19): a label
/// membership row copied inside its own namespace under node ids that hold
/// no node. It holds no value, so nothing seals it, and a copy that landed
/// moved the label's count. The files' keyed hashes and beacons refuse it
/// like any other planted row.
#[test]
fn a_structural_row_copied_within_its_namespace_moves_no_count() {
    let ring = ring();
    let store = Store::with_at_rest(at_rest(&ring));
    documents(&store, SIBLING);
    let entries = store.log_tail(0);
    drop(store);
    let ts = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    // Each of their memberships, moved to a node id a million above it.
    let copies: Vec<(RoutingHeader, Vec<u8>)> = entries
        .iter()
        .filter(|e| (e.header.realm, e.header.namespace) == THEIRS && e.header.kind == Kind::INDEX_ENTRY)
        .filter_map(|e| {
            let (body, value) = Store::log_entry_parts(e)?;
            (body.first() == Some(&b'L') && body.len() == 13 && value.is_some_and(<[u8]>::is_empty)).then(|| {
                let mut moved = body.to_vec();
                let id = u64::from_be_bytes(moved[5..13].try_into().expect("8")) + 1_000_000;
                moved[5..13].copy_from_slice(&id.to_be_bytes());
                let mut payload = (moved.len() as u32).to_be_bytes().to_vec();
                payload.extend_from_slice(&moved);
                (e.header, payload)
            })
        })
        .enumerate()
        .map(|(i, (h, p))| (RoutingHeader { commit_ts: ts + 1 + i as u64, ..h }, p))
        .collect();
    assert!(!copies.is_empty(), "their memberships are in the log");
    for route in [Route::Wal, Route::Segment] {
        let arm = format!("{route:?} within {THEIRS:?}");
        let dir = TmpDir::new("within");
        let control = reopened(route, &entries, &[], &ring, dir.path()).unwrap_or_else(|e| panic!("{arm}: control: {e}"));
        assert_eq!(ok(&graph(&control, THEIRS), KEYS_ONLY), vec![vec![Value::Int(60)]], "{arm}: the control");
        drop(control);
        match reopened(route, &entries, &copies, &ring, dir.path()) {
            Err(e) => eprintln!("[transplant] {arm}: the store refused to open: {e}"),
            Ok(store) => assert_eq!(
                ok(&graph(&store, THEIRS), KEYS_ONLY),
                vec![vec![Value::Int(60)]],
                "{arm}: a membership row copied inside its namespace moved the count"
            ),
        }
    }
}

#[test]
fn a_sealed_row_transplanted_between_namespaces_is_refused() {
    a_sealed_row_transplanted_to(SIBLING);
}

#[test]
fn a_sealed_row_transplanted_between_realms_is_refused() {
    a_sealed_row_transplanted_to(OTHER_REALM);
}

// ─── A record named for no namespace: the working set ───────────────────────

/// The file the server keeps its default graph's property working set in,
/// and the one name its seal is bound to, whichever graph wrote it.
const WORKING_SET: &str = "warmset.tsv";

/// Their working set, written to their directory, copied over the other
/// graph's own in its directory, and read there as the other graph's — as
/// the server reads its working set at a start, through
/// `AtRest::open_sidecar` under its graph's coordinate and the file's one
/// name. The name says nothing of the graph, so nothing but the key it is
/// sealed under tells a copy from the graph's own.
fn a_working_set_transplanted_to(to: Coord) {
    let ring = ring();
    let ar = at_rest(&ring);
    let (theirs_dir, other_dir) = (TmpDir::new("ws-theirs"), TmpDir::new("ws-other"));
    let theirs: &[u8] = b"Doc\tsecret\t1\nTHEIR-LABEL\tTHEIR-PROPERTY\t0\n";
    let own: &[u8] = b"Doc\tsecret\t1\n";
    let write = |dir: &Path, c: Coord, body: &[u8]| {
        let sealed = ar.seal_sidecar(c.0, c.1, WORKING_SET.as_bytes(), body).expect("seal");
        std::fs::write(dir.join(WORKING_SET), sealed).expect("write");
    };
    write(theirs_dir.path(), THEIRS, theirs);
    write(other_dir.path(), to, own);
    let read = |dir: &Path, c: Coord| {
        let file = std::fs::read(dir.join(WORKING_SET)).expect("read");
        ar.open_sidecar(c.0, c.1, WORKING_SET.as_bytes(), &file)
    };
    // The control: the other graph reads its own.
    assert_eq!(read(other_dir.path(), to), Ok(Some(own.to_vec())), "the control: its own working set");

    std::fs::copy(theirs_dir.path().join(WORKING_SET), other_dir.path().join(WORKING_SET)).expect("copy");
    match read(other_dir.path(), to) {
        Err(AtRestError::Refused) => {}
        Ok(Some(body)) => panic!(
            "their working set, copied into {to:?}'s place under the one name it is sealed to, opened as {to:?}'s: {:?}",
            String::from_utf8_lossy(&body)
        ),
        other => panic!("their working set, copied into {to:?}'s place, was not refused: {other:?}"),
    }
    // Theirs, where it belongs, opens as ever.
    assert_eq!(read(theirs_dir.path(), THEIRS), Ok(Some(theirs.to_vec())), "their own working set");
}

/// Remediation plan NEW-3's own transplant: two namespaces of one realm,
/// whose realm key is one key, and a record whose binding does not name its
/// namespace. Before NEW-3 the copy opened.
#[test]
fn a_working_set_transplanted_between_namespaces_is_refused() {
    a_working_set_transplanted_to(SIBLING);
}

#[test]
fn a_working_set_transplanted_between_realms_is_refused() {
    a_working_set_transplanted_to(OTHER_REALM);
}

// ─── The range-index sidecar ────────────────────────────────────────────────

const SERVED: &str = "graph.range index served from disk";
const BUILT: &str = "graph.range index builds";
const NOT_ADOPTED: &str = "store.sealed index sidecar not adopted";
/// The counter a clear sidecar under another graph's name moves.
const CLEAR_NOT_ADOPTED: &str = "store.index sidecar under another name not adopted";

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn probe(g: &Graph, value: &str) -> (Vec<u64>, BTreeMap<String, u64>) {
    let v = Value::Str(value.to_string());
    let (ids, tr) = engram_observe::with_trace(|| g.index_probe_eq("v", &v, None).expect("probe").expect("servable"));
    (ids, tr.counters().clone())
}

/// The file a persisted range index is written to, as the store names it.
fn index_sidecar(dir: &Path, c: Coord, token: u32) -> PathBuf {
    dir.join(format!("idx-{:08x}{:08x}-{token}.idx", c.0.0, c.1.0))
}

/// `sealed`: the store seals at rest; otherwise it holds no keys, and writes
/// its sidecars in the clear, bound to their names.
fn a_range_index_sidecar_transplanted_to(to: Coord, sealed: bool) {
    let dir = TmpDir::new("idx");
    let ring = ring();
    let keys = || sealed.then(|| at_rest(&ring));
    let store = match keys() {
        Some(a) => Store::with_at_rest(a),
        None => Store::new(),
    };
    let theirs = graph(&store, THEIRS);
    let other = graph(&store, to);
    // Each graph's first property is `v`, so the two get the same token: the
    // one number a copied file needs to be looked up under.
    for i in 0..200 {
        ok(&theirs, &format!("CREATE (:Item {{v: 'THEIR-SECRET-{i}'}})"));
    }
    for i in 0..50 {
        ok(&other, &format!("CREATE (:Item {{v: 'own-{}'}})", i % 10));
    }
    let token = theirs.prop_token_peek("v").expect("minted");
    assert_eq!(other.prop_token_peek("v"), Some(token), "the premise: one token in both graphs");
    store.seal();
    let _ = store.into_paged(dir.path(), 1 << 20).expect("into paged");
    assert_eq!(theirs.persist_indexes(dir.path(), &["v"]).expect("persist"), 1);
    assert_eq!(other.persist_indexes(dir.path(), &["v"]).expect("persist"), 1);
    drop((theirs, other, store));

    // The control: each graph is served its own sidecar.
    let (control, _) = Store::open_paged_dir_with(dir.path(), 1 << 20, keys()).expect("reopen");
    let (ids, c) = probe(&graph(&control, to), "own-3");
    assert_eq!((ids.len(), count_of(&c, SERVED)), (5, 1), "the control: its own sidecar is served: {c:?}");
    drop(control);

    // Their sidecar copied over the other graph's.
    std::fs::copy(index_sidecar(dir.path(), THEIRS, token), index_sidecar(dir.path(), to, token)).expect("copy");
    let ((store, _), tr) =
        engram_observe::with_trace(|| Store::open_paged_dir_with(dir.path(), 1 << 20, keys()).expect("reopen"));
    let refused = if sealed { NOT_ADOPTED } else { CLEAR_NOT_ADOPTED };
    assert_eq!(count_of(tr.counters(), refused), 1, "sealed {sealed}: the copy is seen and refused: {:?}", tr.counters());
    let other = graph(&store, to);
    let (ids, c) = probe(&other, "THEIR-SECRET-7");
    assert!(ids.is_empty(), "their value found through the copied sidecar: {ids:?}");
    assert_eq!((count_of(&c, SERVED), count_of(&c, BUILT)), (0, 1), "rebuilt from its own rows: {c:?}");
    let (ids, _) = probe(&other, "own-3");
    assert_eq!(ids.len(), 5, "and it answers from its own rows");
    let rows = ok(&other, "MATCH (n:Item) WHERE n.v = 'THEIR-SECRET-7' RETURN n.v");
    assert!(rows.is_empty(), "{rows:?}");
    // Their own sidecar, where it belongs, is served as ever.
    let (ids, c) = probe(&graph(&store, THEIRS), "THEIR-SECRET-7");
    assert_eq!((ids.len(), count_of(&c, SERVED)), (1, 1), "{c:?}");
}

#[test]
fn a_range_index_sidecar_transplanted_between_namespaces_is_refused() {
    for sealed in [true, false] {
        a_range_index_sidecar_transplanted_to(SIBLING, sealed);
    }
}

#[test]
fn a_range_index_sidecar_transplanted_between_realms_is_refused() {
    for sealed in [true, false] {
        a_range_index_sidecar_transplanted_to(OTHER_REALM, sealed);
    }
}

// ─── The derived sidecar ────────────────────────────────────────────────────

fn stmt(g: &Graph, q: &str) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &parsed, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {q}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("{q}: {e:?}");
        }
    }
}

/// Every out-neighbourhood the graph answers.
fn neighbourhoods(g: &Graph) -> Vec<(u64, Vec<u64>)> {
    let mut out = Vec::new();
    for i in 0..64u64 {
        let mut peers: Vec<u64> = g.adjacent_slim(i, Dir::Out, &None).iter().map(|e| e.peer).collect();
        peers.sort_unstable();
        if !peers.is_empty() {
            out.push((i, peers));
        }
    }
    out
}

fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members");
    for i in 0..64u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
}

/// The sidecar file of the graph at `c` in `dir`.
fn derived_sidecar(dir: &Path, c: Coord) -> PathBuf {
    let head = format!("derived-{:08x}{:08x}", c.0.0, c.1.0);
    let found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&head) && n.ends_with(".dsc")))
        .collect();
    assert_eq!(found.len(), 1, "one sidecar for {c:?}: {found:?}");
    found[0].clone()
}

fn a_derived_sidecar_transplanted_to(to: Coord) {
    let dir = TmpDir::new("dsc");
    let ring = ring();
    let store = Store::with_at_rest(at_rest(&ring));
    let theirs = Arc::new(graph(&store, THEIRS));
    let other = Arc::new(graph(&store, to));
    // Their graph is a star; the other a chain: a traversal tells them apart.
    let grow = |range: std::ops::Range<i64>| {
        for g in [&theirs, &other] {
            g.set_degree_table_after(0);
            for i in range.clone() {
                stmt(g, &format!("CREATE (:P {{id: {i}}})"));
            }
        }
        for i in range.filter(|i| *i > 0) {
            stmt(&theirs, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
            stmt(&other, &format!("MATCH (a:P {{id: {}}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)", i - 1));
        }
        store.seal();
    };
    grow(0..24);
    warm(&theirs);
    warm(&other);
    // Writes above the warms' stamp, so the compaction's publish wins and the
    // sidecar it writes records what the process served.
    grow(24..32);
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into paged");
    engram_graph::compact_paged_emitting(&[Arc::clone(&theirs), Arc::clone(&other)], &store, dir.path(), &cache)
        .expect("compaction");
    let own = neighbourhoods(&other);
    assert_ne!(own, neighbourhoods(&theirs), "the premise: the two topologies differ");

    // The control: a restart of the other graph adopts its own file.
    let restarted = graph(&store, to);
    assert!(restarted.adopt_derived_sidecar(dir.path()) > 0, "the control: its own sidecar is adopted");
    assert_eq!(neighbourhoods(&restarted), own);

    // Their file copied over the other graph's, and the other restarted.
    std::fs::copy(derived_sidecar(dir.path(), THEIRS), derived_sidecar(dir.path(), to)).expect("copy");
    let restarted = graph(&store, to);
    let adopted = restarted.adopt_derived_sidecar(dir.path());
    let answered = neighbourhoods(&restarted);
    let theirs_answered = answered == neighbourhoods(&theirs);
    assert!(
        adopted == 0 && answered == own,
        "their derived sidecar, copied under the other graph's name, was adopted ({adopted} structure(s)), \
         and the other graph's traversals answered {}",
        if theirs_answered { "their topology" } else if answered == own { "its own topology" } else { "neither topology" }
    );
}

#[test]
fn a_derived_sidecar_transplanted_between_namespaces_is_refused() {
    a_derived_sidecar_transplanted_to(SIBLING);
}

#[test]
fn a_derived_sidecar_transplanted_between_realms_is_refused() {
    a_derived_sidecar_transplanted_to(OTHER_REALM);
}

// ─── The blind-index row ────────────────────────────────────────────────────

/// A searchable `email` column on the graph at `c`, under a column key of
/// its own.
fn email_column(g: &Graph, ring: &KeyRing, c: Coord) -> ColumnCatalog {
    ring.provision(c.0, 1).expect("tenant key");
    let key = ring.create_column_key(c.0, 1).expect("column key");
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

fn as_session(g: &Graph, decrypt: &[&str], search: &[&str], q: &str) -> Vec<Vec<Value>> {
    let grants = ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    };
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&grants, || run_query(g, &parsed, BTreeMap::new()))
        .expect("keys")
        .0
        .unwrap_or_else(|e| panic!("{q}: {e}"))
        .rows
}

fn names(rows: Vec<Vec<Value>>) -> Vec<String> {
    let mut out: Vec<String> = rows.into_iter().map(|r| format!("{:?}", r[0])).collect();
    out.sort();
    out
}

fn a_blind_index_row_transplanted_to(to: Coord) {
    let ring = ring();
    let store = Store::with_at_rest(at_rest(&ring));
    let theirs = graph(&store, THEIRS);
    let other = graph(&store, to);
    let _ = email_column(&theirs, &ring, THEIRS);
    let catalog = email_column(&other, &ring, to);
    // Both hold `shared@example.com`: the one value whose lookup a copied
    // row could most plausibly answer.
    for (g, who, n) in [(&theirs, "their", 30), (&other, "own", 10)] {
        for i in 0..n {
            as_session(g, &[], &[], &format!("CREATE (:P {{name: '{who}-{i}', email: '{who}-{i}@example.com'}})"));
        }
        as_session(g, &[], &[], &format!("CREATE (:P {{name: '{who}-shared', email: 'shared@example.com'}})"));
    }
    let entries = store.log_tail(0);
    let blind: Vec<&Entry> = entries
        .iter()
        .filter(|e| (e.header.realm, e.header.namespace) == THEIRS && e.header.kind == Kind::PROTECTED_INDEX_ENTRY)
        .collect();
    assert_eq!(blind.len(), 31, "one blind row per value of theirs");
    let prefix = KeyPrefix {
        realm: to.0,
        namespace: to.1,
        kind: Kind::PROTECTED_INDEX_ENTRY,
        partition: blind[0].header.partition,
    };
    drop((theirs, other, store));

    for route in [Route::Wal, Route::Segment, Route::Stream] {
        let arm = format!("{route:?} into {to:?}");
        let dir = TmpDir::new("blind");
        let copies = transplanted(&entries, THEIRS, to, |e| e.header.kind == Kind::PROTECTED_INDEX_ENTRY);
        let store = match reopened(route, &entries, &copies, &ring, dir.path()) {
            Ok(s) => s,
            Err(e) => {
                assert!(!carries_theirs(&e), "{arm}: {e}");
                // The stream is the arm in which the copies land: a refusal
                // there would leave the tag and the marker untried.
                assert!(!matches!(route, Route::Stream), "{arm}: the stream was refused, and the copies never landed: {e}");
                eprintln!("[transplant] {arm}: the store refused to open: {e}");
                continue;
            }
        };
        // In the files the copies did not land — appended after the log's
        // last beacon they were dropped — and the graph holds its own eleven
        // rows. A stream takes them as they come: they landed beside the
        // graph's own, and what keeps them from answering is the tag and
        // the marker alone.
        let (landed, why) = match route {
            Route::Stream => (11 + 31, "the copied rows landed"),
            Route::Wal | Route::Segment => (11, "a copied blind row landed"),
        };
        assert_eq!(store.scan_bodies_prefix(&prefix, b"").len(), landed, "{arm}: {why}");
        let other = graph(&store, to);
        other.set_columns(catalog.clone()).expect("columns");
        let search = |value: &str| {
            names(as_session(&other, &[], &["email"], &format!("MATCH (n:P {{email: '{value}'}}) RETURN n.name")))
        };
        // No value of theirs is found through a copied row, and the graph's
        // own lookups answer exactly its own nodes.
        for i in [0, 7, 29] {
            assert!(search(&format!("their-{i}@example.com")).is_empty(), "{arm}: their value {i} was found");
        }
        assert_eq!(search("shared@example.com"), vec!["Str(\"own-shared\")".to_string()], "{arm}");
        assert_eq!(search("own-3@example.com"), vec!["Str(\"own-3\")".to_string()], "{arm}");
        let all = names(as_session(&other, &["email"], &["email"], "MATCH (n:P) RETURN n.email"));
        assert_eq!(all.len(), 11, "{arm}: {all:?}");
        assert!(!carries_theirs(&format!("{all:?}")), "{arm}: {all:?}");
    }
}

#[test]
fn a_blind_index_row_transplanted_between_namespaces_answers_nothing() {
    a_blind_index_row_transplanted_to(SIBLING);
}

#[test]
fn a_blind_index_row_transplanted_between_realms_answers_nothing() {
    a_blind_index_row_transplanted_to(OTHER_REALM);
}
