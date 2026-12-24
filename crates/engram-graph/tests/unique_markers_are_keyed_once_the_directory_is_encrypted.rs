#![allow(clippy::disallowed_methods)]
//! Unique-constraint markers in a directory encrypted at rest (remediation
//! plan M23).
//!
//! A UNIQUE or NODE KEY constraint keeps one marker row per value, keyed by
//! a digest of the value, so that two transactions writing one value collide
//! (see `constraint_key`). Keys are never sealed. A directory written without
//! encryption keys its markers by an UNKEYED digest — `blake3("tuple:" ‖
//! value)` — which anyone holding the files can recompute for a guessed value:
//! a national ID confirmed by guessing, and a low-cardinality value read
//! straight off the disk by trying them all. So once the directory is
//! encrypted, every graph moves its markers under a keyed digest, as its own
//! step before it serves: idempotent, recorded when complete, resumed after a
//! crash, and with uniqueness enforced against both forms until it is done.
//!
//! What is held here:
//!
//! * the files of an opted-in paged directory hold no unkeyed digest of a
//!   planted value once the step has run and the directory has been
//!   compacted and checkpointed — and the plaintext control's files do;
//! * the constraint refuses every kind of duplicate before the step, after
//!   it and after a restart, and moves a value's marker with the value;
//! * a step stopped between its batches refuses duplicates meanwhile and is
//!   finished by the next run, after which no unkeyed marker remains.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, QueryResult, RunError, run_stmt};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::with_crash_at;
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store};

/// The value an attacker holding the files would guess.
const NATIONAL_ID: &str = "SSN-078-05-1120";

const PEOPLE: &str = "CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE";
// Named to sort after `person_national_id`: the step takes constraints in
// name order, so a stop after its first batch is a stop inside the people's.
const PAYMENTS: &str = "CREATE CONSTRAINT transfer_ref FOR ()-[r:PAID]-() REQUIRE r.ref IS UNIQUE";

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-keyed-markers-{tag}-{}-{}",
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
    ring_and_table().0
}

/// [`ring`], with its key table at hand, to take offline.
fn ring_and_table() -> (Arc<KeyRing>, Arc<MemoryKeyTable>) {
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [9; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    (ring, table)
}

fn at_rest(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    AtRest::new(Arc::clone(ring), Arc::new(|| 1_000))
}

/// The keys of an open that opts the directory in: it adopts what the
/// directory holds in the clear (remediation plan M20).
fn opting_in(ring: &Arc<KeyRing>) -> Arc<AtRest> {
    let ar = at_rest(ring);
    ar.set_opting_in(true);
    ar
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
}

fn run(g: &Graph, src: &str) -> QueryResult {
    try_run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> bool {
    matches!(try_run(g, src), Err(RunError::Graph(GraphError::ConstraintViolation(_))))
}

fn count(g: &Graph, src: &str) -> i64 {
    match run(g, src).rows[0][0] {
        Value::Int(i) => i,
        ref other => panic!("{other:?}"),
    }
}

/// The digest a directory written without encryption keys `value`'s marker
/// by: what anyone holding the files can recompute from a guess.
fn unkeyed_digest(value: &str) -> [u8; 16] {
    let mut canon = vec![0x04];
    canon.extend_from_slice(&(value.len() as u32).to_be_bytes());
    canon.extend_from_slice(value.as_bytes());
    let mut h = blake3::Hasher::new();
    h.update(b"tuple:");
    h.update(&canon);
    h.finalize().as_bytes()[..16].try_into().expect("16")
}

/// The unkeyed identity of the constraint `name`: the prefix of every
/// marker a directory written without encryption keeps for it.
fn unkeyed_markers_of(name: &str) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"con:");
    h.update(name.as_bytes());
    let mut prefix = vec![b'U'];
    prefix.extend_from_slice(&h.finalize().as_bytes()[..8]);
    prefix
}

fn index_rows() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::INDEX_ENTRY,
        partition: Partition(0),
    }
}

/// How many marker rows `store` still keeps under the constraint's unkeyed
/// identity.
fn unkeyed_markers(store: &Store, constraint: &str) -> usize {
    store.scan_bodies_prefix(&index_rows(), &unkeyed_markers_of(constraint)).len()
}

/// Every file under `dir` whose bytes hold `needle`.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    for e in std::fs::read_dir(dir).expect("read dir").flatten() {
        let p = e.path();
        // A file removed between the listing and the read was superseded.
        let Ok(bytes) = std::fs::read(&p) else { continue };
        if bytes.windows(needle.len()).any(|w| w == needle) {
            hits.push(p.file_name().expect("name").to_string_lossy().into_owned());
        }
    }
    hits.sort();
    hits
}

fn open_paged(dir: &Path, keys: Option<Arc<AtRest>>) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), keys).expect("open the paged directory")
}

/// What a server's maintenance does to a paged directory in the course of
/// serving it: the tail sealed and spilled, the sealed set compacted into one
/// file, and the log checkpointed behind what the files now hold.
fn maintain(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    store.compact_paged_to_dir(dir, cache).expect("compact");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

/// People with national ids, one of them the planted value.
fn people(g: &Graph, n: usize) {
    run(g, PEOPLE);
    run(g, &format!("CREATE (:Person {{nid: '{NATIONAL_ID}'}})"));
    run(g, &format!("UNWIND range(1, {n}) AS i CREATE (:Person {{nid: 'SSN-' + toString(i)}})"));
}

#[test]
fn a_unique_constraint_in_an_opted_in_directory_keeps_no_unkeyed_value_digest() {
    let digest = unkeyed_digest(NATIONAL_ID);
    let ring = ring();
    let d = Dir::new("files");

    // The plaintext control: the directory keeps the planted value's marker
    // under its unkeyed digest, in a segment file.
    {
        let (store, cache) = open_paged(&d.0, None);
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        people(&g, 200);
        maintain(&store, &d.0, &cache);
        let found = files_holding(&d.0, &digest);
        assert!(
            found.iter().any(|f| f.ends_with(".seg")),
            "the plaintext control keeps no unkeyed digest of the planted value in a segment, so its \
             absence later proves nothing: {found:?}"
        );
    }

    // The opt-in: the open adopts the directory and rewrites its segments
    // under the keys; the graph's step moves its markers before it serves;
    // the directory is then maintained as a server maintains it.
    let moved = {
        let (store, cache) = open_paged(&d.0, Some(opting_in(&ring)));
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let moved = g.key_constraint_markers().expect("the markers move under keyed digests");
        maintain(&store, &d.0, &cache);
        moved
    };
    let found = files_holding(&d.0, &digest);
    assert!(
        found.is_empty(),
        "the opted-in directory's files still hold the unkeyed digest of the planted value — a \
         dictionary test for whoever holds them: {found:?}"
    );
    assert_eq!(moved, 201, "every person's marker moved");

    // And the directory still answers, and still refuses the planted value
    // again, sealed, after a restart.
    let (store, _) = open_paged(&d.0, Some(at_rest(&ring)));
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    assert_eq!(g.key_constraint_markers().expect("a second run"), 0, "the step is recorded as done");
    assert_eq!(count(&g, &format!("MATCH (p:Person {{nid: '{NATIONAL_ID}'}}) RETURN count(p)")), 1);
    assert!(refused(&g, &format!("CREATE (:Person {{nid: '{NATIONAL_ID}'}})")), "a duplicate of the planted value was admitted");
    assert!(refused(&g, "CREATE (:Person {nid: 'SSN-7'})"));
    run(&g, "CREATE (:Person {nid: 'SSN-new'})");
    assert!(g.verify_constraint_markers().expect("fsck").is_empty());
}

/// A log-backed directory written in the clear: people, and payments between
/// them, each under a unique constraint, and one person whose id is an
/// integer (`7` and `7.0` are one value to the constraint).
fn plaintext_wal(path: &Path, n: usize) {
    let g = Graph::new(Store::open_wal(path).expect("open"), Realm(1), Namespace(1));
    people(&g, n);
    run(&g, PAYMENTS);
    run(&g, "CREATE (:Person {nid: 7})");
    run(&g, "MATCH (a:Person {nid: 'SSN-1'}), (b:Person {nid: 'SSN-2'}) CREATE (a)-[:PAID {ref: 'INV-1'}]->(b)");
    run(&g, "MATCH (a:Person {nid: 'SSN-2'}), (b:Person {nid: 'SSN-3'}) CREATE (a)-[:PAID {ref: 'INV-2'}]->(b)");
}

/// Every kind of duplicate the two constraints must refuse.
fn every_duplicate_is_refused(g: &Graph, when: &str) {
    for dup in [
        format!("CREATE (:Person {{nid: '{NATIONAL_ID}'}})"),
        "CREATE (:Person {nid: 'SSN-3'})".to_string(),
        "CREATE (:Person {nid: 7.0})".to_string(),
        "MATCH (p:Person {nid: 'SSN-4'}) SET p.nid = 'SSN-5'".to_string(),
        "MATCH (a:Person {nid: 'SSN-4'}), (b:Person {nid: 'SSN-5'}) CREATE (a)-[:PAID {ref: 'INV-1'}]->(b)".to_string(),
    ] {
        assert!(refused(g, &dup), "{when}: `{dup}` was admitted");
    }
}

#[test]
fn a_unique_constraint_still_refuses_a_duplicate_after_the_migration() {
    let ring = ring();
    let d = Dir::new("duplicates");
    let wal = d.0.join("engram.wal");
    plaintext_wal(&wal, 50);

    let store = Store::open_wal_with(&wal, Some(opting_in(&ring))).expect("the opt-in adopts the log");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // Before the step, the markers are still under the unkeyed digest — and
    // the constraint still holds.
    assert_eq!(unkeyed_markers(&store, "person_national_id"), 52);
    every_duplicate_is_refused(&g, "before the step");

    let moved = g.key_constraint_markers().expect("the step");
    assert_eq!(moved, 54, "every person's and every payment's marker moved");
    assert_eq!(unkeyed_markers(&store, "person_national_id"), 0, "an unkeyed person marker is left");
    assert_eq!(unkeyed_markers(&store, "transfer_ref"), 0, "an unkeyed payment marker is left");
    every_duplicate_is_refused(&g, "after the step");
    assert!(g.verify_constraint_markers().expect("fsck").is_empty());
    // A value moves with its marker: the old one is free, the new one held.
    run(&g, "MATCH (p:Person {nid: 'SSN-9'}) SET p.nid = 'SSN-moved'");
    run(&g, "CREATE (:Person {nid: 'SSN-9'})");
    assert!(refused(&g, "CREATE (:Person {nid: 'SSN-moved'})"));
    run(&g, "MATCH (p:Person {nid: 'SSN-10'}) DETACH DELETE p");
    run(&g, "CREATE (:Person {nid: 'SSN-10'})");
    drop(g);
    drop(store);

    // A restart: the step is recorded as done, and the keyed markers hold.
    let store = Store::open_wal_with(&wal, Some(at_rest(&ring))).expect("reopens sealed");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    assert_eq!(g.key_constraint_markers().expect("a second run"), 0);
    every_duplicate_is_refused(&g, "after a restart");
    assert!(refused(&g, "CREATE (:Person {nid: 'SSN-9'})"));
    assert_eq!(count(&g, "MATCH (p:Person) RETURN count(DISTINCT p.nid)"), count(&g, "MATCH (p:Person) RETURN count(p)"));
    assert!(g.verify_constraint_markers().expect("fsck").is_empty());
}

#[test]
fn a_migration_stopped_between_batches_refuses_duplicates_and_is_finished_by_the_next_run() {
    const N: usize = 2_000;
    let ring = ring();
    let d = Dir::new("crash");
    let wal = d.0.join("engram.wal");
    plaintext_wal(&wal, N);
    let total = unkeyed_markers(&Store::open_wal(&wal).expect("read"), "person_national_id");
    assert_eq!(total, N + 2);

    {
        let store = Store::open_wal_with(&wal, Some(opting_in(&ring))).expect("the opt-in adopts the log");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let crashed = with_crash_at("graph.unique markers keyed between batches", || g.key_constraint_markers());
        assert!(crashed.is_err(), "the crash point must fire: the step ran in one batch, or not at all");
    }

    // The next boot: part moved, part not, and nothing recorded as done.
    let store = Store::open_wal_with(&wal, Some(at_rest(&ring))).expect("reopens sealed");
    let left = unkeyed_markers(&store, "person_national_id");
    assert!(left > 0 && left < total, "the stop left {left} of {total} markers unmoved: not mid-step");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // Meanwhile both forms are enforced: the values whose markers the stopped
    // run moved, found by their unkeyed markers' absence, and the values it
    // did not reach.
    let family = unkeyed_markers_of("person_national_id");
    let unmoved: std::collections::BTreeSet<Vec<u8>> =
        store.scan_bodies_prefix(&index_rows(), &family).into_iter().collect();
    let moved: Vec<String> = (1..=N)
        .map(|i| format!("SSN-{i}"))
        .filter(|v| {
            let mut marker = family.clone();
            marker.extend_from_slice(&unkeyed_digest(v));
            !unmoved.contains(&marker)
        })
        .collect();
    assert!(
        !moved.is_empty() && moved.len() <= total - left,
        "the stopped run moved {} of the values the test can name, of {} it moved",
        moved.len(),
        total - left
    );
    for v in &moved {
        assert!(
            refused(&g, &format!("CREATE (:Person {{nid: '{v}'}})")),
            "between the batches: a duplicate of `{v}`, whose marker was moved, was admitted"
        );
    }
    every_duplicate_is_refused(&g, "between the batches");
    let refusals = (1..=N)
        .step_by(97)
        .filter(|i| refused(&g, &format!("CREATE (:Person {{nid: 'SSN-{i}'}})")))
        .count();
    assert_eq!(refusals, (1..=N).step_by(97).count(), "a duplicate was admitted mid-step");

    let moved = g.key_constraint_markers().expect("the step resumes");
    assert!(moved >= left, "the resumed step moved {moved} of the {left} left");
    assert_eq!(unkeyed_markers(&store, "person_national_id"), 0, "an unkeyed marker is left after the resume");
    assert_eq!(unkeyed_markers(&store, "transfer_ref"), 0);
    every_duplicate_is_refused(&g, "after the resume");
    assert!(g.verify_constraint_markers().expect("fsck").is_empty());
    assert_eq!(g.key_constraint_markers().expect("a third run"), 0, "idempotent");
}

/// The step's first look is at its record, a value sealed at rest: taken at
/// every start of a graph whose step is done, and by every session that
/// opens one. Read outside any key view, a record whose key could not be
/// had was refused by a panic, there being no statement to fail, so a key
/// manager's outage took down the session that opened the graph, or the
/// start, rather than refusing the one graph. Read under the step's own key
/// view, the refusal is the step's error, and the next run, once the key is
/// back, finds the step done.
#[test]
fn a_finished_step_whose_key_cannot_be_had_refuses_its_graph_and_panics_nothing() {
    let (ring, table) = ring_and_table();
    let d = Dir::new("outage");
    {
        let (store, cache) = open_paged(&d.0, None);
        people(&Graph::new(store.clone(), Realm(1), Namespace(1)), 20);
        maintain(&store, &d.0, &cache);
    }
    // The opt-in, its step finished, and its record in a segment file.
    {
        let (store, cache) = open_paged(&d.0, Some(opting_in(&ring)));
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        assert_eq!(g.key_constraint_markers().expect("the step"), 21, "every person's marker moved");
        maintain(&store, &d.0, &cache);
    }

    let (store, _) = open_paged(&d.0, Some(at_rest(&ring)));
    // The key manager stops answering: the realm's keys out of the ring, and
    // its key table unreadable.
    ring.evict(Realm(1));
    table.set_offline(true);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let stepped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| g.key_constraint_markers()))
        .expect("the step panicked over a key it could not have, rather than refusing its graph");
    match stepped {
        Err(GraphError::Store(engram_store::StoreError::ReadRefused(_))) => {}
        other => panic!("the step was not refused for its key: {other:?}"),
    }

    table.set_offline(false);
    assert_eq!(g.key_constraint_markers().expect("the key is back"), 0, "the step is found done");
    assert!(refused(&g, &format!("CREATE (:Person {{nid: '{NATIONAL_ID}'}})")), "a duplicate of the planted value was admitted");
    assert!(refused(&g, "CREATE (:Person {nid: 'SSN-3'})"));
}

/// The step deletes each marker's unkeyed row, and what a delete leaves — the
/// version under its tombstone — stays in the files until a history purge,
/// which the store records as owed beside its log so that a stop before the
/// purge's pass does not lose it. The step's caller recorded the purge only
/// once the step had returned: a stop after the step's batches and its record
/// of being done left no record, and the next start, finding the step done,
/// asked for nothing — the unkeyed digests stayed in a data directory's log
/// for good. The step owes the purge itself, naming its graph, before its
/// first delete commits.
#[test]
fn the_keying_step_owes_its_graphs_purge_before_its_deletes_commit() {
    let ring = ring();
    let d = Dir::new("owed");
    let wal = d.0.join("engram.wal");
    plaintext_wal(&wal, 20);
    let store = Store::open_wal_with(&wal, Some(opting_in(&ring))).expect("the opt-in adopts the log");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let record = engram_store::history_purge_record(&wal);
    assert!(!record.exists(), "the premise: no purge owed before the step");
    // What a stop at the step's first commit would leave beside the log.
    let seen = Arc::new(std::sync::Mutex::new(None::<String>));
    let (slot, at) = (Arc::clone(&seen), record.clone());
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        if !fired.swap(true, Ordering::SeqCst) {
            *slot.lock().expect("slot") = Some(std::fs::read_to_string(&at).unwrap_or_default());
        }
    })));
    let moved = g.key_constraint_markers().expect("the step");
    g.set_commit_record_hook_for_test(None);
    assert!(moved > 0, "the fixture: the step moved nothing");
    let owed = seen.lock().expect("seen").clone().expect("the fixture: the step committed nothing");
    assert!(
        owed.lines().any(|l| l == "graph 1 1"),
        "the step's first delete was visible before the purge of its graph was owed beside the log: a stop there, or \
         after the step, loses it ({owed:?})"
    );
    drop((g, store));
    // The next start, which finds the step done, asks for the purge.
    let store = Store::open_wal_with(&wal, Some(at_rest(&ring))).expect("reopens sealed");
    assert!(store.take_history_purge(), "the reopened store did not ask for the purge the step owed");
    assert_eq!(Graph::new(store, Realm(1), Namespace(1)).key_constraint_markers().expect("the step"), 0, "the step is done");
}

/// A marker of no constraint — a dropped constraint's straggler, under the
/// unkeyed digest a dictionary older than encryption wrote — is a digest of a
/// value as surely as a live constraint's: the step deletes it, and owes its
/// graph's purge beside the log before that delete commits, as it does
/// before a move. A graph whose markers are all such strays moves nothing,
/// so the step reports no move; it reports what it deleted, which is what
/// its caller asks the purge for (ledger L-1867). Nothing tested the owe
/// before the stray deletions: removing it failed no test.
#[test]
fn the_keying_step_owes_its_graphs_purge_before_it_deletes_a_stray_marker() {
    let ring = ring();
    let d = Dir::new("strays");
    let wal = d.0.join("engram.wal");
    let stray = {
        let clear = Store::open_wal(&wal).expect("a log written in the clear");
        let g = Graph::new(clear.clone(), Realm(1), Namespace(1));
        // The graph's dictionary, written in the clear.
        run(&g, "CREATE (:Person {nid: 'SSN-1'})");
        // A marker of a constraint the graph no longer has, as the unkeyed
        // digest keyed it: the constraint's identity, then the value's.
        let mut stray = unkeyed_markers_of("a_dropped_constraint");
        stray.extend_from_slice(&unkeyed_digest(NATIONAL_ID));
        clear
            .put(&index_rows(), &stray, engram_store::StoredValue::Plain(1u64.to_be_bytes().to_vec()))
            .expect("the stray marker");
        stray
    };
    let store = Store::open_wal_with(&wal, Some(opting_in(&ring))).expect("the opt-in adopts the log");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let record = engram_store::history_purge_record(&wal);
    assert!(!record.exists(), "the premise: no purge owed before the step");
    let seen = Arc::new(std::sync::Mutex::new(None::<String>));
    let (slot, at) = (Arc::clone(&seen), record.clone());
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        if !fired.swap(true, Ordering::SeqCst) {
            *slot.lock().expect("slot") = Some(std::fs::read_to_string(&at).unwrap_or_default());
        }
    })));
    let mut owed = None;
    let keyed = g.key_constraint_markers_reporting(&mut owed).expect("the step");
    g.set_commit_record_hook_for_test(None);
    assert_eq!(keyed.moved, 0, "the fixture: the step moved a marker, where the graph has only a stray");
    assert_eq!(keyed.deleted, 1, "the step did not report the stray it deleted, which its caller asks the purge for");
    assert_eq!(
        owed.as_ref().map(engram_store::OwedPurge::graph),
        Some((Realm(1), Namespace(1))),
        "the step deleted a stray and handed its caller no purge of its graph to ask for"
    );
    assert!(
        store.scan_bodies_prefix(&index_rows(), &stray).is_empty(),
        "the fixture: the stray marker is still there"
    );
    let recorded = seen.lock().expect("seen").clone().expect("the fixture: the step committed nothing");
    assert!(
        recorded.lines().any(|l| l == "graph 1 1"),
        "the step's delete of a stray marker was visible before the purge of its graph was owed beside the log: a \
         stop there, or after the step, loses it ({recorded:?})"
    );
    drop((owed, g, store));
    let store = Store::open_wal_with(&wal, Some(at_rest(&ring))).expect("reopens sealed");
    assert!(store.take_history_purge(), "the reopened store did not ask for the purge the step owed");
}
