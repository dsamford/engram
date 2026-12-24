#![allow(clippy::disallowed_methods)]
//! A range-index sidecar's vintage is its own graph's (remediation plan M39,
//! the range-index half of NEW-5's).
//!
//! A persisted range index was served only while the graph's commit point at
//! open equalled the store clock the index was built at. The commit point at
//! open IS the store's clock then, which every tenant sharing the store moves,
//! so one tenant's write between this graph's sidecar and a restart refused
//! it: a rebuild this tenant had no reason to pay, and a clock it could time.
//!
//! The file now records the graph's sealed set — the identity of the
//! segments that may hold its keys — and is written only when none of its
//! rows is in the tail, so that set describes every row the index holds. It
//! is served while that set is the graph's set still, the tail holds none of
//! the graph's rows, and the graph has committed nothing since it opened.
//! Another tenant's rows touch none of the three.
//!
//! Each case has its control: this graph's own write before the restart in
//! the tail, or a directory rolled back to an older copy of itself, still
//! refuses the file. The second is why the set is recorded rather than the
//! check made one-sided: an older copy holds nothing of the graph above the
//! file's stamp, and only the set says the file was written over other
//! segments. This graph's own write sealed into a segment before the restart
//! leaves the segments the file records standing, and the file is adopted
//! over them, caught up over the write (ledger L-2225).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RangeSidecarRace, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));

const SERVED: &str = "graph.range index served from disk";
const BUILT: &str = "graph.range index builds";
const OLDER: &str = "graph.range index adopted over an older sealed set, caught up over what followed it";
const IN_THE_TAIL: &str = "graph.range index sidecar deferred: rows of this graph are in the tail";
const MID_WRITE: &str = "graph.range index sidecar deferred: a write of this graph landed mid-write";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-vintage-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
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

fn on(store: &Store, (r, n): (Realm, Namespace)) -> Graph {
    Graph::new(store.clone(), r, n)
}

fn run(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The paged directory opened with its WAL, as a server opens it.
fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// What a server's quiescent tick does before it persists: the tail sealed,
/// spilled to a file, and the log checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

/// Our 200 `:Item {code}` and their 50 in one store, settled, and our index
/// on `code` persisted beside the segments: the state a server's quiescent
/// maintenance tick leaves.
fn persisted(dir: &Path) -> (Store, Arc<BlockCache>) {
    let (store, cache) = open(dir);
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    run(&mine, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    run(&theirs, "UNWIND range(0, 49) AS i CREATE (:Item {code: 't-' + toString(i)})");
    settle(&store, dir, &cache);
    assert_eq!(mine.persist_indexes(dir, &["code"]).expect("persist"), 1, "the premise: our sidecar was written");
    (store, cache)
}

fn probe(g: &Graph, code: &str) -> (Vec<u64>, BTreeMap<String, u64>) {
    let v = Value::Str(code.to_string());
    let (ids, t) = engram_observe::with_trace(|| g.index_probe_eq("code", &v, None).expect("probe").expect("servable"));
    (ids, t.counters().clone())
}

/// ANOTHER TENANT'S WRITE before a restart, sealed into a segment of its own
/// and spilled to a file, leaves this graph's range-index sidecar served.
#[test]
fn another_tenants_write_before_a_restart_leaves_this_graphs_range_index_sidecar_served() {
    let dir = TmpDir::new("neighbour-write");
    let (store, cache) = persisted(dir.path());
    run(&on(&store, THEIRS), "CREATE (:Item {code: 't-new'})");
    settle(&store, dir.path(), &cache);
    drop((store, cache));

    let (reopened, _cache) = open(dir.path());
    let (ids, c) = probe(&on(&reopened, MINE), "c-7");
    assert_eq!(
        (count(&c, SERVED), count(&c, BUILT)),
        (1, 0),
        "another realm's write before the restart refused this graph's range-index sidecar: {c:?}"
    );
    assert_eq!(ids.len(), 1, "one of our items carries c-7: {ids:?}");
}

/// ANOTHER TENANT'S WRITES before a restart — some sealed into a segment of
/// their own, one left in the tail and replayed from the log at the restart
/// — leave this graph's range index adopted, and it answers this graph's own
/// writes after the restart beside what it was adopted with.
#[test]
fn another_tenants_writes_before_a_restart_leave_this_graphs_range_index_adopted() {
    let dir = TmpDir::new("neighbour-writes");
    let (store, cache) = persisted(dir.path());
    let theirs = on(&store, THEIRS);
    for i in 0..8 {
        run(&theirs, &format!("CREATE (:Item {{code: 't-more-{i}'}})"));
    }
    settle(&store, dir.path(), &cache);
    run(&theirs, "CREATE (:Item {code: 'c-7'})");
    drop((theirs, store, cache));

    let (reopened, _cache) = open(dir.path());
    assert!(reopened.tail_versions() > 0, "the premise: their last write was replayed into the tail");
    let mine = on(&reopened, MINE);
    let (ids, c) = probe(&mine, "c-7");
    assert_eq!(
        (count(&c, SERVED), count(&c, BUILT)),
        (1, 0),
        "another realm's writes before the restart, sealed and in the tail, refused this graph's range index: {c:?}"
    );
    assert_eq!(ids.len(), 1, "one of OUR items carries c-7, whatever theirs carry: {ids:?}");
    // Its own write after the restart is answered over the adopted index.
    run(&mine, "CREATE (:Item {code: 'c-7'})");
    let (ids, c) = probe(&mine, "c-7");
    assert_eq!(ids.len(), 2, "our write after the adoption is answered beside what was adopted: {ids:?}");
    assert_eq!(count(&c, BUILT), 0, "and carried forward, not rebuilt: {c:?}");
}

/// The control for the two above: THIS graph's own write before the restart,
/// in the tail (replayed from the log), still refuses its sidecar, and the
/// rebuilt index answers it. Sealed into a segment, it is one the file's
/// segments do not hold, and the file is adopted over them, caught up over
/// it (ledger L-2225): the adopted index answers it.
#[test]
fn this_graphs_own_write_before_a_restart_refuses_its_range_index_sidecar_unless_sealed_after_it() {
    for sealed in [false, true] {
        let dir = TmpDir::new("own-write");
        let (store, cache) = persisted(dir.path());
        run(&on(&store, THEIRS), "CREATE (:Item {code: 't-new'})");
        run(&on(&store, MINE), "CREATE (:Item {code: 'c-new'})");
        if sealed {
            settle(&store, dir.path(), &cache);
        }
        drop((store, cache));

        let (reopened, _cache) = open(dir.path());
        let where_ = if sealed { "sealed" } else { "in the tail" };
        let (ids, c) = probe(&on(&reopened, MINE), "c-new");
        let (served, older, built) = if sealed { (1, 1, 0) } else { (0, 0, 1) };
        assert_eq!(
            (count(&c, SERVED), count(&c, OLDER), count(&c, BUILT)),
            (served, older, built),
            "a sidecar this graph has written past (its row {where_}) was served, or not over the segments it records: \
             {c:?}"
        );
        assert_eq!(ids.len(), 1, "the index answers the row written past the file ({where_}): {ids:?}");
    }
}

/// A DIRECTORY ROLLED BACK to an older copy of itself — its segment files
/// restored from a copy taken before this graph wrote more, the sidecar
/// written since left in place — refuses the sidecar. Nothing of the graph's
/// in the older copy is above the sidecar's stamp, so a check that asked only
/// that would serve an index naming rows the store does not hold; the set the
/// file records is not the set the directory holds.
#[test]
fn a_range_index_sidecar_over_a_directory_rolled_back_to_an_older_copy_is_refused() {
    let dir = TmpDir::new("rolled-back");
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    run(&mine, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    run(&theirs, "UNWIND range(0, 49) AS i CREATE (:Item {code: 't-' + toString(i)})");
    let cache = store.into_paged(dir.path(), 1 << 20).expect("into paged");
    let older: Vec<PathBuf> = segment_files(dir.path());
    assert!(!older.is_empty(), "the premise: the older copy has segment files");

    run(&mine, "UNWIND range(200, 209) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(mine.persist_indexes(dir.path(), &["code"]).expect("persist"), 1, "the premise: the sidecar was written");
    drop((mine, theirs, store, cache));

    // The control: over the directory it was written beside, it is served.
    let (control, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
    let (ids, c) = probe(&on(&control, MINE), "c-205");
    assert_eq!((count(&c, SERVED), ids.len()), (1, 1), "the control: {c:?}");
    drop(control);

    // The directory rolled back: the segment written since the copy is gone.
    for newer in segment_files(dir.path()).into_iter().filter(|f| !older.contains(f)) {
        std::fs::remove_file(newer).expect("roll the directory back");
    }
    let (rolled_back, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
    let mine = on(&rolled_back, MINE);
    let (ids, c) = probe(&mine, "c-205");
    assert_eq!(
        (count(&c, SERVED), count(&c, BUILT)),
        (0, 1),
        "a sidecar written over segments the directory no longer holds was served: {c:?}"
    );
    assert!(ids.is_empty(), "a row the rolled-back store does not hold was answered: {ids:?}");
    let (ids, _) = probe(&mine, "c-7");
    assert_eq!(ids.len(), 1, "and the rebuilt index answers what the older copy holds");
}

/// The segment files of a paged directory.
fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    v.sort();
    v
}

/// A range index is persisted only when none of its graph's rows is in the
/// tail: the file names the graph's sealed set, and a row the set does not
/// hold — one a paged store without a log loses at a restart — is one the
/// index would answer and the store would not. Another tenant's rows in the
/// tail do not hold it back.
#[test]
fn a_range_index_is_not_persisted_while_rows_of_its_graph_are_in_the_tail() {
    let dir = TmpDir::new("own-tail");
    let store = Store::new();
    let (mine, theirs) = (on(&store, MINE), on(&store, THEIRS));
    run(&mine, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    let _cache = store.into_paged(dir.path(), 1 << 20).expect("into paged");

    run(&theirs, "CREATE (:Item {code: 't-new'})");
    let (written, t) = engram_observe::with_trace(|| mine.persist_indexes(dir.path(), &["code"]).expect("persist"));
    assert_eq!(written, 1, "another realm's row in the tail held this graph's persist back: {:?}", t.counters());

    run(&mine, "CREATE (:Item {code: 'c-new'})");
    let (written, t) = engram_observe::with_trace(|| mine.persist_indexes(dir.path(), &["code"]).expect("persist"));
    assert_eq!(written, 0, "a range index was persisted with a row of its graph in the tail: {:?}", t.counters());
    assert_eq!(count(t.counters(), IN_THE_TAIL), 1, "and the deferral is counted: {:?}", t.counters());
    drop((mine, theirs, store));

    // The restart loses the tail, and with it the row; the file on disk is
    // the one written before it, over the set the directory still holds.
    let (reopened, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
    let (ids, c) = probe(&on(&reopened, MINE), "c-new");
    assert!(ids.is_empty(), "a row the restarted store does not hold was answered: {ids:?} {c:?}");
    assert_eq!(count(&c, SERVED), 1, "the earlier file still describes the directory, and is served: {c:?}");
}

/// A WRITE OF THIS GRAPH THAT LANDS WHILE ITS RANGE INDEX IS PERSISTED — after
/// the index was read, sealed and spilled before the file names its set —
/// defers the file: the set would name a segment holding a row the index
/// does not. Another tenant's write in the same place does not.
#[test]
fn a_write_of_this_graph_landing_while_its_range_index_is_persisted_defers_the_file() {
    for own in [false, true] {
        let dir = TmpDir::new("mid-persist");
        let store = Store::new();
        let (mine, theirs) = (on(&store, MINE), Arc::new(on(&store, THEIRS)));
        run(&mine, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
        let cache = store.into_paged(dir.path(), 1 << 20).expect("into paged");
        let (st, d, c) = (store.clone(), dir.path().to_path_buf(), Arc::clone(&cache));
        let other = Arc::clone(&theirs);
        engram_graph::set_persist_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            let writer: &Graph = if own { g } else { &other };
            // On a thread of its own, as a session's write is: the persist
            // runs under this graph's maintenance view, and another tenant's
            // statement nested on its thread would be refused by it.
            std::thread::scope(|s| {
                s.spawn(|| run(writer, "CREATE (:Item {code: 'c-new'})"));
            });
            st.seal();
            st.spill_sealed_into(&d, &c).expect("spill");
        })));
        let (written, t) = engram_observe::with_trace(|| mine.persist_indexes(dir.path(), &["code"]).expect("persist"));
        engram_graph::set_persist_race_hook_for_test(None);
        drop((mine, theirs, store, cache));
        let (reopened, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
        let (ids, c) = probe(&on(&reopened, MINE), "c-new");
        if own {
            assert_eq!(written, 0, "a file was written over a write of its graph that landed mid-persist: {:?}", t.counters());
            assert_eq!(count(t.counters(), MID_WRITE), 1, "and the deferral is counted: {:?}", t.counters());
            assert_eq!(ids.len(), 1, "the restart answers the row that landed mid-persist: {c:?}");
        } else {
            assert_eq!(written, 1, "another realm's write mid-persist deferred this graph's file: {:?}", t.counters());
            assert_eq!((count(&c, SERVED), ids.len()), (1, 0), "and the file it wrote is served: {c:?}");
        }
    }
}

/// A SEAL BETWEEN A RANGE-INDEX SIDECAR'S TWO CHECKS at its adoption — the
/// maintenance thread's, a checkpoint's or an embedder's — adopts nothing
/// short of the rows it moved. This graph's write before the restart is
/// replayed from the log into the tail; a seal that moves it into a segment
/// while the sidecar is checked leaves either the tail holding it or the set
/// naming its segment, so the sidecar is refused and the rebuilt index
/// answers the row. Adopted, the index lacks the row, and nothing brings it
/// up to date: the row was never in this process's property log.
#[test]
fn a_seal_between_a_range_index_sidecars_two_checks_does_not_adopt_it_short_of_the_sealed_rows() {
    let dir = TmpDir::new("seal-between-adoption-checks");
    let (store, cache) = persisted(dir.path());
    run(&on(&store, MINE), "CREATE (:Item {code: 'c-new'})");
    drop((store, cache));

    let (reopened, _cache) = open(dir.path());
    assert!(reopened.tail_versions() > 0, "the premise: our write was replayed into the tail");
    let st = reopened.clone();
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BetweenItsChecks,
        Some(Box::new(move |_: &Graph| {
            st.seal();
        })),
    );
    let (ids, c) = probe(&on(&reopened, MINE), "c-new");
    engram_graph::set_range_sidecar_race_hook_for_test(RangeSidecarRace::BetweenItsChecks, None);
    assert_eq!(ids.len(), 1, "an index adopted across the seal does not answer the row the seal moved: {c:?}");
    assert_eq!((count(&c, SERVED), count(&c, BUILT)), (0, 1), "and the sidecar was refused: {c:?}");
}

/// A SEAL BETWEEN A RANGE-INDEX PERSIST'S TWO CHECKS records no set short of
/// the rows it moved. In a paged store without a log, a row of this graph in
/// the tail is one the index holds and a restart loses. A seal that moves it
/// into a segment while the persist checks leaves either the tail holding it
/// or the set naming its segment. A file recorded over the set read before
/// the seal is adopted by a restart that lost the segment, still in memory,
/// and answers a row the store no longer holds.
#[test]
fn a_seal_between_a_range_index_persists_two_checks_records_no_set_short_of_the_rows_it_moved() {
    let dir = TmpDir::new("seal-between-persist-checks");
    let store = Store::new();
    let mine = on(&store, MINE);
    run(&mine, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    let _cache = store.into_paged(dir.path(), 1 << 20).expect("into paged");
    run(&mine, "CREATE (:Item {code: 'c-new'})");
    let st = store.clone();
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BetweenItsChecks,
        Some(Box::new(move |_: &Graph| {
            // Sealed and not spilled: the segment is in memory only.
            st.seal();
        })),
    );
    let (written, t) = engram_observe::with_trace(|| mine.persist_indexes(dir.path(), &["code"]).expect("persist"));
    engram_graph::set_range_sidecar_race_hook_for_test(RangeSidecarRace::BetweenItsChecks, None);
    drop((mine, store));

    // The restart loses the segment the seal made, and the row in it.
    let (reopened, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
    let (ids, c) = probe(&on(&reopened, MINE), "c-new");
    assert!(ids.is_empty(), "a row the restarted store does not hold was answered: {ids:?} {c:?}");
    assert_eq!(written, 0, "a file was written with a row of its graph in the tail: {:?}", t.counters());
    assert_eq!(count(t.counters(), IN_THE_TAIL), 1, "and the deferral is counted: {:?}", t.counters());
}

/// A FILE OF THE EARLIER FORMAT — sealed, or bound to its name in the clear,
/// by a build before a file recorded its graph's sealed set — says nothing of
/// which segments it describes. It is refused by name and the index rebuilt,
/// though the image is the graph's own. A sealed one is kept until the next
/// persist replaces it; one in the clear in a directory encrypted at rest is
/// refused and deleted, as every file in the clear there is.
#[test]
fn a_range_index_sidecar_of_the_format_before_its_graphs_set_was_recorded_is_refused() {
    const EARLIER: &str = "store.index sidecar of an earlier format not adopted";
    const CLEAR_IN_SEALED: &str = "store.index sidecar in the clear refused by a store that seals";
    // (the store seals at rest, the earlier file was sealed)
    for (sealed_store, sealed_file) in [(false, false), (true, true), (true, false)] {
        let tag = format!("earlier-{sealed_store}-{sealed_file}");
        let dir = TmpDir::new(&tag);
        let ring = sealed_store.then(|| {
            let rng = Arc::new(SystemKeyRng::new());
            Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
                Arc::new(MemoryKeyTable::new()),
                rng,
                KeyRingConfig::default(),
            ))
        });
        let at_rest = || ring.as_ref().map(|r| AtRest::new(Arc::clone(r), Arc::new(|| 1)));
        let store = at_rest().map_or_else(Store::new, Store::with_at_rest);
        let mine = on(&store, MINE);
        run(&mine, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
        let _cache = store.into_paged(dir.path(), 1 << 20).expect("into paged");
        assert_eq!(mine.persist_indexes(dir.path(), &["code"]).expect("persist"), 1, "{tag}: the premise");
        let token = mine.prop_token_peek("code").expect("minted");
        drop((mine, store));

        // The image, out of the file as this build wrote it: the magic, the
        // graph's sealed set and the count and list of its segments, then
        // the envelope or the binding.
        let name = engram_store::index_sidecar_name(MINE.0, MINE.1, token);
        let path = dir.path().join(&name);
        let bytes = std::fs::read(&path).expect("the sidecar");
        let head_of = |rest: &[u8]| {
            let count = u32::from_le_bytes(rest[8..12].try_into().expect("the count")) as usize;
            12 + 16 * count
        };
        let image = match at_rest() {
            None => {
                let rest = bytes.strip_prefix(b"ENGRIDWP").expect("a bound file in the clear");
                rest[head_of(rest) + 32..].to_vec()
            }
            Some(ar) => {
                let rest = bytes.strip_prefix(b"ENGRIDWQ").expect("a sealed file");
                let (head, ct) = rest.split_at(head_of(rest));
                let mut bound_to = name.as_bytes().to_vec();
                bound_to.push(0);
                bound_to.extend_from_slice(&head[..8]);
                bound_to.push(0);
                bound_to.extend_from_slice(&head[8..]);
                ar.open_sidecar(MINE.0, MINE.1, &bound_to, ct).expect("it opens").expect("not shredded")
            }
        };
        // The same image in the earlier format: sealed bound to the name
        // alone, or behind the name binding that carried no set.
        let earlier = if sealed_file {
            let ar = at_rest().expect("a sealed file needs the keys");
            let mut out = b"ENGRIDXS".to_vec();
            out.extend_from_slice(&ar.seal_sidecar(MINE.0, MINE.1, name.as_bytes(), &image).expect("seal"));
            out
        } else {
            let index = engram_store::RangeIndex::from_bytes(&image, engram_store::IndexDef::new(token, engram_store::PropertyId(token)))
                .expect("the image parses");
            let mut h = blake3::Hasher::new();
            h.update(b"engram-index-sidecar-name-v1\0");
            h.update(&(name.len() as u32).to_le_bytes());
            h.update(name.as_bytes());
            h.update(&index.as_of().to_le_bytes());
            h.update(&image[image.len() - 32..]);
            let mut out = b"ENGRIDXN".to_vec();
            out.extend_from_slice(h.finalize().as_bytes());
            out.extend_from_slice(&image);
            out
        };
        std::fs::write(&path, &earlier).expect("plant the earlier file");

        let ((reopened, _cache), tr) =
            engram_observe::with_trace(|| Store::open_paged_dir_with(dir.path(), 1 << 20, at_rest()).expect("reopen"));
        let (refusal, kept) = if sealed_store && !sealed_file { (CLEAR_IN_SEALED, false) } else { (EARLIER, true) };
        assert_eq!(count(tr.counters(), refusal), 1, "{tag}: refused, and by name: {:?}", tr.counters());
        assert_eq!(path.exists(), kept, "{tag}: kept on disk until replaced, unless it is in the clear beside sealed data");
        let (ids, c) = probe(&on(&reopened, MINE), "c-7");
        assert_eq!((count(&c, SERVED), count(&c, BUILT)), (0, 1), "{tag}: the earlier file was served: {c:?}");
        assert_eq!(ids.len(), 1, "{tag}: and the rebuilt index answers");
    }
}
