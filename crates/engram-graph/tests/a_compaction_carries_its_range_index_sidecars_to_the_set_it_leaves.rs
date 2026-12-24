#![allow(clippy::disallowed_methods)]
//! A paged compaction carries a graph's range-index sidecars to the sealed
//! set it leaves (ledger L-2131).
//!
//! A sidecar records the sealed set of its graph it was written over, and a
//! start adopts it only while that is the graph's set still (remediation plan
//! M39). A full compaction merges every segment into one file, so it moves
//! every graph's set: each sidecar was refused at the next start, its index
//! rebuilt cold during the warm, and every one of them written again after
//! each compaction. On a loaded server (2026-11-04) that was about 500 sidecars,
//! about 3 GB, after every compaction. A compaction keeps each key's newest
//! version, so a graph's sidecars describe the set it leaves as well as the
//! set it merged: it now records, for each graph whose sidecars named the
//! set it merged, that its output carries them, and a start adopts them and
//! a persist leaves them where they are.
//!
//! What a compaction does take is not carried: a graph a history purge was
//! asked of (an `ENCRYPT`'s old plaintext, a shred) has its sidecars carried
//! to no set, and no other graph's. The purge rewrites every segment, so the
//! segments such a sidecar records are gone, and it is refused and rebuilt.
//! A graph that writes after a compaction that purged nothing moves its set
//! past the one carried; each sidecar records the segments of its set, and is
//! adopted over them while they stand, caught up over what followed them
//! (ledger L-2225).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));

const SERVED: &str = "graph.range index served from disk, scoped to its label";
const BUILT: &str = "graph.range index builds";
const OLDER: &str = "graph.range index adopted over an older sealed set, caught up over what followed it";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-carry-{tag}-{}-{}",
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

/// [`open`] for a directory sealed at rest under `ar`'s keys.
fn open_sealed(dir: &Path, ar: &Arc<AtRest>) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), Some(Arc::clone(ar)))
        .expect("open the sealed paged directory")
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

/// What a server's tick does before it persists: the tail sealed, spilled to
/// a file, and the log checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

/// Two declared indexes of `g`'s, over `:Item(code)` and `:Item(rank)`.
fn declare(g: &Graph) {
    run(g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
    run(g, "CREATE INDEX item_rank FOR (n:Item) ON (n.rank)");
}

/// The items `from..=to` of `g`'s, each with its code and rank.
fn items(g: &Graph, from: u32, to: u32) {
    run(
        g,
        &format!("UNWIND range({from}, {to}) AS i CREATE (:Item {{code: 'c-' + toString(i), rank: i}})"),
    );
}

/// Every label-scoped range-index sidecar of `coord` in `dir`, by name, with
/// its bytes: what shows a sidecar written again.
fn sidecars(dir: &Path, (r, n): (Realm, Namespace)) -> BTreeMap<String, Vec<u8>> {
    engram_store::scoped_index_sidecars(dir, r, n)
        .into_iter()
        .map(|(label, token)| {
            let name = engram_store::scoped_index_sidecar_name(r, n, label, token);
            let bytes = std::fs::read(dir.join(&name)).expect("a sidecar");
            (name, bytes)
        })
        .collect()
}

/// Both of `g`'s declared indexes probed: the ids each answered, and the
/// counters of the probes.
fn probe(g: &Graph) -> (Vec<Vec<u64>>, BTreeMap<String, u64>) {
    let (ids, t) = engram_observe::with_trace(|| {
        vec![
            g.index_probe_eq_scoped("code", &Value::Str("c-7".to_string()), None, Some("Item"))
                .expect("probe code")
                .expect("servable"),
            g.index_probe_eq_scoped("rank", &Value::Int(450), None, Some("Item"))
                .expect("probe rank")
                .expect("servable"),
        ]
    });
    (ids, t.counters().clone())
}

/// Both of `g`'s declared indexes sought by statements, as a client's seek
/// takes them in a store sealed at rest: the counters of the statements.
fn sought(g: &Graph) -> BTreeMap<String, u64> {
    let ((), t) = engram_observe::with_trace(|| {
        run(g, "MATCH (n:Item) WHERE n.code = 'c-7' RETURN n.rank");
        run(g, "MATCH (n:Item) WHERE n.rank = 450 RETURN n.code");
    });
    t.counters().clone()
}

/// `coord`'s graph on `store` with its two declared indexes over 600 items,
/// in two segments, and its sidecars persisted over that set.
fn persisted(store: &Store, dir: &Path, cache: &Arc<BlockCache>, coord: (Realm, Namespace)) -> Graph {
    let g = on(store, coord);
    declare(&g);
    items(&g, 1, 300);
    settle(store, dir, cache);
    items(&g, 301, 600);
    settle(store, dir, cache);
    assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 2, "the premise: both declared indexes persisted");
    g
}

/// A STORE COMPACTED AFTER ITS RANGE INDEXES WERE PERSISTED RESTARTS AND
/// ADOPTS EVERY ONE, WITH NONE REBUILT AND NONE WRITTEN AGAIN. Two declared
/// indexes, persisted over a set of two segments, then a full compaction of
/// the two: the persist after it writes nothing, every file is as it was,
/// and a restart serves both indexes from their files.
#[test]
fn a_compacted_store_restarts_and_adopts_every_range_index_with_none_rebuilt_and_none_rewritten() {
    let dir = TmpDir::new("carried");
    let (store, cache) = open(dir.path());
    let g = persisted(&store, dir.path(), &cache, MINE);
    let before = sidecars(dir.path(), MINE);
    assert_eq!(before.len(), 2, "the premise: two sidecars");
    assert_eq!(store.segment_count(), 2, "the premise: two segments to merge");
    store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert_eq!(store.segment_count(), 1, "the premise: the compaction merged them");
    let rewritten = g.persist_indexes_behind(dir.path()).expect("the persist after the compaction");
    let after = sidecars(dir.path(), MINE);
    drop(g);
    drop((store, cache));

    let (reopened, _cache) = open(dir.path());
    let (ids, c) = probe(&on(&reopened, MINE));
    assert_eq!(
        rewritten, 0,
        "the persist after a compaction wrote {rewritten} range-index sidecar(s) again: the compaction's output \
         holds what their set held"
    );
    assert_eq!(after, before, "a range-index sidecar's bytes changed across the compaction");
    assert_eq!(
        (count(&c, SERVED), count(&c, BUILT)),
        (2, 0),
        "a restart after a compaction refused the graph's range-index sidecars and rebuilt them: {c:?}"
    );
    assert_eq!(ids.iter().map(Vec::len).collect::<Vec<_>>(), vec![1, 1], "one item each: {ids:?}");
}

/// A YOUNG MERGE CARRIES THE RANGE-INDEX SIDECARS TO THE SET IT LEAVES, as a
/// full compaction does (ledger L-2143). A base and three young segments above
/// it, both declared indexes persisted over that set, then a merge of the
/// young segments alone: the base stays, the persist after the merge writes
/// nothing, every file is as it was, and a restart serves both indexes from
/// their files.
#[test]
fn a_young_merge_carries_the_range_index_sidecars_to_the_set_it_leaves() {
    let dir = TmpDir::new("young");
    let (store, cache) = open(dir.path());
    let g = on(&store, MINE);
    declare(&g);
    // Two segments, so the full compaction has something to merge into the base.
    items(&g, 1, 150);
    settle(&store, dir.path(), &cache);
    items(&g, 151, 300);
    settle(&store, dir.path(), &cache);
    store.compact_paged_to_dir(dir.path(), &cache).expect("the base");
    assert!(store.tiers().base_bytes.is_some(), "the premise: a base");
    for (from, to) in [(301, 400), (401, 500), (501, 600)] {
        items(&g, from, to);
        settle(&store, dir.path(), &cache);
    }
    assert_eq!(store.tiers().young, 3, "the premise: three young segments above the base");
    assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 2, "the premise: both declared indexes persisted");
    let before = sidecars(dir.path(), MINE);
    assert_eq!(before.len(), 2, "the premise: two sidecars");
    store.compact_paged_young(dir.path(), &cache).expect("the young merge").expect("merged");
    assert_eq!(store.segment_count(), 2, "the premise: the base and the young merge's output");
    let rewritten = g.persist_indexes_behind(dir.path()).expect("the persist after the young merge");
    let after = sidecars(dir.path(), MINE);
    drop(g);
    drop((store, cache));

    let (reopened, _cache) = open(dir.path());
    let (ids, c) = probe(&on(&reopened, MINE));
    assert_eq!(
        rewritten, 0,
        "the persist after a young merge wrote {rewritten} range-index sidecar(s) again: its output holds what its \
         inputs held, and the base is as it was"
    );
    assert_eq!(after, before, "a range-index sidecar's bytes changed across the young merge");
    assert_eq!(
        (count(&c, SERVED), count(&c, BUILT)),
        (2, 0),
        "a restart after a young merge refused the graph's range-index sidecars and rebuilt them: {c:?}"
    );
    assert_eq!(ids.iter().map(Vec::len).collect::<Vec<_>>(), vec![1, 1], "one item each: {ids:?}");
}

/// A MAINTENANCE TICK BEFORE THE WARM KEEPS WHAT A COMPACTION CARRIED (ledger
/// L-2084). The tick lets go of the range indexes the store loaded that no
/// adoption can take, and judged each by the set its file was written over,
/// not the set a compaction carried it to: a restart after a compaction
/// whose tick ran before the warm's looks let go of every carried index, and
/// the warm rebuilt them all. Here the tick runs first, on a graph that
/// commits nothing and on one that writes before its warm, and both indexes
/// are still served from their files.
#[test]
fn a_tick_before_the_warm_keeps_the_range_indexes_a_compaction_carried() {
    for writes in [false, true] {
        let dir = TmpDir::new(if writes { "tick-written" } else { "tick-idle" });
        let (store, cache) = open(dir.path());
        let g = persisted(&store, dir.path(), &cache, MINE);
        store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
        drop(g);
        drop((store, cache));

        let (reopened, _cache) = open(dir.path());
        let g = on(&reopened, MINE);
        let (ids, c) = {
            if writes {
                run(&g, "CREATE (:Item {code: 'c-new', rank: 9000})");
            }
            g.let_go_of_persisted_indexes_past_adoption();
            probe(&g)
        };
        assert_eq!(
            (count(&c, SERVED), count(&c, BUILT)),
            (2, 0),
            "a maintenance tick before the warm let go of the range indexes a compaction carried (the graph writing \
             first: {writes}): {c:?}"
        );
        assert_eq!(ids.iter().map(Vec::len).collect::<Vec<_>>(), vec![1, 1], "one item each: {ids:?}");
    }
}

/// A COMPACTION THAT PURGED ONE GRAPH'S HISTORY REFUSES THAT GRAPH'S
/// SIDECARS AND NO OTHER'S. Two graphs, each with its declared indexes
/// persisted; a history purge asked of one, then the purge's compaction: at
/// the restart the other's are served from their files over the set carried
/// to, and the purged graph's are refused, the segments each file records
/// gone in the purge's rewrite, and rebuilt (ledger L-2225).
#[test]
fn a_compaction_that_purged_one_graphs_history_refuses_that_graphs_sidecars_alone() {
    let dir = TmpDir::new("purged");
    let (store, cache) = open(dir.path());
    let mine = persisted(&store, dir.path(), &cache, MINE);
    let theirs = persisted(&store, dir.path(), &cache, THEIRS);
    store.request_history_purge_of(MINE.0, MINE.1);
    store.compact_paged_purging(dir.path(), &cache, None).expect("the purge's compaction");
    drop((mine, theirs));
    drop((store, cache));

    let (reopened, _cache) = open(dir.path());
    let (mine_ids, mine_c) = probe(&on(&reopened, MINE));
    let (theirs_ids, theirs_c) = probe(&on(&reopened, THEIRS));
    assert_eq!(
        (count(&mine_c, SERVED), count(&mine_c, OLDER), count(&mine_c, BUILT)),
        (0, 0, 2),
        "the graph whose history the compaction purged had its range-index sidecars served: {mine_c:?}"
    );
    assert_eq!(
        (count(&theirs_c, SERVED), count(&theirs_c, OLDER), count(&theirs_c, BUILT)),
        (2, 0, 0),
        "a compaction that purged another graph's history did not carry this graph's range-index sidecars: {theirs_c:?}"
    );
    assert_eq!(mine_ids, theirs_ids, "each graph answers its own items alike: {mine_ids:?} {theirs_ids:?}");
}

/// A WRITE OF THE GRAPH'S AFTER THE COMPACTION MOVES ITS SET PAST WHAT WAS
/// CARRIED, AND THE SIDECARS ARE CAUGHT UP OVER IT. The compaction carries
/// the sidecars to the set it left; an item created after it, settled into a
/// segment of its own before the restart, moves the graph's set past that
/// one. The segments each file records stand inside the compaction's output,
/// given nothing above their stamps, so the restart adopts each over them,
/// caught up over the item, with none rebuilt (ledger L-2225).
#[test]
fn a_write_of_the_graphs_after_the_compaction_is_caught_up_over_what_it_carried() {
    let dir = TmpDir::new("written-after");
    let (store, cache) = open(dir.path());
    let g = persisted(&store, dir.path(), &cache, MINE);
    store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    items(&g, 601, 601);
    settle(&store, dir.path(), &cache);
    drop(g);
    drop((store, cache));

    let (reopened, _cache) = open(dir.path());
    let g = on(&reopened, MINE);
    let (_, c) = probe(&g);
    assert_eq!(
        (count(&c, SERVED), count(&c, OLDER), count(&c, BUILT)),
        (2, 2, 0),
        "a range-index sidecar the compaction carried was not adopted over its own segments after a write of its \
         graph's: {c:?}"
    );
    let found = g.index_probe_eq_scoped("rank", &Value::Int(601), None, Some("Item")).expect("probe").expect("servable");
    assert_eq!(found.len(), 1, "the item written after the compaction was not caught up");
}

/// What a writer without the keys would plant as a carry record: in the
/// clear, bound by the hash anyone can compute, naming each of `named` as
/// carried to `to` for `coord`'s graph.
fn a_planted_carry_in_the_clear((r, n): (Realm, Namespace), named: &[u64], to: u64) -> Vec<u8> {
    let mut plain = (named.len() as u32).to_le_bytes().to_vec();
    for set in named {
        plain.extend_from_slice(&set.to_le_bytes());
        plain.extend_from_slice(&to.to_le_bytes());
    }
    let mut h = blake3::Hasher::new();
    h.update(b"engram-index-set-carry-v1\0");
    h.update(&r.0.to_le_bytes());
    h.update(&n.0.to_le_bytes());
    h.update(&plain);
    let mut body = h.finalize().as_bytes().to_vec();
    body.extend_from_slice(&plain);
    let mut out = b"ENGRCRYN".to_vec();
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&r.0.to_le_bytes());
    out.extend_from_slice(&n.0.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// IN A STORE SEALED AT REST THE CARRY IS SEALED, AND ONE PLANTED IN THE
/// CLEAR IS REFUSED. A compaction of a sealed directory writes its record
/// sealed under the graph's key, and a restart adopts what it carried. Then
/// the graph writes, which moves its set past the carried one, and a writer
/// without the keys plants a record in the clear naming the sidecars' set as
/// carried to the new one: the restart refuses it, removes it, and adopts
/// both indexes as it would with no record at all, over the segments each
/// sealed file records, caught up over the write (ledger L-2225), never over
/// the set the planted record names.
#[test]
fn in_a_sealed_store_the_carry_is_sealed_and_one_planted_in_the_clear_is_refused() {
    let dir = TmpDir::new("sealed");
    let ar = AtRest::new(ring(), Arc::new(|| 1));
    let (store, cache) = open_sealed(dir.path(), &ar);
    let g = persisted(&store, dir.path(), &cache, MINE);
    store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    let record = std::fs::read(dir.path().join(engram_store::CARRY_FILE)).expect("the compaction's carry record");
    drop(g);
    drop((store, cache));
    assert!(record.starts_with(b"ENGRCRYS"), "a sealed store's carry record was not sealed");

    let (reopened, cache) = open_sealed(dir.path(), &ar);
    let carried = sought(&on(&reopened, MINE));
    assert_eq!(
        (count(&carried, SERVED), count(&carried, BUILT)),
        (2, 0),
        "a sealed store's restart after a compaction refused the sidecars its sealed record carried: {carried:?}"
    );
    let g = on(&reopened, MINE);
    items(&g, 601, 601);
    settle(&reopened, dir.path(), &cache);
    let now = g.derived_set_id();
    let named: Vec<u64> = engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1)
        .into_iter()
        .filter_map(|(label, token)| engram_store::scoped_index_sidecar_set(dir.path(), MINE.0, MINE.1, label, token))
        .collect();
    assert_eq!(named.len(), 2, "the premise: both sidecars name a set");
    std::fs::write(dir.path().join(engram_store::CARRY_FILE), a_planted_carry_in_the_clear(MINE, &named, now))
        .expect("plant");
    drop(g);
    drop((reopened, cache));

    let (planted, _cache) = open_sealed(dir.path(), &ar);
    let c = sought(&on(&planted, MINE));
    assert_eq!(
        (count(&c, SERVED), count(&c, OLDER), count(&c, BUILT)),
        (2, 2, 0),
        "a sealed store served range-index sidecars over the set a carry record planted in the clear carried them to: \
         {c:?}"
    );
    assert!(
        !dir.path().join(engram_store::CARRY_FILE).exists(),
        "a carry record planted in the clear was left beside a sealed store's segments"
    );
}
