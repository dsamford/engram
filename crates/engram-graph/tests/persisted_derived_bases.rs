#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! §5.4 — the derived bases survive a restart.
//!
//! §5.2 makes the CSR a by-product of compaction and §5.3 stops the maintenance
//! pass rebuilding it, so a healthy server stops rebuilding *during* a
//! process's life. Neither does anything for the START of one: a cold SF1 paged
//! server walks 17.26M adjacency rows across ~32 buckets plus the membership
//! bases before it answers, ~43.2 s. Without this item Phase 5 is a
//! process-lifetime cache rather than a property of the store.
//!
//! # Why this file is mostly refusals
//!
//! A stale persisted CSR is the single most dangerous thing in this programme:
//! it answers a traversal with a SUBSET, silently, with every checksum intact.
//! Nothing goes red. So the tests that matter here are not the happy path — it
//! is one assertion — but the four ways a sidecar can be wrong while looking
//! right, each of which must REFUSE and fall back to a rebuild:
//!
//! 1. the body does not hash to its header (corruption),
//! 2. the sealed set moved underneath it (a segment added, removed, re-merged),
//! 3. a segment it names holds rows above its stamp (rows it does not cover,
//!    which no change log carries: those in the tail, and in the segments
//!    sealed since the store's open, are recorded in it and carried over),
//! 4. it belongs to another graph.
//!
//! Refusing costs a rebuild. Accepting wrongly costs a wrong answer. Every one
//! of these is asserted to refuse AND asserted to still answer correctly after
//! refusing, because a refusal that leaves the server broken is not a
//! safe failure.

use std::collections::BTreeMap;

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "engram-dsc-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stmt(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g
            .commit_owned(txn)
            .unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

fn graph_on(store: &Store) -> std::sync::Arc<Graph> {
    std::sync::Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

fn build(g: &Graph, s: &Store) {
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        if i % 8 == 7 {
            s.seal();
        }
    }
    for i in 1..24i64 {
        stmt(
            g,
            &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"),
        );
        if i % 8 == 0 {
            s.seal();
        }
    }
    for i in 1..12i64 {
        stmt(
            g,
            &format!(
                "MATCH (a:P {{id: {i}}}), (b:P {{id: {}}}) CREATE (a)-[:S]->(b)",
                (i + 5) % 24
            ),
        );
    }
    s.seal();
}

fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
}

/// Every out-neighbourhood, as the answer a restart must still give.
fn answers(g: &Graph) -> Vec<(u64, Vec<u64>)> {
    neighbourhoods(g, Dir::Out)
}

/// Every neighbourhood of the direction `dir`.
fn neighbourhoods(g: &Graph, dir: Dir) -> Vec<(u64, Vec<u64>)> {
    let mut out = Vec::new();
    for i in 0..40u64 {
        let mut peers: Vec<u64> = g
            .adjacent_slim(i, dir, &None)
            .iter()
            .map(|e| e.peer)
            .collect();
        peers.sort_unstable();
        if !peers.is_empty() {
            out.push((i, peers));
        }
    }
    out
}

/// A store with a compacted paged set and a sidecar beside it — the state a
/// server is in when it shuts down cleanly.
///
/// Returns the store handle, so the "restart" below is a FRESH `Graph` over the
/// same segments: that is exactly what a restart is from the derived
/// structures' point of view, since every one of them is in-memory.
fn compacted_with_sidecar(dir: &std::path::Path) -> (Store, Vec<(u64, Vec<u64>)>) {
    let (store, _cache, truth) = compacted_with_sidecar_and_cache(dir);
    (store, truth)
}

/// What [`compacted_with_sidecar_and_cache`] hands back: the store, the block
/// cache its segment files are read through, and what the writer answered.
type CompactedWithCache = (Store, std::sync::Arc<engram_store::paged::BlockCache>, Vec<(u64, Vec<u64>)>);

/// [`compacted_with_sidecar`], with the block cache the store's segment files
/// are read through, for a test that spills and compacts again.
fn compacted_with_sidecar_and_cache(dir: &std::path::Path) -> CompactedWithCache {
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    // Writes above the warm's stamp, so the compaction's publish wins and its
    // sidecar records something the process actually served.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(
            &g,
            &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"),
        );
    }
    store.seal();
    let cache = store.into_paged(dir, 8 << 20).expect("into_paged");
    let list = [std::sync::Arc::clone(&g)];
    engram_graph::compact_paged_emitting(&list, &store, dir, &cache).expect("compaction");
    let truth = answers(&g);
    (store, cache, truth)
}

fn sidecar_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut v: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "dsc"))
        .collect();
    v.sort();
    v
}

/// THE CLAIM: a restart adopts the bases instead of walking the span, and the
/// adopted bases are byte-identical to built ones.
#[test]
fn a_restart_adopts_the_bases_instead_of_rebuilding_them() {
    let dir = TmpDir::new("restart");
    let (store, truth) = compacted_with_sidecar(dir.path());
    assert_eq!(
        sidecar_files(dir.path()).len(),
        1,
        "the compaction must have written exactly one sidecar"
    );

    // ── The restart. A fresh graph over the same segments: every derived
    //    structure is in-memory, so this IS a cold start for them.
    let (adopted, built_on_adopt, answers_on) = {
        let g = graph_on(&store);
        let adopted = g.adopt_derived_sidecar(dir.path());
        let (_, trace) = engram_observe::with_trace(|| warm(&g));
        let built = trace
            .counters()
            .get("graph.adjacency tables built")
            .copied()
            .unwrap_or(0);
        (adopted, built, answers(&g))
    };
    // ── The same restart with the item off: the reference.
    let (built_without, answers_off, parts_off) = {
        let g = graph_on(&store);
        g.set_persist_derived(false);
        assert_eq!(
            g.adopt_derived_sidecar(dir.path()),
            0,
            "off must adopt nothing"
        );
        let (_, trace) = engram_observe::with_trace(|| warm(&g));
        let built = trace
            .counters()
            .get("graph.adjacency tables built")
            .copied()
            .unwrap_or(0);
        (built, answers(&g), g.adj_table_parts_for_test(b'O', &None))
    };

    eprintln!(
        "[persist derived] restart adopted {adopted} structure(s); adjacency \
         tables built during the warm: {built_on_adopt} with the sidecar, \
         {built_without} without it"
    );
    assert!(adopted > 0, "the sidecar must actually be adopted");
    assert!(
        built_without > 0,
        "the OFF arm must actually rebuild, or the ON arm's saving is measured \
         against nothing: {built_without}"
    );
    assert!(
        built_on_adopt < built_without,
        "adopting must REMOVE rebuilds: {built_on_adopt} vs {built_without}"
    );
    assert_eq!(
        answers_on, answers_off,
        "and an adopted base must answer exactly what a built one answers"
    );
    assert!(
        !truth.is_empty() && answers_on == truth,
        "including exactly what the process that wrote it answered"
    );

    // Byte-identity of the adopted base against the built one — the same bar
    // §5.2 holds the emitted base to, now across a process boundary.
    let g = graph_on(&store);
    g.adopt_derived_sidecar(dir.path());
    let parts_on = g
        .adj_table_parts_for_test(b'O', &None)
        .expect("adopted O/any");
    let parts_off = parts_off.expect("built O/any");
    assert_eq!(parts_on.offsets, parts_off.offsets, "offsets");
    assert_eq!(parts_on.entries, parts_off.entries, "entries");
    assert_eq!(parts_on.sorted_by_peer, parts_off.sorted_by_peer, "sorted");
}

/// A WARM AFTER AN ADOPTION COUNTS THE TABLES IT KEPT (batch 3p, E4). A
/// direction the sidecar supplied whole and current is not rebuilt, and the
/// warm's report counted only what it built: A loaded server's start that adopted
/// 414 adjacency tables (4,160 MB) said `0 adjacency table(s)`. The tables
/// kept are counted, with their bytes, beside those built.
#[test]
fn a_warm_after_an_adoption_counts_the_adjacency_tables_it_kept() {
    let dir = TmpDir::new("warm-kept");
    let (store, _) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    assert!(g.adopt_derived_sidecar(dir.path()) > 0, "the premise: the sidecar is adopted");
    let kept = g.warm();
    let built = {
        let g = graph_on(&store);
        g.set_persist_derived(false);
        g.warm()
    };
    assert!(built.tables > 0, "the control: a start that adopts nothing builds its tables");
    assert!(
        kept.adopted_tables > 0 && kept.adopted_table_bytes > 0,
        "a warm that kept {} adjacency table(s) from the sidecar ({} bytes) and built {} reported none kept",
        kept.adopted_tables,
        kept.adopted_table_bytes,
        kept.tables
    );
    // A typed table the sidecar did not carry is left to the query that
    // first needs it, so a start that adopted holds no more than one that
    // built.
    assert!(
        kept.tables + kept.adopted_tables <= built.tables,
        "a start that adopted counted {} table(s) kept and {} built, more than the {} a start that adopts nothing builds",
        kept.adopted_tables,
        kept.tables,
        built.tables
    );
}

/// CORRUPTION: a flipped byte refuses the RECORD it lands in and everything
/// after it — never the record as a good one — and the server must still be
/// right afterwards.
///
/// v2 of the sidecar is read one hashed record at a time (the dense, read-whole
/// v1 OOM-killed a 12Gi pod at adoption), so a flip in the middle of the file
/// costs the tables from that record on, not the ones verified before it.
/// The contract that matters is unchanged: no corrupt bytes are ever adopted,
/// and what is not adopted is built.
#[test]
fn a_corrupt_sidecar_is_refused_and_the_graph_is_still_correct() {
    let dir = TmpDir::new("corrupt");
    let (store, truth) = compacted_with_sidecar(dir.path());
    let file = sidecar_files(dir.path()).pop().expect("a sidecar");
    // How much a CLEAN sidecar adopts — the bar the corrupt one must fall short of.
    let clean = graph_on(&store).adopt_derived_sidecar(dir.path());
    assert!(
        clean > 1,
        "fixture: the clean sidecar must adopt several structures, got {clean}"
    );

    let mut bytes = std::fs::read(&file).expect("read");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    std::fs::write(&file, &bytes).expect("write");

    let g = graph_on(&store);
    let adopted = g.adopt_derived_sidecar(dir.path());
    assert!(
        adopted < clean,
        "a corrupt record and everything after it must NOT be adopted (adopted {adopted} of {clean})"
    );
    let (_, trace) = engram_observe::with_trace(|| warm(&g));
    assert!(
        trace
            .counters()
            .get("graph.adjacency tables built")
            .copied()
            .unwrap_or(0)
            > 0,
        "and the graph must fall back to building — a refusal that leaves \
         nothing built is a refusal that broke the server"
    );
    assert_eq!(answers(&g), truth, "answers must be unaffected");

    // A flip in the FOOTER (the last bytes) or the table of contents refuses
    // the whole file: nothing is adopted, the graph is still right.
    let good = std::fs::read(&file).expect("read");
    let mut tail_bad = good.clone();
    let last = tail_bad.len() - 1;
    tail_bad[last] ^= 0x01;
    std::fs::write(&file, &tail_bad).expect("write");
    let g = graph_on(&store);
    assert_eq!(
        g.adopt_derived_sidecar(dir.path()),
        0,
        "a corrupt footer must adopt NOTHING"
    );
    warm(&g);
    assert_eq!(answers(&g), truth, "answers must be unaffected");
}

/// A SEALED SET MOVED BY A SEAL: every byte intact, every checksum good, and
/// the file short of the segment sealed after it — the failure a checksum
/// cannot see, and the reason the vintage is the sealed set rather than a
/// timestamp. Adopted as it was written, its membership would hold no node the
/// new segment holds. Every segment it names still stands, so it is adopted
/// over the new one, whose rows above its stamp are recorded first (ledger
/// L-2208): the membership holds the new node, and the neighbourhoods are
/// unchanged. A set moved by a full compaction refuses it
/// (`a_sidecar_of_an_older_set_is_adopted_over_what_followed_it.rs`).
#[test]
fn a_sealed_set_moved_by_a_seal_adopts_the_intact_sidecar_caught_up_over_it() {
    let dir = TmpDir::new("moved");
    let (store, truth) = compacted_with_sidecar(dir.path());

    // Move the sealed set the honest way: write and seal, which adds a segment
    // and changes the set's identity without touching the sidecar at all.
    let g0 = graph_on(&store);
    stmt(&g0, "CREATE (:P {id: 900})");
    store.seal();

    let g = graph_on(&store);
    assert!(
        g.adopt_derived_sidecar(dir.path()) > 0,
        "a sidecar whose every segment stands, the set moved on by a seal, was refused"
    );
    assert_eq!(memberships(&g), memberships(&graph_on(&store)), "the membership is short of the node sealed after it");
    warm(&g);
    let now = answers(&g);
    assert_eq!(
        now.len(),
        truth.len(),
        "the new node has no edges, so the neighbourhoods are unchanged"
    );
    assert_eq!(now, truth, "and the graph still answers correctly");
}

/// A STORE ABOVE THE STAMP: the sealed set can be identical and the store still
/// hold rows the sidecar does not cover — a WAL replay reconstructs exactly
/// that shape. At open the change log holds nothing this process did not
/// write, so a base below the clock, adopted with nothing recorded for those
/// rows, would be treated as current while being short. The adoption records
/// the rows above the stamp in the change log before it publishes a base
/// (ledger L-1973), and the adopted bases answer as the rows do: caught up,
/// never a subset.
#[test]
fn a_store_newer_than_the_sidecar_is_caught_up_and_never_served_short() {
    let dir = TmpDir::new("newer");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let id_before = store.sealed_set_id();

    // Writes that stay in the TAIL, through another graph whose change log
    // the adopting graph never sees: the sealed set is untouched, so the
    // vintage still matches, and only what is recorded for the rows keeps the
    // bases whole. A member joins the label, and a node gains a relationship.
    let g0 = graph_on(&store);
    stmt(&g0, "CREATE (:P {id: 901})");
    stmt(&g0, "MATCH (a:P {id: 0}) CREATE (a)-[:R]->(:P {id: 902})");
    assert_eq!(
        store.sealed_set_id(),
        id_before,
        "the sealed set must be UNCHANGED, or this test is exercising the \
         vintage check instead of the rows above the stamp"
    );

    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(dir.path()));
    assert!(adopted > 0, "the adoption refused a sidecar it can carry over the rows above its stamp: {:?}", tr.counters());
    assert!(
        count(tr.counters(), "graph.derived sidecar rows carried at adoption") > 0,
        "the rows above the stamp were not recorded for the adopted bases: {:?}",
        tr.counters()
    );
    assert_eq!(answers(&g), rebuilt(&store), "the adopted adjacency is short of the rows above its stamp");
    assert_eq!(memberships(&g), memberships(&graph_on(&store)), "the adopted membership is short of the rows above its stamp");
}

/// A SIDECAR NEWER THAN THE STORE — the asymmetry the clock check cannot see,
/// and therefore the case that makes the sealed-set vintage load-bearing rather
/// than belt-and-braces.
///
/// `now_ts() > stamp` catches a store that has moved ON from the sidecar. It
/// says nothing about a store that has moved BACK: a restore from an older or
/// partial segment set, or a data directory pointed at the wrong store. There
/// the clock is at or below the stamp and every byte of the sidecar is perfect,
/// while it describes rows this store does not hold — a CSR naming edges that
/// are not there, which is the silent wrong answer in its purest form.
///
/// Written after finding that the two checks overlapped on every other fixture
/// here: deleting the vintage check changed no result, because the clock check
/// happened to fire first in all of them.
///
/// MEASURED, not argued: with the vintage check removed, this store adopts 4
/// structures from the other store's sidecar and then reports out-neighbours
/// for nodes that have no edges at all. The guard prevents a wrong answer, not
/// merely a wasted cache — which is why it refuses rather than warns.
#[test]
fn a_sidecar_newer_than_the_store_is_refused() {
    let dir = TmpDir::new("older-store");
    let (rich, _truth) = compacted_with_sidecar(dir.path());
    let rich_stamp = rich.now_ts();

    // A DIFFERENT, smaller store in the same directory — the shape a restore
    // from an older backup leaves behind. Its clock is below the sidecar's
    // stamp, so only the vintage can tell them apart.
    let poor = Store::new();
    let g = graph_on(&poor);
    stmt(&g, "CREATE (:P {id: 0})");
    poor.seal();
    assert!(
        poor.now_ts() <= rich_stamp,
        "the fixture needs the smaller store's clock at or below the \
         sidecar's stamp, or the CLOCK check would catch this and the vintage \
         check would go untested: {} vs {rich_stamp}",
        poor.now_ts()
    );
    assert_ne!(
        poor.sealed_set_id(),
        rich.sealed_set_id(),
        "and the two sealed sets must differ, or there is nothing to refuse"
    );

    assert_eq!(
        g.adopt_derived_sidecar(dir.path()),
        0,
        "a sidecar describing a sealed set this store does not have must be \
         refused — its rows name edges that are not here"
    );
    warm(&g);
    assert!(
        g.adjacent_slim(0, Dir::Out, &None).is_empty()
            && g.adjacent_slim(1, Dir::Out, &None).is_empty(),
        "and the store must answer from its OWN rows: the small store has no \
         edges at all, so any neighbour here came from the refused file"
    );
}

/// RE-STAMPING keeps the sidecar useful, and folding the overlay in is what
/// makes it honest.
///
/// A sidecar's vintage is the sealed set it came from, so the next seal
/// invalidates the one a compaction wrote. Measured on the pod: a 1.69 GB
/// sidecar went stale seconds after the compaction that produced it, because
/// the sweep's own writes sealed another segment. §5.4 as specified is then
/// correct and useless — it delivers its saving only for a server that compacts
/// and is never written to again.
///
/// The trap in fixing it is the OVERLAY. A table repaired since its base was
/// built holds the corrections there, and persisting the base alone would write
/// rows that have since moved — a wrong answer with a valid checksum. So this
/// fixture deliberately REPAIRS a table before re-stamping, then asserts the
/// adopted base answers what the live table answers.
#[test]
fn a_restamped_sidecar_folds_in_the_overlay() {
    let dir = TmpDir::new("restamp");
    let (store, _truth) = compacted_with_sidecar(dir.path());

    // Writes AFTER the compaction: they seal, which invalidates the
    // compaction's sidecar, and they leave the warmed tables stale so the next
    // read REPAIRS them — putting rows in the overlay, the case under test.
    let g = graph_on(&store);
    warm(&g);
    for i in 100..110i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(
            &g,
            &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"),
        );
    }
    store.seal();
    warm(&g); // repairs the stale tables from the change log
    // AND the maintenance pass, because a READ no longer guarantees a
    // republish. Since §8 a single-node reader whose node did not move is
    // served from the stale table and repairs nothing — that is the point of
    // the change — so `warm` alone can leave a published base short of its
    // epoch, and `persist_derived_now` (correctly) refuses to write a stale
    // one. The server has never relied on a read for this either: it persists
    // from the maintenance thread, which is also what runs the refresh, and on
    // a settled store there are no reads to rely on. So this is the fixture
    // catching up with the caller it was always standing in for.
    let _ = g.refresh_stale_derived();
    let live = answers(&g);
    let parts_before = g
        .adj_table_parts_for_test(b'O', &None)
        .expect("O/any is published");
    assert!(
        !parts_before.overlay.is_empty(),
        "the fixture must leave rows in the OVERLAY, or the fold this test \
         exists to check is never exercised"
    );

    assert!(
        g.persist_derived_now(dir.path(), 0),
        "a quiescent graph whose bases are current must re-stamp"
    );

    let g2 = graph_on(&store);
    let adopted = g2.adopt_derived_sidecar(dir.path());
    assert!(adopted > 0, "the re-stamped sidecar must be adopted");
    let parts_after = g2
        .adj_table_parts_for_test(b'O', &None)
        .expect("O/any adopted");
    assert!(
        parts_after.overlay.is_empty(),
        "an adopted base is a PURE base — the overlay was folded into it"
    );
    assert_eq!(
        answers(&g2),
        live,
        "and it must answer exactly what the repaired table answered: a fold \
         that dropped the overlay would answer with the rows as they were \
         BEFORE the repair, silently"
    );
}

/// AN UNCHANGED SEALED SET does not get rewritten.
///
/// The sidecar is 1.69 GB at SF1 and a quiescent tick recurs, so without this
/// an idle server writes the whole CSR to disk over and over to produce a file
/// identical in the only way that matters. Asserted as a PAIR — the first write
/// must happen, or "the second one is skipped" is true of a mechanism that
/// never wrote anything.
#[test]
fn an_unchanged_sealed_set_is_not_rewritten() {
    let dir = TmpDir::new("norewrite");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    // A fresh graph has written nothing, so its first pass does.
    let g = graph_on(&store);
    warm(&g);
    assert!(
        g.persist_derived_now(dir.path(), 0),
        "the first re-stamp must write, or the skip below proves nothing"
    );
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "a second pass over an unchanged sealed set must skip the write"
    );
    // A SEAL moves the sealed set, so the next pass must write again — the
    // skip is keyed on the vintage, not a one-shot latch.
    stmt(&g, "CREATE (:P {id: 700})");
    store.seal();
    warm(&g);
    assert!(
        g.persist_derived_now(dir.path(), 0),
        "once the sealed set moves, the sidecar it described is stale and must \
         be rewritten — a skip that never re-arms would silently stop \
         persisting for the life of the process"
    );
}

/// BASES PUBLISHED AFTER THE FILE WAS WRITTEN are persisted by the next tick,
/// on an UNCHANGED sealed set.
///
/// The production mirror's first quiescent tick fired while the 74 s warm was
/// still walking the span: it wrote a sidecar holding one membership, recorded
/// the sealed set as persisted, and — a read-only mirror never sealing again —
/// skipped every tick for the life of the process. Every start rebuilt 318
/// tables, and the file on disk existed only to say so. The skip is keyed on
/// the vintage of WHAT THE FILE HOLDS, not the sealed set alone.
#[test]
fn bases_published_after_the_write_are_persisted_by_the_next_tick() {
    let dir = TmpDir::new("latepublish");
    let (store, truth) = compacted_with_sidecar(dir.path());
    // ── With the DEFAULT growth interval, growth on an unchanged sealed set
    //    is deferred, not written on the very next tick: v84 rewrote the 1.3 GB
    //    production file nine times in four minutes, once per membership the
    //    replayed traffic built.
    {
        let g = graph_on(&store);
        let _ = g.members(Some("P")).expect("members P");
        assert!(g.persist_derived_now(dir.path(), 0), "first write");
        warm(&g);
        assert!(
            !g.persist_derived_now(dir.path(), 0),
            "growth inside the default rewrite interval must be DEFERRED — a tick per \
             new base is a full rewrite per new base"
        );
        assert!(
            !g.persist_derived_now(dir.path(), 599),
            "still deferred one second inside the interval"
        );
        assert!(
            g.persist_derived_now(dir.path(), 600),
            "and written once the interval has elapsed — deferred is not never"
        );
    }
    let g = graph_on(&store);
    // Every tick may write for the rest of this test: the claim under test is
    // WHAT is persisted, not how often.
    g.set_persist_growth_interval(0);
    // The early tick: only a membership is published when it fires.
    let _ = g.members(Some("P")).expect("members P");
    assert!(
        g.persist_derived_now(dir.path(), 0),
        "the early tick must write, or the rewrite below proves nothing"
    );
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "and a tick with nothing new published must skip"
    );
    // The warm finishes: adjacency tables are published on the same sealed set.
    warm(&g);
    assert!(
        g.persist_derived_now(dir.path(), 0),
        "a tick after MORE bases were published must write the fuller file — \
         keyed on the sealed set alone it never did, and every start rebuilt \
         what the process had already built"
    );
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "and then skip again until something else is published"
    );
    // The restart adopts the warmed tables, not just the membership.
    let g2 = graph_on(&store);
    let adopted = g2.adopt_derived_sidecar(dir.path());
    let (_, trace) = engram_observe::with_trace(|| warm(&g2));
    let built = trace
        .counters()
        .get("graph.adjacency tables built")
        .copied()
        .unwrap_or(0);
    eprintln!(
        "[persist derived] late publish: restart adopted {adopted}, built {built} during the warm"
    );
    assert!(
        adopted > 1,
        "the restart must adopt the adjacency tables the second write persisted, not the \
         membership alone: adopted {adopted}"
    );
    assert_eq!(built, 0, "every table the warm wants was adopted");
    assert_eq!(
        answers(&g2),
        truth,
        "and answers exactly what the writer answered"
    );
}

/// THE COMPACTION'S OWN WRITE records its vintage, so the very next quiescent
/// tick does not rewrite the file it just produced.
///
/// `persisted_sealed_id` is per-`Graph`, and the emit and the tick run on the
/// SAME graph in a server — so this has to be asserted on that graph and not on
/// a fresh one, which legitimately knows nothing about a file on disk.
#[test]
fn the_compactions_own_write_records_its_vintage() {
    let dir = TmpDir::new("emitvintage");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    let list = [std::sync::Arc::clone(&g)];
    engram_graph::compact_paged_emitting(&list, &store, dir.path(), &cache).expect("compaction");
    assert_eq!(
        sidecar_files(dir.path()).len(),
        1,
        "the compaction must have written a sidecar"
    );
    warm(&g);
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "the emit already wrote this vintage — a tick that rewrites it burns \
         1.69 GB at SF1 to produce a file identical in the only way that matters"
    );
}

/// A base behind the clock is NOT re-stamped.
///
/// Writing one would persist a subset and call it complete — and at boot there
/// is no change log to carry the difference, so nothing could catch it up.
#[test]
fn a_base_behind_the_clock_is_not_restamped() {
    let dir = TmpDir::new("behind");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    warm(&g);
    // A write with NO subsequent read: the tables are now behind the clock and
    // nothing has repaired them.
    stmt(&g, "CREATE (:P {id: 500})");
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "a graph whose published bases are behind the store's clock must \
         DECLINE to persist them"
    );
}

/// A STALE BASE WRITES NOTHING AT ALL. The write is paced and a table is
/// hundreds of megabytes, so a persist that met the stale base at its turn in
/// the loop had already written, and then threw away, every table before it —
/// and under a write load it did so on every tick. Measured on the bench: the
/// maintenance thread wrote this file at 64 MB/s for the whole of every stress
/// run and kept none of it, with the write-ahead log's sync queued behind it.
/// The check is made before the writer exists: not a byte reaches the pacer.
#[test]
fn a_stale_base_writes_nothing_at_all() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    let dir = TmpDir::new("stale-nothing");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    warm(&g);
    stmt(&g, "CREATE (:P {id: 500})");
    let paced = Arc::new(AtomicU64::new(0));
    let p = Arc::clone(&paced);
    store.set_write_pacer(Some(Arc::new(move |n: u64| {
        p.fetch_add(n, Ordering::Relaxed);
    })));
    assert!(!g.persist_derived_now(dir.path(), 0), "declined: a base is stale");
    assert_eq!(
        paced.load(Ordering::Relaxed),
        0,
        "a persist that could not be kept wrote before it found that out"
    );
    assert!(
        std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .all(|e| e.path().extension().is_none_or(|x| x != "dsctmp")),
        "and left no temporary behind"
    );
}

/// A WRITE LANDING MID-SERIALISE STOPS THE WRITE THERE. The check at the end
/// refuses a file a write of its graph's landed under, so every chunk written
/// after that write is written to be thrown away — paced, on the volume the
/// write-ahead log shares. The writer is asked before each chunk and stops at
/// the first one after the write. (Another tenant's write stops nothing:
/// `another_tenants_write_while_this_graph_persists_does_not_decline_it`.)
#[test]
fn a_write_landing_mid_serialise_stops_the_write_there() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let dir = TmpDir::new("midwrite");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    warm(&g);
    // Chunks of 64 bytes, so the file is many of them.
    store.set_background_sync_bytes(64);
    // The whole file first, with nothing landing: how much a kept persist writes.
    let whole = Arc::new(AtomicU64::new(0));
    let w = Arc::clone(&whole);
    store.set_write_pacer(Some(Arc::new(move |n: u64| {
        w.fetch_add(n, Ordering::Relaxed);
    })));
    assert!(g.persist_derived_now(dir.path(), 0), "nothing lands: the file is kept");
    let whole = whole.load(Ordering::Relaxed);
    assert!(whole > 8 * 64, "the fixture's file spans many chunks: {whole} bytes");
    // A new sealed set, so the next tick writes again; then a write of this
    // graph's — a node of a label no base describes, so every base it checked
    // before it started stays current — lands as the first chunk is paced.
    stmt(&g, "CREATE (:P {id: 600})");
    store.seal();
    warm(&g);
    let paced = Arc::new(AtomicU64::new(0));
    let landed = Arc::new(AtomicBool::new(false));
    let (p, l, g2) = (Arc::clone(&paced), Arc::clone(&landed), Arc::clone(&g));
    store.set_write_pacer(Some(Arc::new(move |n: u64| {
        p.fetch_add(n, Ordering::Relaxed);
        if !l.swap(true, Ordering::Relaxed) {
            stmt(&g2, "CREATE (:Q {id: 601})");
        }
    })));
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "a file a write landed under is not kept"
    );
    let stopped = paced.load(Ordering::Relaxed);
    assert!(landed.load(Ordering::Relaxed), "the write landed during the persist");
    assert!(
        stopped <= 64,
        "it wrote {stopped} bytes after a write landed in its first chunk: it must stop there, \
         not write the other {} to throw them away",
        whole.saturating_sub(stopped)
    );
    // And the graph at rest again, its write sealed, is persisted whole: at
    // second 5, past the pause of five seconds the write given up began.
    store.set_write_pacer(None);
    store.seal();
    warm(&g);
    assert!(g.persist_derived_now(dir.path(), 5), "at rest: the file is kept");
}

/// ANOTHER GRAPH'S SIDECAR is not this graph's. Two coordinates share a data
/// directory, and a shared file would let one adopt the other's rows and pass
/// every check it has.
#[test]
fn one_graphs_sidecar_is_not_anothers() {
    let dir = TmpDir::new("tenant");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    assert_eq!(sidecar_files(dir.path()).len(), 1);

    // A DIFFERENT coordinate over the same store.
    let other = std::sync::Arc::new(Graph::new(store.clone(), Realm(2), Namespace(7)));
    assert_eq!(
        other.adopt_derived_sidecar(dir.path()),
        0,
        "a graph must never adopt a sidecar written by another coordinate"
    );
}

/// AN ADOPTED FILE IS THIS PROCESS'S PERSISTED FILE: the tick after an
/// adoption skips, and a base built after it is still written.
///
/// Before, adoption recorded nothing, so the first settled tick took the file
/// it had just adopted for "never written" and rewrote it (15.7 GB at SF10).
#[test]
fn an_adopted_file_is_not_rewritten_by_the_next_tick() {
    let dir = TmpDir::new("adoptnoted");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    g.set_persist_growth_interval(0);
    let adopted = g.adopt_derived_sidecar(dir.path());
    assert!(adopted > 1, "the sidecar must hold several bases: {adopted}");
    assert!(
        !g.persist_derived_now(dir.path(), 0),
        "the file on disk is what was just adopted; rewriting it is a full \
         rewrite to produce the same file"
    );
    // A base the file does not hold: the out-table of type S.
    g.set_degree_table_after(0);
    let s = g.type_tokens_peek(&["S".to_string()]);
    let (_, trace) = engram_observe::with_trace(|| {
        for i in 0..32u64 {
            let _ = g.adjacent_slim(i, Dir::Out, &s);
        }
    });
    let built = trace
        .counters()
        .get("graph.adjacency tables built")
        .copied()
        .unwrap_or(0);
    assert!(built > 0, "the S table must be built here, or the next assert proves nothing");
    assert!(
        g.persist_derived_now(dir.path(), 0),
        "a base published after the adoption must still be written: the note \
         records what the file holds, not a reason never to write again"
    );
    assert!(
        graph_on(&store).adopt_derived_sidecar(dir.path()) > adopted,
        "and the next start adopts the fuller file"
    );
}

/// A TICK DURING ADOPTION WAITS FOR IT, and the whole file survives.
///
/// The server's maintenance tick starts before the server adopts, and adoption
/// publishes one record at a time. On the benchmark machine a settled tick fired during
/// a 55 s cold SF10 adoption, counted the bases published so far, and wrote a
/// file of ONE structure over the one of 39 being adopted. The growth interval
/// deferred the fuller rewrite, the server was stopped inside it, and the next
/// start built its adjacency inside its first queries (16-40 s each).
#[test]
fn a_tick_during_adoption_waits_and_leaves_the_whole_file() {
    let dir = TmpDir::new("adoptrace");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let full = graph_on(&store).adopt_derived_sidecar(dir.path());
    assert!(full > 1, "an adoption of one record has no middle: {full}");

    let g = graph_on(&store);
    g.set_persist_growth_interval(0);
    let mut tick: Option<std::thread::JoinHandle<bool>> = None;
    let mut finished_mid_adoption = None;
    let adopted = g.adopt_derived_sidecar_observing(dir.path(), &mut |i, _| {
        if i == 0 {
            let g2 = std::sync::Arc::clone(&g);
            let d = dir.path().to_path_buf();
            let h = std::thread::spawn(move || g2.persist_derived_now(&d, 0));
            std::thread::sleep(std::time::Duration::from_millis(300));
            finished_mid_adoption = Some(h.is_finished());
            tick = Some(h);
        }
    });
    assert_eq!(
        finished_mid_adoption,
        Some(false),
        "a tick that fires after the first record must WAIT for the adoption; \
         without the lock it wrote the one base published so far over the file"
    );
    let wrote = tick.expect("the tick ran").join().expect("the tick thread");
    assert!(
        !wrote,
        "and once the adoption is done it must skip: the file is what was adopted"
    );
    assert_eq!(adopted, full, "the adoption itself is whole");
    assert_eq!(
        graph_on(&store).adopt_derived_sidecar(dir.path()),
        full,
        "the next start adopts every base, not the ones published before the tick"
    );
}

/// A GRACEFUL STOP WRITES WHAT THE PROCESS BUILT, inside the growth interval.
///
/// The interval paces the recurring tick. `CALL engram.checkpoint()`'s drain is
/// one explicit request made so the next start adopts what this process built;
/// once an adoption records its file's vintage, a paced drain in the first ten
/// minutes of a process would defer those bases for good.
#[test]
fn a_stop_inside_the_growth_interval_still_writes_what_was_built() {
    let dir = TmpDir::new("stopgrowth");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    let adopted = g.adopt_derived_sidecar(dir.path());
    assert!(adopted > 1, "the sidecar must hold several bases: {adopted}");
    g.set_degree_table_after(0);
    let s = g.type_tokens_peek(&["S".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &s);
    }
    assert!(
        !g.persist_derived_now(dir.path(), 60),
        "a tick inside the default interval defers the growth"
    );
    assert!(
        g.persist_derived_at_stop(dir.path(), 60),
        "a stop does not: it is the last chance to write what this process built"
    );
    assert!(
        graph_on(&store).adopt_derived_sidecar(dir.path()) > adopted,
        "and the next start adopts it"
    );
    assert!(
        !g.persist_derived_at_stop(dir.path(), 61),
        "a second stop with nothing new published skips"
    );
}

// ─── A tenant's vintage is its own (remediation plan NEW-5, from M39) ───────
//
// The vintage was the STORE's: the identity of every sealed segment, and the
// store's clock. Both move with every tenant's writes, so a write by any
// tenant between this graph's sidecar and a restart refused it, and a seal by
// any tenant made this graph's next quiescent tick rewrite a file that still
// described it exactly. The vintage is now the identity of the segments that
// may hold THIS graph's keys, and what the tail holds of them: another
// tenant's rows touch neither.

/// The graph of another realm sharing the store and the directory.
fn neighbour_on(store: &Store) -> std::sync::Arc<Graph> {
    std::sync::Arc::new(Graph::new(store.clone(), Realm(2), Namespace(1)))
}

fn count(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// ANOTHER TENANT'S WRITES before a restart — some sealed into a segment of
/// their own, some left in the tail — leave this graph's sidecar adopted, and
/// the adopted bases answer, and go on answering its own writes after.
#[test]
fn another_tenants_writes_before_a_restart_leave_this_graphs_sidecar_adopted() {
    let dir = TmpDir::new("neighbour-restart");
    let (store, truth) = compacted_with_sidecar(dir.path());
    let other = neighbour_on(&store);
    for i in 0..8i64 {
        stmt(&other, &format!("CREATE (:Q {{id: {i}}})"));
    }
    store.seal();
    stmt(&other, "CREATE (:Q {id: 99})");

    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(dir.path()));
    assert!(
        adopted > 0,
        "another realm's writes before the restart refused this graph's sidecar: {:?}",
        tr.counters()
    );
    let (_, tr) = engram_observe::with_trace(|| warm(&g));
    assert_eq!(count(tr.counters(), "graph.adjacency tables built"), 0, "every table was adopted: {:?}", tr.counters());
    assert_eq!(answers(&g), truth, "and the adopted bases answer exactly what the writer answered");
    // Its own write after the restart is answered over the adopted bases,
    // which were published at a stamp below the store's clock.
    stmt(&g, "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)");
    let q = parse_statement("MATCH (a:P {id: 3})-->(b) RETURN b.id ORDER BY b.id").expect("parse");
    let rows = run_query(&g, &q, BTreeMap::new()).expect("query").rows;
    assert_eq!(
        rows,
        vec![vec![engram_cypher::Value::Int(4)], vec![engram_cypher::Value::Int(8)]],
        "a write after the adoption is answered beside what was adopted"
    );
}

/// The control for the test above: THIS graph's own row written after the
/// sidecar, in the tail (ledger L-1973) or sealed into a segment the file does
/// not name (ledger L-2208), is carried over: recorded in the change log
/// before a base is published, so the adopted bases answer as its rows do.
#[test]
fn this_graphs_own_row_after_its_sidecar_in_the_tail_or_sealed_is_carried_over() {
    for sealed in [false, true] {
        let arm = if sealed { "its row sealed" } else { "its row in the tail" };
        let dir = TmpDir::new("own-restart");
        let (store, _truth) = compacted_with_sidecar(dir.path());
        stmt(&neighbour_on(&store), "CREATE (:Q {id: 1})");
        stmt(&graph_on(&store), "CREATE (:P {id: 902})");
        if sealed {
            store.seal();
        }
        let g = graph_on(&store);
        let adopted = g.adopt_derived_sidecar(dir.path());
        assert!(adopted > 0, "a sidecar the graph's own row after it can be carried over was refused ({arm})");
        assert_eq!(memberships(&g), memberships(&graph_on(&store)), "{arm}: the graph answers otherwise than its rows");
        assert_eq!(answers(&g), rebuilt(&store), "{arm}: the graph answers otherwise than its rows");
    }
}

/// ANOTHER TENANT'S SEAL does not make this graph's next quiescent tick
/// rewrite a sidecar that still describes it; its own seal does.
#[test]
fn another_tenants_seal_does_not_make_this_graph_rewrite_its_sidecar() {
    let dir = TmpDir::new("neighbour-seal");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    warm(&g);
    assert!(g.persist_derived_now(dir.path(), 0), "the first re-stamp writes, or the skip below proves nothing");
    assert!(!g.persist_derived_now(dir.path(), 0), "and the second skips");
    stmt(&neighbour_on(&store), "CREATE (:Q {id: 1})");
    store.seal();
    let (wrote, tr) = engram_observe::with_trace(|| g.persist_derived_now(dir.path(), 0));
    assert!(
        !wrote,
        "another realm's seal made this graph rewrite a sidecar that still describes it: {:?}",
        tr.counters()
    );
    stmt(&g, "CREATE (:P {id: 703})");
    store.seal();
    warm(&g);
    assert!(g.persist_derived_now(dir.path(), 0), "its own seal moves its vintage, and the next tick writes");
}

/// ANOTHER TENANT'S WRITE WHILE THIS GRAPH PERSISTS does not decline the
/// persist; this graph's own write in the same place does. The write lands
/// from the write pacer, which the sidecar writer calls as it writes each
/// piece of the file, on a thread of its own, as a session's write is: the
/// persist runs under this graph's maintenance view, and a statement of
/// another tenant's nested on its thread would be refused by it.
#[test]
fn another_tenants_write_while_this_graph_persists_does_not_decline_it() {
    for own in [false, true] {
        let dir = TmpDir::new("neighbour-midwrite");
        let (store, _truth) = compacted_with_sidecar(dir.path());
        let g = graph_on(&store);
        warm(&g);
        let writer = if own { std::sync::Arc::clone(&g) } else { neighbour_on(&store) };
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f = std::sync::Arc::clone(&fired);
        store.set_write_pacer(Some(std::sync::Arc::new(move |_| {
            if !f.swap(true, std::sync::atomic::Ordering::SeqCst) {
                std::thread::scope(|s| {
                    s.spawn(|| stmt(&writer, "CREATE (:Q {id: 5})"));
                });
            }
        })));
        let (wrote, tr) = engram_observe::with_trace(|| g.persist_derived_now(dir.path(), 0));
        store.set_write_pacer(None);
        assert!(fired.load(std::sync::atomic::Ordering::SeqCst), "the premise: a write landed mid-persist");
        if own {
            assert!(!wrote, "a write of this graph's own landed mid-persist, and the file was written");
        } else {
            assert!(wrote, "another realm's write mid-persist declined this graph's: {:?}", tr.counters());
            let restarted = graph_on(&store);
            assert!(restarted.adopt_derived_sidecar(dir.path()) > 0, "and the file it wrote is adopted");
        }
    }
}


/// A COMPACTION MERGING THIS GRAPH'S ROWS WITH ANOTHER TENANT'S NEWER ONES
/// has this graph's sidecar rewritten, and a restart before then refuses it.
///
/// Another tenant's writes sealed into a segment of their own touch nothing
/// of this graph's (the tests above). Merged with this graph's rows, they
/// make one segment, which holds this graph's rows and whose age is its
/// newest row's, whichever tenant's. That moves the graph's vintage — the
/// segments that may hold its rows, each with its age — so its next settled
/// tick writes a current file, and a restart before then refuses the file,
/// which names segments that are gone: a refusal a row-exact answer would
/// not make, since no row of this graph's changed, and the safe direction.
#[test]
fn a_compaction_merging_this_graphs_rows_with_another_tenants_newer_ones_has_its_sidecar_rebuilt() {
    let dir = TmpDir::new("neighbour-merge");
    let (store, cache, truth) = compacted_with_sidecar_and_cache(dir.path());
    let g = graph_on(&store);
    warm(&g);
    let vintage = g.derived_set_id();
    let other = neighbour_on(&store);
    for i in 0..8i64 {
        stmt(&other, &format!("CREATE (:Q {{id: {i}}})"));
    }
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(g.derived_set_id(), vintage, "the premise: another tenant's segment of its own is not this graph's");
    assert!(
        graph_on(&store).adopt_derived_sidecar(dir.path()) > 0,
        "the premise: beside another tenant's segment of its own, a restart adopts this graph's file"
    );

    // The merge: one segment holds this graph's rows and the other tenant's
    // newer ones.
    store.compact_paged_to_dir(dir.path(), &cache).expect("compaction");
    assert_eq!(store.resident_segment_count(), 0, "the premise: every segment is a file, as at a restart");
    assert_ne!(
        g.derived_set_id(),
        vintage,
        "a compaction merging this graph's rows with another tenant's newer ones left its vintage where it was"
    );

    // A restart before the next settled tick refuses the file, and still
    // answers what the writer answered.
    let restarted = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
    assert_eq!(
        adopted,
        0,
        "a restart adopted a sidecar stamped below the merged segment that holds this graph's rows: {:?}",
        tr.counters()
    );
    assert!(
        count(tr.counters(), "graph.derived sidecar refused: vintage") > 0,
        "refused, but not for the vintage the merge moved: {:?}",
        tr.counters()
    );
    assert_eq!(answers(&restarted), truth, "and the restart answers what the writer answered");

    // The next settled tick rewrites it, and a restart adopts what it wrote.
    warm(&g);
    assert!(
        g.persist_derived_now(dir.path(), 0),
        "the next settled tick did not rewrite the file the merge left behind"
    );
    let again = graph_on(&store);
    assert!(again.adopt_derived_sidecar(dir.path()) > 0, "a restart does not adopt the rewritten file");
    assert_eq!(answers(&again), truth, "which answers what the writer answered");
}

/// A COMPACTION DURING WHICH THIS GRAPH SEALS ROWS OF ITS OWN leaves no
/// sidecar a restart adopts.
///
/// The merge emits its bases at the stamp of what it read: the greatest
/// commit timestamp of its inputs. A segment sealed while it merges is carried
/// over into the new set (and one sealed after the swap is in it before the
/// bases are emitted), so this graph's vintage, read after the swap, names
/// a segment holding its rows ABOVE that stamp. Written, that file matched the
/// graph's vintage at a restart, found nothing of the graph in the tail, and
/// was adopted as current: traversals missed the new edge, or returned the
/// deleted one, with every check passing. The next tick skipped on the
/// recorded vintage, so the file was never replaced. Now the emit writes no
/// file a restart would have to refuse, a restart refuses one whose graph's
/// segments hold rows above its stamp, and the next settled tick writes a
/// current file, which a restart adopts.
#[test]
fn a_compaction_during_which_this_graph_seals_rows_leaves_no_sidecar_a_restart_adopts() {
    let writes = [
        "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)",
        "MATCH (:P {id: 0})-[r:R]->(:P {id: 5}) DELETE r",
    ];
    // Carried over (merged, opened), or sealed after the swap and before the
    // bases are emitted (swapped): either way in the set the file is named by.
    let phases = ["compaction merged", "compaction opened", "compaction swapped"];
    for (at_phase, during) in phases.into_iter().flat_map(|p| writes.map(|w| (p, w))) {
        let dir = TmpDir::new("seal-mid-merge");
        let store = Store::new();
        let g = graph_on(&store);
        build(&g, &store);
        warm(&g);
        for i in 24..32i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
        }
        store.seal();
        let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
        // While the compaction runs, this graph commits and a storage ask seals
        // and spills it: a segment the merge did not read, in the set before
        // the bases are emitted.
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (f, writer, st, c, d) = (
            std::sync::Arc::clone(&fired),
            std::sync::Arc::clone(&g),
            store.clone(),
            std::sync::Arc::clone(&cache),
            dir.path().to_path_buf(),
        );
        store.set_phase_hook(Some(std::sync::Arc::new(move |phase: &'static str| {
            if phase == at_phase && !f.swap(true, std::sync::atomic::Ordering::SeqCst) {
                stmt(&writer, during);
                st.seal();
                st.spill_sealed_into(&d, &c).expect("spill");
            }
        })));
        engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(&g)], &store, dir.path(), &cache)
            .expect("compaction");
        store.set_phase_hook(None);
        assert!(fired.load(std::sync::atomic::Ordering::SeqCst), "the premise: a seal of this graph's landed during the compaction");
        assert_eq!(store.resident_segment_count(), 0, "the premise: every segment is a file, as at a restart");
        let truth = answers(&g);

        let restarted = graph_on(&store);
        let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
        assert_eq!(
            adopted,
            0,
            "after `{during}` sealed at {at_phase}, a restart adopted a sidecar stamped below this graph's own \
             sealed rows: {:?}",
            tr.counters()
        );
        assert_eq!(answers(&restarted), truth, "and the restart answers what the writer answered");

        warm(&g);
        assert!(
            g.persist_derived_now(dir.path(), 0),
            "the next settled tick must write a current file: one the emit wrote and recorded would make it skip"
        );
        let again = graph_on(&store);
        assert!(again.adopt_derived_sidecar(dir.path()) > 0, "and a restart adopts that file");
        assert_eq!(answers(&again), truth, "which answers what the writer answered");
    }
}

// ─── A sidecar describes only what a crash keeps (ledger L-1865) ────────────
//
// A persist stamps its bases at the visible clock, and its rows were read from
// the tail as well as the segments. A commit is visible before it is durable:
// a paged store with no write-ahead log holds its tail nowhere else, and under
// group commit a commit is published before the fsync that covers it. A crash
// after the persist and before that fsync lost the rows, the store reopened
// with its clock below the sidecar's stamp, and adoption looked for rows above
// the stamp only when the clock was past it — so the bases were adopted holding
// edges the store no longer had, and a commit after the restart stamped at or
// below the stamp never reached them.

/// The out-neighbourhoods a graph over `store` that adopts nothing answers:
/// built from the rows the store holds.
fn rebuilt(store: &Store) -> Vec<(u64, Vec<u64>)> {
    let g = graph_on(store);
    warm(&g);
    answers(&g)
}

/// How many `R` relationships run from the node of `id` `a` to that of `b`,
/// as the rows `store` holds answer it: read by a graph that adopted nothing.
fn r_edges(store: &Store, a: i64, b: i64) -> i64 {
    let src = format!("MATCH (:P {{id: {a}}})-[:R]->(:P {{id: {b}}}) RETURN count(*)");
    let q = parse_statement(&src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let rows = run_query(&graph_on(store), &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
    match rows.first().and_then(|r| r.first()) {
        Some(engram_cypher::Value::Int(n)) => *n,
        other => panic!("{src}: {other:?}"),
    }
}

/// A paged store with no write-ahead log: a persist with this graph's rows in
/// the tail, which a crash loses, writes nothing a restart adopts.
#[test]
fn a_sidecar_persisted_over_rows_a_crash_loses_is_not_adopted_without_a_log() {
    let dir = TmpDir::new("lost-tail");
    let (store, _truth) = compacted_with_sidecar(dir.path());
    let g = graph_on(&store);
    warm(&g);
    // Committed and visible, and in the tail alone.
    stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
    let _ = g.refresh_stale_derived();
    warm(&g);
    let (wrote, tr) = engram_observe::with_trace(|| g.persist_derived_now(dir.path(), 0));
    assert!(
        !wrote,
        "a persist wrote a sidecar while this graph's rows were in the tail of a store with no log: {:?}",
        tr.counters()
    );
    assert_eq!(
        tr.counters().get("graph.derived sidecar deferred: rows of this graph are in the tail of a store with no log").copied(),
        Some(1),
        "the persist declined for another reason: {:?}",
        tr.counters()
    );
    // The crash: the tail goes with the process.
    drop((g, store));
    let (reopened, _cache) = Store::open_paged_dir(dir.path(), 8 << 20).expect("reopen");
    let truth = rebuilt(&reopened);
    let r = graph_on(&reopened);
    let _ = r.adopt_derived_sidecar(dir.path());
    assert_eq!(
        answers(&r),
        truth,
        "a restart adopted bases holding an edge the crash lost: the sidecar was stamped over rows only the tail held"
    );
}

/// A paged store with a write-ahead log under group commit: a persist whose
/// bases hold a commit published before its fsync, and a crash before the
/// fsync — here the log given up, its unsynced records discarded, as a fatal
/// sync failure stops the server — writes nothing a restart adopts wrongly.
#[test]
fn a_sidecar_persisted_over_a_commit_its_fsync_never_covered_is_not_adopted_wrongly() {
    let dir = TmpDir::new("lost-fsync");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        store.set_group_commit(true);
        let g = graph_on(&store);
        build(&g, &store);
        assert!(store.sync_pending().is_ok(), "the fixture's history is durable");
        let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint");
        }
        warm(&g);
        // Published, and buffered for a group fsync that never comes.
        stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
        let _ = g.refresh_stale_derived();
        warm(&g);
        assert!(g.persist_derived_now(dir.path(), 0), "the fixture: the bases are current and are persisted");
        store.abandon_log("the test's crash before the group fsync");
    }
    let (reopened, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
    assert_eq!(
        r_edges(&reopened, 1, 2),
        1,
        "the edge committed before the persist is gone: the persist did not make the log durable through its stamp"
    );
    let truth = rebuilt(&reopened);
    let r = graph_on(&reopened);
    let _ = r.adopt_derived_sidecar(dir.path());
    assert_eq!(
        answers(&r),
        truth,
        "a restart adopted bases that disagree with the store: the sidecar was stamped over a commit no fsync covered"
    );
    // A commit after the restart is answered over what was adopted.
    stmt(&r, "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)");
    assert_eq!(answers(&r), rebuilt(&reopened), "a commit after the restart is missing from the adopted bases");
}

/// A persist over a log that cannot be made durable through its stamp — given
/// up, as a fatal sync failure leaves it — writes nothing, and says why: the
/// commit its bases hold was published and may never reach the disk.
#[test]
fn a_persist_over_a_log_that_cannot_be_made_durable_writes_nothing() {
    let dir = TmpDir::new("log-given-up");
    let wal = dir.path().join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
    store.set_group_commit(true);
    let g = graph_on(&store);
    build(&g, &store);
    assert!(store.sync_pending().is_ok(), "the fixture's history is durable");
    let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    warm(&g);
    stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
    let _ = g.refresh_stale_derived();
    warm(&g);
    store.abandon_log("the test's fatal sync failure");
    let (wrote, tr) = engram_observe::with_trace(|| g.persist_derived_now(dir.path(), 0));
    assert!(!wrote, "a persist over a log given up wrote a sidecar: {:?}", tr.counters());
    assert_eq!(
        tr.counters().get("graph.derived sidecar deferred: the log could not be made durable through its stamp").copied(),
        Some(1),
        "the persist declined for another reason: {:?}",
        tr.counters()
    );
}

/// Every file of `from`, copied into `to`: a directory as a backup took it.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read_dir") {
        let e = e.expect("entry");
        let target = to.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).expect("copy");
        }
    }
}

/// A sidecar stamped above the clock its store opens at — written for a
/// later history of the directory than the one opened, as a sidecar put back
/// beside an older copy of it is — is refused by name: its bases hold
/// commits the store does not, and a commit stamped at or below their stamp
/// would never reach them (ledger L-1865). The rows above its stamp, which
/// adoption otherwise looks for, are nowhere: the store is behind it.
#[test]
fn a_sidecar_stamped_above_the_clock_its_store_opens_at_is_refused() {
    let dir = TmpDir::new("ahead");
    let older = TmpDir::new("ahead-older");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint");
        }
        assert!(store.sync_pending().is_ok(), "the fixture's history is durable");
    }
    // The older copy: the directory before the next commit.
    copy_dir(dir.path(), older.path());
    {
        let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
        let g = graph_on(&store);
        stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
        warm(&g);
        assert!(g.persist_derived_now(dir.path(), 0), "the fixture: the bases, the new edge among them, are persisted");
    }
    // The sidecar, put back beside the older copy.
    for e in std::fs::read_dir(dir.path()).expect("read_dir") {
        let e = e.expect("entry");
        if e.path().extension().is_some_and(|x| x == "dsc") {
            std::fs::copy(e.path(), older.path().join(e.file_name())).expect("copy the sidecar");
        }
    }
    let (reopened, _cache) =
        Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older.path().join("engram.wal")).expect("open the copy");
    assert_eq!(r_edges(&reopened, 1, 2), 0, "the premise: the older copy does not hold the new edge");
    let truth = rebuilt(&reopened);
    let r = graph_on(&reopened);
    let (adopted, tr) = engram_observe::with_trace(|| r.adopt_derived_sidecar(older.path()));
    assert_eq!(adopted, 0, "a sidecar stamped above the store's clock was adopted: {:?}", tr.counters());
    assert_eq!(
        tr.counters().get("graph.derived sidecar refused: the store is behind its stamp").copied(),
        Some(1),
        "the sidecar was refused for another reason: {:?}",
        tr.counters()
    );
    assert_eq!(answers(&r), truth, "the restart answers otherwise than the rows of the store it opened");
}

/// A GRAPH BETWEEN TWO WRITING TENANTS keeps its vintage when the segment
/// their writes sealed is spilled to a file.
///
/// A segment holding the rows of realms 1 and 3 holds none of realm 2's. It
/// was left out of realm 2's vintage while resident and taken in once spilled,
/// when it was judged by the span its file's index covers: a paged directory
/// spills every seal, so the graph's next tick rewrote its whole file for the
/// others' writes, and a restart between the spill and the rewrite refused it.
#[test]
fn a_graph_between_two_writing_tenants_keeps_its_vintage_when_their_segment_is_spilled() {
    let dir = TmpDir::new("middle-tenant");
    let store = Store::new();
    let realms: Vec<std::sync::Arc<Graph>> =
        (1..=3).map(|r| std::sync::Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)))).collect();
    for g in &realms {
        g.set_degree_table_after(0);
        for i in 0..8i64 {
            stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        }
        for i in 1..8i64 {
            stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
        }
    }
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    let middle = &realms[1];
    warm(middle);
    assert!(middle.persist_derived_now(dir.path(), 0), "the first persist writes, or the skips below prove nothing");
    let truth = answers(middle);
    let vintage = middle.derived_set_id();
    stmt(&realms[0], "CREATE (:Q {id: 1})");
    stmt(&realms[2], "CREATE (:Q {id: 1})");
    store.seal();
    assert_eq!(middle.derived_set_id(), vintage, "the premise: the others' resident segment is not realm 2's");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(store.resident_segment_count(), 0, "the premise: the others' segment is a file now");
    assert_eq!(
        middle.derived_set_id(),
        vintage,
        "spilling the segment of realms 1 and 3 moved the vintage of realm 2, which has no row in it"
    );
    let (wrote, tr) = engram_observe::with_trace(|| middle.persist_derived_now(dir.path(), 0));
    assert!(!wrote, "the others' spilled seal made realm 2 rewrite its sidecar: {:?}", tr.counters());
    let restarted = std::sync::Arc::new(Graph::new(store.clone(), Realm(2), Namespace(1)));
    assert!(restarted.adopt_derived_sidecar(dir.path()) > 0, "and a restart adopts realm 2's file");
    assert_eq!(answers(&restarted), truth, "which answers what the writer answered");
    // The control: realm 2's own spilled seal moves it.
    stmt(middle, "CREATE (:Q {id: 2})");
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_ne!(middle.derived_set_id(), vintage, "its own spilled seal moves its vintage");
}

// ─── A stop after a checkpoint leaves a file the next start adopts (ledger L-1913) ───
//
// A server's preStop takes a checkpoint: the tail sealed and spilled, the log
// checkpointed behind the spill, the derived bases brought current and
// persisted. A compaction that finishes after it, asked for by that very spill
// or in flight across it, then writes the last file before the stop. The
// production upgrade test found the next start refusing that file as ahead of
// its store ("its stamp 6687 is above the store's clock 6685") and logging a
// loss that never happened; the release candidate's stress found the sibling, a
// file naming a sealed set the compaction had replaced. Both rebuilt every
// structure the file held.

/// The checkpoint a server's preStop takes (`CALL engram.checkpoint()`): the
/// tail sealed and spilled, the log checkpointed behind the spill, the derived
/// bases brought current and persisted. Whether the persist wrote.
fn checkpoint(
    g: &Graph,
    store: &Store,
    dir: &std::path::Path,
    cache: &std::sync::Arc<engram_store::paged::BlockCache>,
) -> bool {
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(below) = below {
        match store.checkpoint_wal(below) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
    let _ = g.refresh_stale_derived();
    warm(g);
    g.persist_derived_at_stop(dir, 0)
}

/// What [`restart`] hands back: what the start adopted, the counters its
/// adoption moved, the store it opened and the graph that adopted.
type Restarted = (usize, BTreeMap<String, u64>, Store, std::sync::Arc<Graph>);

/// A start of the directory `dir`, whose log is `wal`, adopting the sidecar
/// in it.
fn restart(dir: &std::path::Path, wal: &std::path::Path) -> Restarted {
    let (store, _cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, wal).expect("reopen");
    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(dir));
    (adopted, tr.counters().clone(), store, g)
}

/// A COMPACTION THAT FINISHES AFTER THE CHECKPOINT, as one does during a stop,
/// leaves a sidecar the next start adopts.
///
/// The merge is given the newest commits, a node created and deleted, and
/// purges them: the segment it writes keeps no version that new. Its file was
/// stamped at the newest commit the merge was given, and the clock a store
/// reopens at is the newest commit its segments' footers name: when that was
/// the newest version kept, the next start refused the file as ahead of its
/// store though no commit was lost, said so, and rebuilt.
#[test]
fn a_compaction_finishing_after_the_checkpoint_leaves_a_sidecar_the_next_start_adopts() {
    let dir = TmpDir::new("ck-then-compact");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        warm(&g);
        for i in 24..28i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
        }
        // The newest commits, which the merge purges.
        stmt(&g, "CREATE (:P {id: 990})");
        stmt(&g, "MATCH (n:P {id: 990}) DETACH DELETE n");
        assert!(
            checkpoint(&g, &store, dir.path(), &cache),
            "the fixture: the checkpoint persists the bases"
        );
        // The compaction the checkpoint's spill asked for, finishing after it.
        engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(&g)], &store, dir.path(), &cache)
            .expect("compaction");
        assert_eq!(store.segment_count(), 1, "the premise: the compaction merged every segment");
        // The clean stop: the log synced, and nothing sealed after the checkpoint.
        store.sync_pending().expect("the closing sync");
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert_eq!(
        count(&counters, "graph.derived sidecar refused: the store is behind its stamp"),
        0,
        "the next start refused the compaction's sidecar as ahead of its store, though no commit was lost: \
         {counters:?}"
    );
    assert!(adopted > 0, "the next start adopted nothing: {counters:?}");
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A COMPACTION IN FLIGHT ACROSS THE CHECKPOINT leaves a sidecar the next start
/// adopts.
///
/// The merge began before a write burst ended. The checkpoint sealed the
/// burst's last rows into a segment the merge did not read, and persisted the
/// current bases named for the sealed set as it stood. The merge then swapped
/// its segment in, which replaced that set, and wrote nothing of its own: its
/// bases are stamped below the segment the checkpoint sealed. So the last file
/// on disk named a set the store no longer had, and the next start refused it
/// by its vintage and rebuilt, as both of the release candidate's stress
/// starts did.
#[test]
fn a_compaction_in_flight_across_the_checkpoint_leaves_a_sidecar_the_next_start_adopts() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = TmpDir::new("compact-across-ck");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        warm(&g);
        store.spill_sealed_into(dir.path(), &cache).expect("spill");
        // While the merge runs: the burst's last writes, and the checkpoint. On
        // a thread of its own, as a session's worker takes it, outside the
        // compaction's key views.
        let (fired, persisted) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (f, p, writer, st, c, d) = (
            Arc::clone(&fired),
            Arc::clone(&persisted),
            Arc::clone(&g),
            store.clone(),
            Arc::clone(&cache),
            dir.path().to_path_buf(),
        );
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase == "compaction merged" && !f.swap(true, Ordering::SeqCst) {
                let (writer, st, c, d) = (Arc::clone(&writer), st.clone(), Arc::clone(&c), d.clone());
                let wrote = std::thread::spawn(move || {
                    for i in 40..44i64 {
                        stmt(&writer, &format!("CREATE (:P {{id: {i}}})"));
                        stmt(&writer, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
                    }
                    checkpoint(&writer, &st, &d, &c)
                })
                .join()
                .expect("the checkpoint's thread");
                p.store(wrote, Ordering::SeqCst);
            }
        })));
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
        store.set_phase_hook(None);
        assert!(fired.load(Ordering::SeqCst), "the premise: the checkpoint ran while the merge did");
        assert!(persisted.load(Ordering::SeqCst), "the fixture: the checkpoint persists the bases");
        assert_eq!(store.resident_segment_count(), 0, "the premise: every segment is a file, as at a restart");
        store.sync_pending().expect("the closing sync");
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert_eq!(
        count(&counters, "graph.derived sidecar refused: vintage"),
        0,
        "the last file before the stop names a sealed set the compaction replaced: {counters:?}"
    );
    assert!(adopted > 0, "the next start adopted nothing: {counters:?}");
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A STOP BETWEEN A COMPACTION'S RENAME AND ITS SWAP leaves a sidecar the next
/// start adopts (ledger L-1951).
///
/// The checkpoint persisted the bases named for the sealed set as it stood;
/// a full compaction of that set then renamed its output into place and
/// synced its directory, and the process was killed before the swap: a stop
/// whose grace ran out mid-compaction. The next open takes that output for
/// the set, and removes the files it superseded, which were the set the
/// sidecar names: the start refused the file by its vintage and rebuilt every
/// structure. The output holds what its inputs held, so the sidecar named for
/// them is adopted, and answers as they did.
#[test]
fn a_stop_between_a_compactions_rename_and_its_swap_leaves_a_sidecar_the_next_start_adopts() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = TmpDir::new("renamed-unswapped");
    let killed = TmpDir::new("killed-after-rename");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        warm(&g);
        assert!(checkpoint(&g, &store, dir.path(), &cache), "the fixture: the checkpoint persists the bases");
        store.sync_pending().expect("the closing sync");
        // The kill: the directory as the compaction's rename and its
        // directory's sync left it, before the swap.
        let fired = Arc::new(AtomicBool::new(false));
        let (f, from, to) = (Arc::clone(&fired), dir.path().to_path_buf(), killed.path().to_path_buf());
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase == "compaction synced" && !f.swap(true, Ordering::SeqCst) {
                copy_dir(&from, &to);
            }
        })));
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
        store.set_phase_hook(None);
        assert!(fired.load(Ordering::SeqCst), "the premise: the compaction renamed its output");
        answers(&g)
    };
    let full = std::fs::read_dir(killed.path())
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with("-full.seg")))
        .count();
    assert_eq!(full, 1, "the premise: the kill left the compaction's output beside its inputs");
    let (adopted, counters, store, r) = restart(killed.path(), &killed.path().join("engram.wal"));
    assert_eq!(
        count(&counters, "graph.derived sidecar refused: vintage"),
        0,
        "the sidecar named for the files the compaction's output superseded at the open was refused: {counters:?}"
    );
    assert!(adopted > 0, "the next start adopted nothing: {counters:?}");
    assert_eq!(store.segment_count(), 1, "the premise: the open took the output for the set its inputs formed");
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A STOP BETWEEN A COMPACTION'S RENAME AND ITS SWAP, ITS INPUTS
/// INTERLEAVING TENANTS, leaves each graph's sidecar adopted (ledger L-2030).
///
/// The open removes the inputs the compaction's output superseded, and kept
/// each one's first and greatest keys to say whether it held a graph's: a
/// file holding the keys of the tenants either side of a graph's span, and
/// none of the graph's own, was counted for it, so the set the open
/// reconstructed for the graph differed from the one its sidecar names, and
/// the start refused the file and rebuilt. Here realm 2's sidecar names its
/// own segments, and realms 1 and 3 write a segment of theirs beside them,
/// and persist their own sidecars over it, before the compaction that the
/// stop cuts short: the next start adopts each graph's sidecar.
#[test]
fn a_stop_between_a_compactions_rename_and_its_swap_over_interleaved_tenants_leaves_the_sidecar_adopted() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = TmpDir::new("renamed-interleaved");
    let killed = TmpDir::new("killed-interleaved");
    let wal = dir.path().join("engram.wal");
    let middle_of = |store: &Store| Arc::new(Graph::new(store.clone(), Realm(2), Namespace(1)));
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = middle_of(&store);
        build(&g, &store);
        warm(&g);
        assert!(checkpoint(&g, &store, dir.path(), &cache), "the fixture: the checkpoint persists the bases");
        let vintage = g.derived_set_id();
        // The tenants either side of realm 2 write a segment of their own,
        // and persist their bases over it.
        let others: Vec<Graph> = [1, 3].map(|r| Graph::new(store.clone(), Realm(r), Namespace(1))).into();
        for t in &others {
            stmt(t, "UNWIND range(0, 7) AS i CREATE (:P {id: i})");
        }
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
        if let Some(below) = below {
            let _ = store.checkpoint_wal(below);
        }
        assert_eq!(store.resident_segment_count(), 0, "the premise: every segment is a file");
        assert_eq!(g.derived_set_id(), vintage, "the premise: the others' segment holds none of realm 2's keys");
        for t in &others {
            warm(t);
            assert!(t.persist_derived_at_stop(dir.path(), 0), "the fixture: realm {} persists its bases", t.realm().0);
        }
        store.sync_pending().expect("the closing sync");
        let fired = Arc::new(AtomicBool::new(false));
        let (f, from, to) = (Arc::clone(&fired), dir.path().to_path_buf(), killed.path().to_path_buf());
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase == "compaction synced" && !f.swap(true, Ordering::SeqCst) {
                copy_dir(&from, &to);
            }
        })));
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
        store.set_phase_hook(None);
        assert!(fired.load(Ordering::SeqCst), "the premise: the compaction renamed its output");
        answers(&g)
    };
    let (store, _cache) =
        Store::open_paged_dir_with_wal(killed.path(), 8 << 20, &killed.path().join("engram.wal")).expect("reopen");
    assert_eq!(store.segment_count(), 1, "the premise: the open took the output for the set its inputs formed");
    for realm in [3, 1, 2] {
        let g = Graph::new(store.clone(), Realm(realm), Namespace(1));
        let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(killed.path()));
        let counters = tr.counters().clone();
        assert_eq!(
            count(&counters, "graph.derived sidecar refused: vintage"),
            0,
            "realm {realm}'s sidecar, named for the files a compaction's output superseded, one of them holding the \
             keys of the tenants either side of realm 2 and none of its own, was refused at the open: {counters:?}"
        );
        assert!(adopted > 0, "the next start adopted nothing of realm {realm}'s: {counters:?}");
    }
    let r = middle_of(&store);
    let _ = r.adopt_derived_sidecar(killed.path());
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt_in(&store, Realm(2)), "and otherwise than the rows the store holds");
}

/// [`rebuilt`] for the graph of realm `realm`.
fn rebuilt_in(store: &Store, realm: Realm) -> Vec<(u64, Vec<u64>)> {
    let g = Graph::new(store.clone(), realm, Namespace(1));
    warm(&g);
    answers(&g)
}

/// A SIDECAR REFUSED AS AHEAD OF ITS STORE is not adopted by a later start
/// whose clock reaches its stamp.
///
/// A store reopened below a file's stamp lost commits the file describes, or
/// opened another history of the directory than the file's. The start that
/// refuses it hands out the very timestamps between its clock and the stamp,
/// and its writes at them, made durable and not yet sealed when it stops, are
/// replayed into the next start's tail: that start's clock reaches the stamp,
/// the sealed set is the one the file names, and nothing of the graph's is
/// above the stamp. The file was adopted then, holding the edge only the other
/// history has and missing the rows written at the reused timestamps. Another
/// tenant's commits carry the clock past the stamp as surely, and the file was
/// adopted with whatever the lost commits put in it. So nothing may adopt the
/// file once a start has refused it as ahead of its store.
#[test]
fn a_sidecar_refused_as_ahead_of_its_store_is_not_adopted_once_the_clock_reaches_its_stamp() {
    for own in [true, false] {
        let arm = if own {
            "this graph's commits at the timestamps up to the stamp"
        } else {
            "another tenant's commits past the stamp"
        };
        let dir = TmpDir::new("ahead-reused");
        let older = TmpDir::new("ahead-reused-older");
        let wal = dir.path().join("engram.wal");
        {
            let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
            let g = graph_on(&store);
            build(&g, &store);
            let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
            if let Some(upto) = upto {
                store.checkpoint_wal(upto).expect("checkpoint");
            }
            store.sync_pending().expect("the fixture's history is durable");
        }
        // The older copy: the directory before the next commit.
        copy_dir(dir.path(), older.path());
        let stamp = {
            let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
            let g = graph_on(&store);
            stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
            warm(&g);
            assert!(
                g.persist_derived_now(dir.path(), 0),
                "the fixture: the bases, the new edge among them, are persisted"
            );
            store.now_ts()
        };
        // The sidecar, put back beside the older copy.
        for file in sidecar_files(dir.path()) {
            std::fs::copy(&file, older.path().join(file.file_name().expect("a file name")))
                .expect("copy the sidecar");
        }
        let older_wal = older.path().join("engram.wal");
        // The start that refuses it, writes at the timestamps it hands out, and
        // stops before anything seals them.
        {
            let (adopted, counters, store, g) = restart(older.path(), &older_wal);
            assert_eq!(adopted, 0, "{arm}: the premise: the older copy refuses the file");
            assert_eq!(
                count(&counters, "graph.derived sidecar refused: the store is behind its stamp"),
                1,
                "{arm}: the premise: refused as ahead of its store: {counters:?}"
            );
            assert!(store.now_ts() < stamp, "{arm}: the premise: the older copy's clock is below the stamp");
            if own {
                while store.now_ts() < stamp {
                    stmt(&g, "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)");
                }
                assert_eq!(store.now_ts(), stamp, "{arm}: the premise: the last commit is at the stamp itself");
            } else {
                let other = neighbour_on(&store);
                let mut i = 0i64;
                while store.now_ts() <= stamp {
                    stmt(&other, &format!("CREATE (:Q {{id: {i}}})"));
                    i += 1;
                }
            }
            store.sync_pending().expect("the commits are durable");
        }
        let (adopted, counters, store, r) = restart(older.path(), &older_wal);
        assert!(store.now_ts() >= stamp, "{arm}: the premise: the next start's clock reaches the stamp");
        let truth = rebuilt(&store);
        assert_eq!(
            adopted,
            0,
            "{arm}: a start adopted the file an earlier start refused as ahead of its store: {counters:?}"
        );
        assert_eq!(answers(&r), truth, "{arm}: the start answers otherwise than the rows of the store it opened");
    }
}

/// ANOTHER TENANT'S WRITE THAT NO LOG RECORDS does not put this graph's
/// sidecar ahead of the clock a restart recovers.
///
/// A bulk load's put is committed and visible with no log record, so the
/// store's clock passes every commit a restart replays or a segment file
/// names. A file stamped at that clock was refused by the next start as ahead
/// of its store, which said this graph's commits were lost when none were, and
/// rebuilt. A file is stamped at what its own graph's rows and segments carry.
#[test]
fn another_tenants_unlogged_write_does_not_put_this_graphs_sidecar_ahead_of_a_restart() {
    let dir = TmpDir::new("unlogged-neighbour");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint");
        }
        warm(&g);
        // Another tenant's bulk write: committed, visible, and in no log.
        let neighbour = KeyPrefix {
            realm: Realm(2),
            namespace: Namespace(1),
            kind: Kind::KV,
            partition: Partition(0),
        };
        store.put_unlogged(&neighbour, b"bulk", StoredValue::Plain(vec![1])).expect("an unlogged put");
        assert!(g.persist_derived_now(dir.path(), 0), "the fixture: the bases are current and are persisted");
        store.sync_pending().expect("the closing sync");
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert_eq!(
        count(&counters, "graph.derived sidecar refused: the store is behind its stamp"),
        0,
        "another tenant's unlogged write put this graph's sidecar ahead of the restart: {counters:?}"
    );
    assert!(adopted > 0, "the restart adopted nothing: {counters:?}");
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A directory and an older copy of it, made in `older`, with the sidecar
/// the directory's later history wrote put back beside the copy: a file the
/// copy's start refuses as ahead of its store. The clock the persist read.
fn a_sidecar_put_back_beside_an_older_copy(dir: &std::path::Path, older: &std::path::Path) -> u64 {
    let wal = dir.join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let (_, upto) = store.spill_sealed_into_reporting(dir, &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint");
        }
        store.sync_pending().expect("the fixture's history is durable");
    }
    copy_dir(dir, older);
    let stamp = {
        let (store, _cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, &wal).expect("reopen");
        let g = graph_on(&store);
        stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
        warm(&g);
        assert!(g.persist_derived_now(dir, 0), "the fixture: the bases, the new edge among them, are persisted");
        store.now_ts()
    };
    for file in sidecar_files(dir) {
        std::fs::copy(&file, older.join(file.file_name().expect("a file name"))).expect("copy the sidecar");
    }
    stamp
}

/// A START THAT CANNOT TAKE A REFUSED SIDECAR OUT OF THE WAY DOES NOT SERVE.
///
/// A sidecar refused as ahead of its store is removed, or no later start
/// could be kept from adopting it (above). When the disk refuses its removal
/// and its rename aside as well, the file stays where every start looks, and
/// a start that served on handed out the timestamps up to its stamp again:
/// a later start whose clock reached the stamp adopted the file. So the start
/// is refused, naming the file for the operator to remove, and the failure
/// is counted.
#[test]
fn a_start_that_cannot_set_aside_a_sidecar_refused_as_ahead_of_its_store_refuses_to_serve() {
    let (dir, older) = (TmpDir::new("kept-ahead"), TmpDir::new("kept-ahead-older"));
    let _ = a_sidecar_put_back_beside_an_older_copy(dir.path(), older.path());
    let kept = sidecar_files(older.path());
    assert_eq!(kept.len(), 1, "the premise: one sidecar beside the copy");
    let (store, _cache) =
        Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older.path().join("engram.wal")).expect("open the copy");
    let g = graph_on(&store);
    engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(Some(Box::new(|step: &str| {
        Some(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("the test refuses the {step}")))
    })));
    let opened_at = store.now_ts();
    let (refused, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(older.path(), opened_at));
    engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(None);
    let counters = tr.counters();
    let kept_file = match refused {
        Err(e) => e,
        Ok(n) => panic!(
            "a start that could not take the refused sidecar out of the way went on to serve, having adopted {n}: \
             {counters:?}"
        ),
    };
    assert_eq!(kept_file.path, kept[0], "the refusal names another file than the one refused");
    assert!(
        kept_file.to_string().contains(&kept[0].display().to_string()),
        "the refusal does not name the file for the operator: {kept_file}"
    );
    assert!(kept_file.stamp > kept_file.clock, "the premise: refused as ahead of its store: {kept_file}");
    assert_eq!(
        count(counters, "graph.derived sidecar refused ahead of its store could not be set aside"),
        1,
        "the failure is not counted: {counters:?}"
    );
    assert_eq!(
        count(counters, "graph.derived sidecar refused: the store is behind its stamp"),
        1,
        "the premise: refused as ahead of its store: {counters:?}"
    );
    assert!(kept[0].exists(), "the premise: the disk refused both steps, so the file is in its place");
}

/// A REFUSED SIDECAR THE DISK WILL NOT REMOVE is renamed aside, where no start
/// reads it, and the start serves: a later start whose clock reaches its stamp
/// adopts nothing.
#[test]
fn a_refused_sidecar_the_disk_will_not_remove_is_renamed_where_no_start_reads_it() {
    let (dir, older) = (TmpDir::new("renamed-ahead"), TmpDir::new("renamed-ahead-older"));
    let stamp = a_sidecar_put_back_beside_an_older_copy(dir.path(), older.path());
    let older_wal = older.path().join("engram.wal");
    let kept = sidecar_files(older.path());
    assert_eq!(kept.len(), 1, "the premise: one sidecar beside the copy");
    {
        let (store, _cache) = Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older_wal).expect("open the copy");
        let g = graph_on(&store);
        engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(Some(Box::new(|step: &str| {
            (step == "remove")
                .then(|| std::io::Error::new(std::io::ErrorKind::PermissionDenied, "the test refuses the removal"))
        })));
        let opened_at = store.now_ts();
        let (started, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(older.path(), opened_at));
        engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(None);
        let counters = tr.counters();
        let adopted =
            started.unwrap_or_else(|e| panic!("a start that could rename the refused sidecar aside refused to serve: {e}"));
        assert_eq!(adopted, 0, "the premise: the copy refuses the file: {counters:?}");
        assert_eq!(
            count(counters, "graph.derived sidecar refused ahead of its store could not be set aside"),
            0,
            "the rename aside is counted as a failure: {counters:?}"
        );
        assert!(!kept[0].exists(), "the refused sidecar is still where every start looks for it");
        // This start's own commits at the timestamps up to the stamp, made
        // durable and not sealed when it stops.
        while store.now_ts() < stamp {
            stmt(&g, "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)");
        }
        store.sync_pending().expect("the commits are durable");
    }
    let (adopted, counters, store, r) = restart(older.path(), &older_wal);
    assert!(store.now_ts() >= stamp, "the premise: the next start's clock reaches the stamp");
    assert_eq!(adopted, 0, "a later start adopted the file renamed aside: {counters:?}");
    assert_eq!(answers(&r), rebuilt(&store), "the start answers otherwise than the rows of the store it opened");
    // The graph's topology, as the sidecar was: a drop of the namespace or a
    // shred of the realm sweeps it as it sweeps the sidecar.
    let aside = kept[0].with_extension("dscrefused");
    assert!(aside.exists(), "the premise: the refused sidecar was renamed to {}", aside.display());
    assert!(engram_graph::remove_namespace_sidecars(older.path(), Realm(1), Namespace(1)) > 0);
    assert!(!aside.exists(), "a drop of the namespace leaves the refused sidecar renamed aside");
    std::fs::write(&aside, b"the refused sidecar").expect("put it back");
    assert!(engram_graph::remove_realm_sidecars(older.path(), Realm(1)) > 0);
    assert!(!aside.exists(), "a shred of the realm leaves the refused sidecar renamed aside");
}

/// A START WHOSE OWN COMMITS REACH A SIDECAR'S STAMP BEFORE IT ADOPTS still
/// refuses the file as ahead of its store, and takes it out of the way.
///
/// A server commits before it adopts: each graph's opening keys its
/// constraint markers and mints its column tokens, and the boot upgrades the
/// default graph's constraints and finishes their builds, another graph's
/// opening running beside it. Those commits take the very timestamps between
/// the clock the store opened at and a stamp above it. Judged by the clock
/// when the adoption ran, a file ahead of its store was refused only while
/// they fell short of its stamp: once they reached it, the start adopted the
/// file, an edge only its later history holds among its bases, and served it.
/// So the file is judged by the clock the store opened at.
#[test]
fn a_start_that_commits_up_to_a_sidecars_stamp_before_it_adopts_still_refuses_it_as_ahead_of_its_store() {
    for own in [true, false] {
        let arm = if own {
            "this graph's commits up to the stamp itself"
        } else {
            "another tenant's commits past the stamp"
        };
        let (dir, older) = (TmpDir::new("boot-commits"), TmpDir::new("boot-commits-older"));
        let stamp = a_sidecar_put_back_beside_an_older_copy(dir.path(), older.path());
        let kept = sidecar_files(older.path());
        assert_eq!(kept.len(), 1, "{arm}: the premise: one sidecar beside the copy");
        let (store, _cache) =
            Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older.path().join("engram.wal")).expect("open");
        assert_eq!(r_edges(&store, 1, 2), 0, "{arm}: the premise: the older copy does not hold the new edge");
        let opened_at = store.now_ts();
        assert!(opened_at < stamp, "{arm}: the premise: the copy opens below the stamp");
        // The start's steps before its adoption: rows of the graph's that no
        // base describes, as a constraint marker or a column token is, or
        // another tenant's rows.
        if own {
            let markers = KeyPrefix {
                realm: Realm(1),
                namespace: Namespace(1),
                kind: Kind::KV,
                partition: Partition(0),
            };
            let mut i = 0u64;
            while store.now_ts() < stamp {
                store
                    .put(&markers, format!("boot-step-{i}").as_bytes(), StoredValue::Plain(vec![1]))
                    .expect("a row of the graph's");
                i += 1;
            }
            assert_eq!(store.now_ts(), stamp, "{arm}: the premise: the last commit is at the stamp itself");
        } else {
            let other = neighbour_on(&store);
            let mut i = 0i64;
            while store.now_ts() <= stamp {
                stmt(&other, &format!("CREATE (:Q {{id: {i}}})"));
                i += 1;
            }
        }
        let g = graph_on(&store);
        let (started, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(older.path(), opened_at));
        let counters = tr.counters();
        let adopted = started.unwrap_or_else(|e| panic!("{arm}: a start that could remove the file refused to serve: {e}"));
        assert_eq!(
            adopted, 0,
            "{arm}: a start whose commits reached the stamp of a file ahead of its store adopted it: {counters:?}"
        );
        assert_eq!(
            count(counters, "graph.derived sidecar refused: the store is behind its stamp"),
            1,
            "{arm}: the file was not refused as ahead of its store: {counters:?}"
        );
        assert!(
            !kept[0].exists(),
            "{arm}: the file refused as ahead of its store is still where every start looks for it"
        );
        assert_eq!(answers(&g), rebuilt(&store), "{arm}: the start answers otherwise than the rows of its store");
    }
}

/// A SIDECAR THE GRAPH WROTE ITSELF DURING THE START is not refused as ahead
/// of its store, though it is stamped above the clock the store opened at.
///
/// The maintenance thread runs before a server adopts, and a tick's persist
/// or a compaction finishing first writes the graph's file at a stamp of the
/// start's own commits. That file describes this store's rows; refused and
/// removed, it was rebuilt for nothing, with a log line saying commits were
/// lost.
#[test]
fn a_sidecar_the_graph_wrote_during_the_start_is_not_refused_as_ahead_of_its_store() {
    let dir = TmpDir::new("own-during-start");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
        if let Some(upto) = upto {
            store.checkpoint_wal(upto).expect("checkpoint");
        }
        store.sync_pending().expect("the fixture's history is durable");
    }
    let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
    let opened_at = store.now_ts();
    let g = graph_on(&store);
    // The start's own commits, and a persist of the graph's before it adopts.
    stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
    warm(&g);
    assert!(g.persist_derived_now(dir.path(), 0), "the fixture: the start persists the graph's bases");
    assert!(store.now_ts() > opened_at, "the premise: the file is stamped above the clock the store opened at");
    let files = sidecar_files(dir.path());
    assert_eq!(files.len(), 1, "the premise: the graph's file");
    let (started, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir.path(), opened_at));
    let counters = tr.counters();
    started.unwrap_or_else(|e| panic!("the start refused to serve over the graph's own file: {e}"));
    assert_eq!(
        count(counters, "graph.derived sidecar refused: the store is behind its stamp"),
        0,
        "the file the graph wrote during the start was refused as ahead of its store: {counters:?}"
    );
    assert!(files[0].exists(), "the file the graph wrote during the start was taken out of the way");
    assert_eq!(answers(&g), rebuilt(&store), "the start answers otherwise than the rows of its store");
}

/// A COMPACTION WHOSE PERSIST A WRITE OF ITS GRAPH STOPS writes no file of its
/// own after it.
///
/// A compaction persists the published bases first, as a settled tick does,
/// and writes what its merge won only when that persist declines before it
/// has written anything. One that a write of the graph's stopped part-way
/// has met a row above every stamp either file could carry: what the merge
/// won, written whole at the merge's stamp, the next start refuses for that
/// row, and it was paced to the volume the write-ahead log shares, up to the
/// whole file's size again.
#[test]
fn a_compaction_whose_persist_a_write_stops_writes_no_file_of_its_own_after_it() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let dir = TmpDir::new("compact-stopped");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    // Writes above the warm's stamp, so the compaction's publish wins.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    // Chunks of 64 bytes, so the file is many of them.
    store.set_background_sync_bytes(64);
    // Paced once the merge has published its bases: what is paced from there
    // is the sidecar. A write of the graph's — a node of a label no base
    // describes, so every base stays current — lands as its first chunk is.
    let (paced, landed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let (p, l, writer, st) = (Arc::clone(&paced), Arc::clone(&landed), Arc::clone(&g), store.clone());
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        if phase == "compaction logs pruned" {
            let (p, l, writer) = (Arc::clone(&p), Arc::clone(&l), Arc::clone(&writer));
            st.set_write_pacer(Some(Arc::new(move |n: u64| {
                p.fetch_add(n, Ordering::Relaxed);
                if !l.swap(true, Ordering::Relaxed) {
                    stmt(&writer, "CREATE (:Q {id: 601})");
                }
            })));
        }
    })));
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction")
    });
    store.set_phase_hook(None);
    store.set_write_pacer(None);
    let counters = tr.counters();
    assert!(landed.load(Ordering::Relaxed), "the premise: the write landed during the compaction's persist");
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a write of this graph landed mid-write"),
        1,
        "the premise: the write stopped the compaction's persist: {counters:?}"
    );
    let paced = paced.load(Ordering::Relaxed);
    assert!(
        paced <= 64,
        "the compaction paced {paced} bytes of sidecar after a write of its graph's stopped its persist in the first \
         64: it wrote a second file, which the next start refuses for that write"
    );
}

/// A PERSIST THAT FINDS A BASE STALE syncs nothing first.
///
/// A compaction persists the published bases at its end, and under a write
/// load a base is almost always stale then. Its stale-base check was made
/// after the persist had synced the write-ahead log through its stamp and
/// walked the graph's rows in the tail for the stamp, so every such
/// compaction paid an fsync and that walk, holding each tail shard's read
/// latch, and then declined. The check is made before either.
#[test]
fn a_persist_that_finds_a_base_stale_syncs_no_log_first() {
    let dir = TmpDir::new("stale-no-sync");
    let wal = dir.path().join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
    store.set_group_commit(true);
    let g = graph_on(&store);
    build(&g, &store);
    assert!(store.sync_pending().is_ok(), "the fixture's history is durable");
    let (_, upto) = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    warm(&g);
    // A write with no read after it, so a base is stale, its record buffered
    // for a group fsync.
    stmt(&g, "CREATE (:P {id: 500})");
    assert!(store.has_unsynced(), "the premise: the write's record is not yet durable");
    let (wrote, tr) = engram_observe::with_trace(|| g.persist_derived_now(dir.path(), 0));
    let counters = tr.counters();
    assert!(!wrote, "a persist over a stale base wrote a sidecar: {counters:?}");
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a base is stale"),
        1,
        "the premise: the persist declined for its stale base: {counters:?}"
    );
    assert_eq!(
        count(counters, "store.group commits"),
        0,
        "a persist that declined for a stale base synced the log first: {counters:?}"
    );
    assert!(store.has_unsynced(), "a persist that declined for a stale base made the write durable first");
}

/// A START THAT STOPS AFTER ITS COMMITS REACH A REFUSED SIDECAR'S STAMP leaves
/// no file the next start adopts.
///
/// A start commits before it adopts: each graph's opening keys its constraint
/// markers and mints its column tokens, the start's pass keys every other
/// graph's beside it, and the boot upgrades the default graph's constraints
/// and finishes their builds. A start stopped after those commits and before
/// its adoption — killed, or refused — leaves them in its log, and the next
/// start replays them: its store opens with its clock carried to the stamp of
/// a file ahead of its store, nothing of the graph's is above the stamp, and
/// judged by that clock the file is not ahead of its store. Adopted, it
/// serves what only the lost commits or the other history put in it. So a
/// start sets such a file aside before it commits anything.
#[test]
fn a_start_that_stops_after_its_commits_reach_a_refused_sidecars_stamp_leaves_no_file_the_next_start_adopts() {
    for own in [true, false] {
        let arm = if own {
            "this graph's commits up to the stamp itself"
        } else {
            "another tenant's commits past the stamp"
        };
        let (dir, older) = (TmpDir::new("stopped-ahead"), TmpDir::new("stopped-ahead-older"));
        let stamp = a_sidecar_put_back_beside_an_older_copy(dir.path(), older.path());
        let older_wal = older.path().join("engram.wal");
        let kept = sidecar_files(older.path());
        assert_eq!(kept.len(), 1, "{arm}: the premise: one sidecar beside the copy");
        let first_step = {
            let (store, _cache) =
                Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older_wal).expect("open the copy");
            let opened_at = store.now_ts();
            assert!(opened_at < stamp, "{arm}: the premise: the copy opens below the stamp");
            // The start's first step, before it commits anything.
            let step = engram_observe::with_trace(|| {
                engram_graph::set_aside_derived_sidecar_ahead_of_its_store(older.path(), Realm(1), Namespace(1), opened_at)
            });
            // Its commits before its adoption, made durable: rows of the
            // graph's that no base describes, as a constraint marker or a
            // column token is, or another tenant's rows.
            let rows = KeyPrefix {
                realm: if own { Realm(1) } else { Realm(2) },
                namespace: Namespace(1),
                kind: Kind::KV,
                partition: Partition(0),
            };
            let mut i = 0u64;
            while store.now_ts() < stamp || (!own && store.now_ts() == stamp) {
                store
                    .put(&rows, format!("boot-step-{i}").as_bytes(), StoredValue::Plain(vec![1]))
                    .expect("a row of the start's");
                i += 1;
            }
            store.sync_pending().expect("the commits are durable");
            // And it stops before it adopts.
            step
        };
        let (store, _cache) =
            Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older_wal).expect("reopen the copy");
        let opened_at = store.now_ts();
        assert!(opened_at >= stamp, "{arm}: the premise: the next start's clock reaches the stamp ({opened_at} < {stamp})");
        let g = graph_on(&store);
        let (started, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(older.path(), opened_at));
        let counters = tr.counters();
        let adopted = started.unwrap_or_else(|e| panic!("{arm}: the next start refused to serve: {e}"));
        assert_eq!(
            adopted, 0,
            "{arm}: a start whose clock the stopped start's commits carried to the stamp of a file ahead of its store \
             adopted it: {counters:?}"
        );
        assert!(
            !kept[0].exists(),
            "{arm}: the file refused as ahead of its store is still where every start looks for it"
        );
        assert_eq!(answers(&g), rebuilt(&store), "{arm}: the start answers otherwise than the rows of its store");
        let (set_aside, tr) = first_step;
        assert!(
            set_aside.unwrap_or_else(|e| panic!("{arm}: the first start's step refused a file it could remove: {e}")),
            "{arm}: the first start's step did not say it set the file aside"
        );
        assert_eq!(
            count(tr.counters(), "graph.derived sidecar refused: the store is behind its stamp"),
            1,
            "{arm}: the first start's step did not refuse the file as ahead of its store: {:?}",
            tr.counters()
        );
    }
}

/// A START KEEPS ITS GRAPH'S SIDECAR STAMPED AT THE VERY CLOCK ITS STORE
/// REOPENS AT, and adopts it (ledger L-1963).
///
/// A start's first step sets aside a sidecar stamped above the clock its store
/// opened at, and a persist stamps its file at the newest commit of its
/// graph's, which the clock a restart reopens at reaches: after a clean stop
/// with nothing committed since the persist, exactly. A step that set aside a
/// file stamped at that clock, or read its stamp from another place in the
/// footer, removed a good file at every clean restart, rebuilt every structure
/// and said commits were lost when none were.
#[test]
fn a_start_keeps_a_sidecar_stamped_at_the_clock_its_store_opens_at() {
    let dir = TmpDir::new("kept-at-clock");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = open_durable(dir.path(), &wal);
        let g = graph_on(&store);
        build(&g, &store);
        boot_seal_and_spill(&store, dir.path(), &cache);
        warm(&g);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the bases are persisted");
        store.sync_pending().expect("the closing sync");
        answers(&g)
    };
    let files = sidecar_files(dir.path());
    assert_eq!(files.len(), 1, "the premise: the graph's file");
    let (store, _cache) = open_durable(dir.path(), &wal);
    let opened_at = store.now_ts();
    // The premise: the file is stamped at that very clock, so judged by the
    // timestamp below it, it is ahead of its store.
    let below = TmpDir::new("kept-at-clock-below");
    std::fs::copy(&files[0], below.path().join(files[0].file_name().expect("a file name"))).expect("copy the file");
    assert!(
        engram_graph::set_aside_derived_sidecar_ahead_of_its_store(below.path(), Realm(1), Namespace(1), opened_at - 1)
            .unwrap_or_else(|e| panic!("the premise: a copy judged below its stamp could be set aside: {e}")),
        "the premise: the file is stamped at the clock the store reopens at, {opened_at}"
    );
    let (step, tr) = engram_observe::with_trace(|| {
        engram_graph::set_aside_derived_sidecar_ahead_of_its_store(dir.path(), Realm(1), Namespace(1), opened_at)
    });
    let set_aside = step.unwrap_or_else(|e| panic!("a start's first step refused a sidecar its store covers: {e}"));
    assert!(!set_aside, "a start's first step set aside a sidecar stamped at the clock its store opened at");
    assert_eq!(
        count(tr.counters(), "graph.derived sidecar refused: the store is behind its stamp"),
        0,
        "a start's first step refused a sidecar stamped at the clock its store opened at: {:?}",
        tr.counters()
    );
    assert!(files[0].exists(), "a start's first step took a sidecar its store covers out of the way");
    // And the step as a server takes it, over every graph's file.
    let (step, tr) =
        engram_observe::with_trace(|| engram_graph::set_aside_derived_sidecars_ahead_of_their_store(dir.path(), opened_at));
    let set_aside = step.unwrap_or_else(|e| panic!("a start's first step refused a sidecar its store covers: {e}"));
    assert_eq!(set_aside, 0, "a start's first step over every graph's file set aside a sidecar its store covers");
    assert_eq!(
        count(tr.counters(), "graph.derived sidecar refused: the store is behind its stamp"),
        0,
        "a start's first step over every graph's file refused a sidecar its store covers: {:?}",
        tr.counters()
    );
    assert!(files[0].exists(), "a start's first step over every graph's file took a sidecar its store covers away");
    let g = graph_on(&store);
    let (started, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir.path(), opened_at));
    let counters = tr.counters();
    let adopted = started.unwrap_or_else(|e| panic!("the start refused to serve over its graph's own file: {e}"));
    for refusal in REFUSALS {
        assert_eq!(count(counters, refusal), 0, "the start refused its graph's own file ({refusal}): {counters:?}");
    }
    assert!(adopted > 0, "the start adopted nothing of its graph's own file: {counters:?}");
    assert_eq!(answers(&g), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&g), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A START'S FIRST STEP TAKES EVERY GRAPH'S SIDECAR AHEAD OF ITS STORE OUT OF
/// THE WAY, not its default graph's alone, and keeps every other (ledger
/// L-1961).
///
/// A library may make another graph its default at its next open of a
/// directory. A file of that graph's ahead of its store, left in place by a
/// start whose step judged only its default graph's file, met that start's
/// commits, which carried the store's clock past its stamp: the start that
/// then made the graph its default found the file not ahead of its store and
/// adopted it, an edge only the file's history holds among its bases.
#[test]
fn a_starts_first_step_takes_every_graphs_sidecar_ahead_of_its_store_out_of_the_way() {
    let (dir, older) = (TmpDir::new("every-graph-ahead"), TmpDir::new("every-graph-ahead-older"));
    let wal = dir.path().join("engram.wal");
    let other = |store: &Store| std::sync::Arc::new(Graph::new(store.clone(), Realm(2), Namespace(1)));
    // Both graphs' rows, and the default graph's file, which its store covers.
    {
        let (store, cache) = open_durable(dir.path(), &wal);
        let (default, two) = (graph_on(&store), other(&store));
        build(&default, &store);
        build(&two, &store);
        boot_seal_and_spill(&store, dir.path(), &cache);
        warm(&default);
        assert!(default.persist_derived_at_stop(dir.path(), 0), "the fixture: the default graph's bases are persisted");
        store.sync_pending().expect("the fixture's history is durable");
    }
    copy_dir(dir.path(), older.path());
    // The other graph's later history, its file put back beside the copy.
    let stamp = {
        let (store, _cache) = open_durable(dir.path(), &wal);
        let two = other(&store);
        stmt(&two, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
        warm(&two);
        assert!(two.persist_derived_now(dir.path(), 0), "the fixture: the other graph's later bases are persisted");
        store.now_ts()
    };
    let default_file = sidecar_files(older.path());
    assert_eq!(default_file.len(), 1, "the premise: the default graph's file beside the copy");
    let later = sidecar_files(dir.path());
    for file in later.iter().filter(|f| !default_file.iter().any(|d| d.file_name() == f.file_name())) {
        std::fs::copy(file, older.path().join(file.file_name().expect("a file name"))).expect("put the file back");
    }
    assert_eq!(sidecar_files(older.path()).len(), 2, "the premise: both graphs' files beside the copy");
    let older_wal = older.path().join("engram.wal");
    // The start over the default graph: its first step, then its commits past
    // the other graph's stamp, made durable.
    let (step, counters) = {
        let (store, _cache) = open_durable(older.path(), &older_wal);
        let opened_at = store.now_ts();
        assert!(opened_at < stamp, "the premise: the copy opens below the other graph's stamp");
        let (step, tr) = engram_observe::with_trace(|| {
            engram_graph::set_aside_derived_sidecars_ahead_of_their_store(older.path(), opened_at)
        });
        let default = graph_on(&store);
        let mut i = 0i64;
        while store.now_ts() <= stamp {
            stmt(&default, &format!("CREATE (:Q {{id: {i}}})"));
            i += 1;
        }
        store.sync_pending().expect("the commits are durable");
        (step, tr.counters().clone())
    };
    let set_aside = step.unwrap_or_else(|e| panic!("a start's first step refused a file it could remove: {e}"));
    assert_eq!(set_aside, 1, "a start's first step did not take the other graph's file ahead of its store away");
    assert_eq!(
        count(&counters, "graph.derived sidecar refused: the store is behind its stamp"),
        1,
        "a start's first step did not refuse the other graph's file as ahead of its store: {counters:?}"
    );
    assert!(default_file[0].exists(), "a start's first step took the default graph's file, which its store covers, away");
    // The start that makes the other graph its default.
    let (store, _cache) = open_durable(older.path(), &older_wal);
    let opened_at = store.now_ts();
    assert!(opened_at > stamp, "the premise: the commits carried the clock past the other graph's stamp");
    let two = other(&store);
    let (started, tr) = engram_observe::with_trace(|| two.try_adopt_derived_sidecar(older.path(), opened_at));
    let adopted = started.unwrap_or_else(|e| panic!("the start over the other graph refused to serve: {e}"));
    assert_eq!(adopted, 0, "a start adopted the other graph's file ahead of its store: {:?}", tr.counters());
    let truth = {
        let rows = other(&store);
        warm(&rows);
        answers(&rows)
    };
    assert_eq!(answers(&two), truth, "the start answers otherwise than the other graph's rows");
    // The default graph's file still serves its start.
    let default = graph_on(&store);
    let adopted = default.try_adopt_derived_sidecar(older.path(), opened_at).expect("the default graph's start serves");
    assert!(adopted > 0, "the default graph's own file, which its store covers, adopted nothing");
}

/// A COMPACTION THAT FINISHES UNDER A WRITE OF ITS GRAPH'S, in the tail of a
/// store with a log, writes no file of its own.
///
/// A compaction writes what its merge won when the persist of the published
/// bases declines before it writes anything, here for a base the write left
/// stale. The write is above the merge's stamp and in the log. A start after
/// a crash replays it and carries it over the merge's file, but a stop's
/// checkpoint seals and spills it into a segment file the merge's file does
/// not name, so no start after the stop adopts that file. Writing it paced it
/// whole to the volume the log shares, and recorded its vintage, so the next
/// settled tick skipped a current one until the graph's next seal.
#[test]
fn a_compaction_finishing_under_a_write_of_its_graph_writes_no_file_of_its_own() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let dir = TmpDir::new("compact-under-a-write");
    let wal = dir.path().join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    // Writes above the warm's stamp, so the compaction's publishes win.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    // Once the merge has published its bases, a write of the graph's lands,
    // a member of a label a base describes, and the sidecar's bytes are
    // counted from there.
    let (paced, landed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let (p, l, writer, st) = (Arc::clone(&paced), Arc::clone(&landed), Arc::clone(&g), store.clone());
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| match phase {
        "compaction bases published" if !l.swap(true, Ordering::SeqCst) => {
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || stmt(&writer, "CREATE (:P {id: 700})")).join().expect("the write's thread");
        }
        "compaction logs pruned" => {
            let p = Arc::clone(&p);
            st.set_write_pacer(Some(Arc::new(move |n: u64| {
                p.fetch_add(n, Ordering::Relaxed);
            })));
        }
        _ => {}
    })));
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction")
    });
    store.set_phase_hook(None);
    store.set_write_pacer(None);
    let counters = tr.counters();
    assert!(landed.load(Ordering::SeqCst), "the premise: the write landed during the compaction");
    assert!(
        count(counters, "graph.membership snapshots published by compaction") > 0,
        "the premise: the compaction published what it merged: {counters:?}"
    );
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a base is stale"),
        1,
        "the premise: the persist of the published bases declined for the base the write left stale: {counters:?}"
    );
    let paced = paced.load(Ordering::Relaxed);
    assert_eq!(
        paced, 0,
        "the compaction paced {paced} bytes of a sidecar stamped below a write of its graph's in the log's tail, \
         which a stop's checkpoint spills into a segment file the sidecar does not name: {counters:?}"
    );
    assert!(
        sidecar_files(dir.path()).is_empty(),
        "the compaction left a sidecar stamped below a write of its graph's in the log's tail: {counters:?}"
    );
}

/// A COMPACTION WHOSE PUBLISHES ALL LOST writes no file.
///
/// Every base the merge emitted lost to a newer one, published by reads
/// while it merged, and the persist of those declined. Written all the same,
/// the merge's file held nothing and replaced what was on disk.
#[test]
fn a_compaction_whose_publishes_all_lost_writes_no_file() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = TmpDir::new("compact-lost-all");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    // Writes above the warm's stamp: the merge's bases are newer than the
    // warm's.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    // Before the merge publishes: writes of the graph's that every base
    // describes, and reads that publish newer bases for all of them. The
    // writes stay in the tail of a store with no log, so the persist of the
    // published bases declines.
    let fired = Arc::new(AtomicBool::new(false));
    let (f, writer) = (Arc::clone(&fired), Arc::clone(&g));
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        if phase == "compaction inputs unlinked" && !f.swap(true, Ordering::SeqCst) {
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || {
                stmt(&writer, "CREATE (:P {id: 800})");
                stmt(&writer, "MATCH (a:P {id: 0}), (b:P {id: 800}) CREATE (a)-[:R]->(b)");
                warm(&writer);
            })
            .join()
            .expect("the reads' thread");
        }
    })));
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction")
    });
    store.set_phase_hook(None);
    let counters = tr.counters();
    assert!(fired.load(Ordering::SeqCst), "the premise: the reads ran while the compaction did");
    assert_eq!(
        count(counters, "graph.adjacency tables published by compaction")
            + count(counters, "graph.membership snapshots published by compaction"),
        0,
        "the premise: every base the merge emitted lost to a newer one: {counters:?}"
    );
    assert!(
        sidecar_files(dir.path()).is_empty(),
        "a compaction that published nothing wrote a sidecar: {counters:?}"
    );
}

/// A COMPACTION LEAVES THE MEMBERSHIP OF EVERY NODE WHOLE, in the process
/// that ran it and at a restart that adopts the compaction's sidecar.
///
/// The merge is offered the graph's index rows, the label memberships among
/// them, and no node record, so the membership of every node it was asked
/// for was empty. Published over the one the process served, which every
/// server's warm publishes, and persisted, it answered an unlabelled
/// `MATCH (n)` with no node, or with only the nodes created since, until it
/// was rebuilt.
#[test]
fn a_compaction_leaves_the_membership_of_every_node_whole_in_its_process_and_after_a_restart() {
    let dir = TmpDir::new("compact-every-node");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    let _ = g.members(None).expect("every node");
    // Writes above the warm's stamp, so the compaction's publishes win.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(&g)], &store, dir.path(), &cache)
            .expect("compaction")
    });
    assert!(
        count(tr.counters(), "graph.membership snapshots published by compaction") > 0,
        "the premise: the compaction published what it merged: {:?}",
        tr.counters()
    );
    assert_eq!(sidecar_files(dir.path()).len(), 1, "the premise: the compaction wrote its sidecar");
    let every = memberships(&graph_on(&store)).1;
    assert_eq!(every.len(), 32, "the premise: the store holds 32 nodes");
    assert_eq!(
        g.members_ids(None).expect("every node").to_vec(),
        every,
        "the compacting process answers the membership of every node otherwise than the store's rows"
    );
    let restarted = graph_on(&store);
    assert!(restarted.adopt_derived_sidecar(dir.path()) > 0, "the premise: a restart adopts the compaction's sidecar");
    assert_eq!(
        restarted.members_ids(None).expect("every node").to_vec(),
        every,
        "a restart that adopted the compaction's sidecar answers the membership of every node otherwise than the \
         store's rows"
    );
}

/// A COMPACTION'S FILE IS ITS GRAPH'S OWN to an adoption that opens it before
/// the compaction has noted it.
///
/// A compaction writes what its merge won when the persist of the published
/// bases declines, and an adoption judges a file the graph wrote itself by the
/// clock now, other files by the clock the store opened at: a write notes its
/// file's vintage, and nothing else notes one. Written and noted outside the
/// persist lock, the compaction's file could be opened by an adoption between
/// the two. Judged by the clock the store opened at, below the merge's stamp,
/// the graph's own file was refused as ahead of its store, removed, and the
/// log said commits it describes were lost; and its vintage, noted after, made
/// every tick skip writing the file that was gone.
#[test]
fn an_adoption_beside_a_compactions_write_takes_its_file_for_the_graphs_own() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    type Adoption = std::thread::JoinHandle<(Result<usize, String>, BTreeMap<String, u64>)>;
    let dir = TmpDir::new("compact-beside-adopt");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    // The clock the store opened at, for a start whose compaction finishes
    // before it adopts: below what the compaction merges.
    let opened_at = store.now_ts();
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    // A write of the graph's after the merge's input, of a label no base
    // describes: in the tail of a store with no log, so the persist of the
    // published bases declines and the compaction writes what its merge won.
    // Once that file is in place, an adoption on a thread of its own, given
    // as long as it takes to finish when nothing holds it back.
    let wrote = Arc::new(AtomicBool::new(false));
    let adoption: Arc<std::sync::Mutex<Option<Adoption>>> = Arc::new(std::sync::Mutex::new(None));
    let (w, a, writer, adopter, d) =
        (Arc::clone(&wrote), Arc::clone(&adoption), Arc::clone(&g), Arc::clone(&g), dir.path().to_path_buf());
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| match phase {
        "compaction inputs unlinked" => {
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || stmt(&writer, "CREATE (:Q {id: 900})")).join().expect("the write's thread");
        }
        "compaction sidecar written" if !w.swap(true, Ordering::SeqCst) => {
            let (adopter, d) = (Arc::clone(&adopter), d.clone());
            let (done, finished) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let (r, tr) = engram_observe::with_trace(|| adopter.try_adopt_derived_sidecar(&d, opened_at));
                let _ = done.send(());
                (r.map_err(|e| e.to_string()), tr.counters().clone())
            });
            // An adoption that can open the file now finishes in this time;
            // one that waits for the compaction to let go of it does not.
            let _ = finished.recv_timeout(std::time::Duration::from_secs(2));
            *a.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread);
        }
        _ => {}
    })));
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
    store.set_phase_hook(None);
    assert!(wrote.load(Ordering::SeqCst), "the premise: the compaction wrote what its merge won");
    let thread = adoption.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the adoption's thread");
    let (started, counters) = thread.join().expect("the adoption");
    started.unwrap_or_else(|e| panic!("the adoption refused to serve: {e}"));
    assert_eq!(
        count(&counters, "graph.derived sidecar refused: the store is behind its stamp"),
        0,
        "an adoption beside the compaction's write refused the graph's own file as ahead of its store: {counters:?}"
    );
    assert_eq!(sidecar_files(dir.path()).len(), 1, "the graph's own file was taken out of the way: {counters:?}");
}

/// A WRITE OF ITS GRAPH'S LANDING WHILE A COMPACTION'S OWN FILE IS PACED stops
/// that file there, in a store with a log (ledger L-1964).
///
/// A compaction writes what its merge won when the persist of the published
/// bases declines before it writes anything: here for the membership of every
/// node, which no merge emits, left stale by the writes the merge took in. Its
/// file goes to the volume the write-ahead log shares at the background rate,
/// tens of seconds at scale, and a write of the graph's that lands meanwhile is
/// above its stamp and in the log: a stop's checkpoint seals and spills it into
/// a segment file the merge's file does not name, so no start after the stop
/// adopts that file. Finished all the same, it was paced whole for nothing, and
/// its vintage, noted, made the next settled tick skip a current file until the
/// graph's next seal. The write stops it at its next piece, as it stops a
/// persist's, and nothing is noted.
#[test]
fn a_write_landing_while_a_compactions_own_file_is_paced_stops_that_file_there() {
    let run = a_compactions_own_file_paced(Some(1));
    let counters = &run.counters;
    assert!(run.landed, "the premise: the write landed while the compaction's file was paced");
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a base is stale"),
        1,
        "the premise: the persist of the published bases declined for the membership of every node: {counters:?}"
    );
    let paced = run.paced;
    assert!(
        paced <= 64,
        "the compaction paced {paced} bytes of its own file after a write of its graph's landed in its first 64, \
         a file a stop's checkpoint leaves no start to adopt: {counters:?}"
    );
    assert!(
        sidecar_files(run.dir.path()).is_empty(),
        "the compaction finished its own file under a write of its graph's in the log's tail: {counters:?}"
    );
    assert!(
        persists_once_current(&run.g, run.dir.path()),
        "the compaction noted the file a write of its graph's stopped, so the persist of the current bases after \
         it skipped writing one: {counters:?}"
    );
}

/// A WRITE OF ITS GRAPH'S LANDING AS A COMPACTION'S OWN FILE PACES ITS LAST
/// PIECE leaves no file, and nothing noted (ledger L-1964).
///
/// The writer looks for such a write before each piece of the file, so a write
/// landing as the last piece is written meets no look of those, and only the
/// look before the file is finished finds it. Without that look the file was
/// finished over the write — paced whole for nothing, a file a stop's
/// checkpoint leaves no start to adopt — and its vintage, noted, held back the
/// persist of the current bases after it for the growth interval.
#[test]
fn a_write_landing_as_a_compactions_own_file_paces_its_last_piece_leaves_no_file_and_nothing_noted() {
    // The same compaction with no write landing: how many pieces its file is.
    let whole = a_compactions_own_file_paced(None);
    assert_eq!(
        sidecar_files(whole.dir.path()).len(),
        1,
        "the premise: with no write landing, the compaction finishes its own file: {:?}",
        whole.counters
    );
    let last = whole.pieces;
    assert!(last > 1, "the premise: the compaction's file is paced in many pieces, not {last}");
    let run = a_compactions_own_file_paced(Some(last));
    let counters = &run.counters;
    assert!(run.landed, "the premise: the write landed as the file's last piece was paced");
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a base is stale"),
        1,
        "the premise: the persist of the published bases declined for the membership of every node: {counters:?}"
    );
    assert!(
        sidecar_files(run.dir.path()).is_empty(),
        "the compaction finished its own file over a write of its graph's that landed as its last piece was paced: \
         {counters:?}"
    );
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a logged row of this graph is newer than its bases"),
        1,
        "the compaction's file was not given up for the write that landed under it: {counters:?}"
    );
    assert!(
        persists_once_current(&run.g, run.dir.path()),
        "the compaction noted the file a write of its graph's stopped at its end, so the persist of the current \
         bases after it skipped writing one: {counters:?}"
    );
}

/// What [`a_compactions_own_file_paced`] leaves.
struct OwnFilePaced {
    g: std::sync::Arc<Graph>,
    /// The store, kept open for what the test does after the compaction.
    _store: Store,
    /// How many pieces of the compaction's own file were paced, and their
    /// bytes.
    pieces: u64,
    paced: u64,
    /// Whether the write of the graph's landed.
    landed: bool,
    counters: BTreeMap<String, u64>,
    /// Last, so it is removed after the store that has files open in it.
    dir: TmpDir,
}

/// A compaction, in a store with a log, that writes its own file: the persist
/// of the published bases declines before it writes anything, for the
/// membership of every node, which no merge emits, left stale by the writes
/// the merge took in. The file is paced in pieces of 64 bytes, and a write of
/// the graph's — a node of a label no base describes — lands as piece
/// `land_at` (counted from 1) is paced, when one is given.
fn a_compactions_own_file_paced(land_at: Option<u64>) -> OwnFilePaced {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let dir = TmpDir::new("compact-own-stopped");
    let wal = dir.path().join("engram.wal");
    let (store, cache) = open_durable(dir.path(), &wal);
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    let _ = g.members(None).expect("every node");
    // Writes above the warm's stamp, so the compaction's publishes win, which
    // leave the membership of every node stale.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    boot_seal_and_spill(&store, dir.path(), &cache);
    // Chunks of 64 bytes, so the file is many of them.
    store.set_background_sync_bytes(64);
    // Paced once the merge has published its bases: what is paced from there
    // is the compaction's own file, the persist before it having declined
    // before it began one.
    let (pieces, paced, landed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let (n, p, l, writer, st) =
        (Arc::clone(&pieces), Arc::clone(&paced), Arc::clone(&landed), Arc::clone(&g), store.clone());
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        if phase == "compaction logs pruned" {
            let (n, p, l, writer) = (Arc::clone(&n), Arc::clone(&p), Arc::clone(&l), Arc::clone(&writer));
            st.set_write_pacer(Some(Arc::new(move |bytes: u64| {
                p.fetch_add(bytes, Ordering::Relaxed);
                let piece = n.fetch_add(1, Ordering::Relaxed) + 1;
                if land_at == Some(piece) && !l.swap(true, Ordering::Relaxed) {
                    stmt(&writer, "CREATE (:Q {id: 602})");
                }
            })));
        }
    })));
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction")
    });
    store.set_phase_hook(None);
    store.set_write_pacer(None);
    OwnFilePaced {
        g,
        _store: store,
        pieces: pieces.load(Ordering::Relaxed),
        paced: paced.load(Ordering::Relaxed),
        landed: landed.load(Ordering::Relaxed),
        counters: tr.counters().clone(),
        dir,
    }
}

/// Whether a persist of `g`'s published bases, once reads have brought every
/// one current, writes its file: one noted since on the same sealed set holds
/// it back for the growth interval, so a file that was given up and noted all
/// the same shows here.
fn persists_once_current(g: &Graph, dir: &std::path::Path) -> bool {
    warm(g);
    let _ = g.members(None).expect("every node");
    g.persist_derived_now(dir, 0)
}

/// A SETTLED TICK'S FILE, written after a compaction's persist declined and
/// before the compaction's own, is not replaced by the compaction's smaller
/// file (ledger L-1965).
///
/// The persist of the published bases lets go of the graph's sidecar lock when
/// it declines — here for the membership of every node, which no merge emits,
/// left stale by the writes the merge took in — and the compaction takes the
/// lock again to write what its merge won. A read that brings that membership
/// current and a settled tick between the two write every published base, the
/// membership of every node among them. The compaction then wrote its own file
/// over the tick's, holding fewer bases, and noted the smaller vintage, so the
/// growth interval deferred the fuller rewrite by up to 600 s, and a start
/// meanwhile built again what the tick's file held.
#[test]
fn a_ticks_file_written_after_a_compactions_persist_declines_is_not_replaced_by_the_compactions() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = TmpDir::new("tick-beside-compaction");
    let ticked = TmpDir::new("tick-beside-compaction-file");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    warm(&g);
    let _ = g.members(None).expect("every node");
    // Writes above the warm's stamp, so the compaction's publishes win, which
    // leave the membership of every node stale.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    // Once the persist has declined: the read and the tick, on a thread of
    // their own, as the maintenance thread's, given as long as they take when
    // nothing holds them back. The tick's file is kept aside as it wrote it.
    let (fired, wrote) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let tick: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::new(std::sync::Mutex::new(None));
    let (f, w, t, ticker, d, kept) = (
        Arc::clone(&fired),
        Arc::clone(&wrote),
        Arc::clone(&tick),
        Arc::clone(&g),
        dir.path().to_path_buf(),
        ticked.path().to_path_buf(),
    );
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        if phase == "compaction sidecar persist declined" && !f.swap(true, Ordering::SeqCst) {
            let (w, ticker, d, kept) = (Arc::clone(&w), Arc::clone(&ticker), d.clone(), kept.clone());
            let (done, finished) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let _ = ticker.members(None).expect("every node");
                if ticker.persist_derived_now(&d, 0) {
                    for file in sidecar_files(&d) {
                        std::fs::copy(&file, kept.join(file.file_name().expect("a file name"))).expect("keep the file");
                    }
                    w.store(true, Ordering::SeqCst);
                }
                let _ = done.send(());
            });
            let _ = finished.recv_timeout(std::time::Duration::from_secs(2));
            *t.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread);
        }
    })));
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction")
    });
    store.set_phase_hook(None);
    if let Some(thread) = tick.lock().unwrap_or_else(|e| e.into_inner()).take() {
        thread.join().expect("the tick's thread");
    }
    let counters = tr.counters();
    assert!(fired.load(Ordering::SeqCst), "the premise: the compaction's persist declined: {counters:?}");
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a base is stale"),
        1,
        "the premise: the persist of the published bases declined for the membership of every node: {counters:?}"
    );
    assert!(wrote.load(Ordering::SeqCst), "the premise: the tick wrote every published base: {counters:?}");
    let (on_disk, the_ticks) = (sidecar_files(dir.path()), sidecar_files(ticked.path()));
    assert_eq!((on_disk.len(), the_ticks.len()), (1, 1), "the premise: one file of the graph's, and the tick's");
    assert!(
        std::fs::read(&on_disk[0]).expect("the file on disk") == std::fs::read(&the_ticks[0]).expect("the tick's file"),
        "the compaction replaced the file the tick wrote after its persist declined with its own, holding fewer \
         bases: {counters:?}"
    );
    let restarted = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
    assert!(
        count(tr.counters(), "graph.membership snapshots adopted from disk") >= 2,
        "a restart adopted {adopted} structure(s), without the membership of every node the tick wrote: {:?}",
        tr.counters()
    );
}

/// A FILE NOTED FOR ANOTHER SEALED SET while a compaction persists does not
/// keep the compaction's own file out (ledger L-1965).
///
/// A compaction whose persist of the published bases declines writes what its
/// merge won, unless a file of the graph's was noted since that persist began:
/// a settled tick's, written between the two for the set the compaction
/// leaves, holds every base. But a writer that read the graph's sealed set
/// before the compaction's swap and notes its file after it, the compaction's
/// persist waiting for the graph's sidecar lock meanwhile, notes a file named
/// for the set the swap replaced. Kept for it, that file was the one on disk,
/// and the next start refused it by its vintage and rebuilt every structure.
/// Here the writer is a start's adoption, held at its last record — a cold
/// adoption takes tens of seconds at scale — while a compaction merges writes
/// of the graph's and swaps.
#[test]
fn a_file_noted_for_another_sealed_set_while_a_compaction_persists_does_not_keep_the_compactions_out() {
    use std::sync::Arc;
    use std::time::Duration;
    let dir = TmpDir::new("noted-for-another-set");
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    warm(&g);
    let _ = g.members(None).expect("every node");
    assert!(g.persist_derived_now(dir.path(), 0), "the premise: the graph's bases are persisted");
    // A start over that file: its adoption, on a thread of its own as a
    // server's boot, held at its last record, the graph's sidecar lock in its
    // hands, until the compaction has read the vintage noted before its
    // persist. It then notes the file it adopted, named for the set it read.
    let started = graph_on(&store);
    let (held, at_the_last) = std::sync::mpsc::channel::<()>();
    let (go, gone) = std::sync::mpsc::channel::<()>();
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        if phase == "compaction sidecar persisting" {
            let _ = go.send(());
        }
    })));
    let (adopter, d) = (Arc::clone(&started), dir.path().to_path_buf());
    let adoption = std::thread::spawn(move || {
        let mut waited = false;
        adopter.adopt_derived_sidecar_observing(&d, &mut |i, total| {
            if i + 1 == total && !waited {
                waited = true;
                let _ = held.send(());
                let _ = gone.recv_timeout(Duration::from_secs(60));
            }
        })
    });
    at_the_last.recv_timeout(Duration::from_secs(60)).expect("the premise: the adoption reached its last record");
    // Writes of the graph's above the file's stamp, sealed, and the compaction
    // that merges them: its swap lands while the adoption holds the set it
    // read before it, and its publishes win over the adopted bases.
    for i in 24..32i64 {
        stmt(&started, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&started, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    store.seal();
    let (_, tr) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[Arc::clone(&started)], &store, dir.path(), &cache).expect("compaction")
    });
    store.set_phase_hook(None);
    let adopted = adoption.join().expect("the adoption");
    let counters = tr.counters();
    assert!(adopted > 0, "the premise: the start adopted the file: {counters:?}");
    assert_eq!(
        count(counters, "graph.derived sidecar deferred: a base is stale"),
        1,
        "the premise: the persist of the published bases declined for the membership of every node: {counters:?}"
    );
    assert_eq!(
        count(counters, "graph.derived sidecar kept: the graph's file was written since its compaction's persist declined"),
        0,
        "the compaction kept the file the adoption noted, named for the set its swap replaced, in place of its own: \
         {counters:?}"
    );
    let restarted = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
    assert!(
        adopted > 0,
        "a restart adopted nothing from the file on disk, named for a set the compaction replaced: {:?}",
        tr.counters()
    );
}

/// A START IN ONE DIRECTORY DOES NOT WAIT FOR AN ADOPTION OF THE SAME GRAPH'S
/// SIDECAR IN ANOTHER (ledger L-1961).
///
/// A process may hold several databases, each in its own directory, and each
/// has a graph of the default coordinate. The graph's sidecar lock was keyed by
/// the coordinate alone, so a start of one database waited behind another
/// database's adoption or persist of that graph's file — a cold adoption held
/// it for 55 s at SF10, a paced persist for the whole of its write — at its
/// first step, which judges every graph's file in its directory before the
/// start's first commit, and again at its own adoption.
#[test]
fn a_start_in_one_directory_does_not_wait_for_an_adoption_of_the_same_graphs_sidecar_in_another() {
    use std::sync::Arc;
    use std::time::Duration;
    type Start = std::thread::JoinHandle<(Result<usize, String>, Result<usize, String>)>;
    let (one, other) = (TmpDir::new("lock-one-dir"), TmpDir::new("lock-other-dir"));
    let (one_store, _) = compacted_with_sidecar(one.path());
    let (other_store, _) = compacted_with_sidecar(other.path());
    let (adopting, starting) = (graph_on(&one_store), graph_on(&other_store));
    let opened_at = other_store.now_ts();
    // While the first database's adoption holds its graph's sidecar lock, the
    // second database's start on a thread of its own: its first step, then its
    // adoption of the same graph's file in its own directory.
    let mut beside: Option<(bool, Start)> = None;
    let adopted = adopting.adopt_derived_sidecar_observing(one.path(), &mut |_, _| {
        if beside.is_some() {
            return;
        }
        let (d, starting) = (other.path().to_path_buf(), Arc::clone(&starting));
        let (done, finished) = std::sync::mpsc::channel();
        let start = std::thread::spawn(move || {
            let set_aside = engram_graph::set_aside_derived_sidecars_ahead_of_their_store(&d, opened_at)
                .map_err(|e| e.to_string());
            let adopted = starting.try_adopt_derived_sidecar(&d, opened_at).map_err(|e| e.to_string());
            let _ = done.send(());
            (set_aside, adopted)
        });
        // A start that waits for no lock this adoption holds finishes in this
        // time; one that waits for the adoption does not.
        let finished = finished.recv_timeout(Duration::from_secs(10)).is_ok();
        beside = Some((finished, start));
    });
    let (finished, start) = beside.expect("the premise: the adoption adopted a record");
    let (set_aside, adopted_beside) = start.join().expect("the other database's start");
    assert!(adopted > 0, "the premise: the first database's start adopted its file");
    assert!(
        finished,
        "a start of one database waited for another database's adoption of the same graph's sidecar, in another \
         directory"
    );
    assert_eq!(set_aside, Ok(0), "the premise: the other database's first step refused nothing");
    assert!(
        adopted_beside.as_ref().is_ok_and(|n| *n > 0),
        "the premise: the other database's start adopted its own file: {adopted_beside:?}"
    );
}

/// A REFUSED SIDECAR TAKEN OUT OF THE WAY, ITS DIRECTORY NOT SYNCED, is not
/// said to be in its place.
///
/// The start is refused, since a power loss could put the file back where a
/// later start whose clock reaches its stamp adopts it. But the file is gone
/// from its place, removed or renamed aside, and a refusal telling the
/// operator to remove it named a path where there was nothing to remove.
#[test]
fn a_refused_sidecar_set_aside_without_its_directory_synced_is_not_said_to_be_in_its_place() {
    for renamed in [false, true] {
        let arm = if renamed { "renamed aside" } else { "removed" };
        let (dir, older) = (TmpDir::new("unsynced-aside"), TmpDir::new("unsynced-aside-older"));
        let _ = a_sidecar_put_back_beside_an_older_copy(dir.path(), older.path());
        let kept = sidecar_files(older.path());
        assert_eq!(kept.len(), 1, "{arm}: the premise: one sidecar beside the copy");
        let (store, _cache) =
            Store::open_paged_dir_with_wal(older.path(), 8 << 20, &older.path().join("engram.wal")).expect("open");
        let g = graph_on(&store);
        engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(Some(Box::new(move |step: &str| {
            match step {
                "remove" if renamed => {
                    Some(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "the test refuses the removal"))
                }
                "sync" => Some(std::io::Error::other("the test refuses the directory's sync")),
                _ => None,
            }
        })));
        let opened_at = store.now_ts();
        let (refused, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(older.path(), opened_at));
        engram_graph::derived_sidecar::set_refused_sidecar_set_aside_hook_for_test(None);
        let counters = tr.counters();
        let refusal = match refused {
            Err(e) => e,
            Ok(n) => panic!("{arm}: a start whose set-aside was not made durable served, having adopted {n}: {counters:?}"),
        };
        assert!(!kept[0].exists(), "{arm}: the premise: the file is gone from its place");
        let said = refusal.to_string();
        assert!(
            !said.contains("could not be taken out of the way") && !said.contains("Remove it"),
            "{arm}: the refusal says the file is in its place, and to remove it: {said}"
        );
        let done = if renamed {
            format!("renamed to {}", kept[0].with_extension("dscrefused").display())
        } else {
            "was removed".to_string()
        };
        assert!(said.contains(&done), "{arm}: the refusal does not say the file {done}: {said}");
        assert!(said.contains("synced"), "{arm}: the refusal does not say what was not made durable: {said}");
        assert_eq!(
            count(counters, "graph.derived sidecar refused ahead of its store could not be set aside"),
            1,
            "{arm}: the failure is not counted: {counters:?}"
        );
    }
}

// ─── A start after an unclean stop catches up what it replayed (ledger L-1973) ───
//
// A process stopped uncleanly — killed, out of memory, its node lost — with
// commits in its write-ahead log leaves them for the next start to replay. That
// start seals what it replayed before it adopts: its store's open does when a
// segment file an earlier build wrote moved the commit clock (ledger L-1948),
// and a server's boot seals the replayed tail and spills it whatever the files.
// The graph's sealed set was then no longer the one its sidecar names, and the
// replayed rows were above the sidecar's stamp, so every derived structure was
// rebuilt: on the production store, adjacency for 34.4M relationships and
// every membership. The adoption now knows the set by the files the open found
// and carries the bases over what was replayed, as a change log carries a base
// this process built.

/// The paged directory `dir` opened with its log `wal`, as a server opens it.
fn open_durable(
    dir: &std::path::Path,
    wal: &std::path::Path,
) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 8 << 20, wal).expect("open the paged directory")
}

/// What a server's boot does with what its store's open replayed, before it
/// adopts: the tail sealed, every resident segment spilled to a file, and the
/// log checkpointed behind the spill.
fn boot_seal_and_spill(store: &Store, dir: &std::path::Path, cache: &std::sync::Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(below) = below {
        match store.checkpoint_wal(below) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
}

/// The directory's one full compaction's output.
fn full_output(dir: &std::path::Path) -> std::path::PathBuf {
    let full: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with("-full.seg")))
        .collect();
    assert_eq!(full.len(), 1, "the premise: one full compaction's output: {full:?}");
    full.into_iter().next().expect("one")
}

/// Rewrite the directory's full compaction output as an earlier build of
/// this release wrote one (ledger L-1948): format 5 under the same name, its
/// footer not saying that its newest commit is the newest its merge was
/// given, hashed as a store that does not seal hashes a footer. Its newest
/// commit is left as it is, no commit at the top of the merge having been
/// purged, so the sealed set a sidecar names stays the same. The v5 footer is
/// 136 bytes: seven 8-byte fields, the index hash (32), the flags (4), the
/// format version (4), the magic (8) and the hash (32) of the 104 before it.
fn rewrite_as_an_earlier_builds_full_output(dir: &std::path::Path) {
    let path = full_output(dir);
    let mut bytes = std::fs::read(&path).expect("read");
    let n = bytes.len();
    let footer = n - 136;
    bytes[footer + 88..footer + 92].copy_from_slice(&0u32.to_le_bytes());
    let mut h = blake3::Hasher::new();
    h.update(b"engram-segment-footer-v5\0");
    h.update(&bytes[footer..footer + 104]);
    let hash = *h.finalize().as_bytes();
    bytes[n - 32..].copy_from_slice(&hash);
    std::fs::write(&path, &bytes).expect("write");
}

/// A paged directory with a log, compacted, its derived sidecar beside it:
/// everything it holds is in its segment files, and its log is durable.
fn a_compacted_directory_with_a_sidecar(
    dir: &std::path::Path,
    wal: &std::path::Path,
) -> (Store, std::sync::Arc<Graph>) {
    let (store, cache) = open_durable(dir, wal);
    let g = graph_on(&store);
    build(&g, &store);
    boot_seal_and_spill(&store, dir, &cache);
    warm(&g);
    // Writes above the warm's stamp, so the compaction's publish wins and its
    // sidecar records what the process served.
    for i in 24..32i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    boot_seal_and_spill(&store, dir, &cache);
    engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(&g)], &store, dir, &cache).expect("compaction");
    assert_eq!(sidecar_files(dir).len(), 1, "the fixture: the compaction persisted the derived bases");
    store.sync_pending().expect("the history is durable");
    (store, g)
}

/// The commits a stop leaves in the log alone, after the sidecar was written:
/// two members of `P` joined, each with a relationship from node 0's, one
/// deleted with its relationships, and one leaving the label.
fn write_after_the_sidecar(g: &Graph, store: &Store) {
    for i in [40i64, 41] {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    stmt(g, "MATCH (n:P {id: 23}) DETACH DELETE n");
    stmt(g, "MATCH (n:P {id: 7}) REMOVE n:P");
    store.sync_pending().expect("the commits are durable in the log");
}

/// The members of `P`, and of every node, as `g` answers them.
fn memberships(g: &Graph) -> (Vec<u64>, Vec<u64>) {
    (
        g.members_ids(Some("P")).expect("the members of P").to_vec(),
        g.members_ids(None).expect("every node").to_vec(),
    )
}

/// What a start that adopts its graph's sidecar refuses none of it for.
const REFUSALS: [&str; 5] = [
    "graph.derived sidecar refused: vintage",
    "graph.derived sidecar refused: store is newer",
    "graph.derived sidecar refused: the store is behind its stamp",
    "graph.derived sidecar refused: unreadable",
    "graph.derived sidecar refused: record",
];

/// The start of `dir` after an unclean stop, as a server's boot takes it:
/// the store opened, its clock read, what it replayed sealed and spilled,
/// the default graph's sidecar adopted. What the start adopted, the counters
/// its adoption moved, the store and the graph.
fn a_start_after_an_unclean_stop(dir: &std::path::Path, wal: &std::path::Path, arm: &str) -> Restarted {
    let (store, cache) = open_durable(dir, wal);
    assert!(
        store.records_replayed_at_open() > 0,
        "{arm}: the premise: the start replays the commits its log alone holds"
    );
    let opened_at = store.now_ts();
    boot_seal_and_spill(&store, dir, &cache);
    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir, opened_at));
    let adopted = adopted.unwrap_or_else(|e| panic!("{arm}: the start refused to serve: {e}"));
    (adopted, tr.counters().clone(), store, g)
}

/// The adoption `started` made is whole and true: no refusal, something
/// adopted, and the structures answering as a rebuild from the store's rows
/// answers, the commits only the log held among them.
fn adopted_and_caught_up(started: &Restarted, arm: &str) {
    let (adopted, counters, store, g) = started;
    for refusal in REFUSALS {
        assert_eq!(count(counters, refusal), 0, "{arm}: the start refused the sidecar ({refusal}): {counters:?}");
    }
    assert!(*adopted > 0, "{arm}: the start adopted nothing: {counters:?}");
    // The boot's warm next: an adopted direction a replayed relationship left
    // behind is caught up from the change log, not walked again.
    let (_, warmed) = engram_observe::with_trace(|| g.warm());
    assert_eq!(
        count(warmed.counters(), "graph.adjacency tables built in one pass"),
        0,
        "{arm}: the warm walked an adopted adjacency direction again: {:?}",
        warmed.counters()
    );
    assert_eq!(
        count(warmed.counters(), "graph.warm kept an adopted adjacency direction"),
        2,
        "{arm}: the warm did not keep both adopted directions: {:?}",
        warmed.counters()
    );
    assert_eq!(answers(g), rebuilt(store), "{arm}: the adopted adjacency answers otherwise than the store's rows");
    // Each direction is caught up from its own rows: a relationship's `'I'`
    // row is not its `'O'` row.
    let rows = graph_on(store);
    warm(&rows);
    assert_eq!(
        neighbourhoods(g, Dir::In),
        neighbourhoods(&rows, Dir::In),
        "{arm}: the adopted in-adjacency answers otherwise than the store's rows"
    );
    assert_eq!(memberships(g), memberships(&graph_on(store)), "{arm}: the adopted memberships are not the store's");
    // The commits the log alone held are there.
    assert_eq!(r_edges(store, 0, 40), 1, "{arm}: a relationship only the log held is missing");
    assert_eq!(r_edges(store, 0, 41), 1, "{arm}: a relationship only the log held is missing");
    assert_eq!(r_edges(store, 0, 23), 0, "{arm}: a relationship the log alone deleted is back");
}

/// The membership of every node that `started` adopted, read before anything
/// else has read it, is the store's: adopted from the sidecar with the
/// membership of `P`, not built, and caught up over the node records the
/// start replayed: the nodes the log alone created are in it, and the one it
/// alone deleted is not.
fn every_node_adopted_and_caught_up(started: &Restarted, arm: &str) {
    let (_, counters, store, g) = started;
    assert_eq!(
        count(counters, "graph.membership snapshots adopted from disk"),
        2,
        "{arm}: the start did not adopt the memberships of P and of every node: {counters:?}"
    );
    let (every, tr) = engram_observe::with_trace(|| g.members_ids(None).expect("every node").to_vec());
    assert_eq!(
        count(tr.counters(), "graph.membership snapshots built"),
        0,
        "{arm}: the membership of every node was built, not adopted: {:?}",
        tr.counters()
    );
    assert_eq!(
        every,
        graph_on(store).members_ids(None).expect("every node").to_vec(),
        "{arm}: the adopted membership of every node is not caught up over the node records the start replayed"
    );
}

/// A START AFTER AN UNCLEAN STOP adopts the sidecar and catches up what it
/// replayed: beside a full compaction's output an earlier build wrote, whose
/// open moves the clock and seals what it replays, as the production store's
/// first start after an out-of-memory kill of the build before this one did
/// (the prod upgrade test's A3 and B1), and over this build's own files,
/// whose replay the boot seals. Each with the sidecar the compaction wrote,
/// and with the one a stop's persist wrote over it holding the membership of
/// every node as well, which a server's warm publishes: the nodes the log
/// alone created and deleted are records, not label rows.
#[test]
fn a_start_after_an_unclean_stop_adopts_the_derived_sidecar_and_catches_up_what_it_replayed() {
    for (earlier, every_node) in [(true, false), (false, false), (true, true), (false, true)] {
        let arm = format!(
            "{}{}",
            if earlier {
                "beside an earlier build's full compaction output"
            } else {
                "over this build's own files"
            },
            if every_node { ", the membership of every node persisted" } else { "" }
        );
        let arm = arm.as_str();
        let dir = TmpDir::new("unclean-stop");
        let wal = dir.path().join("engram.wal");
        {
            let (store, g) = a_compacted_directory_with_a_sidecar(dir.path(), &wal);
            if every_node {
                let _ = g.members(None).expect("every node");
                assert!(
                    g.persist_derived_at_stop(dir.path(), 0),
                    "{arm}: the fixture: the stop's persist writes the membership of every node"
                );
            }
            write_after_the_sidecar(&g, &store);
            // Killed: nothing sealed, spilled or checkpointed since.
        }
        if earlier {
            rewrite_as_an_earlier_builds_full_output(dir.path());
        }
        let started = a_start_after_an_unclean_stop(dir.path(), &wal, arm);
        if earlier {
            assert!(
                started.2.now_ts() > 1 << 40,
                "{arm}: the premise: the open moved the clock past the earlier build's file"
            );
        }
        if every_node {
            every_node_adopted_and_caught_up(&started, arm);
        }
        adopted_and_caught_up(&started, arm);
    }
}

/// A START AFTER THIS BUILD'S OWN UNCLEAN STOP, its directory still holding
/// the full compaction output an earlier build wrote, adopts the sidecar and
/// catches up what it replayed. Every open of such a directory moves the
/// clock past that file and seals what it replays, until a full compaction
/// rewrites it: on the production store, a single segment of 23.7 GB.
#[test]
fn a_start_after_its_own_unclean_stop_beside_an_earlier_builds_full_output_adopts_and_catches_up() {
    let arm = "this build stopped uncleanly";
    let dir = TmpDir::new("own-unclean-stop");
    let wal = dir.path().join("engram.wal");
    drop(a_compacted_directory_with_a_sidecar(dir.path(), &wal));
    rewrite_as_an_earlier_builds_full_output(dir.path());
    // This build's first start over the earlier build's directory: it adopts
    // the earlier build's file, warms the membership of every node as a
    // server's warm does, serves, writes, takes a checkpoint, which persists
    // that membership with the rest, writes again, and is killed.
    {
        let (store, cache) = open_durable(dir.path(), &wal);
        assert!(store.now_ts() > 1 << 40, "the premise: the open moved the clock past the earlier build's file");
        let opened_at = store.now_ts();
        boot_seal_and_spill(&store, dir.path(), &cache);
        let g = graph_on(&store);
        let adopted = g.try_adopt_derived_sidecar(dir.path(), opened_at).expect("the first start serves");
        assert!(adopted > 0, "the premise: the first start adopts the earlier build's file");
        warm(&g);
        let _ = g.members(None).expect("every node");
        stmt(&g, "CREATE (:P {id: 50})");
        stmt(&g, "MATCH (a:P {id: 0}), (b:P {id: 50}) CREATE (a)-[:R]->(b)");
        assert!(checkpoint(&g, &store, dir.path(), &cache), "the fixture: the checkpoint persists the bases");
        write_after_the_sidecar(&g, &store);
    }
    let started = a_start_after_an_unclean_stop(dir.path(), &wal, arm);
    assert!(started.2.now_ts() > 1 << 40, "{arm}: the premise: the file still moves the clock");
    every_node_adopted_and_caught_up(&started, arm);
    adopted_and_caught_up(&started, arm);
    assert_eq!(r_edges(&started.2, 0, 50), 1, "{arm}: the relationship the first start spilled is missing");
}

/// A FULL COMPACTION AFTER A START THAT CAUGHT UP WHAT IT REPLAYED loses none
/// of it, and records where its commits end (ledger L-1948). The start's
/// open sealed the commits its log alone held, below the clock it moved past
/// the earlier build's file; the compaction runs before anything spills
/// them, and the process stops with nothing spilled since. The next start
/// reads every commit, keeps its clock, does not move it again, and adopts
/// the compaction's own sidecar.
#[test]
fn a_full_compaction_after_a_start_that_caught_up_what_it_replayed_loses_none_of_it() {
    let arm = "a full compaction after the catch-up";
    let dir = TmpDir::new("caught-up-then-compacted");
    let wal = dir.path().join("engram.wal");
    {
        let (store, g) = a_compacted_directory_with_a_sidecar(dir.path(), &wal);
        write_after_the_sidecar(&g, &store);
    }
    rewrite_as_an_earlier_builds_full_output(dir.path());
    let (clock, served) = {
        let (store, cache) = open_durable(dir.path(), &wal);
        assert!(
            store.resident_segment_count() > 0,
            "{arm}: the premise: the open sealed what it replayed, and nothing spilled it"
        );
        let opened_at = store.now_ts();
        let g = graph_on(&store);
        let (adopted, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir.path(), opened_at));
        let adopted = adopted.unwrap_or_else(|e| panic!("{arm}: the start refused to serve: {e}"));
        for refusal in REFUSALS {
            assert_eq!(
                count(tr.counters(), refusal),
                0,
                "{arm}: the start refused the sidecar ({refusal}): {:?}",
                tr.counters()
            );
        }
        assert!(adopted > 0, "{arm}: the start adopted nothing: {:?}", tr.counters());
        let served = (answers(&g), memberships(&g));
        engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(&g)], &store, dir.path(), &cache)
            .expect("compaction");
        assert_eq!(store.segment_count(), 1, "{arm}: the premise: the compaction merged every segment");
        // Killed: nothing spilled since the compaction.
        (store.now_ts(), served)
    };
    let ((store, cache), tr) = engram_observe::with_trace(|| open_durable(dir.path(), &wal));
    assert_eq!(
        count(tr.counters(), "store.open moved the clock past a file that does not record its merge's newest commit"),
        0,
        "{arm}: the compaction's output does not record where its commits end"
    );
    assert!(store.now_ts() >= clock, "{arm}: the clock went back to {}, behind {clock}", store.now_ts());
    assert_eq!(r_edges(&store, 0, 40), 1, "{arm}: a commit the open replayed was lost to the compaction");
    assert_eq!(r_edges(&store, 0, 23), 0, "{arm}: a delete the open replayed was lost to the compaction");
    let rows = graph_on(&store);
    assert_eq!((answers(&rows), memberships(&rows)), served, "{arm}: the store answers otherwise than the start served");
    let opened_at = store.now_ts();
    boot_seal_and_spill(&store, dir.path(), &cache);
    let g = graph_on(&store);
    let adopted = g.try_adopt_derived_sidecar(dir.path(), opened_at).expect("the next start serves");
    assert!(adopted > 0, "{arm}: the next start adopted nothing of the compaction's own sidecar");
    assert_eq!((answers(&g), memberships(&g)), served, "{arm}: the next start's adopted bases answer otherwise");
}

/// A START WHOSE STORE COMPACTS BEFORE IT ADOPTS refuses a sidecar named for
/// the segment files its open found, and answers as its rows do. The file was
/// persisted while the graph's rows were all in the tail, so it names no
/// segment of the graph's; a delete after it, of a node at or below its stamp,
/// is replayed and sealed. The full compaction a maintenance tick may run
/// before the adoption merges every segment the open found with that seal,
/// and purges the delete with the node and the relationship it deleted. The
/// set the open found then no longer stands: read from the files still there,
/// it was again the empty set the file names, the catch-up walked the
/// compaction's output, found nothing of the delete, and the adopted
/// membership and adjacency kept the node and its relationship.
#[test]
fn a_start_whose_store_compacts_before_it_adopts_refuses_a_sidecar_named_for_the_files_its_open_found() {
    let dir = TmpDir::new("compacted-before-adoption");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = open_durable(dir.path(), &wal);
        // Another tenant's rows, in a segment file of their own.
        let other = neighbour_on(&store);
        for i in 0..4i64 {
            stmt(&other, &format!("CREATE (:Q {{id: {i}}})"));
        }
        boot_seal_and_spill(&store, dir.path(), &cache);
        // The graph's rows, all in the tail, persisted there with every base
        // a server's warm publishes.
        let g = graph_on(&store);
        for i in 0..24i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        }
        for i in 1..24i64 {
            stmt(&g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
        }
        warm(&g);
        let _ = g.members(None).expect("every node");
        assert_eq!(
            g.derived_set_id(),
            graph_on(&Store::new()).derived_set_id(),
            "the fixture: no segment holds the graph's rows"
        );
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the persist writes the bases");
        stmt(&g, "MATCH (n:P {id: 23}) DETACH DELETE n");
        store.sync_pending().expect("the delete is durable in the log");
        // Killed: nothing sealed, spilled or checkpointed since.
    }
    let (store, cache) = open_durable(dir.path(), &wal);
    assert!(store.records_replayed_at_open() > 0, "the premise: the start replays the graph's rows and the delete");
    let opened_at = store.now_ts();
    boot_seal_and_spill(&store, dir.path(), &cache);
    let (_, dropped) = store.compact_paged_to_dir(dir.path(), &cache).expect("compaction");
    assert!(dropped > 0, "the premise: the compaction purged the delete with the rows it deleted");
    assert_eq!(store.segment_count(), 1, "the premise: the compaction merged every segment");
    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir.path(), opened_at));
    let adopted = adopted.unwrap_or_else(|e| panic!("the start refused to serve: {e}"));
    let counters = tr.counters();
    assert_eq!(memberships(&g), memberships(&graph_on(&store)), "the start's memberships are not the store's");
    assert_eq!(answers(&g), rebuilt(&store), "the start's adjacency answers otherwise than the store's rows");
    assert_eq!(r_edges(&store, 0, 23), 0, "the premise: the relationship the delete took is gone from the store");
    assert_eq!(adopted, 0, "a file named for segment files a compaction merged away was adopted: {counters:?}");
    assert_eq!(
        count(counters, "graph.derived sidecar refused: vintage"),
        1,
        "the file was not refused as naming a set that no longer stands: {counters:?}"
    );
}
