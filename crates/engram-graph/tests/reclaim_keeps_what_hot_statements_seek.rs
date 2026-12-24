#![allow(clippy::disallowed_methods)]
//! Under memory pressure the reclaim keeps the structures statements keep
//! seeking and those too small to matter, and takes the cold ones first
//! (ledger L-2055).
//!
//! On a loaded server (rc.327) the reclaim let go of adjacency, label memberships
//! and some 300 declared indexes in one step, 245 of them at 0 MB, the
//! least recently used first with the largest first among equals — every
//! `Gorse` index among them, which a poll sought several times a
//! second. Each call of that point poll then scanned its label: the process
//! grew by 1,225 MB in one. The use clock it judged recency by moved only
//! when a slot was inserted, so a structure sought a thousand times since
//! the last insertion was as old as one never sought.
//!
//! Now a structure carries the use epoch a running statement last sought it
//! in — a count the server's reclaim moves once a wake, stamped by
//! statements alone — and the reclaim's first pass takes only the cold
//! structures of a megabyte or more, the largest bytes times epochs idle
//! first; a hot membership is never let go of. Every answer is the same.
//!
//! The ceiling (which installs a statement's meter, and with it the stamps)
//! and the reclaim's thresholds are the process's, so every test here sets
//! them under one lock and puts them back.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, advance_use_epoch, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with room for every build, and the reclaim's floor
/// and hot window as a test sets them, put back when dropped.
///
/// Taken before a test's graph is made, so the graph is dropped first, under
/// the lock: a graph's drop gives back the process-wide figures its declared
/// indexes let go of hold (`declared_sought_let_go_bytes`), and dropped past
/// the lock it could land inside the next test's look at them.
struct Governed {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64, u32),
}

impl Governed {
    fn new() -> Governed {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(100_000, Relaxed),
            MEMORY_RSS_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
            RECLAIM_SMALL_FLOOR.load(Relaxed),
            RECLAIM_HOT_EPOCHS.load(Relaxed),
        );
        Governed { _held: held, was }
    }

    /// The small floor at `bytes`, for a fixture smaller than production's.
    fn floor(&self, bytes: u64) {
        RECLAIM_SMALL_FLOOR.store(bytes, Relaxed);
    }

    /// The ceiling at `mb` MiB, put back with the rest when dropped.
    fn at(&self, mb: u64) {
        MEMORY_MAX_MB.store(mb, Relaxed);
    }
}

/// A ceiling whose small builds are a mebibyte at most, a 4,096th of it
/// (ledger L-2164): an index of a few megabytes is no small build under it,
/// as under every ceiling before the small-build gate scaled with the
/// ceiling. Under the 100,000 MiB the tests govern otherwise, a build of up
/// to 24 MiB is small, and is made past the marks.
const SMALL_GATE_CEILING_MB: u64 = 4_096;

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
        RECLAIM_SMALL_FLOOR.store(self.was.3, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.4, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// Move the use epoch on `n` times, as `n` wakes of the server's reclaim.
fn epochs(n: u32) {
    for _ in 0..n {
        advance_use_epoch();
    }
}

/// A HOT INDEX IS KEPT AND A COLD ONE LET GO OF UNDER PRESSURE. Two
/// declared indexes of a few megabytes, the hot one the larger: a statement
/// sought the cold one, then 301 epochs later the hot one. Asked for less
/// than either holds, the reclaim lets go of the cold one and keeps the hot
/// one: by the old order, the least recently inserted first and the largest
/// first among equals, the hot one went.
#[test]
fn a_hot_index_is_kept_and_a_cold_one_let_go_under_pressure() {
    let _governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // 50,000: the cold index's 48 bytes an entry (its body held in the entry,
    // ledger L-2392) come to megabytes.
    run(&g, "UNWIND range(1, 50000) AS i CREATE (:A {cold: i, hot: 'key-' + toString(i) + '-padding-padding'})");
    run(&g, "CREATE INDEX a_cold FOR (n:A) ON (n.cold)");
    run(&g, "CREATE INDEX a_hot FOR (n:A) ON (n.hot)");
    let _ = g.warm();
    assert_eq!(run(&g, "MATCH (n:A {cold: 7}) RETURN n.cold"), vec![vec![Value::Int(7)]]);
    epochs(301);
    assert_eq!(
        run(&g, "MATCH (n:A {hot: 'key-7-padding-padding'}) RETURN n.cold"),
        vec![vec![Value::Int(7)]]
    );
    let held = g.memory_report();
    assert_eq!(held.range_indexes, 2, "the fixture: both declared indexes are held");
    let r = g.reclaimable();
    assert!(r.declared_index >= 2 << 20, "the fixture: the cold index holds megabytes: {r:?}");
    assert!(r.kept_hot >= 2 << 20, "the fixture: the hot index holds megabytes, and is hot: {r:?}");
    let taken = g.reclaim(ReclaimRung::DeclaredIndexes, 1);
    assert_eq!(taken.structures, 1, "the reclaim let go of {} declared index(es)", taken.structures);
    assert_eq!(g.declared_let_go(), 1);
    // The hot index still answers from itself: its seek reads its entry.
    let (rows, trace) = engram_observe::with_trace(|| run(&g, "MATCH (n:A {hot: 'key-9-padding-padding'}) RETURN n.cold"));
    assert_eq!(rows, vec![vec![Value::Int(9)]]);
    assert!(
        trace.counters().get("graph.range index cache hit").copied().unwrap_or(0) > 0,
        "the hot index was let go of: its seek scanned ({:?})",
        trace.counters()
    );
}

/// A POINT LOOKUP OVER A COMPOSITE READS WHAT ITS SEEK READS AFTER EVERY
/// RUNG. Forty cursors with a composite over (orgId, repoId, branch) and
/// its component indexes, all far under the small floor: after the reclaim
/// asks every rung for everything, the lookup reads the records its seek
/// names, as before, not its label's forty.
#[test]
fn a_point_lookup_over_a_composite_reads_what_its_seek_reads_after_every_rung() {
    let _governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "UNWIND range(1, 40) AS i CREATE (:Gorse {orgId: 'org-' + toString(i % 4), repoId: 'repo-' + \
         toString(i % 10), branch: 'b-' + toString(i), cinderSeason: i})",
    );
    run(&g, "CREATE INDEX c_org FOR (n:Gorse) ON (n.orgId)");
    run(&g, "CREATE INDEX c_repo FOR (n:Gorse) ON (n.repoId)");
    run(&g, "CREATE INDEX c_branch FOR (n:Gorse) ON (n.branch)");
    run(&g, "CREATE INDEX c_key FOR (n:Gorse) ON (n.orgId, n.repoId, n.branch)");
    let _ = g.warm();
    const POLL: &str = "MATCH (c:Gorse {orgId: 'org-3', repoId: 'repo-7', branch: 'b-7'}) RETURN \
                        c.cinderSeason";
    let reads = |g: &Graph| {
        let (rows, trace) = engram_observe::with_trace(|| run(g, POLL));
        assert_eq!(rows, vec![vec![Value::Int(7)]], "the poll's answer moved");
        trace.counters().get("store.gets").copied().unwrap_or(0)
    };
    let before = reads(&g);
    for rung in ReclaimRung::LADDER {
        let _ = g.reclaim(rung, u64::MAX);
        let _ = g.reclaim_hot(rung, u64::MAX);
        let after = reads(&g);
        assert_eq!(
            after, before,
            "after the {} rung the poll read {after} record(s), its seek {before}: its indexes were let go of",
            rung.named()
        );
    }
    assert_eq!(g.declared_let_go(), 0, "an index under the small floor was let go of");
}

/// A HOT MEMBERSHIP IS NEVER LET GO OF UNDER PRESSURE: its next reader
/// rebuilds it at once, with nothing to bound the rebuild. Neither pass
/// takes it while a statement read it within the hot window; once it has
/// gone cold, the first pass does.
#[test]
fn a_hot_membership_is_never_let_go_under_pressure() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // A membership of 2,000 ids, 16 KB: the floor lowered under it.
    governed.floor(1024);
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:M {k: i})");
    // Read through its membership, not answered by the count store.
    const READ: &str = "MATCH (n:M) WHERE n.k > 0 RETURN count(n)";
    assert_eq!(run(&g, READ), vec![vec![Value::Int(2000)]]);
    assert_eq!(g.memory_report().memberships, 1, "the fixture: the membership is held");
    assert_eq!(g.reclaimable().memberships, 0, "a hot membership was counted reclaimable");
    assert_eq!(g.reclaim(ReclaimRung::Memberships, u64::MAX).structures, 0, "a hot membership was let go of");
    assert_eq!(g.reclaim_hot(ReclaimRung::Memberships, u64::MAX).structures, 0, "the hot tier took a membership");
    epochs(301);
    assert_eq!(g.reclaim(ReclaimRung::Memberships, u64::MAX).structures, 1, "a cold membership was kept");
    assert_eq!(run(&g, READ), vec![vec![Value::Int(2000)]]);
}

/// THE WARM AND THE IDLE PERSIST MAKE NOTHING HOT: the stamp is a running
/// statement's, so what a warm built and a persist wrote, sought by no
/// statement, is cold, and the first pass takes it.
#[test]
fn the_warm_and_the_idle_persist_make_nothing_hot() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(1024);
    let dir = std::env::temp_dir().join(format!("engram-hot-warm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:W {k: i})-[:R]->(:V {k: i})");
    run(&g, "CREATE INDEX w_k FOR (n:W) ON (n.k)");
    let _ = g.warm();
    let _ = g.persist_derived_now(&dir, 1);
    let r = g.reclaimable();
    assert_eq!(r.kept_hot, 0, "the warm or the persist made something hot: {r:?}");
    assert!(r.memberships > 0 && r.declared_index > 0, "the fixture: the warm built structures: {r:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A STRUCTURE A STATEMENT TOOK AFTER THE RECLAIM PICKED IT IS KEPT, AND NOT
/// COUNTED (ledger L-2012). The undeclared rung counted every index it
/// picked as let go of, though one a statement took between the pick and
/// the let-go is kept: the step's count and the reclaimed-structures
/// counter named a structure nobody let go of.
#[test]
fn an_index_a_statement_took_after_it_was_picked_is_kept_and_not_counted() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 500) AS i CREATE (:U {k: i}), (:D {k: i})");
    run(&g, "CREATE INDEX d_k FOR (n:D) ON (n.k)");
    // The catalogue read by the warm, so the reclaim knows what is declared.
    let _ = g.warm();
    // An undeclared index over (:U).k, built as a seek builds it.
    assert!(g.range_index_for_test("k", Some("U")).is_some(), "the fixture: the undeclared index is built");
    assert!(g.reclaimable().undeclared_index > 0, "the fixture: an undeclared index is held: {:?}", g.reclaimable());
    let taken: std::sync::Arc<Mutex<Option<std::sync::Arc<engram_store::RangeIndex>>>> =
        std::sync::Arc::new(Mutex::new(None));
    let holder = std::sync::Arc::clone(&taken);
    engram_graph::set_reclaim_picked_hook_for_test(Some(Box::new(move |g: &Graph| {
        *holder.lock().unwrap_or_else(|e| e.into_inner()) = g.range_index_for_test("k", Some("U"));
    })));
    let before = engram_graph::counters::STRUCTURES_RECLAIMED.load(Relaxed);
    let r = g.reclaim(ReclaimRung::UndeclaredIndexes, u64::MAX);
    engram_graph::set_reclaim_picked_hook_for_test(None);
    assert!(taken.lock().unwrap_or_else(|e| e.into_inner()).is_some(), "the fixture: the statement took the index");
    assert_eq!(r.structures, 0, "an index a statement took after its pick was counted let go of: {r:?}");
    assert_eq!(
        engram_graph::counters::STRUCTURES_RECLAIMED.load(Relaxed),
        before,
        "the reclaimed-structures counter named an index nobody let go of"
    );
}

/// A PENDING RESTORE THAT DOES NOT FIT IS TRIED AGAIN ONLY ONCE ROOM MAY
/// HAVE APPEARED (ledger L-2011). A declared index the reclaim let go of
/// whose rebuild does not fit was tried at every tick, its label read again
/// and a decline counted each time though no statement asked for anything;
/// it is now passed over until the build budget's room epoch moves, and
/// rebuilt once it fits.
#[test]
fn a_pending_restore_that_does_not_fit_is_tried_again_only_once_room_may_have_appeared() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 500) AS i CREATE (:R {k: i})");
    run(&g, "CREATE INDEX r_k FOR (n:R) ON (n.k)");
    let _ = g.warm();
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
    // At 99% of the ceiling no build fits, a small one included.
    MEMORY_RSS_MB.store(99_000, Relaxed);
    let declined = engram_graph::builds_in_flight().declined;
    assert_eq!(g.restore_declared_let_go(), 0);
    let tried = engram_graph::builds_in_flight().declined;
    assert!(tried > declined, "the fixture: the restore was tried, and declined");
    assert_eq!(g.restore_declared_let_go(), 0);
    assert_eq!(
        engram_graph::builds_in_flight().declined,
        tried,
        "a restore was tried again with nothing moved that could make room for it"
    );
    // Room appears: the sample falls.
    MEMORY_RSS_MB.store(0, Relaxed);
    assert_eq!(g.restore_declared_let_go(), 1, "the restore was not tried once room may have appeared");
    assert_eq!(g.declared_let_go(), 0);
}

/// A DECLARED INDEX LET GO OF IS REBUILT AT ITS FIRST SEEK PAST THE
/// LOW-WATER MARK (ledger L-2055). On a loaded server (build 1031) id lookups
/// grew the process by 2,093 and 2,532 MB each once the declared
/// `cedarWhorl` and `chestnutBark` indexes had been let go of, and the
/// `Gorse {orgId, repoId, branch}` poll by up to 541 MB a call:
/// past the low-water mark a declared index's rebuild was declined until
/// statements had sought it eight times, and only up to the hot tier's
/// floor, and each seek meanwhile scanned its label. Twenty thousand
/// cursors with a composite over (orgId, repoId, branch) and its component
/// indexes, each of megabytes, let go of; the process past its low-water
/// mark and under its high-water mark: the poll's first call rebuilds its
/// indexes, judged against the high-water mark, and its next reads what its
/// seek read before they went.
#[test]
fn a_declared_index_let_go_of_is_rebuilt_at_its_first_seek_past_the_low_water_mark() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Gorse {orgId: 'org-' + toString(i % 40), repoId: 'repo-' + \
         toString(i % 500), branch: 'b-' + toString(i), cinderSeason: i})",
    );
    run(&g, "CREATE INDEX c_org FOR (n:Gorse) ON (n.orgId)");
    run(&g, "CREATE INDEX c_repo FOR (n:Gorse) ON (n.repoId)");
    run(&g, "CREATE INDEX c_branch FOR (n:Gorse) ON (n.branch)");
    run(&g, "CREATE INDEX c_key FOR (n:Gorse) ON (n.orgId, n.repoId, n.branch)");
    let _ = g.warm();
    const POLL: &str = "MATCH (c:Gorse {orgId: 'org-7', repoId: 'repo-7', branch: 'b-7'}) RETURN \
                        c.cinderSeason";
    let reads = |g: &Graph| {
        let (rows, trace) = engram_observe::with_trace(|| run(g, POLL));
        assert_eq!(rows, vec![vec![Value::Int(7)]], "the poll's answer moved");
        trace.counters().get("store.gets").copied().unwrap_or(0)
    };
    let seek = reads(&g);
    let gone = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    assert!(gone.structures >= 2, "the fixture: the poll's declared indexes were let go of: {gone:?}");
    let pending = g.declared_let_go();
    let held = g.memory_report().range_indexes;
    // 82% of the ceiling: past the low-water mark, under the high-water mark.
    MEMORY_RSS_MB.store(82_000, Relaxed);
    let _first = reads(&g);
    // A seek's rebuild is held again at once, and forgotten from what is
    // pending as it publishes (ledger L-2114).
    let rebuilt = g.memory_report().range_indexes.saturating_sub(held);
    let next = reads(&g);
    MEMORY_RSS_MB.store(0, Relaxed);
    assert!(
        rebuilt > 0,
        "the poll's first call past the low-water mark rebuilt none of the {pending} declared index(es) let go of: \
         its seeks scanned the label"
    );
    assert_eq!(next, seek, "after its first call the poll read {next} record(s), its seek {seek}");
}

/// TWO FIRST SEEKS OF LET-GO DECLARED INDEXES THAT DO NOT BOTH FIT UNDER THE
/// HIGH-WATER MARK REBUILD ONE, AND THE OTHER SCANS (the post-RC 3o review of
/// ledger L-2055). A let-go declared index is rebuilt at its first seek,
/// whatever its size, judged against the high-water mark; it was judged on
/// the governor's sample and its own bytes alone, so the first seeks of
/// several let-go indexes at once each passed against the same sample and
/// together built past the mark — and the last tier lets go of hundreds of
/// declared indexes in one step. Two labels' declared indexes, each of a few
/// megabytes, let go of; the process sampled so that each alone fits under
/// the high-water mark and the two together do not: the first statement's
/// rebuild holds its reservation while the second's first seek is asked,
/// which is declined, and its statement answers from a scan. Under a ceiling
/// at which an index of a few megabytes is no small build
/// ([`SMALL_GATE_CEILING_MB`]): a small one is made past the marks.
#[test]
fn two_first_seeks_of_let_go_indexes_that_do_not_both_fit_under_the_high_water_mark_rebuild_one() {
    use engram_graph::interp::MEMORY_HIGH_WATER_PCT;
    use engram_graph::{builds_in_flight, set_build_reserved_hook_for_test};
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc::channel;
    const MIB: u64 = 1024 * 1024;
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    governed.at(SMALL_GATE_CEILING_MB);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    for label in ["HotA", "HotB"] {
        run(&g, &format!("UNWIND range(1, 20000) AS i CREATE (:{label} {{k: i}})"));
        run(&g, &format!("CREATE INDEX {}_k FOR (n:{label}) ON (n.k)", label.to_lowercase()));
    }
    let _ = g.warm();
    let seek = |g: &Graph, label: &str| {
        let rows = run(g, &format!("MATCH (n:{label} {{k: 7}}) RETURN n.k"));
        assert_eq!(rows, vec![vec![Value::Int(7)]], "the seek's answer moved");
    };
    // What each index's rebuild reserves, read inside its first seek's build
    // with room for both, the index then let go of again.
    let reserved_by = |label: &str| {
        let seen = std::sync::Arc::new(AtomicU64::new(0));
        let read = std::sync::Arc::clone(&seen);
        set_build_reserved_hook_for_test(Some(Box::new(move || read.store(builds_in_flight().bytes, Relaxed))));
        MEMORY_RSS_MB.store(SMALL_GATE_CEILING_MB * 82 / 100, Relaxed);
        seek(&g, label);
        MEMORY_RSS_MB.store(0, Relaxed);
        set_build_reserved_hook_for_test(None);
        let _ = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
        seen.load(Relaxed)
    };
    assert!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures >= 2, "the fixture: both indexes let go");
    let (a, b) = (reserved_by("HotA"), reserved_by("HotB"));
    assert!(a > 0 && b > 0, "the fixture: each first seek rebuilt its index ({a}, {b} bytes reserved)");
    assert_eq!(g.declared_let_go(), 2, "the fixture: both indexes let go of again");
    let held = g.memory_report().range_indexes;
    // Sampled so that each alone fits under the high-water mark, and both do
    // not: what the process holds is the mark less the larger of the two.
    let limit = MEMORY_MAX_MB.load(Relaxed) * MIB * MEMORY_HIGH_WATER_PCT / 100;
    let sampled = limit - a.max(b);
    MEMORY_RSS_MB.store(sampled / MIB, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(sampled % MIB, Relaxed);
    let (reserved_tx, reserved_rx) = channel::<()>();
    let (go_tx, go_rx) = channel::<()>();
    let rebuilt_beside = std::thread::scope(|s| {
        // Held in here, so that a failed assertion lets the first build go on
        // as it unwinds, and the scope's join does not wait for ever.
        let go_tx = go_tx;
        let first = s.spawn(|| {
            set_build_reserved_hook_for_test(Some(Box::new(move || {
                reserved_tx.send(()).expect("the test waits");
                go_rx.recv().expect("the test lets the build go on");
            })));
            seek(&g, "HotA");
        });
        reserved_rx.recv().expect("the first seek's rebuild reaches its reservation");
        // The second first seek, while the first's rebuild holds its bytes.
        seek(&g, "HotB");
        let beside = g.memory_report().range_indexes - held;
        go_tx.send(()).expect("the first build goes on");
        first.join().expect("the first seek");
        beside
    });
    let after = g.memory_report().range_indexes - held;
    MEMORY_RSS_MB.store(0, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
    assert_eq!(
        rebuilt_beside, 0,
        "a second let-go declared index was rebuilt beside the first's rebuild in flight, the two together past the \
         high-water mark"
    );
    assert_eq!(after, 1, "of the two first seeks, {after} rebuilt their index, not the one that fitted");
    drop(g);
    drop(governed);
}

/// A RESTORE HELD UNDER THE RECLAIM'S TARGET BUILDS WHAT FITS UNDER IT, AND
/// NOTHING THAT WOULD PASS IT (ledger L-2109). The server asks for the
/// declared indexes its reclaim let go of while memory settles between the
/// restore line (70%) and its target (75%), their builds held under that
/// target: built up to the low-water mark (80%), as a restore at the restore
/// line builds, they would take the process back to the line the reclaim
/// starts at. A declared index of megabytes let go of: at a hair under 75%
/// of the ceiling its rebuild is declined, and at 72% it is built.
#[test]
fn a_restore_held_under_the_reclaim_target_builds_what_fits_under_it_and_nothing_that_would_pass_it() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 20000) AS i CREATE (:Band {k: i})");
    run(&g, "CREATE INDEX band_k FOR (n:Band) ON (n.k)");
    let _ = g.warm();
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
    let target = engram_graph::interp::MEMORY_RECLAIM_TARGET_PCT;
    MEMORY_RSS_MB.store(74_999, Relaxed);
    let past = engram_graph::build_budget::with_build_line(target, || g.restore_declared_let_go());
    MEMORY_RSS_MB.store(72_000, Relaxed);
    let under = engram_graph::build_budget::with_build_line(target, || g.restore_declared_let_go());
    MEMORY_RSS_MB.store(0, Relaxed);
    assert_eq!(past, 0, "a restore held under the reclaim's target built an index of megabytes at 74.999% of the ceiling");
    assert_eq!(under, 1, "a restore held under the reclaim's target did not build at 72% of the ceiling");
    assert_eq!(g.declared_let_go(), 0);
}

/// A RESTORE BUILDS THE SMALLEST LET-GO DECLARED INDEX FIRST, AND ONE LARGE
/// INDEX THAT DOES NOT FIT HOLDS BACK NONE THAT DOES (ledger L-2114). The
/// restore walked the declared indexes in their declaration order and
/// stopped at its first decline: a large index declared early held back
/// every smaller one after it that would have fitted. A large declared index
/// and a small one declared after it, both let go of; the process a hair
/// under the low-water mark, where the large one's build would pass it and
/// the small one's fits: the restore builds the small one, declines the
/// large, and leaves only the large one pending. Under a ceiling at which
/// the large index is no small build ([`SMALL_GATE_CEILING_MB`]).
#[test]
fn a_restore_builds_the_smallest_first_and_a_large_index_that_does_not_fit_holds_back_none_that_does() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    governed.at(SMALL_GATE_CEILING_MB);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 100000) AS i CREATE (:Large {k: i})");
    run(&g, "CREATE INDEX large_k FOR (n:Large) ON (n.k)");
    run(&g, "UNWIND range(1, 20) AS i CREATE (:Small {k: i})");
    run(&g, "CREATE INDEX small_k FOR (n:Small) ON (n.k)");
    let _ = g.warm();
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 2, "the fixture: both indexes went");
    // A hair under the low-water mark (80% of the ceiling): the large
    // index's megabytes would pass it, the small one's handful of bytes fit.
    MEMORY_RSS_MB.store(SMALL_GATE_CEILING_MB * 80 / 100 - 1, Relaxed);
    let declined = engram_graph::builds_in_flight().declined;
    let restored = g.restore_declared_let_go();
    let tried = engram_graph::builds_in_flight().declined - declined;
    MEMORY_RSS_MB.store(0, Relaxed);
    assert_eq!(restored, 1, "the restore built {restored} index(es): the small one fitted, and was held back");
    assert_eq!(g.declared_let_go(), 1, "the large index alone is left pending");
    assert!(tried >= 1, "the fixture: the large index's build was tried, and declined");
    assert_eq!(
        run(&g, "MATCH (n:Small {k: 7}) RETURN n.k"),
        vec![vec![Value::Int(7)]],
        "the small index's answer"
    );
    drop(g);
    drop(governed);
}

/// A DECLARED INDEX A SEEK REBUILT IS NO LONGER PENDING A RESTORE (ledger
/// L-2114). One a statement's first seek rebuilt was forgotten only at the
/// restore's next look, so the count of what is pending stayed above none
/// and the server's band restore asked the maintenance thread for a restore
/// that built nothing and only forgot it. A declared index let go of and
/// sought: once the seek has built it, nothing is pending.
#[test]
fn a_declared_index_a_seek_rebuilt_is_no_longer_pending_a_restore() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:Sought {k: i})");
    run(&g, "CREATE INDEX sought_k FOR (n:Sought) ON (n.k)");
    let _ = g.warm();
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
    assert_eq!(g.declared_let_go(), 1, "the fixture: it is pending");
    let held = g.memory_report().range_indexes;
    assert_eq!(run(&g, "MATCH (n:Sought {k: 7}) RETURN n.k"), vec![vec![Value::Int(7)]]);
    assert!(g.memory_report().range_indexes > held, "the fixture: the seek rebuilt the index");
    assert_eq!(
        g.declared_let_go(),
        0,
        "a declared index its seek rebuilt was still pending a restore that would only forget it"
    );
    drop(g);
    drop(governed);
}

/// THE BYTES OF A LET-GO DECLARED INDEX STATEMENTS SEEK ARE COUNTED UNTIL IT
/// IS BUILT AGAIN (batch 3p, E1): what the server's restore of the block
/// cache leaves out of the room it raises the cache into. A declared index
/// let go of, sought past the high-water mark, where its rebuild is
/// declined and the seek scans: what it held is counted among the sought;
/// sought again with room, it is built, and no longer counted.
#[test]
fn the_bytes_of_a_let_go_declared_index_statements_seek_are_counted_until_it_is_built_again() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    // An index of a few megabytes is no small build here, which is made past
    // the high-water mark.
    governed.at(SMALL_GATE_CEILING_MB);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 20000) AS i CREATE (:SoughtGone {k: i})");
    run(&g, "CREATE INDEX sought_gone_k FOR (n:SoughtGone) ON (n.k)");
    let _ = g.warm();
    let before = engram_graph::declared_sought_let_go_bytes();
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
    assert_eq!(engram_graph::declared_sought_let_go_bytes(), before, "an index let go of and not sought is counted");
    // Past the high-water mark: the seek's rebuild is declined, and it scans.
    MEMORY_RSS_MB.store(SMALL_GATE_CEILING_MB * 95 / 100, Relaxed);
    assert_eq!(run(&g, "MATCH (n:SoughtGone {k: 7}) RETURN n.k"), vec![vec![Value::Int(7)]]);
    let sought = engram_graph::declared_sought_let_go_bytes() - before;
    // With room: the seek builds it again.
    MEMORY_RSS_MB.store(0, Relaxed);
    assert_eq!(run(&g, "MATCH (n:SoughtGone {k: 7}) RETURN n.k"), vec![vec![Value::Int(7)]]);
    let after = engram_graph::declared_sought_let_go_bytes();
    assert!(sought > 0, "a let-go declared index a statement sought was not counted among the sought");
    assert_eq!(g.declared_let_go(), 0, "the fixture: the seek with room built it again");
    assert_eq!(after, before, "a declared index built again was still counted among the sought");
    drop(g);
    drop(governed);
}

/// THE BYTES OF A LET-GO ADJACENCY TABLE STATEMENTS SEEK ARE COUNTED UNTIL
/// IT IS BUILT AGAIN (ledger L-2133), beside the declared indexes': what the
/// server's restore of the block cache leaves out of the room it raises the
/// cache into. On a loaded server each reclaim step shed 500 to 1,100 MB of
/// adjacency and declared indexes, the restore raised the cache back into
/// that room, the next statements rebuilt the tables, and the next step shed
/// them again. An adjacency table let go of and sought past the high-water
/// mark, where its rebuild is declined and the reader walks its node's row:
/// what it held is counted among the sought; sought again with room, it is
/// built, and no longer counted.
#[test]
fn the_bytes_of_a_let_go_adjacency_table_statements_seek_are_counted_until_it_is_built_again() {
    let governed = Governed::new();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    governed.floor(0);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:Hop {k: i})");
    run(&g, "MATCH (a:Hop), (b:Hop) WHERE b.k = a.k % 2000 + 1 CREATE (a)-[:R]->(b)");
    g.set_degree_table_after(0);
    let first = *g.members(Some("Hop")).expect("members").to_arc_vec().first().expect("a node");
    let peers = |g: &Graph| g.adjacent_slim(first, engram_graph::Dir::Out, &None).len();
    assert_eq!(peers(&g), 1, "the fixture: one edge out of the first node");
    assert!(g.memory_report().adjacency_tables > 0, "the fixture: an adjacency table published");
    let before = engram_graph::adjacency_sought_let_go_bytes();
    assert!(g.reclaim(ReclaimRung::Adjacency, u64::MAX).structures > 0, "the fixture: the table went");
    assert_eq!(engram_graph::adjacency_sought_let_go_bytes(), before, "a table let go of and not sought is counted");
    // Past the high-water mark: the reader's rebuild is declined, and it walks.
    MEMORY_RSS_MB.store(95_000, Relaxed);
    assert_eq!(peers(&g), 1);
    let sought = engram_graph::adjacency_sought_let_go_bytes() - before;
    // With room: the reader builds it again.
    MEMORY_RSS_MB.store(0, Relaxed);
    assert_eq!(peers(&g), 1);
    let after = engram_graph::adjacency_sought_let_go_bytes();
    assert!(sought > 0, "a let-go adjacency table a statement sought was not counted among the sought");
    assert!(g.memory_report().adjacency_tables > 0, "the fixture: the reader with room built the table again");
    assert_eq!(after, before, "an adjacency table built again was still counted among the sought");
    drop(g);
    drop(governed);
}
