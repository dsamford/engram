#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! What no statement has read since it was built goes before the block cache
//! (the unread-first unit).
//!
//! An adjacency table or label membership published into an empty slot for
//! no statement (by the warm at a start, by a compaction's fold of a slot no
//! statement sought, by a build outside any statement) and sought by no
//! statement since is UNREAD: `Graph::reclaim_unread` takes it once past its
//! grace, and the server's step runs that pass before it cuts the block
//! cache. The grace is five times the structure's rebuild time, never less
//! than the hot window, counted from the later of its fill and the moment the
//! server began serving statements (`SERVING_SINCE`). What a statement sought
//! since its slot was last emptied is READ, whoever filled it: a reader's own
//! build, the build thread's for a reader that asked, however long it took, or
//! a fold's for a reader that asked with the degree gate shut. A fold's
//! publish over a published table keeps it read or unread as it was. Nothing
//! is past its grace on a server that has not begun serving. Nothing at
//! another rung is taken, and every answer is the same.
//!
//! The use epoch, the reclaim's thresholds, the ceiling that installs a
//! statement's meter (and with it the stamps) and the serving stamp are the
//! process's: every test here sets them under one lock and puts them back. At
//! this scale the hot window is 10 epochs, the least gap 5 and the cap 400.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::counters::RECLAIM_UNREAD_LET_GO;
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{
    Dir, Graph, RECLAIM_HOT_EPOCHS, RECLAIM_PERIOD_MAX, RECLAIM_PERIOD_MIN, RECLAIM_SMALL_FLOOR, ReclaimRung,
    SERVING_NOT_YET, SERVING_SINCE, advance_use_epoch, let_go_of_this_threads_adjacency_tables, note_server_starting,
    note_serving_began, run_query, run_stmt, use_epoch,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

static PROCESS: Mutex<()> = Mutex::new(());

/// The hot window at this scale, in epochs.
const HOT: u32 = 10;
/// The least gap that makes a period, in epochs.
const MIN: u32 = 5;
/// The longest gap that makes a period, in epochs.
const MAX: u32 = 400;
/// Epochs the build thread's stop moves the use epoch on at each look, every
/// 1,024 rows of its walk.
const STEP: u32 = 20;
/// The nodes of the ring fixture.
const NODES: u64 = 300;
/// Epochs past every grace in this file: the largest table here, 3,300
/// entries, rebuilt at the slowest rate a walk here measures, a look every
/// 1,024 rows moving the epoch on 20 times, has a grace of about 320.
const FAR: u32 = 3_000;

/// A governed ceiling with room for every build, the reclaim's floor, hot
/// window and period bounds at this file's scale, and no serving begun; put
/// back when dropped. Taken before a test's graph is made, so the graph is
/// dropped first, under the lock.
struct Governed {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64, u32, u32, u32, u32),
}

impl Governed {
    fn new() -> Governed {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(100_000, Relaxed),
            MEMORY_RSS_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
            RECLAIM_SMALL_FLOOR.swap(1024, Relaxed),
            RECLAIM_HOT_EPOCHS.swap(HOT, Relaxed),
            RECLAIM_PERIOD_MIN.swap(MIN, Relaxed),
            RECLAIM_PERIOD_MAX.swap(MAX, Relaxed),
            SERVING_SINCE.swap(0, Relaxed),
        );
        Governed { _held: held, was }
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
        RECLAIM_SMALL_FLOOR.store(self.was.3, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.4, Relaxed);
        RECLAIM_PERIOD_MIN.store(self.was.5, Relaxed);
        RECLAIM_PERIOD_MAX.store(self.was.6, Relaxed);
        SERVING_SINCE.store(self.was.7, Relaxed);
    }
}

/// One read statement, metered under the governed ceiling: what it seeks is
/// stamped as sought.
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

/// `NODES` `:N` nodes in a ring, each with a `k` of its place, and for each
/// `(type, per)` of `types`, `per` relationships of that type out of each
/// node to the next `per` round the ring: `per` × `NODES` entries in its
/// table. Sealed; a reader asks the build thread for a table, and a table is
/// admitted at its first probe.
fn fixture(types: &[(&str, u64)]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let label = vec!["N".to_string()];
    let none = BTreeMap::new();
    let ids: Vec<u64> = (0..NODES)
        .map(|k| {
            let props = BTreeMap::from([("k".to_string(), Value::Int(k as i64))]);
            g.create_node(&label, &props).expect("node")
        })
        .collect();
    for &(t, per) in types {
        for (i, &src) in ids.iter().enumerate() {
            for j in 1..=per {
                let dst = ids[(i + j as usize) % ids.len()];
                g.create_rel(src, t, dst, &none).expect("relationship");
            }
        }
    }
    g.shared_store().seal();
    g.set_adj_build_on_thread(true);
    g
}

/// A statement's read of the node at `k` 1's `t` neighbours, `per` of them,
/// its answer checked: the same whether the table was kept, let go of, or
/// not built yet. The thread then lets go of the tables its memo holds, as
/// an engine worker standing idle does, so the reclaim finds each table
/// held by its slot alone.
fn read(g: &Graph, t: &str, per: u64) {
    let mut expected: Vec<i64> = (1..=per).map(|j| ((1 + j) % NODES) as i64).collect();
    expected.sort_unstable();
    let rows = run(g, &format!("MATCH (a:N {{k: 1}})-[:{t}]->(b) RETURN b.k ORDER BY b.k"));
    let got: Vec<i64> = rows
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(k)] => *k,
            other => panic!("a row of `{t}` neighbours was {other:?}"),
        })
        .collect();
    assert_eq!(got, expected, "the `{t}` neighbours moved");
    let_go_of_this_threads_adjacency_tables();
}

/// The build thread's turn at the tables asked of it, each look at its stop
/// moving the use epoch on [`STEP`] times: how many tables it built.
fn build_on_thread(g: &Graph) -> usize {
    g.bring_asked_adj_tables_current(&|| {
        epochs(STEP);
        false
    })
    .1
}

/// The build thread's turn at the one walk asked of it, `looks` of its looks
/// at its stop inside the walk each moving the use epoch on [`STEP`] times:
/// how many tables it built. The thread's loop looks at its stop before the
/// walk and again after it, and once more before the degree tables it was
/// asked for; those three looks move nothing, so what the walk built is
/// filled in the epoch its walk ended in, and nothing moves the epoch after
/// it.
fn build_on_thread_looking(g: &Graph, looks: u32) -> usize {
    let seen = std::cell::Cell::new(0u32);
    let built = g
        .bring_asked_adj_tables_current(&|| {
            seen.set(seen.get() + 1);
            if (2..=looks + 1).contains(&seen.get()) {
                epochs(STEP);
            }
            false
        })
        .1;
    assert_eq!(seen.get(), looks + 3, "the fixture: the build thread did not look at its stop {looks} times in its walk");
    built
}

/// A read of the node at `k` 1's `t` neighbours outside any statement: it
/// asks the build thread for the table, and seeks nothing a statement
/// would stamp.
fn ask_outside(g: &Graph, t: &str) {
    let _ = g.adjacent_slim(1, Dir::Out, &g.type_tokens_peek(&[t.to_string()]));
    let_go_of_this_threads_adjacency_tables();
}

/// How many statements asked the build thread for a table while `f` ran.
fn asks(f: impl FnOnce()) -> u64 {
    let ((), trace) = engram_observe::with_trace(f);
    trace.counters().get("graph.adjacency table asked of the build thread").copied().unwrap_or(0)
}

/// The stamp the table out over `t` is published at; `None` when none is.
/// Never builds, and stamps nothing.
fn table_at(g: &Graph, t: &str) -> Option<u64> {
    g.adj_table_parts_for_test(b'O', &g.type_tokens_peek(&[t.to_string()])).map(|p| p.at)
}

/// The stamp the membership of `l` is published at; `None` when none is.
fn members_at(g: &Graph, l: &str) -> Option<u64> {
    g.members_snapshot_for_test(l).map(|(at, _)| at)
}

/// The unread pass asked for everything at both of its rungs.
fn take_all_unread(g: &Graph) -> u64 {
    g.reclaim_unread(ReclaimRung::Adjacency, u64::MAX).structures
        + g.reclaim_unread(ReclaimRung::Memberships, u64::MAX).structures
}

/// WHAT THE WARM BUILT AND NO STATEMENT READ GOES ONCE PAST ITS GRACE, AND
/// NOTHING AT ANOTHER RUNG. The warm builds the ring's tables in both
/// directions and `:N`'s membership for no statement. At
/// once every table and the membership are unread within their grace, and the
/// pass takes none of them; `FAR` epochs on they are past it, and the pass
/// takes each at its rung, the bytes it measured, counted once a structure.
/// It takes nothing at another rung. The next
/// read of a table asks the build thread for it, and answers the same.
#[test]
fn what_the_warm_built_and_no_statement_read_goes_once_past_its_grace() {
    let _governed = Governed::new();
    let g = fixture(&[("X", 1), ("Y", 2)]);
    let _ = g.warm();
    assert!(
        table_at(&g, "X").is_some() && table_at(&g, "Y").is_some() && members_at(&g, "N").is_some(),
        "the fixture: the warm built the tables and the membership"
    );

    let fresh = g.unread_reclaimable();
    assert_eq!(
        (fresh.adjacency, fresh.memberships),
        (0, 0),
        "a structure the warm built was past its grace as soon as it was built: {fresh:?}"
    );
    assert!(
        fresh.in_grace_structures >= 5 && fresh.in_grace > 0,
        "the warm's tables and membership are not unread within their grace: {fresh:?}"
    );
    assert_eq!(take_all_unread(&g), 0, "the unread pass took a structure within its grace");

    epochs(FAR);
    let past = g.unread_reclaimable();
    assert!(past.adjacency > 0 && past.memberships > 0, "the warm's structures are not past their grace: {past:?}");
    assert_eq!((past.in_grace, past.in_grace_structures), (0, 0), "a structure is still within its grace: {past:?}");
    for rung in ReclaimRung::LADDER {
        if !matches!(rung, ReclaimRung::Adjacency | ReclaimRung::Memberships) {
            assert_eq!(past.at(rung), 0, "the unread pass would take at the {rung:?} rung: {past:?}");
            assert_eq!(
                g.reclaim_unread(rung, u64::MAX).structures,
                0,
                "the unread pass took a structure at the {rung:?} rung"
            );
        }
    }

    let let_go = RECLAIM_UNREAD_LET_GO.load(Relaxed);
    let tables = g.reclaim_unread(ReclaimRung::Adjacency, u64::MAX);
    let members = g.reclaim_unread(ReclaimRung::Memberships, u64::MAX);
    assert_eq!(tables.alone, past.adjacency, "the pass took other than the tables it measured: {tables:?}");
    assert_eq!(members.alone, past.memberships, "the pass took other than the memberships it measured: {members:?}");
    assert!(tables.structures >= 4 && members.structures >= 1, "{tables:?} {members:?}");
    assert_eq!(
        RECLAIM_UNREAD_LET_GO.load(Relaxed) - let_go,
        tables.structures + members.structures,
        "the unread let-go was not counted once a structure"
    );
    assert_eq!((table_at(&g, "X"), table_at(&g, "Y"), members_at(&g, "N")), (None, None, None));
    let after = g.unread_reclaimable();
    assert_eq!((after.adjacency, after.memberships, after.in_grace), (0, 0, 0), "{after:?}");

    assert_eq!(asks(|| read(&g, "X", 1)), 1, "the next read of a table the pass took did not ask for it");
    read(&g, "Y", 2);
}

/// A TABLE A STATEMENT READ SINCE THE WARM BUILT IT IS NOT UNREAD. The warm
/// builds the ring's tables and `:N`'s membership; a statement reads the
/// `:X` table, and another scans `:N`, seeking its membership. `FAR` epochs
/// on, both are cold, and the unread pass leaves them to the cold pass: it
/// takes the `:Y` table, which no statement read, and keeps the two.
#[test]
fn a_table_a_statement_read_since_the_warm_built_it_is_not_unread() {
    let _governed = Governed::new();
    let g = fixture(&[("X", 1), ("Y", 2)]);
    let _ = g.warm();
    assert_eq!(asks(|| read(&g, "X", 1)), 0, "the fixture: the warm's :X table served the read");
    assert_eq!(run(&g, "MATCH (n:N) RETURN n.k").len(), NODES as usize, "the scan of :N moved");
    epochs(FAR);
    let taken = take_all_unread(&g);
    assert!(taken >= 1, "the unread pass took nothing");
    assert!(table_at(&g, "X").is_some(), "the unread pass took the :X table, which a statement read since the warm");
    assert!(members_at(&g, "N").is_some(), "the unread pass took :N's membership, which a statement sought");
    assert_eq!(table_at(&g, "Y"), None, "the unread pass kept the :Y table, which no statement read");
    assert_eq!(asks(|| read(&g, "X", 1)), 0, "the :X table was let go of");
}

/// AN UNREAD TABLE'S GRACE IS FIVE TIMES ITS MEASURED REBUILD, NEVER LESS
/// THAN THE HOT WINDOW. A build is a walk of every row of its side, so each
/// table here is its graph's only type. A read outside any statement asks the
/// build thread for each, and nothing seeks them since: the thread fills them
/// for no statement. The `:Y` table first, a walk of 3,000 rows whose stop
/// looks twice, 40 epochs; then the `:X` table, a walk of 300 rows whose stop
/// never looks, so measured at no time, filled in the same epoch; the
/// thread's looks before and after each walk move nothing. The `:X`
/// table is unread within the hot window for 9 epochs and taken at 10; the
/// `:Y` table is kept 150 epochs on, under five times its rebuild, and taken
/// at 250.
#[test]
fn an_unread_tables_grace_is_five_times_its_measured_rebuild_and_never_under_the_hot_window() {
    assert_eq!(engram_graph::HELD_WITHIN_REBUILDS, 5, "the rule this test pins");
    let _governed = Governed::new();
    let gx = fixture(&[("X", 1)]);
    let gy = fixture(&[("Y", 10)]);
    ask_outside(&gy, "Y");
    assert_eq!(build_on_thread_looking(&gy, 2), 1, "the fixture: the build thread built the :Y table");
    ask_outside(&gx, "X");
    assert_eq!(build_on_thread_looking(&gx, 0), 1, "the fixture: the build thread built the :X table");
    assert!(table_at(&gx, "X").is_some() && table_at(&gy, "Y").is_some(), "the fixture: both tables are published");

    epochs(HOT - 1);
    let _ = (take_all_unread(&gx), take_all_unread(&gy));
    assert!(table_at(&gx, "X").is_some(), "a table rebuilt in no time was taken within the hot window");
    epochs(1);
    let _ = (take_all_unread(&gx), take_all_unread(&gy));
    assert_eq!(table_at(&gx, "X"), None, "a table rebuilt in no time, unread a whole hot window, was kept");
    assert!(table_at(&gy, "Y").is_some(), "a table rebuilt in 40 epochs was taken 10 epochs after it was filled");
    epochs(150 - HOT);
    let _ = take_all_unread(&gy);
    assert!(
        table_at(&gy, "Y").is_some(),
        "a table rebuilt in 40 epochs was taken 150 epochs after it was filled, under five times its rebuild"
    );
    epochs(100);
    let _ = take_all_unread(&gy);
    assert_eq!(
        table_at(&gy, "Y"),
        None,
        "a table rebuilt in 40 epochs was kept 250 epochs after it was filled, past five times its rebuild"
    );
    read(&gx, "X", 1);
    read(&gy, "Y", 10);
}

/// THE GRACE OF WHAT WAS BUILT BEFORE SERVING BEGAN RUNS FROM SERVING, AND
/// NOTHING IS PAST IT WHILE A SERVER HAS NOT BEGUN. A start's warm publishes
/// its tables before the listener accepts. Here the warm builds the ring's
/// tables and `FAR` epochs pass. With no server started, the library's case,
/// the grace runs from the fill and they are past it. A server's start puts
/// every one within its grace, however long since its fill. Serving begins:
/// each is within its grace from then, for a hot window less one epoch at
/// least, and the pass takes none. A second listener's start, and a server's
/// start after serving began, do not move the stamp. `FAR` epochs after
/// serving began, the pass takes them.
#[test]
fn the_grace_of_what_was_built_before_serving_began_runs_from_serving() {
    let _governed = Governed::new();
    let g = fixture(&[("X", 1)]);
    let _ = g.warm();
    epochs(FAR);
    let unserved = g.unread_reclaimable();
    assert!(
        unserved.adjacency > 0 && unserved.in_grace == 0,
        "the premise: with no server started the warm's tables are past their grace {FAR} epochs on: {unserved:?}"
    );

    note_server_starting();
    assert_eq!(SERVING_SINCE.load(Relaxed), SERVING_NOT_YET, "a server's start did not mark serving not yet begun");
    let starting = g.unread_reclaimable();
    assert_eq!(
        (starting.adjacency, starting.memberships),
        (0, 0),
        "a structure was past its grace on a server that has not begun serving: {starting:?}"
    );
    assert_eq!(
        starting.in_grace,
        unserved.adjacency + unserved.memberships,
        "what was past its grace is not all within it on a server not yet serving: {starting:?} {unserved:?}"
    );
    assert_eq!(take_all_unread(&g), 0, "the unread pass took a structure before serving began");

    note_serving_began();
    let began = SERVING_SINCE.load(Relaxed);
    assert_eq!(began, use_epoch(), "serving's stamp is not the use epoch it began in");
    let served = g.unread_reclaimable();
    assert_eq!(
        (served.adjacency, served.memberships, served.in_grace),
        (0, 0, starting.in_grace),
        "a structure the warm built before serving began is past its grace as serving begins: {served:?}"
    );
    epochs(HOT - 1);
    assert_eq!(take_all_unread(&g), 0, "the unread pass took a structure within its grace from serving");
    assert!(table_at(&g, "X").is_some(), "the unread pass took the :X table within its grace from serving");

    epochs(1);
    note_serving_began();
    note_server_starting();
    assert_eq!(SERVING_SINCE.load(Relaxed), began, "a later listener's or server's start moved serving's stamp");
    epochs(FAR);
    assert!(take_all_unread(&g) >= 1, "past its grace from serving, nothing unread was taken");
    assert_eq!(table_at(&g, "X"), None, "past its grace from serving, the :X table was kept");
    read(&g, "X", 1);
}

/// A TABLE THE BUILD THREAD BUILT FOR A READER IS READ, HOWEVER LONG THE
/// BUILD TOOK. A reader asks for the `:Y` table; the build thread's walk of
/// 6,000 rows looks five times, 100 epochs, ten hot windows, before it
/// publishes. The reader sought the slot before the fill, so the table is
/// read: `FAR` epochs on, the unread pass leaves it, and the next read is
/// served by it.
#[test]
fn a_table_the_build_thread_built_for_a_reader_is_read_however_long_the_build_took() {
    let _governed = Governed::new();
    let g = fixture(&[("Y", 20)]);
    read(&g, "Y", 20);
    assert_eq!(build_on_thread(&g), 1, "the fixture: the build thread built the :Y table");
    assert!(table_at(&g, "Y").is_some(), "the fixture: the :Y table is published");
    epochs(FAR);
    let unread = g.unread_reclaimable();
    let _ = take_all_unread(&g);
    assert!(
        table_at(&g, "Y").is_some(),
        "the unread pass took a table the build thread built for a reader that asked for it: {unread:?}"
    );
    assert_eq!(asks(|| read(&g, "Y", 20)), 0, "the :Y table was let go of");
}

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-unread-first-{tag}-{}", std::process::id()));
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

/// One write statement in its own transaction, as the Bolt loop runs it.
fn write(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// Every node's neighbourhood out over `t`, read outside any statement: what
/// builds its table when the degree gate admits a build, and asks for it
/// when it does not, sought by no statement either way.
fn slim(g: &Graph, t: &str) {
    let tok = g.type_tokens_peek(&[t.to_string()]);
    for i in 0..400 {
        let _ = g.adjacent_slim(i, Dir::Out, &tok);
    }
}

/// A COMPACTION'S FOLD KEEPS A TABLE READ OR UNREAD AS IT WAS, AND FILLS A
/// SLOT ASKED FOR WITH THE DEGREE GATE SHUT FOR WHOEVER ASKED. On a paged
/// store of 200 `:P` in a ring of each of four types: a statement builds the
/// `:R` table, which is read; a read outside any statement builds the `:S`
/// table, which is unread. With the degree gate shut a statement asks for the
/// `:T` table and a read outside any statement for the `:U` table, and
/// neither is built. A write sealed after them puts the merge's stamp past
/// theirs. The compaction publishes `:R` and `:S` again, over what was
/// published, and builds `:T` and `:U` into their empty slots. `FAR` epochs
/// on, the unread pass takes `:S` and `:U`, which no statement sought, and
/// keeps `:R`, read before the fold, and `:T`, filled for the statement that
/// asked for it, for the cold pass.
#[test]
fn a_fold_keeps_a_table_read_or_unread_and_fills_a_shut_gate_slot_for_whoever_asked() {
    let _governed = Governed::new();
    let dir = TmpDir::new("fold");
    let wal = dir.path().join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    g.set_degree_table_after(0);
    write(&g, "UNWIND range(0, 199) AS i CREATE (:P {id: i})");
    store.seal();
    for (t, by) in [("R", 1), ("S", 3), ("T", 5), ("U", 7)] {
        write(&g, &format!("MATCH (a:P), (b:P) WHERE b.id = (a.id + {by}) % 200 CREATE (a)-[:{t}]->(b)"));
    }
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");

    run(&g, "MATCH (a:P {id: 1})-[:R]->(b) RETURN b.id");
    slim(&g, "S");
    g.set_degree_table_after(u64::MAX);
    run(&g, "MATCH (a:P {id: 1})-[:T]->(b) RETURN b.id");
    slim(&g, "U");
    g.set_degree_table_after(0);
    let_go_of_this_threads_adjacency_tables();
    let (r_was, s_was) = (table_at(&g, "R"), table_at(&g, "S"));
    assert!(r_was.is_some() && s_was.is_some(), "the fixture: the :R and :S tables are built");
    assert_eq!((table_at(&g, "T"), table_at(&g, "U")), (None, None), "the fixture: the :T and :U tables were not built");

    write(&g, "CREATE (:Z {id: 0})");
    store.seal();
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
    assert!(
        table_at(&g, "R") > r_was && table_at(&g, "S") > s_was,
        "the premise: the fold published the :R and :S tables again: {r_was:?} {s_was:?} then {:?} {:?}",
        table_at(&g, "R"),
        table_at(&g, "S")
    );
    assert!(
        table_at(&g, "T").is_some() && table_at(&g, "U").is_some(),
        "the premise: the fold built the :T and :U tables asked for with the degree gate shut"
    );

    epochs(FAR);
    let _ = take_all_unread(&g);
    assert!(table_at(&g, "R").is_some(), "the unread pass took the :R table, read before the fold published it again");
    assert_eq!(table_at(&g, "S"), None, "the unread pass kept the :S table, unread before the fold published it again");
    assert!(
        table_at(&g, "T").is_some(),
        "the unread pass took the :T table, which the fold built for a statement that asked with the gate shut"
    );
    assert_eq!(table_at(&g, "U"), None, "the unread pass kept the :U table, which the fold built for no statement");
    assert_eq!(
        run(&g, "MATCH (a:P {id: 1})-[:S]->(b) RETURN b.id"),
        vec![vec![Value::Int(4)]],
        "the :S neighbours moved after the pass took its table"
    );
}
