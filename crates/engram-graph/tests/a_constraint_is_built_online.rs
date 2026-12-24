#![allow(non_snake_case)]
//! `CREATE CONSTRAINT` builds ONLINE (the remediation plan's A8): enforced
//! from a first short transaction, the existing population checked and marked
//! in short batches of its own, then declared built. No step holds the whole
//! population in one transaction, so writes that race the build conflict with
//! at most one batch, and the build finishes.
//!
//! What is held here:
//!
//! * under a concurrent writer the build converges, and what it built holds:
//!   every row marked, no duplicate, every kind of duplicate refused after;
//! * a violation in a LATE batch — after earlier batches committed — fails
//!   the statement and leaves no constraint behind;
//! * a server stopped between batches leaves the constraint enforced and
//!   building, and the boot resume finishes it — or drops it, when the
//!   population violates it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::with_crash_at;
use engram_store::Store;

fn try_run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

fn run(g: &Graph, src: &str) -> QueryResult {
    try_run(g, src, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    }
}

fn count(g: &Graph, src: &str) -> i64 {
    int(&run(g, src).rows[0][0])
}

/// `n` nodes `:P {id: 0..n, name}` — more than two build batches' worth.
fn load(g: &Graph, n: i64) {
    run(g, &format!("UNWIND range(0, {}) AS i CREATE (:P {{id: i, name: 'p' + toString(i)}})", n - 1));
}

const DDL: &str = "CREATE CONSTRAINT p_id FOR (p:P) REQUIRE p.id IS UNIQUE";

fn constraints(g: &Graph) -> i64 {
    run(g, "SHOW CONSTRAINTS").rows.len() as i64
}

fn refused(g: &Graph, src: &str) -> bool {
    matches!(
        try_run(g, src, BTreeMap::new()),
        Err(RunError::Graph(GraphError::ConstraintViolation(_)))
    )
}

#[test]
fn a_build_raced_by_a_writer_converges_and_holds() {
    const N: i64 = 4_000;
    // A BUDGET, not a stop flag alone: the writer stops when the build has
    // finished or after this many operations, whichever is first, so the
    // test's cost is bounded however the machine schedules the two.
    const WRITES: i64 = 3_000;
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    load(&g, N);

    let started = AtomicBool::new(false);
    let building = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    let during = AtomicU64::new(0);
    std::thread::scope(|s| {
        s.spawn(|| {
            // Creates of fresh ids, and moves of existing rows to fresh ids:
            // the moves write rows the build's batches read, so they race it.
            // Nothing here duplicates, so the build must succeed.
            for k in 0..WRITES {
                if finished.load(Ordering::Acquire) {
                    break;
                }
                let src = if k % 2 == 0 {
                    format!("CREATE (:P {{id: {}, name: 'new'}})", 1_000_000 + k)
                } else {
                    format!("MATCH (p:P {{id: {k}}}) SET p.id = {}", 2_000_000 + k)
                };
                if try_run(&g, &src, BTreeMap::new()).is_ok() {
                    started.store(true, Ordering::Release);
                    if building.load(Ordering::Acquire) {
                        during.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        // The build starts once the writer is running, so the two overlap on
        // any scheduler rather than whenever this one happens to allow.
        while !started.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        building.store(true, Ordering::Release);
        let r = try_run(&g, DDL, BTreeMap::new());
        building.store(false, Ordering::Release);
        finished.store(true, Ordering::Release);
        r.expect("the build converges under a concurrent writer");
    });
    // THE VACUITY GUARD: the writer committed while the constraint was
    // building, or this tested a quiet graph.
    assert!(during.load(Ordering::Relaxed) > 0, "no write overlapped the build");

    assert_eq!(constraints(&g), 1);
    assert!(g.verify_constraint_markers().expect("fsck").is_empty(), "every row is marked");
    assert_eq!(
        count(&g, "MATCH (p:P) RETURN count(DISTINCT p.id)"),
        count(&g, "MATCH (p:P) RETURN count(p)"),
        "no duplicate got in"
    );
    // Refused: an original the writer never touched, a row it created, a row
    // it moved (at its new value).
    assert!(refused(&g, &format!("CREATE (:P {{id: {}}})", N - 1)));
    let created = count(&g, "MATCH (p:P) WHERE p.id >= 1000000 AND p.id < 2000000 RETURN min(p.id)");
    assert!(refused(&g, &format!("CREATE (:P {{id: {created}}})")));
    let moved = count(&g, "MATCH (p:P) WHERE p.id >= 2000000 RETURN min(p.id)");
    assert!(refused(&g, &format!("CREATE (:P {{id: {moved}}})")));
    // And a moved row's OLD value is free again.
    run(&g, &format!("CREATE (:P {{id: {}}})", moved - 2_000_000));
}

#[test]
fn a_duplicate_in_a_late_batch_fails_the_build_and_leaves_nothing() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    load(&g, 3_000);
    // Two rows share an id, both past the first two batches.
    run(&g, "MATCH (p:P {id: 2999}) SET p.id = 2500");
    let e = try_run(&g, DDL, BTreeMap::new()).expect_err("the population violates it");
    let RunError::Graph(GraphError::ConstraintViolation(why)) = e else {
        panic!("{e:?}");
    };
    assert!(why.contains("existing duplicate `id` blocks `p_id`"), "{why}");
    // The constraint never existed: not listed, not enforced.
    assert_eq!(constraints(&g), 0);
    run(&g, "CREATE (:P {id: 5})");
    // Clean the data, and the same statement builds.
    run(&g, "MATCH (p:P {id: 5}) WHERE p.name IS NULL DELETE p");
    run(&g, "MATCH (p:P {id: 2500}) WHERE p.name = 'p2999' DELETE p");
    run(&g, DDL);
    assert_eq!(constraints(&g), 1);
    assert!(refused(&g, "CREATE (:P {id: 5})"));
    assert!(g.verify_constraint_markers().expect("fsck").is_empty());
}

#[test]
fn a_missing_required_property_in_a_late_batch_fails_the_build() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    load(&g, 3_000);
    run(&g, "MATCH (p:P {id: 2800}) REMOVE p.name");
    let e = try_run(&g, "CREATE CONSTRAINT p_name FOR (p:P) REQUIRE p.name IS NOT NULL", BTreeMap::new())
        .expect_err("a row lacks it");
    let RunError::Graph(GraphError::ConstraintViolation(why)) = e else {
        panic!("{e:?}");
    };
    assert!(why.contains("lacks `name` required by `p_name`"), "{why}");
    assert_eq!(constraints(&g), 0);
    run(&g, "CREATE (:P {id: -1})");
}

struct TmpWal(PathBuf);

impl TmpWal {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-online-constraint-{tag}-{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&p);
        TmpWal(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpWal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Load, then start the build and stop the process after its first batch.
fn stopped_mid_build(wal: &Path, setup: &str) {
    let g = Graph::new(Store::open_wal(wal).expect("open"), Realm(1), Namespace(1));
    load(&g, 3_000);
    if !setup.is_empty() {
        run(&g, setup);
    }
    let crashed = with_crash_at("graph.constraint build between batches", || {
        try_run(&g, DDL, BTreeMap::new())
    });
    assert!(crashed.is_err(), "the crash point must fire");
}

#[test]
fn a_build_stopped_between_batches_is_enforced_and_finished_at_boot() {
    let wal = TmpWal::new("resume");
    stopped_mid_build(wal.path(), "");
    let g = Graph::new(Store::open_wal(wal.path()).expect("reopen"), Realm(1), Namespace(1));
    // Declared and ENFORCED already: the first batch's rows are marked.
    assert_eq!(constraints(&g), 1);
    assert!(refused(&g, "CREATE (:P {id: 10})"));
    let lines = g.resume_constraint_builds().expect("resume");
    assert_eq!(lines, ["`p_id` finished building"]);
    assert!(g.verify_constraint_markers().expect("fsck").is_empty());
    assert!(refused(&g, "CREATE (:P {id: 2999})"), "a row past the first batch");
    // Idempotent: nothing is left building.
    assert!(g.resume_constraint_builds().expect("resume").is_empty());
}

#[test]
fn a_stopped_build_over_violating_data_is_dropped_at_boot() {
    let wal = TmpWal::new("resume-bad");
    stopped_mid_build(wal.path(), "MATCH (p:P {id: 2999}) SET p.id = 2500");
    let g = Graph::new(Store::open_wal(wal.path()).expect("reopen"), Realm(1), Namespace(1));
    assert_eq!(constraints(&g), 1);
    let lines = g.resume_constraint_builds().expect("resume");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("`p_id` could not be built and was dropped"), "{lines:?}");
    assert!(lines[0].contains("existing duplicate `id`"), "{lines:?}");
    assert_eq!(constraints(&g), 0);
    run(&g, "CREATE (:P {id: 10})");
}
