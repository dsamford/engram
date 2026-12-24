//! A WRITING statement's MATCH holds only the rows its WHERE keeps.
//!
//! The per-row matcher, the one every writing statement takes, bound every
//! start candidate of a label at once and tested the WHERE only after every
//! row was collected. On 2026-09-27 the stress protocol's reset,
//! `MATCH (m:Message) WHERE m.id >= $base DETACH DELETE m` — a delete of
//! NOTHING, after a read-only workload — held ~29M rows at SF10 and took the
//! server from 49 to 131 GB of resident set, where the kernel OOM-killed it.
//!
//! Pinned by the ROW BUDGET, which counts what a statement holds, so the
//! assertion is exact rather than a memory reading: 50,000 candidates under a
//! 5,000-row budget.
//!
//! Two things keep the statement from holding them, and each is held here:
//!
//! - THE COLUMN FILTER (ledger L-2232, step 2): the start's candidates are
//!   tested from their label's columns before any is read, so a WHERE over
//!   the start that keeps nothing leaves no candidate to bind at all;
//! - THE CHUNKED WALK, where the filter is off or declines: the starts are
//!   carried 4,096 at a time and the WHERE is tested as rows finish. The
//!   same statement on the old order of work (`set_match_start_chunk(0)`)
//!   is refused — the arm that makes the passing one mean something.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const N: i64 = 50_000;
const CHUNKED: &str = "interp.matcher carried its starts in chunks";
const TESTED: &str = "interp.materialising start candidates were tested from their label's columns";
const NOTHING: &str = "MATCH (m:M) WHERE m.id >= 1000000 DETACH DELETE m";

fn run(g: &Graph, q: &str) -> Result<QueryResult, String> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map_err(|e| format!("{e:?}"))
}

fn count(g: &Graph) -> i64 {
    let r = run(g, "MATCH (m:M) RETURN count(m) AS c").expect("count");
    match r.rows[0][0] {
        Value::Int(n) => n,
        ref v => panic!("count answered {v:?}"),
    }
}

/// 50,000 `:M` under a 5,000-row budget.
fn loaded() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        &format!("UNWIND range(0, {}) AS i CREATE (:M {{id: i}})", N - 1),
    )
    .expect("load");
    g.set_row_budget(Some(5_000));
    g
}

/// THE COLUMN FILTER. A WHERE over the start that keeps nothing leaves no
/// candidate to bind: nothing is held, and there is nothing to carry.
#[test]
fn a_where_that_keeps_nothing_leaves_no_candidate_to_bind() {
    let g = loaded();
    let (r, trace) = engram_observe::with_trace(|| run(&g, NOTHING));
    r.expect("a delete of nothing runs under a 5,000-row budget");
    assert_eq!(
        trace.counters().get(TESTED).copied().unwrap_or(0),
        1,
        "the candidates were tested from the label's columns: {:#?}",
        trace.counters()
    );
    assert_eq!(
        trace.counters().get(CHUNKED).copied().unwrap_or(0),
        0,
        "no candidate was left to carry"
    );
    assert_eq!(count(&g), N, "nothing was deleted");

    // Some kept: exactly those are deleted, and they are all it held.
    run(&g, "MATCH (m:M) WHERE m.id >= 49000 DETACH DELETE m")
        .expect("1,000 kept rows fit a 5,000-row budget");
    assert_eq!(count(&g), N - 1_000, "exactly the kept rows were deleted");
}

/// THE CHUNKED WALK, with the column filter off (`--no-writer-column-filter`):
/// the WHERE is tested as rows finish, 4,096 starts at a time.
#[test]
fn a_where_that_keeps_nothing_holds_nothing_under_a_row_budget() {
    let g = loaded();
    g.set_writer_column_filter(false);

    // Tested as rows finish: nothing is held, so nothing is refused — and the
    // 50,000 starts were carried through in chunks, not bound at once.
    let (r, trace) = engram_observe::with_trace(|| run(&g, NOTHING));
    r.expect("a delete of nothing runs under a 5,000-row budget");
    assert_eq!(
        trace.counters().get(CHUNKED).copied().unwrap_or(0),
        (N as u64).div_ceil(4096),
        "the starts were carried 4,096 at a time"
    );
    assert_eq!(trace.counters().get(TESTED).copied().unwrap_or(0), 0, "the premise: the filter is off");
    assert_eq!(count(&g), N, "nothing was deleted");

    // Some kept: exactly those are deleted, and they are all it held.
    run(&g, "MATCH (m:M) WHERE m.id >= 49000 DETACH DELETE m")
        .expect("1,000 kept rows fit a 5,000-row budget");
    assert_eq!(count(&g), N - 1_000, "exactly the kept rows were deleted");

    // The old order of work holds every candidate before the WHERE runs.
    g.set_match_start_chunk(0);
    let (r, trace) = engram_observe::with_trace(|| run(&g, NOTHING));
    let err = r.expect_err("49,000 rows held against a 5,000-row budget must refuse");
    assert!(
        err.contains("row budget"),
        "the refusal names the budget: {err}"
    );
    assert_eq!(
        trace.counters().get(CHUNKED).copied().unwrap_or(0),
        0,
        "chunk 0 binds every start at once"
    );
    assert_eq!(count(&g), N - 1_000, "a refused statement deleted nothing");
}
