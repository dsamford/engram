#![allow(clippy::disallowed_methods)]
//! A statement past its share of what the server allows statements while it
//! is short of memory is refused by name, and the server answers the next
//! (ledger L-2056).
//!
//! The memory governor bounded the structures the engine holds and the
//! admission of new statements; a statement already running was never
//! looked at. On a loaded server (rc.327) memory rose from where new statements
//! were refused past the pod's limit in 14 s, and when the statements
//! running ended it fell by 11.6 GB in 3 s: their working memory, which no
//! figure counted and nothing bounded. A collect inside one group grew past
//! every row bound uncounted.
//!
//! Now each statement carries a meter, and every place that materialises
//! charges it: rows, groups, buffered sorts, collected values. The server
//! publishes the pool statements may hold, and a statement past its share
//! is refused at its next sizing with a transient error naming its own
//! figure alone.
//!
//! The ceiling, the pool and the share floor are the process's, so every
//! test here sets them under one lock and puts them back.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{GATHERINGS_GIVEN_UP_AT_SHARE, STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with a statement pool and share floor, put back when
/// dropped.
struct Pool {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Pool {
    /// A ceiling governed, a pool of `pool` bytes (0 bounds nothing), and a
    /// share floor of `floor` bytes.
    fn of(pool: u64, floor: u64) -> Pool {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(floor, Relaxed),
        );
        Pool { _held: held, was }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    run_with(g, src, BTreeMap::new())
}

/// A COLLECT PAST ITS SHARE IS REFUSED BY NAME. Three hundred thousand
/// integers collected into one group's list, against a share of one MiB:
/// refused as statement memory, a transient refusal, and the next statement
/// is answered.
#[test]
fn a_collect_past_its_share_is_refused_by_name_and_the_next_statement_is_answered() {
    let g = graph();
    let _pool = Pool::of(MIB, MIB);
    let refused = run(&g, "UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n");
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a collect of 300,000 values past a share of 1 MiB was not refused by name: {refused:?}"
    );
    let next = run(&g, "RETURN 1 AS x").expect("the next statement is answered");
    assert_eq!(next.rows, vec![vec![Value::Int(1)]]);
}

/// The nodes of `label` in `g`.
fn count_of(g: &Graph, label: &str) -> Value {
    let r = run(g, &format!("MATCH (n:{label}) RETURN count(n) AS n")).expect("a count is answered");
    r.rows[0][0].clone()
}

/// A WRITE THAT PUBLISHES AS IT RUNS IS REFUSED PAST ITS SHARE BEFORE ITS
/// FIRST WRITE, AND NOT AFTER IT (ledger L-2056's review). With no
/// transaction around it — serialisable autocommit off, as `--bulk-ingest`
/// sets it, or an embedding's direct write — each write publishes as it
/// runs, so no stop for memory takes it; its share of the pool still bounds
/// it while nothing it wrote has taken effect. A collect past its share
/// before the CREATE is refused by name and writes nothing; one after the
/// statement's first write stands, as its writes do, and is answered.
#[test]
fn a_write_that_publishes_as_it_runs_is_refused_past_its_share_before_its_first_write_and_not_after() {
    let g = graph();
    let _pool = Pool::of(MIB, MIB);
    let refused = run(&g, "UNWIND range(1, 300000) AS i WITH collect(i) AS l CREATE (:X {n: size(l)})");
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a write with no transaction around it, past a share of 1 MiB before its first write, was not refused \
         by name: {refused:?}"
    );
    assert_eq!(count_of(&g, "X"), Value::Int(0), "a statement refused before its first write wrote");
    let after = run(&g, "CREATE (:Y) WITH 1 AS one UNWIND range(1, 300000) AS i WITH collect(i) AS l RETURN size(l) AS n");
    let after = after.expect("a statement past its share once its first write was published is answered");
    assert_eq!(after.rows, vec![vec![Value::Int(300_000)]]);
    assert_eq!(count_of(&g, "Y"), Value::Int(1), "its write stands, once");
}

/// AN ORDER BY PAST ITS SHARE IS REFUSED BY NAME: a sort buffers every row
/// it orders.
#[test]
fn an_order_by_past_its_share_is_refused_by_name() {
    let g = graph();
    let _pool = Pool::of(MIB, MIB);
    let refused = run(&g, "UNWIND range(1, 300000) AS i RETURN i ORDER BY i DESC");
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "an ORDER BY over 300,000 rows past a share of 1 MiB was not refused by name: {refused:?}"
    );
}

/// THE REFUSAL NAMES ONLY THE STATEMENT'S OWN FIGURE (M38): the pool, the
/// share and how many realms or statements divide it are every tenant's,
/// and go to the operator's line.
#[test]
fn the_refusal_names_only_the_statements_own_figure() {
    let g = graph();
    let _pool = Pool::of(7 * MIB, MIB);
    let Err(e) = run(&g, "UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n") else {
        panic!("the fixture: the statement is refused");
    };
    let RunError::StatementMemory { held_mb } = &e else {
        panic!("refused as other than statement memory: {e:?}");
    };
    let told = e.to_string();
    assert!(told.contains(&format!("held {held_mb} MB")), "the refusal does not name its own figure: {told}");
    for theirs in ["pool", "share", "realm", "7 MB", "ceiling"] {
        assert!(!told.contains(theirs), "the refusal told the client {theirs:?}: {told}");
    }
}

/// THE METER TRACKS A KNOWN MATERIALISATION. Ten thousand strings of a
/// KiB, collected: the statement's meter peaks within a quarter of what
/// they hold. Each is the number followed by the KiB, built at its length:
/// the KiB followed by the number would be a KiB string grown by a few
/// bytes, which doubles what it holds, and the meter counts what is held.
#[test]
fn the_meter_tracks_a_known_materialisation() {
    let g = graph();
    let _pool = Pool::of(0, 64 * MIB);
    let mut params = BTreeMap::new();
    params.insert("s".to_string(), Value::Str("x".repeat(1024)));
    let r = run_with(&g, "UNWIND range(1, 10000) AS i RETURN size(collect(toString(i) + $s)) AS n", params)
        .expect("a pool of 0 bounds nothing");
    assert_eq!(r.rows, vec![vec![Value::Int(10_000)]]);
    let known = 10_000u64 * 1024;
    let peak = last_statement_peak();
    assert!(
        peak.abs_diff(known) <= known / 4,
        "the meter peaked at {peak} bytes for {known} bytes of strings collected"
    );
}

/// A KIND STOPPED THREE TIMES IN A MINUTE IS REFUSED IN ITS OWN REALM ALONE
/// (ledger L-2056): the server publishes the kinds its reclaim stopped three
/// times in a minute, each by its realm and the adapter's key of its
/// principal and text, and a statement of one is refused at its start, by
/// name, and nothing is run. The same key in another realm, and another key
/// in the same one, run.
#[test]
fn a_kind_stopped_three_times_in_a_minute_is_refused_in_its_own_realm_alone() {
    use engram_graph::stmt_memory::{set_stormed, with_storm_key};
    let _pool = Pool::of(0, 64 * MIB);
    let key = 0xfa3d_6243_70ca_ebed;
    set_stormed([(1u32, key)].into_iter().collect());
    let one = Graph::new(Store::new(), Realm(1), Namespace(1));
    let two = Graph::new(Store::new(), Realm(2), Namespace(1));
    let refused = with_storm_key(key, || run(&one, "RETURN 1 AS x"));
    let elsewhere = with_storm_key(key, || run(&two, "RETURN 1 AS x"));
    let other = with_storm_key(key ^ 1, || run(&one, "RETURN 1 AS x"));
    set_stormed(std::collections::BTreeSet::new());
    assert!(matches!(refused, Err(RunError::StoppedTooOften)), "{refused:?}");
    assert!(elsewhere.is_ok(), "another realm's statement of the same kind was refused: {elsewhere:?}");
    assert!(other.is_ok(), "another kind in the same realm was refused: {other:?}");
}

/// A LIST AN EXPRESSION BUILDS PAST ITS SHARE IS REFUSED BY NAME (ledger
/// L-2056's review). `range()` builds two million values inside one
/// evaluation, which `size()` reads and lets go of: no row holds them, so
/// no checkpoint counted them, and the expression's own allowance is the
/// row budget's count, not the server's memory. The evaluator now tells the
/// statement's meter what its lists hold as they grow, and the statement is
/// refused before `range()` builds what it was told.
#[test]
fn a_list_an_expression_builds_past_its_share_is_refused_by_name() {
    let g = graph();
    let _pool = Pool::of(MIB, MIB);
    let refused = run(&g, "RETURN size(range(1, 2000000)) AS n");
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a list of two million values past a share of 1 MiB was not refused by name: {refused:?}"
    );
    let next = run(&g, "RETURN size(range(1, 100)) AS n").expect("the next statement is answered");
    assert_eq!(next.rows, vec![vec![Value::Int(100)]]);
}

/// A HASH JOIN'S SIDES AND THE TABLE IT HASHES ONE INTO ARE CHARGED (ledger
/// L-2056's review). The SNB IC5 shape, two MATCHes sharing a member and its
/// forum, joined by the columnar pipeline: twenty thousand forums, each with
/// a member and a post its member did not write, so both sides hold twenty
/// thousand rows and nothing matches: the join emits no row. Its sides were
/// charged only while each was built, and the table it hashed one into not
/// at all: the statement held both and the table unbounded by its share.
/// Now it is refused by name; with no pool it is answered, and the join is
/// what ran.
#[test]
fn a_hash_joins_sides_and_table_are_charged_to_its_statement() {
    let g = graph();
    g.set_columnar_scans(true);
    {
        let _pool = Pool::of(0, 64 * MIB);
        let q = "UNWIND range(1, 20000) AS i CREATE (:Person {id: i})<-[:HAS_MEMBER]-(:Forum {id: i})\
                 -[:CONTAINER_OF]->(:Post {id: i})-[:HAS_CREATOR]->(:Person {id: 100000 + i})";
        run(&g, q).unwrap_or_else(|e| panic!("the fixture: {e}"));
    }
    let join = "MATCH (friend:Person)<-[:HAS_MEMBER]-(forum:Forum) \
                MATCH (forum)-[:CONTAINER_OF]->(post)-[:HAS_CREATOR]->(friend) \
                RETURN forum.id AS id, count(post) AS c ORDER BY c DESC, id ASC";
    let (answered, trace) = engram_observe::with_trace(|| {
        let _pool = Pool::of(0, 64 * MIB);
        run(&g, join)
    });
    assert_eq!(answered.expect("with no pool the join is answered").rows, Vec::<Vec<Value>>::new());
    assert_eq!(
        trace.counters().get("interp.pipeline join runs").copied(),
        Some(1),
        "the fixture: the hash join did not run"
    );
    let _pool = Pool::of(MIB, MIB);
    let refused = run(&g, join);
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a hash join holding two sides of 20,000 rows and a table of one, past a share of 1 MiB, was not refused \
         by name: {refused:?}"
    );
}

/// AN ALGORITHM'S WORKING SET IS CHARGED TO ITS STATEMENT (ledger L-2056's
/// review). PageRank over sixty thousand nodes holds its projection's
/// arrays and two scores a node, and its `stats` mode answers one row: the
/// rows' checkpoint saw nothing of it, and nothing else did. Now the
/// statement is refused by name past its share, before the kernel runs.
#[test]
fn an_algorithms_working_set_is_charged_to_its_statement() {
    let g = graph();
    {
        let _pool = Pool::of(0, 64 * MIB);
        run(&g, "UNWIND range(1, 30000) AS i CREATE (:N {k: 2 * i})-[:R]->(:N {k: 2 * i + 1})").expect("the fixture");
    }
    let pagerank = "CALL engram.algo.pagerank.stats({nodeLabels: ['N'], relationshipTypes: ['R']}) \
                    YIELD nodeCount RETURN nodeCount";
    {
        let _pool = Pool::of(0, 64 * MIB);
        let answered = run(&g, pagerank).expect("with no pool the algorithm is answered");
        assert_eq!(answered.rows, vec![vec![Value::Int(60_000)]]);
        // A projection the graph kept is the graph's, and not charged to who reads it: after a
        // commit the next run builds its own.
        run(&g, "CREATE (:Other)").expect("a commit");
    }
    let _pool = Pool::of(MIB, MIB);
    let refused = run(&g, pagerank);
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "PageRank over 60,000 nodes past a share of 1 MiB was not refused by name: {refused:?}"
    );
}

/// A label-wide needle sweep (build 1032's), over
/// two text properties of every bramble of its label, with its `LIMIT 1`
/// taken off: kept to hold that a sweep no LIMIT bounds gives up near its
/// share and is answered. With its LIMIT it streams and is answered
/// (`a_limit_bounded_contains_sweep_over_large_text_streams_under_a_small_share`).
const SWEEP: &str = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                     coalesce(e.context, '') CONTAINS n OR coalesce(e.results, '') CONTAINS n) RETURN \
                     e.chestnut_crest AS id, e.status AS status";

/// The sweep's parameters: a status every bramble has, and a needle none
/// of their texts holds, so the sweep reads every one of them.
fn sweep_params() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("live".to_string(), Value::List(vec![Value::Str("live".into())].into()));
    p.insert("needles".to_string(), Value::List(vec![Value::Str("a-needle-no-text-holds".into())].into()));
    p
}

/// The gatherings given up at their statement's share, on every road
/// (ledger L-2636).
fn given_up_at_share() -> u64 {
    GATHERINGS_GIVEN_UP_AT_SHARE.iter().map(|n| n.load(Relaxed)).sum()
}

/// A LABEL-WIDE CONTAINS SWEEP OVER LARGE TEXT GIVES UP NEAR ITS SHARE AND
/// IS ANSWERED (ledgers L-2056, L-2636), when no LIMIT bounds it: a LIMIT's
/// sweep streams its texts a window at a time (ledger L-2126,
/// `a_limit_bounded_contains_sweep_over_large_text_streams_under_a_small_share`).
/// The columns of its two text properties are charged as they are read, so
/// its walk reaches no further than its share: past it, with the pool full,
/// the walk gives up there, once, and the general path answers. Four hundred
/// brambles with two texts of 64 KiB each, about 51 MB of them, swept under
/// a share of 8 MiB: answered, nothing found, its meter's peak within a few
/// mebibytes of the share; and answered the same with a share it fits.
#[test]
fn a_contains_sweep_over_large_text_gives_up_near_its_share_and_is_answered() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("t".to_string(), Value::Str("x".repeat(64 << 10)));
        run_with(
            &g,
            "UNWIND range(1, 400) AS i CREATE (:Bramble {chestnut_crest: i, status: 'live', context: $t + \
             toString(i), results: toString(i) + $t})",
            params,
        )
        .expect("the fixture's brambles");
    }
    let share = 8 * MIB;
    let (swept, peak, given_up) = {
        let _pool = Pool::of(share, share);
        let before = given_up_at_share();
        let r = run_with(&g, SWEEP, sweep_params());
        (r, last_statement_peak(), given_up_at_share() - before)
    };
    let swept = swept.unwrap_or_else(|e| panic!("a sweep over 51 MB of text was refused under a share of 8 MiB: {e}"));
    assert_eq!(swept.rows, Vec::<Vec<Value>>::new(), "the sweep found what no text holds");
    assert!(
        peak + 2 * MIB >= share && peak <= share + 4 * MIB,
        "the sweep held {} MiB by its meter, against a share of {} MiB: not near its share",
        peak / MIB,
        share / MIB
    );
    assert_eq!(given_up, 1, "the sweep's gathering past its share gave up {given_up} times, not once");
    let fits = {
        let _pool = Pool::of(1 << 34, 1 << 34);
        run_with(&g, SWEEP, sweep_params())
    };
    assert_eq!(fits.expect("the sweep under a share it fits").rows, Vec::<Vec<Value>>::new());
}

/// The sweep over three text properties of every bramble, with no LIMIT:
/// a LIMIT's sweep streams its columns a window at a time (ledger L-2126).
const SWEEP3: &str = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                      coalesce(e.context, '') CONTAINS n OR coalesce(e.results, '') CONTAINS n OR \
                      coalesce(e.notes, '') CONTAINS n) RETURN e.chestnut_crest AS id, e.status AS status";

/// A SWEEP WHOSE COLUMNS ARE EACH UNDER ITS SHARE AND TOGETHER PAST IT GIVES
/// UP NEAR ITS SHARE AND IS ANSWERED (the post-RC 3o review of ledger L-2056,
/// and ledger L-2636). Each column read charged its own column alone and gave
/// that back as it returned, and the walk charged its columns only once
/// every one was read: each read's look saw a meter holding none of the
/// columns before it, so a walk of several text columns each under the share
/// held about as many shares before anything stopped it. Two hundred
/// brambles with three texts of 64 KiB each, about 13 MB a column — read
/// whole, a column holds about twice that while its read runs, under a share
/// of 32 MiB — and the three together past the share. Sealed and compacted,
/// as a served store's rows are once its tail has spilled: a read of the
/// write tail holds the span's whole records while it reads one column of
/// them. Answered, nothing found, its meter's peak within a mebibyte and a
/// value or so of the share, its walk given up there once.
#[test]
fn a_sweep_whose_columns_are_each_under_its_share_and_together_past_it_gives_up_near_its_share_and_is_answered() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("t".to_string(), Value::Str("x".repeat(64 << 10)));
        run_with(
            &g,
            "UNWIND range(1, 200) AS i CREATE (:Bramble {chestnut_crest: i, status: 'live', context: $t + \
             toString(i), results: toString(i) + $t, notes: 'n' + toString(i) + $t})",
            params,
        )
        .expect("the fixture's brambles");
    }
    store.seal();
    let _ = store.compact();
    let share = 32 * MIB;
    let (swept, peak, trace, given_up) = {
        let _pool = Pool::of(share, share);
        let before = given_up_at_share();
        let (r, trace) = engram_observe::with_trace(|| run_with(&g, SWEEP3, sweep_params()));
        (r, last_statement_peak(), trace, given_up_at_share() - before)
    };
    let swept = swept.unwrap_or_else(|e| {
        panic!("a sweep over three columns of 13 MB each, past a share of 32 MiB together, was refused: {e}")
    });
    assert_eq!(swept.rows, Vec::<Vec<Value>>::new(), "the sweep found what no text holds");
    assert_eq!(given_up, 1, "the sweep's gathering past its share gave up {given_up} times, not once");
    // The first column read whole, under the share, as each column alone is.
    let declined = trace
        .counters()
        .get("graph.a column read past its statement's share declined to its per-member read")
        .copied()
        .unwrap_or(0);
    assert!(declined < 3, "the fixture: every column read declined alone, each past the share by itself");
    assert!(
        peak <= share + 3 * MIB / 2,
        "the sweep held {} MiB by its meter, against a share of {} MiB: each column read saw none of the columns \
         before it on the meter",
        peak / MIB,
        share / MIB
    );
}

/// An application's two needle sweeps, each
/// bounded by a LIMIT of one.
const LIVE_SWEEP: &str = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                          coalesce(e.context, '') CONTAINS n OR coalesce(e.results, '') CONTAINS n) RETURN \
                          e.chestnut_crest AS id, e.status AS status LIMIT 1";
const FAILED_SWEEP: &str = "MATCH (e:Bramble) WHERE e.status = 'failed' AND toString(coalesce(e.updated_at, \
                            e.started_at, '')) >= $since AND any(n IN $needles WHERE coalesce(e.context, '') CONTAINS \
                            n OR coalesce(e.results, '') CONTAINS n) RETURN e.chestnut_crest AS id, e.status AS status \
                            LIMIT 1";
/// The sweep with each CONTAINS a conjunct of its own, the shape the
/// columnar projection takes.
const PLAIN_SWEEP: &str = "MATCH (e:Bramble) WHERE e.status IN $live AND (e.context CONTAINS $needle OR \
                           e.results CONTAINS $needle) RETURN e.chestnut_crest AS id, e.status AS status LIMIT 1";

/// A LIMIT-BOUNDED CONTAINS SWEEP OVER LARGE TEXT STREAMS ITS TEXTS UNDER A
/// SMALL SHARE (ledger L-2126). On a loaded server (2026-11-04) the
/// application's `Bramble` needle sweeps, each with a LIMIT of one,
/// were refused holding 3.5 to 3.6 GB: the projection read both text columns
/// over every bramble before it judged one, where Neo4j's pipelined scan
/// holds one record and stops at its limit. Four hundred brambles with two
/// texts of 64 KiB each, about 51 MB, a fifth of them failed: under a share
/// of 8 MiB each sweep answers what it answers with no share — a needle no
/// text holds read through every bramble, and one a single text holds —
/// and its meter's peak stays within a few windows of 2 MiB.
#[test]
fn a_limit_bounded_contains_sweep_over_large_text_streams_under_a_small_share() {
    let g = graph();
    // Nothing kept: each sweep reads its columns as the first statement over
    // the label does, the one with no share included.
    g.set_prop_column_budget(0);
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("t".to_string(), Value::Str("x".repeat(64 << 10)));
        run_with(
            &g,
            "UNWIND range(1, 400) AS i CREATE (:Bramble {chestnut_crest: i, status: CASE WHEN i % 5 = 0 \
             THEN 'failed' ELSE 'live' END, updated_at: '2026-11-04T0' + toString(i % 10), context: $t + 'x' + \
             toString(i) + 'y', results: toString(i) + $t})",
            params,
        )
        .expect("the fixture's brambles");
    }
    let params_with = |needle: &str| {
        let mut p = BTreeMap::new();
        p.insert("live".to_string(), Value::List(vec![Value::Str("live".into())].into()));
        p.insert("since".to_string(), Value::Str("2026-11-04T05".into()));
        p.insert("needles".to_string(), Value::List(vec![Value::Str(needle.into())].into()));
        p.insert("needle".to_string(), Value::Str(needle.into()));
        p
    };
    let share = 8 * MIB;
    for (sweep, needle, answer) in [
        (LIVE_SWEEP, "a-needle-no-text-holds", None),
        (LIVE_SWEEP, "x123y", Some(123)),
        (FAILED_SWEEP, "a-needle-no-text-holds", None),
        (FAILED_SWEEP, "x395y", Some(395)),
        (PLAIN_SWEEP, "a-needle-no-text-holds", None),
        (PLAIN_SWEEP, "x7y", Some(7)),
    ] {
        let unbounded = {
            let _pool = Pool::of(0, 64 * MIB);
            run_with(&g, sweep, params_with(needle)).expect("the sweep with no share")
        };
        let expected: Vec<Vec<Value>> = answer
            .map(|i| {
                let status = if i % 5 == 0 { "failed" } else { "live" };
                vec![Value::Int(i), Value::Str(status.into())]
            })
            .into_iter()
            .collect();
        assert_eq!(unbounded.rows, expected, "the fixture: the sweep with no share (needle {needle})");
        let (answered, peak, trace) = {
            let _pool = Pool::of(share, share);
            let (r, trace) = engram_observe::with_trace(|| run_with(&g, sweep, params_with(needle)));
            (r, last_statement_peak(), trace)
        };
        let streamed = [
            "interp.seed driven a member at a time: its filter's columns are too wide to hold",
            "interp.seed driven a member at a time over what its filter kept: its starts' columns are too wide to hold",
            // Or the filter kept so few that their texts fit the share: the
            // sweep of what failed since a date keeps forty (ledger L-2284),
            // and the meter's peak below is what holds it.
            "interp.seed column filter left a conjunct it does not take to the WHERE",
            "interp.seed column filter declined for a limit: its columns are too wide to hold",
            "interp.columnar projection streamed its capped filter a window at a time",
        ]
        .iter()
        .any(|c| trace.counters().get(*c).copied().unwrap_or(0) > 0);
        assert!(streamed, "the sweep read its label's texts whole (needle {needle}): {sweep}");
        let answered = answered.unwrap_or_else(|e| {
            panic!(
                "a sweep a LIMIT bounds, over 51 MB of text, was refused under a share of 8 MiB (needle {needle}): {e}"
            )
        });
        assert_eq!(answered.rows, expected, "the streamed sweep answered other rows (needle {needle})");
        assert!(
            peak <= 6 * MIB,
            "the sweep a LIMIT bounds held {} MiB by its meter (needle {needle}): it held its texts whole",
            peak / MIB
        );
    }
}

/// WHAT A SEEK KEEPS OF A LIMIT-BOUNDED SWEEP IS DRIVEN IN ID ORDER, EACH
/// START ONCE (ledger L-2284). Six hundred brambles with two texts of 64
/// KiB, `status` declared; a fifth of them running and a fifth waiting, the
/// two interleaved. With the filter by conjunct the seed is what the index
/// names for `e.status IN $live`, and the list names the later value first
/// and one value twice; their texts are past a share of 8 MiB, so they are
/// driven a member at a time. The probe answers ascending and once each
/// whatever the list's order (`Graph::index_probe_in_scoped` sorts what it
/// gathers, as the prefix, range and trigram probes do), and the drive
/// sorts for the one answer that is not so: a composite's, inside a
/// transaction that has written. Held here end to end, on both arms: the
/// first of two matches is the walk's, and every match is one row.
#[test]
fn what_a_seek_keeps_of_a_limit_bounded_sweep_is_driven_in_id_order_each_start_once() {
    let build = |by_conjunct: bool| {
        let g = graph();
        g.set_prop_column_budget(0);
        g.set_seed_filter_by_conjunct(by_conjunct);
        run(&g, "CREATE INDEX bramble_status FOR (e:Bramble) ON (e.status)").expect("the index");
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("t".to_string(), Value::Str("x".repeat(64 << 10)));
        run_with(
            &g,
            "UNWIND range(1, 600) AS i CREATE (:Bramble {chestnut_crest: i, status: CASE WHEN i % 5 = 1 \
             THEN 'running' WHEN i % 5 = 3 THEN 'waiting' ELSE 'done' END, context: $t + 'c' + toString(i) + 'e', \
             results: toString(i) + $t})",
            params,
        )
        .expect("the fixture's brambles");
        g
    };
    let params_with = |needles: &[&str]| {
        let list = |xs: &[&str]| Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into());
        let mut p = BTreeMap::new();
        // The later value first, and one of them twice.
        p.insert("live".to_string(), list(&["waiting", "running", "waiting"]));
        p.insert("needles".to_string(), list(needles));
        p
    };
    let every_match = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                       coalesce(e.context, '') CONTAINS n) RETURN e.chestnut_crest AS id LIMIT 500";
    let (subject, oracle) = (build(true), build(false));
    let share = 8 * MIB;
    let _pool = Pool::of(share, share);
    // Bramble 3 waits and bramble 11 runs; both are named.
    let (first, trace) = engram_observe::with_trace(|| run_with(&subject, LIVE_SWEEP, params_with(&["c3e", "c11e"])));
    let first = first.expect("the sweep under its share");
    assert_eq!(first.rows, [vec![Value::Int(3), Value::Str("waiting".into())]]);
    for counter in [
        "interp.seed column filter answered by its seek alone",
        "interp.seed driven a member at a time over what its filter kept: its starts' columns are too wide to hold",
    ] {
        assert!(trace.counters().get(counter).copied().unwrap_or(0) > 0, "the premise: no `{counter}`");
    }
    let walked = run_with(&oracle, LIVE_SWEEP, params_with(&["c3e", "c11e"])).expect("the walk under its share");
    assert_eq!(first.rows, walked.rows, "the row a LIMIT of one keeps is the walk's");
    // Every live bramble's context holds an x: 240 rows, each once, in id
    // order on both arms.
    let all = run_with(&subject, every_match, params_with(&["x"])).expect("every match under its share");
    let want: Vec<Vec<Value>> =
        (1..=600).filter(|i| i % 5 == 1 || i % 5 == 3).map(|i| vec![Value::Int(i)]).collect();
    assert_eq!(all.rows, want);
    assert_eq!(run_with(&oracle, every_match, params_with(&["x"])).expect("the walk's").rows, want);
}

/// A CALL {}'S ROWS ARE ON ITS STATEMENT'S METER AS THEY GATHER, AND REFUSED
/// NEAR ITS SHARE (the post-RC 3o review of ledger L-2068). The clause
/// collected every outer row's subquery rows into one buffer: each body's run
/// gave its own charge back as it returned, and the buffer was charged only
/// once the clause had ended, all at once. On a loaded server (build 1031) a CALL
/// {} held 0.9 to 1.5 GB a run at 0 MB on its meter, four at once. Two
/// thousand outer rows, each leaving forty rows of a 200-byte string, about
/// 20 MB together, under a share of 4 MiB: refused by name, its meter's peak
/// within a couple of mebibytes of the share; and answered with no pool.
#[test]
fn a_call_subquerys_rows_are_on_its_statements_meter_as_they_gather_and_refused_near_its_share() {
    let g = graph();
    // A clause after the CALL: one directly before the final RETURN streams.
    const CALL: &str = "UNWIND range(1, 2000) AS i CALL { WITH i UNWIND range(1, 40) AS j RETURN $pad + toString(i * 100 \
                        + j) AS s } WITH s WHERE s <> '' RETURN count(s) AS n";
    let mut params = BTreeMap::new();
    params.insert("pad".to_string(), Value::Str("c".repeat(200)));
    let answered = {
        let _pool = Pool::of(0, 64 * MIB);
        run_with(&g, CALL, params.clone())
    };
    assert_eq!(answered.expect("a pool of 0 bounds nothing").rows, vec![vec![Value::Int(80_000)]]);
    let share = 4 * MIB;
    let (refused, peak) = {
        let _pool = Pool::of(share, share);
        let r = run_with(&g, CALL, params);
        (r, last_statement_peak())
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a CALL {{}} buffering 20 MB past a share of 4 MiB was not refused by name: {refused:?}"
    );
    assert!(
        peak <= share + 2 * MIB,
        "the CALL {{}} was refused holding {} MiB by its meter, against a share of {} MiB: its rows were charged only \
         once the clause had ended",
        peak / MIB,
        share / MIB
    );
}

/// AN UNWIND'S LIST IS ON ITS STATEMENT'S METER WHILE IT IS ITERATED (ledger
/// L-2070). The meter was told of a list an expression built while it was
/// built, and given it back when the evaluation ended; an UNWIND keeps the
/// list for the operator's whole life, and a list it was handed — the
/// application's writes are `UNWIND $rows AS r …`, and a loaded server now
/// replays every one — was counted nowhere at all. Fifty thousand rows of
/// 128-byte strings unwound into a count, which holds nothing of its own:
/// the statement's meter peaks at what the list holds, and past a share of
/// a mebibyte the statement is refused by name.
#[test]
fn an_unwinds_list_is_on_its_statements_meter_while_it_is_iterated() {
    let g = graph();
    let rows: Vec<Value> = (0..50_000).map(|i| Value::Str(format!("{i:08}{}", "r".repeat(120)))).collect();
    let mut params = BTreeMap::new();
    params.insert("rows".to_string(), Value::List(rows.into()));
    let known = 50_000u64 * 128;
    let (counted, peak) = {
        let _pool = Pool::of(0, 64 * MIB);
        let r = run_with(&g, "UNWIND $rows AS r RETURN count(r) AS n", params.clone());
        (r, last_statement_peak())
    };
    assert_eq!(counted.expect("a pool of 0 bounds nothing").rows, vec![vec![Value::Int(50_000)]]);
    assert!(
        peak >= known,
        "the statement's meter peaked at {peak} bytes while it unwound a list holding {known} bytes of strings"
    );
    let refused = {
        let _pool = Pool::of(MIB, MIB);
        run_with(&g, "UNWIND $rows AS r RETURN count(r) AS n", params)
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "an UNWIND of a list past a share of 1 MiB was not refused by name: {refused:?}"
    );
}

/// A UNION'S BUFFER OF ITS ARMS' ROWS IS ON ITS STATEMENT'S METER (ledger
/// L-2068). Each arm's rows were charged while the arm ran, and the buffer
/// that held every arm's together until the UNION answered was charged by
/// nothing. Three arms of thirty thousand rows of a 64-byte string each,
/// none of them alone past a few mebibytes: the statement's meter peaks at
/// what the three hold together.
#[test]
fn a_unions_buffer_of_its_arms_rows_is_on_its_statements_meter() {
    let g = graph();
    let _pool = Pool::of(0, 64 * MIB);
    let arm = |tag: &str| format!("UNWIND range(1, 30000) AS i RETURN '{tag}' + toString(i) + $pad AS s");
    let src = format!("{} UNION ALL {} UNION ALL {}", arm("a"), arm("b"), arm("c"));
    let mut params = BTreeMap::new();
    params.insert("pad".to_string(), Value::Str("p".repeat(64)));
    let r = run_with(&g, &src, params.clone()).expect("a pool of 0 bounds nothing");
    assert_eq!(r.rows.len(), 90_000);
    let known = 90_000u64 * 64;
    let peak = last_statement_peak();
    assert!(
        peak >= known,
        "the statement's meter peaked at {peak} bytes while its UNION buffered {known} bytes of strings"
    );
    drop(_pool);
    // Past a share of a mebibyte it is refused by name (the post-RC 3o
    // review): a buffer on the meter is a buffer the share bounds.
    let refused = {
        let _pool = Pool::of(MIB, MIB);
        run_with(&g, &src, params)
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a UNION buffering 5.7 MB past a share of 1 MiB was not refused by name: {refused:?}"
    );
}

/// A UNION'S BUFFER ALONE PAST ITS STATEMENT'S SHARE REFUSES IT BY NAME (the
/// re-review of ledger L-2068). The first arm answers forty thousand rows of
/// a 200-byte string; the second collects as many such strings and answers
/// one short row. Each arm alone, run as a statement of its own, fits a share
/// a fifth past the larger of their meters' peaks. Only the buffer of the
/// first arm's rows, held while the second arm builds its collect, takes the
/// UNION past that share: its meter peaks past the share, and under it the
/// UNION is refused by name. With the buffer charged to nothing, each arm's
/// own charge is all the meter sees, the UNION's peak is its first arm's, and
/// the UNION is answered.
#[test]
fn a_unions_buffer_alone_past_its_statements_share_refuses_it_by_name() {
    let g = graph();
    const FIRST: &str = "UNWIND range(1, 40000) AS i RETURN $pad + toString(i) AS s";
    const SECOND: &str = "UNWIND range(1, 40000) AS j WITH collect($pad + toString(j)) AS l RETURN toString(size(l)) AS s";
    let union = format!("{FIRST} UNION ALL {SECOND}");
    let mut params = BTreeMap::new();
    params.insert("pad".to_string(), Value::Str("u".repeat(200)));
    let peak_of = |src: &str| {
        let _pool = Pool::of(0, 64 * MIB);
        let r = run_with(&g, src, params.clone()).unwrap_or_else(|e| panic!("a pool of 0 bounds nothing: `{src}`: {e}"));
        (r.rows.len(), last_statement_peak())
    };
    let ((first_rows, first), (_, second)) = (peak_of(FIRST), peak_of(SECOND));
    assert_eq!(first_rows, 40_000, "the fixture: the first arm's rows");
    let share = first.max(second) / 5 * 6;
    let (union_rows, whole) = peak_of(&union);
    assert_eq!(union_rows, 40_001, "the fixture: the UNION's rows");
    assert!(
        whole > share,
        "the UNION's meter peaked at {whole} bytes, under a share of {share} each of its arms fits (their peaks {first} \
         and {second} bytes): the buffer of the first arm's rows was not on the meter while the second arm ran"
    );
    let refused = {
        let _pool = Pool::of(share, share);
        run_with(&g, &union, params)
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a UNION whose buffer of its first arm's rows took it past a share of {share} bytes each arm fits was not \
         refused by name: {refused:?}"
    );
}

/// AN EXISTS BODY'S FIRST-HOP MEMO IS ON ITS STATEMENT'S METER (the post-RC
/// 3o review of ledger L-2068). The memo of an EXISTS body's remainder, one
/// answer for each distinct end of its first hop the statement meets, grows
/// with the rows it drives for the statement's life, and was charged to no
/// meter. Forty thousand starts, each with a first hop to an end of its own
/// and a remainder past it: the statement's meter peaks at what the memo's
/// forty thousand entries hold, at the least.
#[test]
fn an_exists_bodys_first_hop_memo_is_on_its_statements_meter() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "UNWIND range(1, 40000) AS i CREATE (:Start {k: i})-[:FIRST]->(:Mid {k: i})-[:REST]->(:Far {k: i})")
            .expect("the fixture's paths");
    }
    // A WHERE in the body: one with none is answered by a walk of ids.
    const EXISTS: &str = "MATCH (s:Start) WHERE EXISTS { MATCH (s)-[:FIRST]->(:Mid)-[r:REST]->(:Far) WHERE \
                          coalesce(r.state, 'on') = 'on' } RETURN count(s) AS n";
    let (r, peak, trace) = {
        let _pool = Pool::of(0, 64 * MIB);
        let (r, trace) = engram_observe::with_trace(|| run(&g, EXISTS));
        (r, last_statement_peak(), trace)
    };
    assert_eq!(r.expect("a pool of 0 bounds nothing").rows, vec![vec![Value::Int(40_000)]]);
    let evaluated = trace.counters().get("interp.exists remainder evaluated for its first-hop memo").copied().unwrap_or(0);
    assert_eq!(evaluated, 40_000, "the fixture: the body's remainder was not evaluated through its first-hop memo");
    let known = 40_000u64 * 48;
    assert!(
        peak >= known,
        "the statement's meter peaked at {peak} bytes while its EXISTS body's memo held {known} bytes of answers"
    );
}

/// A LABELLED SEED'S IDS ARE ON ITS STATEMENT'S METER WHILE IT HOLDS THEM
/// (ledger L-2068). The matcher a writing statement takes seeds an unbound
/// start from its label, and held the label's ids, 8 bytes a member, for the
/// rest of its path, charged to no meter, as the nodes of no label were
/// before ledger L-2081. Two hundred thousand members, a WHERE none of them
/// passes: the statement's meter peaks at the seed's ids, and past a share
/// of a mebibyte the statement is refused by name.
#[test]
fn a_labelled_seeds_ids_are_on_its_statements_meter_while_it_holds_them() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "UNWIND range(1, 200000) AS i CREATE (:Seeded {k: i})").expect("the fixture's nodes");
    }
    const WRITE: &str = "MATCH (n:Seeded) WHERE n.k < 0 SET n.x = 1";
    let (r, peak) = {
        let _pool = Pool::of(0, 64 * MIB);
        let r = run(&g, WRITE);
        (r, last_statement_peak())
    };
    r.expect("a pool of 0 bounds nothing");
    let known = 200_000u64 * 8;
    assert!(peak >= known, "the statement's meter peaked at {peak} bytes while its seed held {known} bytes of ids");
    let refused = {
        let _pool = Pool::of(MIB, MIB);
        run(&g, WRITE)
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a seed of 200,000 ids past a share of 1 MiB was not refused by name: {refused:?}"
    );
}

/// What the plain-limit seed is counted as when it has cut its label's ids
/// at its cap and begins to materialise its starts.
const PLAIN_LIMIT_SEED: &str = "interp.seed scan cut at the plain limit";

/// A PLAIN LIMIT'S SEED HOLDS ITS LABEL'S IDS ON ITS STATEMENT'S METER AS IT
/// WALKS THEM, AND PAST ITS SHARE IS REFUSED THERE, BY NAME (the re-review of
/// ledger L-2068). The seed of a plain limit over a lone label scan walked
/// the label's first ids, up to its cap, into a vector no meter saw, and held
/// them for its whole loop over the starts. A plain limit is no bound:
/// `LIMIT 100000000` is a common idiom, so a label of millions of members
/// was held at 8 bytes a member, charged to no one. The stage's buffer of the
/// rows it passes on is charged, and holds more than the ids for each row it
/// keeps, so a statement whose seed's ids pass its share is refused either
/// way: the seed's charge decides where. Two hundred thousand members and a
/// limit past them, under a share of a mebibyte: the statement is refused by
/// name as its seed walks the label, before the walk's end and before a
/// start is materialised, where the walk ran to the label's end uncharged
/// and the statement was refused only by the rows it buffered after.
#[test]
fn a_plain_limits_seed_holds_its_labels_ids_on_its_meter_and_past_its_share_is_refused_as_it_walks() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "UNWIND range(1, 200000) AS i CREATE (:Limited {k: i})").expect("the fixture's nodes");
    }
    const PLAIN: &str = "MATCH (n:Limited) WITH n LIMIT 100000000 WHERE n.k < 0 RETURN count(*) AS c";
    let (r, trace) = {
        let _pool = Pool::of(0, 64 * MIB);
        engram_observe::with_trace(|| run(&g, PLAIN))
    };
    assert_eq!(r.expect("a pool of 0 bounds nothing").rows, vec![vec![Value::Int(0)]]);
    assert!(
        trace.counters().get(PLAIN_LIMIT_SEED).is_some(),
        "the fixture: the statement was not seeded by the plain limit's seed"
    );
    let (refused, trace) = {
        let _pool = Pool::of(MIB, MIB);
        engram_observe::with_trace(|| run(&g, PLAIN))
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a plain limit's seed of 200,000 ids past a share of 1 MiB was not refused by name: {refused:?}"
    );
    let counters = trace.counters();
    let walked = counters.get("graph.label member ids walked").copied().unwrap_or(0);
    let materialised = counters.get("graph.projected node materialisations").copied().unwrap_or(0);
    assert!(
        walked < 200_000 && counters.get(PLAIN_LIMIT_SEED).is_none() && materialised == 0,
        "a plain limit's seed walked {walked} of its label's 200,000 ids past a share of 1 MiB and materialised \
         {materialised} starts before it was refused: its ids were on no meter as it walked them"
    );
}

/// A PLAIN LIMIT'S SEED IN A TRANSACTION WITH WRITES TO ITS LABEL HOLDS THE
/// LABEL'S IDS ON ITS METER (the re-review of ledger L-2068). With the
/// transaction's writes to lay over the label, the seed lists the whole
/// label and cuts it at its cap after, a walk of every member whatever its
/// limit, and held it uncharged. A transaction that has created one more
/// member: a `LIMIT 1` over two hundred thousand members peaks at their ids
/// on its statement's meter.
#[test]
fn a_plain_limits_seed_over_a_label_its_transaction_wrote_to_holds_the_labels_ids_on_its_meter() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "UNWIND range(1, 200000) AS i CREATE (:Overlaid {k: i})").expect("the fixture's nodes");
    }
    let (r, peak, trace) = {
        let _pool = Pool::of(0, 64 * MIB);
        let txn = g.open_txn();
        let (txn, out) = g.with_txn(txn, || {
            run(&g, "CREATE (:Overlaid {k: 0})").expect("the transaction's write to the label");
            let (r, trace) =
                engram_observe::with_trace(|| run(&g, "MATCH (n:Overlaid) WITH n LIMIT 1 RETURN count(*) AS c"));
            (r, last_statement_peak(), trace)
        });
        g.rollback_owned(txn);
        out
    };
    assert_eq!(r.expect("a pool of 0 bounds nothing").rows, vec![vec![Value::Int(1)]]);
    assert!(
        trace.counters().get(PLAIN_LIMIT_SEED).is_some(),
        "the fixture: the statement was not seeded by the plain limit's seed"
    );
    let known = 200_000u64 * 8;
    assert!(
        peak >= known,
        "the statement's meter peaked at {peak} bytes while its seed listed the label's {known} bytes of ids"
    );
}

/// A SPARSE SEARCH'S CANDIDATES AND THE NODES IT ANSWERS ARE ON ITS
/// STATEMENT'S METER, AT WHAT IT HOLDS (ledger L-2068 and the post-RC 3o
/// review). `engram.sparse.search` held its candidates and the passing set
/// of a filtered search over every document, charged to no meter; then it
/// was charged its `k` candidates whatever its index held, though its heap
/// grows no larger than the index's live documents, and the nodes it
/// answered at nothing of their properties. A search asking for a hundred
/// thousand candidates of an index of two thousand documents: the meter
/// peaks at what the two thousand candidates and nodes hold, under what a
/// hundred thousand candidates would; over an index of twenty thousand, past
/// a share of a mebibyte, it is refused by name.
#[test]
fn a_sparse_searchs_candidates_are_on_its_statements_meter() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "CREATE SPARSE INDEX lexicon FOR (n:Doc) ON (n.s)").expect("the sparse index");
        run(&g, "UNWIND range(1, 2000) AS i CREATE (:Doc {i: i, s: engram.sparse([1, 2], [1.0, toFloat(i)])})")
            .expect("the fixture's documents");
    }
    const SEARCH: &str = "CALL engram.sparse.search('lexicon', {`1`: 1.0}, 100000) YIELD node RETURN count(node) AS n";
    let (r, peak) = {
        let _pool = Pool::of(0, 64 * MIB);
        let r = run(&g, SEARCH);
        (r, last_statement_peak())
    };
    assert_eq!(r.expect("a pool of 0 bounds nothing").rows, vec![vec![Value::Int(2000)]]);
    let candidate = 24u64;
    assert!(
        peak >= 2_000 * candidate,
        "the statement's meter peaked at {peak} bytes for a search answering 2,000 documents"
    );
    assert!(
        peak < 100_000 * candidate,
        "the statement's meter peaked at {peak} bytes for a search of an index of 2,000 documents: charged its k of \
         100,000 candidates, it held a heap no larger than the documents"
    );
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "UNWIND range(2001, 20000) AS i CREATE (:Doc {i: i, s: engram.sparse([1, 2], [1.0, toFloat(i)])})")
            .expect("the fixture's further documents");
    }
    let refused = {
        let _pool = Pool::of(MIB, MIB);
        run(&g, SEARCH)
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a search answering 20,000 documents past a share of 1 MiB was not refused by name: {refused:?}"
    );
}

/// A STATEMENT'S BUFFERED WRITES ARE ON ITS METER AS THEY ARE BUFFERED, AND
/// REFUSED PAST ITS SHARE BEFORE ANY COMMITS (ledger L-2069). The writes a
/// running statement buffers in its transaction were counted only once the
/// statement ended, by the transaction's holder, so a long `UNWIND $rows AS
/// r CREATE …` in a transaction — an application's write shape, which
/// A loaded server's dual-write follower now replays — or a serialisable autocommit
/// write buffered its whole write set uncounted while it ran. Two thousand
/// nodes of a 4,000-character string each, about 8 MB buffered from rows of
/// a few hundred kilobytes, past a share of a mebibyte: refused by name in an
/// explicit transaction and as a serialisable autocommit write, and nothing
/// of either committed. Each is ended as its adapter ends it (the post-RC 3o
/// review): committed when its statement was answered, and rolled back when
/// it was refused — the Bolt session, failed, takes nothing but a RESET, and
/// the library's transaction rolls back at a failed statement — so a
/// statement the bound let through would commit its writes here.
#[test]
fn a_statements_buffered_writes_are_on_its_meter_as_they_are_buffered_and_refused_past_its_share() {
    let g = graph();
    const WRITE: &str = "UNWIND range(1, 2000) AS i CREATE (:Buffered {k: i, s: $s})";
    let mut params = BTreeMap::new();
    params.insert("s".to_string(), Value::Str("w".repeat(4000)));
    // As the adapters end a transaction: committed after an answer, rolled
    // back after a refusal.
    let end = |txn, r: &Result<QueryResult, RunError>| {
        if r.is_ok() {
            g.commit_owned(txn).expect("an answered statement's transaction commits");
        } else {
            g.rollback_owned(txn);
        }
    };
    let in_txn = {
        let _pool = Pool::of(MIB, MIB);
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || run_with(&g, WRITE, params.clone()));
        end(txn, &r);
        r
    };
    assert!(
        matches!(in_txn, Err(RunError::StatementMemory { .. })),
        "a statement buffering 8 MB in its transaction past a share of 1 MiB was not refused by name: {in_txn:?}"
    );
    // A serialisable autocommit write, as an adapter wraps one: its writes
    // buffered in a transaction of its own, committed once it has run.
    let autocommit = {
        let _pool = Pool::of(MIB, MIB);
        let txn = g.open_txn();
        let (txn, r) = g.with_autocommit_txn(txn, || run_with(&g, WRITE, params.clone()));
        end(txn, &r);
        r
    };
    assert!(
        matches!(autocommit, Err(RunError::StatementMemory { .. })),
        "a serialisable autocommit write buffering 8 MB past a share of 1 MiB was not refused by name: {autocommit:?}"
    );
    let _ungoverned = Pool::of(0, 64 * MIB);
    assert_eq!(count_of(&g, "Buffered"), Value::Int(0), "a refused statement's buffered writes were committed");
}

/// What a statement the reclaim refused at its line is counted as when it
/// ends.
const REFUSED_BY_THE_RECLAIM: &str =
    "interp.a statement the reclaim refused past its share was answered with what it held";

/// What a statement its own share refused on a write it buffered is counted
/// as when it ends.
const REFUSED_ON_ITS_WRITES: &str =
    "interp.a statement its own share refused on its buffered writes was answered with what it held";

/// A STATEMENT ITS OWN SHARE REFUSED ON ITS BUFFERED WRITES IS COUNTED AS
/// THAT, NOT AS THE RECLAIM'S REFUSAL (the re-review of ledger L-2069). A
/// statement past its share on a write it buffered is refused by its own
/// bound, on its own thread, and the reclaim never ran; but its refusal set
/// the flag the reclaim's refusal at its line sets, and its end was counted
/// as a statement the reclaim refused. Refused in an explicit transaction, it
/// is counted as its own share's refusal, and not as the reclaim's.
#[test]
fn a_refusal_on_its_buffered_writes_is_counted_as_its_own_shares_and_not_the_reclaims() {
    let g = graph();
    const WRITE: &str = "UNWIND range(1, 2000) AS i CREATE (:Counted {k: i, s: $s})";
    let mut params = BTreeMap::new();
    params.insert("s".to_string(), Value::Str("w".repeat(4000)));
    let (refused, trace) = {
        let _pool = Pool::of(MIB, MIB);
        let txn = g.open_txn();
        let ((txn, r), trace) = engram_observe::with_trace(|| g.with_txn(txn, || run_with(&g, WRITE, params)));
        g.rollback_owned(txn);
        (r, trace)
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "the fixture: a statement buffering 8 MB in its transaction past a share of 1 MiB was not refused by name: \
         {refused:?}"
    );
    let counted = |event: &str| trace.counters().get(event).copied().unwrap_or(0);
    assert_eq!(
        counted(REFUSED_BY_THE_RECLAIM),
        0,
        "a statement its own share refused on its buffered writes was counted as one the reclaim refused at its line"
    );
    assert_eq!(counted(REFUSED_ON_ITS_WRITES), 1, "its own share's refusal on its buffered writes was not counted");
}

/// A CREATE CONSTRAINT HOLDS ITS POPULATION'S IDS ON ITS STATEMENT'S METER
/// WHILE IT BUILDS (ledger L-2115). Its online build listed the label's ids
/// into one vector held for the whole backfill, on no meter: a declaration
/// over 50,000 members peaked at 0 bytes, invisible to the memory line and
/// to the reclaim's choice. Now its meter peaks at 8 bytes a member or more;
/// a schema statement's meter counts and never refuses, so the declaration
/// is built all the same.
#[test]
fn a_create_constraints_build_holds_its_populations_ids_on_its_meter() {
    // Held from the members' write on: beside a test holding a pool of one
    // MiB, the write of 50,000 members was refused.
    let _pool = Pool::of(0, 64 * MIB);
    let g = graph();
    run(&g, "UNWIND range(1, 50000) AS i CREATE (:Member {k: i})").expect("the members");
    run(&g, "CREATE CONSTRAINT member_k FOR (n:Member) REQUIRE n.k IS UNIQUE").expect("the declaration");
    let peak = last_statement_peak();
    assert!(
        peak >= 8 * 50_000,
        "a CREATE CONSTRAINT over 50,000 members peaked at {peak} bytes on its meter while it held their ids"
    );
    assert!(run(&g, "CREATE (:Member {k: 7})").is_err(), "the constraint is enforced");
}

/// A CREATE CONSTRAINT STOPPED WHILE IT BUILDS ENDS STOPPED, ITS CONSTRAINT
/// DROPPED (ledger L-2115). Its online build read no stop between its
/// batches, and a stop its population's walk read was returned past the
/// drop that ends a failed build: the declaration ended stopped and its
/// constraint stood, BUILDING, enforced on every write until the next start.
/// Over 50,000 members, stopped once its declaration has committed and
/// before its backfill, it ends Cancelled having committed at most one batch
/// of its fifty, and the constraint is not declared: nothing enforces it.
#[test]
fn a_create_constraint_stopped_while_it_builds_ends_stopped_and_declares_nothing() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    // The process's pool, bounding nothing, held from the members' write on.
    let _ungoverned = Pool::of(0, 64 * MIB);
    let g = graph();
    run(&g, "UNWIND range(1, 50000) AS i CREATE (:Stopped {k: i})").expect("the members");
    let flag = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&flag);
    engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
        stop.store(true, Relaxed);
    })));
    let (r, trace) = engram_observe::with_trace(|| {
        engram_graph::with_cancel(Some(Arc::clone(&flag)), || {
            run(&g, "CREATE CONSTRAINT stopped_k FOR (n:Stopped) REQUIRE n.k IS UNIQUE")
        })
    });
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    let batches = trace.counters().get("graph.constraint build batches committed").copied().unwrap_or(0);
    assert!(matches!(r, Err(RunError::Cancelled)), "a stopped CREATE CONSTRAINT ended {r:?}, not stopped");
    assert!(batches <= 1, "a CREATE CONSTRAINT stopped before its first batch committed {batches} batch(es)");
    let shown = run(&g, "SHOW CONSTRAINTS YIELD name RETURN name").expect("the constraints");
    let said: Vec<(String, u64)> = trace
        .counters()
        .iter()
        .filter(|(k, _)| k.contains("constraint"))
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    assert!(shown.rows.is_empty(), "a stopped declaration's constraint stands: {:?}; {said:?}", shown.rows);
    run(&g, "CREATE (:Stopped {k: 7})").expect("nothing enforces the stopped constraint");
}

/// Declare `declaration` under a stop set once its build has committed its
/// first batch: what it ended with, and the batches it committed.
fn declared_stopped_after_its_first_batch(g: &Graph, declaration: &str) -> (Result<QueryResult, RunError>, u64) {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    let flag = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&flag);
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |_: &Graph, committed: u64| {
        if committed == 1 {
            stop.store(true, Relaxed);
        }
    })));
    let (r, trace) = engram_observe::with_trace(|| {
        engram_graph::with_cancel(Some(Arc::clone(&flag)), || run(g, declaration))
    });
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    (r, trace.counters().get("graph.constraint build batches committed").copied().unwrap_or(0))
}

/// A CREATE CONSTRAINT STOPPED BETWEEN ITS BATCHES ENDS STOPPED AFTER THE
/// BATCH IT WAS IN (ledger L-2115). Its online build read no stop between
/// its batches, so a declaration stopped once its backfill had begun — a
/// statement timeout, a RESET, its client going away, a close — ran the
/// whole backfill. Over 50,000 members, about fifty batches of 1,024,
/// stopped once its first batch has committed: it ends Cancelled having
/// committed that one batch alone, and its constraint is dropped, so a
/// duplicate of a member the batch marked is written.
#[test]
fn a_create_constraint_stopped_after_its_first_batch_ends_stopped_and_declares_nothing() {
    let _ungoverned = Pool::of(0, 64 * MIB);
    let g = graph();
    run(&g, "UNWIND range(1, 50000) AS i CREATE (:Batched {k: i})").expect("the members");
    let (r, batches) =
        declared_stopped_after_its_first_batch(&g, "CREATE CONSTRAINT batched_k FOR (n:Batched) REQUIRE n.k IS UNIQUE");
    assert!(matches!(r, Err(RunError::Cancelled)), "a CREATE CONSTRAINT stopped between its batches ended {r:?}");
    assert_eq!(batches, 1, "a CREATE CONSTRAINT stopped after its first batch committed {batches} batch(es)");
    let shown = run(&g, "SHOW CONSTRAINTS YIELD name RETURN name").expect("the constraints");
    assert!(shown.rows.is_empty(), "a stopped declaration's constraint stands: {:?}", shown.rows);
    run(&g, "CREATE (:Batched {k: 7})").expect("nothing enforces the stopped constraint");
}

/// Fifty thousand relationships of `rel_type` between two nodes, each with
/// its own `k`.
fn links(g: &Graph, rel_type: &str) {
    run(
        g,
        &format!("CREATE (a:From), (b:To) WITH a, b UNWIND range(1, 50000) AS i CREATE (a)-[:{rel_type} {{k: i}}]->(b)"),
    )
    .expect("the relationships");
}

/// A RELATIONSHIP CONSTRAINT'S BUILD HOLDS ITS POPULATION'S IDS ON ITS
/// STATEMENT'S METER (ledger L-2115): the type's ids, listed, sorted and
/// deduplicated, are held for the backfill as a label's are, at 8 bytes a
/// member or more.
#[test]
fn a_relationship_constraints_build_holds_its_populations_ids_on_its_meter() {
    let _pool = Pool::of(0, 64 * MIB);
    let g = graph();
    links(&g, "METERED");
    run(&g, "CREATE CONSTRAINT metered_k FOR ()-[r:METERED]-() REQUIRE r.k IS UNIQUE").expect("the declaration");
    let peak = last_statement_peak();
    assert!(
        peak >= 8 * 50_000,
        "a relationship CREATE CONSTRAINT over 50,000 members peaked at {peak} bytes on its meter while it held their \
         ids"
    );
    let shown = run(&g, "SHOW CONSTRAINTS YIELD name RETURN name").expect("the constraints");
    assert_eq!(shown.rows.len(), 1, "the relationship constraint was not declared: {:?}", shown.rows);
}

/// A RELATIONSHIP CONSTRAINT STOPPED BETWEEN ITS BATCHES ENDS STOPPED AND
/// DECLARES NOTHING (ledger L-2115), as a label's does.
#[test]
fn a_relationship_constraint_stopped_after_its_first_batch_ends_stopped_and_declares_nothing() {
    let _ungoverned = Pool::of(0, 64 * MIB);
    let g = graph();
    links(&g, "STOPPED_LINK");
    let (r, batches) = declared_stopped_after_its_first_batch(
        &g,
        "CREATE CONSTRAINT stopped_link_k FOR ()-[r:STOPPED_LINK]-() REQUIRE r.k IS UNIQUE",
    );
    assert!(matches!(r, Err(RunError::Cancelled)), "a relationship CREATE CONSTRAINT stopped between its batches ended {r:?}");
    assert_eq!(batches, 1, "a relationship CREATE CONSTRAINT stopped after its first batch committed {batches} batch(es)");
    let shown = run(&g, "SHOW CONSTRAINTS YIELD name RETURN name").expect("the constraints");
    assert!(shown.rows.is_empty(), "a stopped declaration's constraint stands: {:?}", shown.rows);
    run(&g, "MATCH (a:From), (b:To) CREATE (a)-[:STOPPED_LINK {k: 7}]->(b)")
        .expect("nothing enforces the stopped constraint");
}

/// A COLUMN READ OF ROWS STILL IN THE WRITE TAIL HOLDS AND IS CHARGED WHAT
/// ITS COLUMN HOLDS, NOT THE RECORDS (ledger L-2116). A column read took each
/// window's tail rows with their whole version chains and told its look
/// every property of every version, so a read of one small column over wide
/// records in the tail was charged the records: declined to the per-member
/// gather, or refused, at a fraction of its share. Two thousand records of
/// 16 KiB, about 32 MB, half of them written twice, all in the tail; a sum of
/// their small integer column under a share of 8 MiB is answered by the
/// column read, not declined, its meter's peak within a mebibyte of what the
/// column holds, and its answers are those of the records at each point.
#[test]
fn a_column_read_of_the_write_tail_holds_what_its_column_holds_not_the_records() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("t".to_string(), Value::Str("w".repeat(16 << 10)));
        run_with(&g, "UNWIND range(1, 2000) AS i CREATE (:Wide {k: i, body: $t + toString(i)})", params)
            .expect("the fixture's records");
    }
    let share = 8 * MIB;
    let sum = |g: &Graph| {
        let _pool = Pool::of(share, share);
        let (r, trace) = engram_observe::with_trace(|| run(g, "MATCH (n:Wide) RETURN sum(n.k) AS s"));
        let declined = trace
            .counters()
            .get("graph.a column read past its statement's share declined to its per-member read")
            .copied()
            .unwrap_or(0);
        (r.map(|r| r.rows), declined, last_statement_peak())
    };
    let (first, declined, peak) = sum(&g);
    assert_eq!(first.expect("the sum"), vec![vec![Value::Int(2000 * 2001 / 2)]]);
    // The column: a key and a small integer a row, well under a mebibyte.
    assert_eq!(declined, 0, "a column read of 2,000 small integers in the write tail declined to the gather");
    assert!(
        peak <= MIB,
        "a column read of 2,000 small integers in the write tail peaked at {peak} bytes on its meter: the records"
    );
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        run(&g, "MATCH (n:Wide) WHERE n.k % 2 = 0 SET n.k = n.k + 1").expect("the second writes");
    }
    let (second, declined, peak) = sum(&g);
    assert_eq!(second.expect("the sum after"), vec![vec![Value::Int(2000 * 2001 / 2 + 1000)]]);
    assert_eq!(declined, 0, "a column read of twice-written rows in the write tail declined to the gather");
    assert!(peak <= MIB, "a column read of twice-written rows peaked at {peak} bytes on its meter");
}

/// An application's read of each finding's latest scan run,
/// its visibility predicates left out: every
/// (scan run, finding) pair sorted newest run first, then the newest run of
/// each finding kept.
const REPORTED: &str = "MATCH (s:Oasis)-[:ORBITS]->(f:Cairn) WHERE s.repoId = $repoId AND s.branch = $branch \
                        AND s.scanner = $scanner AND ($excludeScanRunId IS NULL OR s.acornReach <> $excludeScanRunId) \
                        WITH f, s ORDER BY s.startedAt DESC WITH f, head(collect(s)) AS latest RETURN f.id AS \
                        findingId, f.fingerprint AS fingerprint, latest.repoId AS repoId, latest.branch AS branch, \
                        latest.scanner AS scanner, latest.acornReach AS run";

/// A READ OF EACH FINDING'S LATEST SCAN RUN HOLDS WHAT IT READS OF THEM, NOT
/// THEIR WHOLE RECORDS (ledger L-2126). On a loaded server
/// (2026-11-04) an application's `Oasis-[:ORBITS]->Finding` read was
/// refused for memory at 863 MB: a node passed on by `WITH f, s` and
/// gathered by `head(collect(s))` was read whole, so every pair held both
/// records, each run's log among them, where the statement reads five of
/// their properties and Neo4j holds references. A hundred findings each
/// reported by forty runs, a run carrying 16 KiB of log and a finding 4 KiB
/// of snippet, about 80 MB as 4,000 pairs held whole: under a share of
/// 8 MiB the read answers what it answers with no share, each finding's
/// newest run, its meter's peak within 6 MiB: about a kilobyte a pair, the
/// properties it reads, where the records whole are twenty.
#[test]
fn a_read_of_each_findings_latest_oasis_holds_what_it_reads_of_them_under_a_small_share() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("log".to_string(), Value::Str("l".repeat(16 << 10)));
        params.insert("snippet".to_string(), Value::Str("s".repeat(4 << 10)));
        run_with(
            &g,
            "UNWIND range(1, 100) AS i CREATE (:Cairn {id: 'f-' + toString(i), fingerprint: 'fp-' + toString(i), \
             snippet: $snippet})",
            params.clone(),
        )
        .expect("the findings");
        run_with(
            &g,
            "UNWIND range(1, 40) AS j CREATE (:Oasis {acornReach: 'r-' + toString(j), repoId: 'repo', branch: \
             'main', scanner: 'semgrep', startedAt: j, log: $log})",
            params,
        )
        .expect("the scan runs");
        run(&g, "MATCH (s:Oasis), (f:Cairn) CREATE (s)-[:ORBITS]->(f)").expect("what each run reported");
    }
    let mut params = BTreeMap::new();
    params.insert("repoId".to_string(), Value::Str("repo".into()));
    params.insert("branch".to_string(), Value::Str("main".into()));
    params.insert("scanner".to_string(), Value::Str("semgrep".into()));
    params.insert("excludeScanRunId".to_string(), Value::Null);
    let sorted = |r: QueryResult| {
        let mut rows = r.rows;
        rows.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
        rows
    };
    let unbounded = {
        let _pool = Pool::of(0, 64 * MIB);
        sorted(run_with(&g, REPORTED, params.clone()).expect("the read with no share"))
    };
    assert_eq!(unbounded.len(), 100, "the fixture: one row a finding");
    assert!(
        unbounded.iter().all(|r| r.get(5) == Some(&Value::Str("r-40".into()))),
        "the fixture: each finding's latest run is the newest"
    );
    let (answered, peak) = {
        let _pool = Pool::of(8 * MIB, 8 * MIB);
        let r = run_with(&g, REPORTED, params.clone());
        (r, last_statement_peak())
    };
    let answered = answered.unwrap_or_else(|e| {
        panic!("the read of each finding's latest scan run, 80 MB held whole, was refused under a share of 8 MiB: {e}")
    });
    assert_eq!(sorted(answered), unbounded, "under a share the read answered other rows");
    assert!(
        peak <= 6 * MIB,
        "the read of each finding's latest scan run held {} MiB by its meter: it held the records whole",
        peak / MIB
    );
}

/// An application's rank of a user's open emails.
const RANK: &str = "MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE n.classified = true AND \
                    (n.cedarFrond IS NULL OR n.cedarFrond IN ['clean', 'approved']) AND n.acornDew IS \
                    NULL AND (n.actionRequired = true OR n.deadline IS NOT NULL OR \
                    coalesce(n.acorn_swell, false) = true) WITH n ORDER BY n.chestnutKnot DESC \
                    WITH collect(n) AS emails UNWIND range(0, size(emails) - 1) AS idx WITH emails[idx] AS email, \
                    idx + 1 AS rank SET email.acornGirth = rank";

/// The rank's reads alone: [`RANK`] returning each email's rank where it
/// writes it.
const RANK_READ: &str = "MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE n.classified = true AND \
                         (n.cedarFrond IS NULL OR n.cedarFrond IN ['clean', 'approved']) AND n.acornDew \
                         IS NULL AND (n.actionRequired = true OR n.deadline IS NOT NULL OR \
                         coalesce(n.acorn_swell, false) = true) WITH n ORDER BY n.chestnutKnot \
                         DESC WITH collect(n) AS emails UNWIND range(0, size(emails) - 1) AS idx WITH emails[idx] AS \
                         email, idx + 1 AS rank RETURN email.nodeId AS id, rank";

/// A RANK OVER LARGE RECORDS READS WHAT IT RANKS THEM BY, NOT THE RECORDS
/// (ledger L-2126). On a loaded server (2026-11-04) an application's
/// rank of a user's open emails was refused for memory at 2,514 MB, and the
/// dual-write follower dropped the write: `WITH n` and `collect(n)` read
/// every email whole, its body among the properties, where the statement
/// sorts by one property and writes another by the node's identity; and the
/// `UNWIND` beside the collected list charged the list once for each of its
/// items. A write runs through the clause loop, whose reads did that; the
/// same reads returned instead of written take the columnar stage, which
/// hydrates each email it gathers into the list to what is read of the
/// list's elements, the one property here (ledger L-2643), and are the
/// control. Six hundred emails of 32 KiB,
/// about 19 MB held whole, under a share of 8 MiB: the reads alone answer
/// with their meter's peak within 4 MiB; and the rank is written, one to six
/// hundred in descending urgency, every other property of each email as it
/// was, its meter's peak within the records it writes and 4 MiB. A write
/// holds each record it rewrites whole in what it buffers, which the store's
/// write intents decide, so the second bound is the records it writes, not
/// what its reads hold.
#[test]
fn a_rank_set_over_large_records_holds_what_it_ranks_them_by_under_a_small_share() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("body".to_string(), Value::Str("b".repeat(32 << 10)));
        run_with(
            &g,
            "UNWIND range(1, 600) AS i CREATE (:Alder {nodeId: 'e-' + toString(i), nodeType: 'email', \
             userId: 'u-1', classified: true, actionRequired: true, chestnutKnot: (i * 37) % 601, body: $body})",
            params,
        )
        .expect("the emails");
    }
    let mut params = BTreeMap::new();
    params.insert("userId".to_string(), Value::Str("u-1".into()));
    let (read, read_peak) = {
        let _pool = Pool::of(8 * MIB, 8 * MIB);
        let r = run_with(&g, RANK_READ, params.clone());
        (r, last_statement_peak())
    };
    let read = read.unwrap_or_else(|e| panic!("the rank's reads over 600 emails were refused under a share of 8 MiB: {e}"));
    assert_eq!(read.rows.len(), 600, "the rank's reads answered a row an email");
    assert!(
        read_peak <= 4 * MIB,
        "the rank's reads over 600 emails held {} MiB by their meter: they held the records whole",
        read_peak / MIB
    );
    let (ranked, peak) = {
        let _pool = Pool::of(8 * MIB, 8 * MIB);
        let r = run_with(&g, RANK, params);
        (r, last_statement_peak())
    };
    ranked.unwrap_or_else(|e| panic!("the rank of 600 emails, 19 MB held whole, was refused under a share of 8 MiB: {e}"));
    let _ungoverned = Pool::of(0, 64 * MIB);
    let rows = run(
        &g,
        "MATCH (n:Alder) RETURN n.acornGirth AS rank, n.chestnutKnot AS urgency, size(n.body) AS body \
         ORDER BY rank",
    )
    .expect("the ranks")
    .rows;
    assert_eq!(rows.len(), 600, "the fixture: 600 emails");
    for (at, row) in rows.iter().enumerate() {
        assert_eq!(row[0], Value::Int(at as i64 + 1), "the ranks are one to six hundred: {row:?}");
        assert_eq!(row[2], Value::Int(32 << 10), "a ranked email's body was not left as it was: {row:?}");
    }
    let urgencies: Vec<&Value> = rows.iter().map(|r| &r[1]).collect();
    let mut descending = urgencies.clone();
    descending.sort_by(|a, b| match (a, b) {
        (Value::Int(a), Value::Int(b)) => b.cmp(a),
        _ => std::cmp::Ordering::Equal,
    });
    assert_eq!(urgencies, descending, "the ranks do not follow descending urgency");
    let written = 600 * (32 << 10);
    assert!(
        peak <= written + 4 * MIB,
        "the rank of 600 emails held {} MiB by its meter, past the {} MiB of records it writes and 4 MiB: its reads \
         held the records whole",
        peak / MIB,
        written / MIB
    );
}

/// A HOP'S RELATIONSHIPS READ AS ONE BATCH ARE CHARGED AS THEY ARE GATHERED
/// (ledger L-2184). A hop that binds 64 relationships or more reads their
/// demanded properties as one column each, gathered by point reads, and that
/// gather held its whole column of decoded values with the statement's meter
/// at none of it, as `gather_run`'s did before L-2056. Four hundred
/// relationships with a text of 64 KiB each, about 26 MB, read under a share
/// of 8 MiB: refused by name, its meter's peak within a few mebibytes of the
/// share; and answered under a share it fits.
#[test]
fn a_hops_relationship_texts_read_as_one_batch_are_charged_as_they_are_gathered() {
    let g = graph();
    {
        let _ungoverned = Pool::of(0, 64 * MIB);
        let mut params = BTreeMap::new();
        params.insert("t".to_string(), Value::Str("x".repeat(64 << 10)));
        run_with(
            &g,
            "CREATE (a:Inbox {k: 1}) WITH a UNWIND range(1, 400) AS i \
             CREATE (a)-[:HOLDS {text: $t + toString(i)}]->(:Letter {i: i})",
            params,
        )
        .expect("the fixture's letters");
    }
    // Two MATCHes, so the hop binds its relationships lean and reads their
    // texts as one batch; a size, so the rows hold none of them.
    let read = "MATCH (a:Inbox {k: 1}) MATCH (a)-[r:HOLDS]->(l:Letter) RETURN l.i AS i, size(r.text) AS n";
    let share = 8 * MIB;
    let (refused, peak) = {
        let _pool = Pool::of(share, share);
        let r = run(&g, read);
        (r, last_statement_peak())
    };
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a hop reading 26 MB of its relationships' texts past a share of 8 MiB was not refused by name: {refused:?}"
    );
    assert!(
        peak <= share + 4 * MIB,
        "the hop was refused holding {} MiB by its meter, against a share of {} MiB: its gather was charged only once \
         it was held",
        peak / MIB,
        share / MIB
    );
    let fits = {
        let _pool = Pool::of(1 << 34, 1 << 34);
        run(&g, read)
    };
    assert_eq!(fits.expect("the hop under a share it fits").rows.len(), 400);
}
