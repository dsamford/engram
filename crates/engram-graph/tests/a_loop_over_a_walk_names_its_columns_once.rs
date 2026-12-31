//! Every loop over a columnar walk names the walk's columns once, before its
//! rows, and not again for each row (ledger L-2673).
//!
//! A walk binds each member's columns into the scope its predicate is
//! evaluated in, under a name made for each column. Every loop but the
//! columnar stage's (ledger L-2324) made those names again for every member:
//! a filter over a whole label formatted a name a column for each of its
//! members, on the statement's one thread.
//!
//! Held here, over synthetic nodes:
//!
//! - each road that loops over a walk names its locals a few times a
//!   statement, whatever its members are, counted by the names made;
//! - each answers what the general path answers (the columnar scans switched
//!   off), where a value is missing, above all after a member that has it, and
//!   where a predicate raises for one member;
//! - the seed's column filter reads its statement's stop as it judges, not
//!   once it has judged its whole label, and a stop there is the statement's
//!   cancellation, never the rows it had.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, ZoneProvider, parse_statement};
use engram_graph::{Graph, RunError, run_query, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const NAMED: &str = "interp.columnar walk named its locals";

type Counters = BTreeMap<String, u64>;
type Rows = Vec<Vec<Value>>;

/// The statement's rows, or the error it raised in words, and its counters.
fn attempt(g: &Graph, src: &str) -> (Result<Rows, String>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, needles()));
    (r.map(|r| r.rows).map_err(|e| e.to_string()), t.counters().clone())
}

/// What a statement here is asked with: one text no node holds, and one some do.
fn needles() -> BTreeMap<String, Value> {
    let list = |xs: &[&str]| Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into());
    BTreeMap::from([
        ("nobody".to_string(), list(&["no-such-text"])),
        ("some".to_string(), list(&["a"])),
        ("odd".to_string(), list(&["a", "z"])),
    ])
}

fn rows(g: &Graph, src: &str) -> (Rows, Counters) {
    let (r, c) = attempt(g, src);
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")), c)
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// 600 items in id order: a name and a `k` on all, a score on two in three
/// (none on the first, and none on each that follows two with one), a flag on
/// one in five, a second label on one in four, and a TAGGED relationship from
/// each to one of four tags, every other one weighed.
fn estate() -> Graph {
    let g = empty();
    rows(&g, "UNWIND range(0, 3) AS t CREATE (:Tag {t: t})");
    rows(
        &g,
        "UNWIND range(0, 599) AS i CREATE (n:Item {name: 'n-' + toString(1000 + i), k: i % 13}) \
         WITH n, i \
         FOREACH (_ IN CASE WHEN i % 3 = 0 THEN [] ELSE [1] END | SET n.score = i % 17) \
         FOREACH (_ IN CASE WHEN i % 5 = 0 THEN [1] ELSE [] END | SET n.flag = true) \
         FOREACH (_ IN CASE WHEN i % 4 = 0 THEN [1] ELSE [] END | SET n:Hot)",
    );
    rows(&g, "MATCH (n:Item) MATCH (t:Tag {t: n.k % 4}) CREATE (n)-[:TAGGED]->(t)");
    rows(&g, "MATCH (n:Item)-[r:TAGGED]->(:Tag) WHERE n.k % 2 = 0 SET r.w = n.k");
    g
}

/// The most times one of these statements may name a walk's locals: once a
/// walk, and none here loads more than a walk a worker and a few besides.
const A_FEW: u64 = 8;

/// `road` ran, and named its walks' locals a few times and not once a row.
#[track_caller]
fn named_once_a_walk(road: &str, ran: &str, c: &Counters, most: u64) {
    assert!(count(c, ran) >= 1, "{road}: the road was not taken (`{ran}`): {c:#?}");
    let named = count(c, NAMED);
    assert!(named >= 1, "{road}: no walk named its locals: {c:#?}");
    assert!(named <= most, "{road}: its walks' locals were named {named} times, once a row and not once a walk: {c:#?}");
}

// A label test or an arithmetic one keeps each predicate out of the seeks and
// the column-at-a-time evaluator, so that the walk's loop judges its members.

const FILTER: &str = "MATCH (n:Item) WHERE any(x IN $some WHERE toString(n.k) <> x) AND (n:Hot OR coalesce(n.score, 99) > 9) \
                      RETURN n.name AS name ORDER BY name";
const AGGREGATE: &str = "MATCH (n:Item) WHERE n:Hot OR coalesce(n.score, 99) > 9 \
                         RETURN count(n.score) AS c, sum(coalesce(n.score, 100)) AS s";
const TWO_PHASES: &str = "MATCH (n:Item) WHERE n:Hot OR n.k > 2 \
                          RETURN n.name AS name, coalesce(n.score, -1) AS s ORDER BY name";
const ONE_PHASE: &str = "MATCH (n:Item) WHERE n:Hot OR coalesce(n.score, 99) > 9 RETURN coalesce(n.score, -1) AS s";
const HITS: &str = "MATCH (n:Item) WHERE n.score IS NULL OR n.score > 9 RETURN coalesce(n.score, -1) AS s";
const HOP: &str = "MATCH (s)-[r:TAGGED]->(t) WHERE s.k IS NOT NULL \
                   RETURN t.t AS tag, count(r.w) AS c, sum(coalesce(r.w, 100)) AS w ORDER BY tag";
const SHARES: &str = "WITH 1 AS one MATCH (n:Item) WHERE n:Hot OR n.k > 2 \
                      WITH n.k AS k, count(n.score) AS c, sum(coalesce(n.score, 100)) AS s RETURN k, c, s ORDER BY k";

const FILTERED: &str = "interp.seeds filtered by columns";
const LEFT_OUT: &str = "interp.seed column filter left a conjunct it does not take to the WHERE";
const AGGREGATED: &str = "interp.columnar aggregate's walk gave back what its fold let go";
const PROJECTED: &str = "interp.columnar projection scans";
const BY_COLUMN: &str = "interp.columnar projection predicate evaluated column-at-a-time";
const HOPPED: &str = "interp.columnar hop aggregate scans";
const ON_WORKERS: &str = "interp.columnar stage folded its survivors on the workers";
const STREAMED: &str = "interp.columnar projection streamed its capped filter a window at a time";
const NARROW_FIRST: &str = "interp.columnar projection judged its narrow conjuncts before a window's wide columns";

#[test]
fn the_seeds_column_filter_names_its_columns_once() {
    let (_, c) = rows(&estate(), FILTER);
    assert_eq!(count(&c, LEFT_OUT), 1, "{c:#?}");
    named_once_a_walk("the seed's column filter", FILTERED, &c, A_FEW);
}

#[test]
fn the_aggregates_walk_names_its_columns_once() {
    let (_, c) = rows(&estate(), AGGREGATE);
    named_once_a_walk("the aggregate's walk", AGGREGATED, &c, A_FEW);
}

#[test]
fn the_projections_two_phases_name_their_columns_once_each() {
    let (_, c) = rows(&estate(), TWO_PHASES);
    named_once_a_walk("the projection's two phases", PROJECTED, &c, A_FEW);
}

#[test]
fn the_projections_one_phase_names_its_columns_once() {
    let (_, c) = rows(&estate(), ONE_PHASE);
    named_once_a_walk("the projection's one phase", PROJECTED, &c, A_FEW);
}

#[test]
fn a_projections_hits_name_their_columns_once() {
    let g = estate();
    // The first asking keeps the columns, and the second judges by them.
    rows(&g, HITS);
    let (_, c) = rows(&g, HITS);
    named_once_a_walk("the projection's hits", BY_COLUMN, &c, A_FEW);
}

#[test]
fn a_hops_relationships_name_their_columns_once() {
    let (_, c) = rows(&estate(), HOP);
    named_once_a_walk("the hop's relationships", HOPPED, &c, A_FEW);
}

/// The shares' answer with four workers, once one thread has kept the columns.
fn on_the_workers(g: &Graph) -> (Rows, Counters) {
    rows(g, SHARES);
    g.set_exec(Some(Arc::new(TestExec(4))));
    g.set_parallel_min_rows(2);
    let out = rows(g, SHARES);
    g.set_exec(None);
    out
}

#[test]
fn a_stages_shares_name_their_columns_once_each() {
    let (_, c) = on_the_workers(&estate());
    named_once_a_walk("the stage's shares", ON_WORKERS, &c, A_FEW);
}

const REELS: i64 = 10_000;

/// Ten thousand nodes of two labels, each with a kilobyte of text and two
/// numbers, one in 997 of them wanted; and a property-column cache that has
/// room for the numbers and not for the texts.
fn wide_estate() -> Graph {
    let g = empty();
    for i in 0..REELS {
        let mut props = BTreeMap::from([
            ("name".to_string(), Value::Str(format!("r-{i:05}"))),
            ("wide".to_string(), Value::Str(format!("{}:{i}", "w".repeat(1_000)))),
            ("made".to_string(), Value::Int(1_000_000 + i)),
        ]);
        // One in seven has no `seen`: unknown, and not wanted.
        if i % 7 != 0 || i % 997 == 3 {
            props.insert("seen".to_string(), Value::Int(1_000_000 + i + if i % 997 == 3 { -5 } else { 5 }));
        }
        g.create_node(&["Reel".to_string(), "Kept".to_string()], &props).expect("a reel");
    }
    g.shared_store().seal();
    g.set_prop_column_budget(8 << 20);
    g
}

const WINDOWS: &str = "MATCH (c:Reel:Kept) WHERE c.wide <> 'none' AND c.seen < c.made \
                       RETURN c.name AS name, c.wide AS wide LIMIT 500";

/// A capped filter over a column too wide to hold is read a window at a time,
/// and what its narrow conjuncts leave of two labels' members is judged from
/// a walk of their own: each window names its columns once, and the narrow
/// walk once for all its chunks.
#[test]
fn a_streamed_filters_windows_and_its_narrow_walk_name_their_columns_once_each() {
    let g = wide_estate();
    let (got, c) = rows(&g, WINDOWS);
    assert_eq!(got.len(), 11, "the wanted: {c:#?}");
    assert_eq!(count(&c, NARROW_FIRST), 1, "{c:#?}");
    named_once_a_walk("the streamed filter", STREAMED, &c, 64);
    g.set_columnar_scans(false);
    let (want, _) = rows(&g, WINDOWS);
    assert!(got == want, "the streamed filter answered otherwise than the general path");
}

/// A result as the roads are held to it: its rows, or that it was refused by
/// the division by zero (the roads word the error's place differently).
fn outcome(r: Result<Rows, String>) -> Result<Rows, String> {
    r.map_err(|e| if e.to_lowercase().contains("zero") { "a division by zero".to_string() } else { e })
}

/// Asked twice, cold and from the columns the first asking kept, a statement
/// answers what the general path answers; its first asking's counters.
#[track_caller]
fn answers_as_the_general_path(g: &Graph, src: &str) -> (Result<Rows, String>, Counters) {
    let (cold, c) = attempt(g, src);
    let (warm, _) = attempt(g, src);
    g.set_columnar_scans(false);
    let (want, _) = attempt(g, src);
    g.set_columnar_scans(true);
    let want = outcome(want);
    for (when, got) in [("cold", cold), ("warm", warm)] {
        let got = outcome(got);
        assert!(got == want, "{when}, `{src}` answered otherwise than the general path: {got:?} against {want:?}");
    }
    (want, c)
}

/// A MISSING VALUE AFTER A PRESENT ONE. The walk's locals are kept from row to
/// row, so a member that lacks a value must have it bound as null, never left
/// as the member before had it. The first item lacks a score, and then every
/// third, each after two that have one; a flag and a label come and go too.
#[test]
fn a_member_without_a_value_is_never_judged_by_the_value_of_the_one_before() {
    let g = estate();
    for src in [
        FILTER,
        AGGREGATE,
        TWO_PHASES,
        ONE_PHASE,
        HITS,
        HOP,
        SHARES,
        "MATCH (n:Item) WHERE any(x IN $some WHERE toString(n.k) <> x) AND n.score IS NULL AND n.flag IS NOT NULL \
         RETURN n.name AS name ORDER BY name",
        "MATCH (n:Item) WHERE n:Hot OR n.flag IS NOT NULL RETURN count(n.flag) AS f, count(n.score) AS c",
        // Projected beside an ORDER BY over a column of the row's own.
        "MATCH (n:Item) WHERE n:Hot OR n.k > 2 RETURN n.name AS name, n.score AS s, n:Hot AS hot \
         ORDER BY coalesce(s, 100) DESC, name LIMIT 300",
    ] {
        let (want, _) = answers_as_the_general_path(&g, src);
        assert!(want.is_ok_and(|r| !r.is_empty()), "`{src}` answers nothing: it holds nothing");
    }
    // Two rows, the first with what the second lacks.
    let g = empty();
    rows(&g, "CREATE (:Item {name: 'a', k: 1, score: 1}), (:Item {name: 'b', k: 1})");
    let (want, _) = answers_as_the_general_path(&g, "MATCH (n:Item) WHERE n:Hot OR n.k = 1 RETURN sum(coalesce(n.score, 10)) AS s");
    assert_eq!(want, Ok(vec![vec![Value::Int(11)]]));
    // The workers' shares, over columns one thread kept.
    let g = estate();
    let (got, c) = on_the_workers(&g);
    assert!(count(&c, ON_WORKERS) >= 1, "{c:#?}");
    g.set_columnar_scans(false);
    let (want, _) = rows(&g, SHARES);
    assert!(got == want, "the workers answered otherwise than the general path: {got:?} against {want:?}");
}

/// A PREDICATE THAT RAISES FOR ONE MEMBER (ledgers L-2251 and L-2284). The
/// filter takes the division and leaves the `any(..)` to the WHERE: the
/// member it raises for is kept for the WHERE, which hides the error where
/// the `any(..)` is False of it and raises it where it is not. The members
/// after it are judged by their own values.
#[test]
fn a_member_its_predicate_raises_for_is_left_to_the_where() {
    const KEPT: &str = "interp.seed column filter kept a member its conjuncts raised for: the WHERE decides it";
    let jobs = || {
        let g = empty();
        // The one whose `d` is 0 stands in the middle, the next has no `d`.
        rows(
            &g,
            "UNWIND range(0, 299) AS i CREATE (j:Job {k: i, kind: CASE WHEN i = 150 THEN 'z' ELSE ['a', 'b', 'c'][i % 3] END}) \
             WITH j, i FOREACH (_ IN CASE WHEN i % 10 = 1 THEN [] ELSE [1] END | \
             SET j.d = CASE WHEN i = 150 THEN 0 ELSE 1 + i % 4 END)",
        );
        g
    };
    let hidden = "MATCH (j:Job) WHERE any(x IN $some WHERE j.kind = x) AND 10 / j.d > 4 RETURN count(j) AS n, sum(j.k) AS s";
    let (want, c) = answers_as_the_general_path(&jobs(), hidden);
    assert!(want.is_ok(), "a False conjunct hides the division by zero: {want:?}");
    assert_eq!(count(&c, KEPT), 1, "one member raises, and is kept for the WHERE: {c:#?}");
    let raised = "MATCH (j:Job) WHERE any(x IN $odd WHERE j.kind = x) AND 10 / j.d > 4 RETURN count(j) AS n, sum(j.k) AS s";
    let (want, _) = answers_as_the_general_path(&jobs(), raised);
    assert_eq!(want, Err("a division by zero".to_string()));
}

/// A time zone of its own: it notes each wall clock it is asked of, and may
/// set a statement's stop at the first. A predicate that builds a time in it
/// says, by the times it was asked of, which members were judged.
struct Judged {
    seen: Mutex<BTreeSet<i64>>,
    stop: Option<Arc<AtomicBool>>,
}

impl ZoneProvider for Judged {
    fn resolve(&self, zone: &str, local_seconds: i64) -> Option<i32> {
        if zone != "Test/Judged" {
            return None;
        }
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(local_seconds);
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::Relaxed);
        }
        Some(0)
    }
}

const STOPS: usize = 6_000;

/// A STOP PART WAY THROUGH THE SEED'S COLUMN FILTER. The stop is set as the
/// first member is judged; the filter reads it at the next multiple of 1,024
/// members and the statement is cancelled there, with no rows. Unread in the
/// loop, all 6,000 members are judged first.
#[test]
fn a_stop_part_way_through_the_seeds_column_filter_ends_it_there() {
    let src = "MATCH (n:Stop) WHERE any(x IN $nobody WHERE n.kind = x) \
               AND datetime({year: 1000 + n.k, month: 1, day: 1, timezone: 'Test/Judged'}) > datetime('0500-01-01T00:00:00Z') \
               RETURN count(n) AS n";
    let ask = |stop: Option<Arc<AtomicBool>>| {
        let g = empty();
        rows(&g, "UNWIND range(0, 5999) AS i CREATE (:Stop {k: i, kind: 'a'})");
        let judged = Arc::new(Judged { seen: Mutex::new(BTreeSet::new()), stop: stop.clone() });
        g.set_zone_provider(judged.clone());
        let q = parse_statement(src).expect("parse");
        let (r, t) = engram_observe::with_trace(|| with_cancel(stop, || run_query(&g, &q, needles())));
        let seen = judged.seen.lock().unwrap_or_else(|e| e.into_inner()).len();
        (r.map(|r| r.rows), seen, t.counters().clone())
    };
    // The premise: unstopped, the filter judges every member.
    let (r, seen, c) = ask(None);
    assert_eq!(r.expect("answered"), [vec![Value::Int(0)]]);
    assert_eq!(count(&c, LEFT_OUT), 1, "{c:#?}");
    assert_eq!(count(&c, FILTERED), 1, "{c:#?}");
    assert_eq!(seen, STOPS, "the filter judges each member by a time of its own");

    let (r, seen, _) = ask(Some(Arc::new(AtomicBool::new(false))));
    assert!(matches!(r, Err(RunError::Cancelled)), "a stopped statement was not cancelled: {r:?}");
    assert!(seen >= 1, "the filter judged no member before its stop");
    assert!(seen <= 1_024, "the filter judged {seen} members after its statement's stop, and not the 1,024 between two reads of it");
}
