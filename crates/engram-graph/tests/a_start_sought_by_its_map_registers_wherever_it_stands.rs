#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! Ledger L-2451: a start the row does not bind, sought by a literal or
//! parameter map, registers its predicate wherever its site has no WHERE: an
//! `OPTIONAL MATCH`, an `EXISTS` or `COUNT` body, a pattern comprehension, a
//! subquery's path turned to begin at its end, and the existence probe a
//! `WHERE`'s pattern predicate seeds its clause from. Where the site has a
//! WHERE, the map alone registers nothing.
//!
//! T1 finds no such node and writes; T2 commits a node or relationship
//! first; then T1 commits, and the counters its commit moved name what
//! refused it. Each case names the road its statement took by a counter the
//! statement moved, so a case that stopped taking its road fails rather than
//! passing on another. The WHERE's fact is the site's, never the content's: a
//! statement holding the same start under a WHERE and in a body without one
//! registers it for the body, in either order.
//!
//! A start whose restriction the transaction holds is compared by its labels,
//! keys and values and goes without building it again, so two tests show that
//! a start held for one value does not answer for another, and that the
//! integer 9 and the float 9.0 are two starts; a third, that a start held by
//! a name nothing had minted still guards after T1 mints it.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PHANTOM: &str = "store.txn phantom conflicts";
const DONE: &str = "MATCH (t:Tally) SET t.done = 1";
const PUBLISHED: &str = "MATCH (t:Tally) WHERE t.done = 1 RETURN count(t) AS k";
const DEPOT_9: &str = "CREATE (:Depot {n: 9})";
const DEPOT_8: &str = "CREATE (:Depot {n: 8})";
const TURNED: &str = "interp.subquery path reversed to its constant end";
const PROBED: &str = "interp.seed probe walked its path lean";
const PER_ROW: &str = "graph.predicate restrictions recorded per row";
const COUNTED_RANGE: &str = "graph.a count in a writing transaction recorded its label's members as a range";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Refused, and a predicate is what refused it.
    Phantom,
    /// Refused by a hop's range: no predicate moved.
    Range,
    /// Committed, T1's write published.
    Commits,
}

struct Case {
    name: &'static str,
    /// A declared index on `Depot.n`: what turns a body and seeds a probe.
    index: bool,
    precision: bool,
    t1: &'static [&'static str],
    maker: &'static str,
    /// A counter T1's statements must move: the road the case is about.
    road: Option<&'static str>,
    expect: Outcome,
}

fn params() -> BTreeMap<String, Value> {
    BTreeMap::from([("n".to_string(), Value::Int(9))])
}

fn count(g: &Graph, src: &str) -> i64 {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let r = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    match r.rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(k)] => *k,
            other => panic!("{src}: one count, got {other:?}"),
        },
        other => panic!("{src}: one row, got {other:?}"),
    }
}

fn run_in_with(g: &Graph, txn: GraphTxn, src: &str, p: BTreeMap<String, Value>) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, p));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    run_in_with(g, txn, src, params())
}

fn stmt(g: &Graph, src: &str) {
    let txn = run_in(g, g.open_txn(), src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

fn moved(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// T1's statements, T2's maker on another thread, then T1's commit: its
/// result, the counters T1's statements moved, those its commit moved, and
/// the graph after it.
#[allow(clippy::type_complexity)]
fn stage(case: &Case) -> (Result<(), GraphError>, BTreeMap<String, u64>, BTreeMap<String, u64>, Graph) {
    let t1: Vec<(&str, BTreeMap<String, Value>)> = case.t1.iter().map(|s| (*s, params())).collect();
    stage_with(case.index, case.precision, &t1, case.maker)
}

/// [`stage`] with each of T1's statements under its own parameters.
#[allow(clippy::type_complexity)]
fn stage_with(
    index: bool,
    precision: bool,
    t1: &[(&str, BTreeMap<String, Value>)],
    maker: &str,
) -> (Result<(), GraphError>, BTreeMap<String, u64>, BTreeMap<String, u64>, Graph) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    if index {
        let q = parse_any("CREATE INDEX depot_n FOR (d:Depot) ON (d.n)").expect("parse the index");
        run_stmt(&g, &q, BTreeMap::new()).expect("declare the index");
    }
    stmt(&g, "CREATE (:Depot {n: 0}), (:Depot {n: 1}), (:Depot {n: 2}), (:Marker), (:Tally)");
    let mut txn = g.open_txn();
    let mut read: BTreeMap<String, u64> = BTreeMap::new();
    for (src, p) in t1.iter().cloned().chain([(DONE, params())]) {
        let (t, c) = engram_observe::with_counters(|| run_in_with(&g, txn, src, p));
        txn = t;
        for (k, v) in c {
            *read.entry(k).or_default() += v;
        }
    }
    std::thread::scope(|s| {
        s.spawn(|| stmt(&g, maker)).join().expect("T2's thread");
    });
    let (r, c) = engram_observe::with_counters(|| g.commit_owned(txn));
    (r, read, c, g)
}

/// What T1's commit came to, named by the counters it moved.
fn outcome(name: &str, r: &Result<(), GraphError>, c: &BTreeMap<String, u64>) -> Outcome {
    match r {
        Err(GraphError::TxnConflict) if moved(c, PHANTOM) > 0 => Outcome::Phantom,
        Err(GraphError::TxnConflict) => Outcome::Range,
        Ok(()) => Outcome::Commits,
        Err(e) => panic!("{name}: T1's commit: {e:?}"),
    }
}

fn txn_counters(c: &BTreeMap<String, u64>) -> Vec<String> {
    c.iter().filter(|(k, v)| k.starts_with("store.txn") && **v > 0).map(|(k, v)| format!("{k} = {v}")).collect()
}

const CASES: &[Case] = &[
    // An OPTIONAL MATCH by a literal map, and by a parameter.
    Case { name: "OPTIONAL MATCH by a literal map, Depot 9 made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) RETURN count(d) AS k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "OPTIONAL MATCH by a literal map, Depot 8 made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) RETURN count(d) AS k"], maker: DEPOT_8, road: None, expect: Outcome::Commits },
    Case { name: "OPTIONAL MATCH by a literal map, precision locking off", index: false, precision: false, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) RETURN count(d) AS k"], maker: DEPOT_9, road: None, expect: Outcome::Commits },
    Case { name: "OPTIONAL MATCH by a parameter map, Depot 9 made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: $n}) RETURN count(d) AS k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "OPTIONAL MATCH by a literal map after a MATCH, in a writing statement", index: false, precision: true, t1: &["MATCH (m:Marker) OPTIONAL MATCH (d:Depot {n: 9}) WITH m, count(d) AS k SET m.seen = k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    // Under a WHERE a start that found none is registered with all the WHERE says of
    // it (ledger L-2483). Of a property no node has ever had the commit cannot tell
    // that the new one lacks it, and refuses.
    Case { name: "OPTIONAL MATCH by a literal map under a WHERE it meets, Depot 9 made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) WHERE d.x = 1 RETURN count(d) AS k"], maker: "CREATE (:Depot {n: 9, x: 1})", road: None, expect: Outcome::Phantom },
    Case { name: "OPTIONAL MATCH by a literal map under a WHERE it fails, Depot 9 made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) WHERE d.x = 1 RETURN count(d) AS k"], maker: "CREATE (:Depot {n: 9, x: 2})", road: None, expect: Outcome::Commits },
    Case { name: "OPTIONAL MATCH by a literal map under a WHERE of a property nothing has had, Depot 9 made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) WHERE d.x = 1 RETURN count(d) AS k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "OPTIONAL MATCH by its label alone, a Depot made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot) RETURN collect(d.n) AS k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    // Counted, the label's members are a range the count read (ledger
    // L-2522), which the commit's ranges refuse the new member by before its
    // predicates are tested.
    Case { name: "OPTIONAL MATCH by its label alone, counted, a Depot made", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot) RETURN count(d) AS k"], maker: DEPOT_9, road: Some(COUNTED_RANGE), expect: Outcome::Range },
    // EXISTS and COUNT bodies.
    Case { name: "EXISTS body by a literal map, Depot 9 made", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (:Depot {n: 9}) } SET m.seen = 1"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "EXISTS body by a literal map, Depot 8 made", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (:Depot {n: 9}) } SET m.seen = 1"], maker: DEPOT_8, road: None, expect: Outcome::Commits },
    Case { name: "EXISTS body by a parameter map, Depot 9 made", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { MATCH (d:Depot {n: $n}) } SET m.seen = 1"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "COUNT body by a literal map, Depot 9 made", index: false, precision: true, t1: &["MATCH (m:Marker) SET m.seen = COUNT { (:Depot {n: 9}) }"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "EXISTS body under its own WHERE: the map alone registers nothing", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { MATCH (d:Depot {n: 9}) WHERE d.x = 1 } SET m.seen = 1"], maker: DEPOT_9, road: None, expect: Outcome::Commits },
    Case { name: "EXISTS body by its label alone, a Box made: not covered", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (:Box) } SET m.seen = 1"], maker: "CREATE (:Box)", road: None, expect: Outcome::Commits },
    // The same start under a WHERE and in a body without one, both orders.
    Case { name: "the same start under a WHERE, then in an EXISTS body", index: false, precision: true, t1: &["OPTIONAL MATCH (d:Depot {n: 9}) WHERE d.x = 1 WITH count(d) AS k MATCH (m:Marker) WHERE NOT EXISTS { (:Depot {n: 9}) } SET m.seen = k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "the same start in an EXISTS body, then under a WHERE", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (:Depot {n: 9}) } OPTIONAL MATCH (d:Depot {n: 9}) WHERE d.x = 1 WITH m, count(d) AS k SET m.seen = k"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    // Pattern comprehensions.
    Case { name: "comprehension by a literal map, Depot 9 made", index: false, precision: true, t1: &["MATCH (m:Marker) SET m.seen = size([(d:Depot {n: 9})<-[:STOWED_IN]-(x) | x])"], maker: DEPOT_9, road: None, expect: Outcome::Phantom },
    Case { name: "comprehension by a literal map under its filter: the map alone registers nothing", index: false, precision: true, t1: &["MATCH (m:Marker) SET m.seen = size([(d:Depot {n: 9})<-[:STOWED_IN]-(x) WHERE x.k = 1 | x])"], maker: DEPOT_9, road: None, expect: Outcome::Commits },
    // A body turned to begin at its end registers the start it is walked
    // from: a Depot 9 nothing connects to refuses it (coarser than needed).
    Case { name: "EXISTS body turned to its end, Depot 9 made", index: true, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (x)-[:STOWED_IN]->(:Depot {n: 9}) } SET m.seen = 1"], maker: DEPOT_9, road: Some(TURNED), expect: Outcome::Phantom },
    Case { name: "EXISTS body turned to its end, Depot 8 made", index: true, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (x)-[:STOWED_IN]->(:Depot {n: 9}) } SET m.seen = 1"], maker: DEPOT_8, road: Some(TURNED), expect: Outcome::Commits },
    Case { name: "EXISTS body not turned (no index), Depot 9 made: not covered", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE NOT EXISTS { (x)-[:STOWED_IN]->(:Depot {n: 9}) } SET m.seen = 1"], maker: DEPOT_9, road: None, expect: Outcome::Commits },
    // The existence probe: a WHERE's pattern predicate toward a constant end
    // seeds the clause from that end, and the predicate is not run again per
    // start (a reading statement: the streaming matcher seeds). A Depot 0
    // made meanwhile, joined to a Marker the probe never
    // reached, adds a row; so does a Marker joined to the Depot 0 it walked.
    Case { name: "probe seed: a new Depot 0 joined to the Marker", index: true, precision: true, t1: &["MATCH (m:Marker) WHERE (m)-[:STOWED_IN]->(:Depot {n: 0}) RETURN id(m) AS i"], maker: "MATCH (m:Marker) CREATE (m)-[:STOWED_IN]->(:Depot {n: 0})", road: Some(PROBED), expect: Outcome::Phantom },
    Case { name: "probe seed: a new Marker joined to the Depot 0 it walked", index: true, precision: true, t1: &["MATCH (m:Marker) WHERE (m)-[:STOWED_IN]->(:Depot {n: 0}) RETURN id(m) AS i"], maker: "MATCH (d:Depot {n: 0}) CREATE (:Marker)-[:STOWED_IN]->(d)", road: Some(PROBED), expect: Outcome::Range },
    Case { name: "probe seed: precision locking off, a new Depot 0 joined to the Marker", index: true, precision: false, t1: &["MATCH (m:Marker) WHERE (m)-[:STOWED_IN]->(:Depot {n: 0}) RETURN id(m) AS i"], maker: "MATCH (m:Marker) CREATE (m)-[:STOWED_IN]->(:Depot {n: 0})", road: Some(PROBED), expect: Outcome::Commits },
    Case { name: "no probe (no index): a new Depot 0 joined to the Marker", index: false, precision: true, t1: &["MATCH (m:Marker) WHERE (m)-[:STOWED_IN]->(:Depot {n: 0}) RETURN id(m) AS i"], maker: "MATCH (m:Marker) CREATE (m)-[:STOWED_IN]->(:Depot {n: 0})", road: None, expect: Outcome::Range },
];

#[test]
fn a_start_sought_by_its_map_registers_wherever_it_stands() {
    let mut wrong = Vec::new();
    for case in CASES {
        let (r, read, c, g) = stage(case);
        let got = outcome(case.name, &r, &c);
        let published = count(&g, PUBLISHED);
        println!("CASE {}: {got:?}, published {published}; {:?}", case.name, txn_counters(&c));
        if got != case.expect {
            wrong.push(format!("{}: expected {:?}, got {got:?}; {:?}", case.name, case.expect, txn_counters(&c)));
        }
        if published != i64::from(got == Outcome::Commits) {
            wrong.push(format!("{}: {got:?} but T1's write published {published} time(s)", case.name));
        }
        if let Some(road) = case.road {
            if moved(&read, road) == 0 {
                wrong.push(format!("{}: the statement did not take its road ({road})", case.name));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Runs T1's statements, each under its own parameters, against each maker:
/// every outcome, what T1's commit published, and how many restrictions
/// T1's statements registered per row, all checked before asserting.
fn run_makers(name: &str, t1: &[(&str, BTreeMap<String, Value>)], makers: &[(&str, Outcome)], per_row: u64) {
    let mut wrong = Vec::new();
    for (maker, expect) in makers {
        let (r, read, c, g) = stage_with(false, true, t1, maker);
        let got = outcome(name, &r, &c);
        let published = count(&g, PUBLISHED);
        let registered = moved(&read, PER_ROW);
        println!("CASE {name}, {maker}: {got:?}, published {published}, registered per row {registered}; {:?}", txn_counters(&c));
        if got != *expect {
            wrong.push(format!("{name}, {maker}: expected {expect:?}, got {got:?}; {:?}", txn_counters(&c)));
        }
        if published != i64::from(got == Outcome::Commits) {
            wrong.push(format!("{name}, {maker}: {got:?} but T1's write published {published} time(s)"));
        }
        if registered != per_row {
            wrong.push(format!("{name}, {maker}: T1 registered {registered} restriction(s) per row, not {per_row}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A start held for one value does not answer for another. A parameter does
/// not change within one statement here (an aggregate's parameter is not
/// written into a pattern's map, a CALL body's imports arrive as rows, and a
/// comprehension's hoisted terms go only into its filter, which registers
/// nothing), so one statement's text runs twice in T1, with $n = 8 and then
/// $n = 9. What is held is compared by what a start says, never by where it
/// stands, so the second value meets the start held for the first exactly as
/// it would at one site. Each value's phantom is refused, and a Depot 7 is
/// not: two restrictions, one a value.
#[test]
fn a_start_held_for_one_value_does_not_answer_for_another() {
    const BODY: &str = "MATCH (m:Marker) WHERE NOT EXISTS { MATCH (d:Depot {n: $n}) } SET m.seen = 1";
    let n = |v: i64| BTreeMap::from([("n".to_string(), Value::Int(v))]);
    run_makers(
        "$n = 8, then $n = 9",
        &[(BODY, n(8)), (BODY, n(9))],
        &[(DEPOT_9, Outcome::Phantom), (DEPOT_8, Outcome::Phantom), ("CREATE (:Depot {n: 7})", Outcome::Commits)],
        2,
    );
}

/// A held start is compared as its restriction keeps a value, never as
/// Cypher compares one: the integer 9 and the float 9.0 are two starts, and
/// both register. The guard tests a node by Cypher's equality (`eq3`), under
/// which 9 and 9.0 are one value, so either restriction refuses a Depot made
/// with either: a statement registering the integer alone is refused by a
/// Depot made with 9.0, one registration covering both.
#[test]
fn an_integer_and_a_float_of_one_value_are_two_starts() {
    const BOTH: &str =
        "MATCH (m:Marker) WHERE NOT EXISTS { (:Depot {n: 9}) } AND NOT EXISTS { (:Depot {n: 9.0}) } SET m.seen = 1";
    const INTEGER: &str = "MATCH (m:Marker) WHERE NOT EXISTS { (:Depot {n: 9}) } SET m.seen = 1";
    const FLOAT_9: &str = "CREATE (:Depot {n: 9.0})";
    run_makers("9 and 9.0 in one statement", &[(BOTH, params())], &[(DEPOT_9, Outcome::Phantom), (FLOAT_9, Outcome::Phantom)], 2);
    run_makers("9 alone", &[(INTEGER, params())], &[(FLOAT_9, Outcome::Phantom), (DEPOT_9, Outcome::Phantom)], 1);
}

/// A start first read while its label had no token is held by name (ledger
/// L-2373), and answers for the start after the name is minted: T1 seeks a
/// Crate nothing had made, makes a Crate of another n itself (minting the
/// label), and seeks the first again, which registers nothing new (one
/// restriction, where building it again would add the token's form beside
/// the name's). The name's form guards as the token's would: the guard
/// looks the name up again at commit, so a Crate with n: 9 made meanwhile
/// refuses T1, and a Crate with n: 7 does not.
#[test]
fn a_start_held_by_a_name_with_no_token_still_guards_once_it_is_minted() {
    const SEEK: &str = "MATCH (m:Marker) WHERE NOT EXISTS { (:Crate {n: 9}) } SET m.seen = 1";
    run_makers(
        "a Crate sought, minted by T1, sought again",
        &[(SEEK, params()), ("CREATE (:Crate {n: 1})", params()), (SEEK, params())],
        &[("CREATE (:Crate {n: 9})", Outcome::Phantom), ("CREATE (:Crate {n: 7})", Outcome::Commits)],
        1,
    );
}
