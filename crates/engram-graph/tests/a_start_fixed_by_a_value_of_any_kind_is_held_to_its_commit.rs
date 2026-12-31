//! ONE LOOKED AND DID NOT FIND, ANOTHER MADE IT AND COMMITTED FIRST: the first is refused, of
//! whatever kind the value it looked for is, by whatever clause it looked and on whatever road
//! it was answered. So it is where the other gave the value to a node that was there. A value
//! that is another refuses nothing.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counts = BTreeMap<String, u64>;

/// A value looked for, the same one written another way where there is another, and one of its
/// kind that is not it.
const KINDS: [(&str, &str, &str, &str); 11] = [
    ("a string", "'new'", "'new'", "'other'"),
    ("a number", "77", "77.0", "78"),
    ("a date", "date('2026-03-29')", "date('2026-03-29')", "date('2026-03-30')"),
    ("a datetime", "datetime('2026-03-29T01:00:00Z')", "datetime('2026-03-29T01:00:00Z')", "datetime('2026-03-29T03:00:00+02:00')"),
    ("a local datetime", "localdatetime('2026-03-29T01:00:00')", "localdatetime('2026-03-29T01:00:00')", "localdatetime('2026-03-29T01:00:01')"),
    ("a time", "time('09:30:00+01:00')", "time('09:30:00+01:00')", "time('08:30:00Z')"),
    ("a boolean", "true", "true", "false"),
    ("a duration", "duration('P1DT1H')", "duration({days: 1, hours: 1})", "duration('PT25H')"),
    ("a point", "point({x: 1, y: 2})", "point({x: 1.0, y: 2.0})", "point({x: 2, y: 1})"),
    ("a list", "[1, 2]", "[1.0, 2.0]", "[2, 1]"),
    ("a list of texts", "['a', 'b']", "['a', 'b']", "['ab']"),
];

/// A look for `VALUE`, whether the value is made with a relationship to it, and whether an index
/// is asked for it where one is declared.
const LOOKS: [(&str, bool, bool); 15] = [
    ("MATCH (n:Slot {v: VALUE}) SET n.seen = 1", false, true),
    ("MATCH (n:Slot) WHERE n.v = VALUE SET n.seen = 1", false, true),
    ("MATCH (n:Slot) WHERE n.v IN [VALUE, 'zz'] SET n.seen = 1", false, true),
    ("MATCH (n:Slot) WHERE n.v = VALUE OR n.v = 'zz' SET n.seen = 1", false, true),
    ("MATCH (n:Slot) WHERE n.v IN [VALUE, null] SET n.seen = 1", false, false),
    ("UNWIND [VALUE] AS x MATCH (n:Slot {v: x}) SET n.seen = 1", false, true),
    ("UNWIND [VALUE] AS x MATCH (n:Slot) WHERE n.v = x SET n.seen = 1", false, true),
    ("UNWIND [VALUE] AS x MATCH (n:Slot) WHERE n.v IN [x, 'zz'] SET n.seen = 1", false, true),
    ("MATCH (n:Slot {v: VALUE, kind: 'x'}) SET n.seen = 1", false, true),
    ("MERGE (n:Slot {v: VALUE}) SET n.kind = 'x'", false, true),
    ("MATCH (h)-[:HOLDS]->(n:Slot {v: VALUE}) SET h.seen = 1", true, true),
    ("UNWIND [VALUE] AS x WITH x WHERE NOT EXISTS { MATCH (q:Slot {v: x}) } CREATE (:Missing)", false, false),
    ("UNWIND [VALUE] AS x WITH x WHERE NOT EXISTS { MATCH (q:Slot) WHERE q.v = x } CREATE (:Missing)", false, false),
    ("MATCH (n:Slot {v: VALUE}) RETURN n.k", false, true),
    ("MATCH (n:Slot) WHERE n.v = VALUE RETURN n.k", false, true),
];

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// Seven hundred slots, each held by a hook, two of them with a value of their own: past the
/// size under which a label is walked whatever its indexes.
fn slots(index: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if index {
        run(&g, "CREATE INDEX slot_v FOR (n:Slot) ON (n.v)");
    }
    run(&g, "UNWIND range(1, 700) AS i CREATE (:Hook {k: i})-[:HOLDS]->(:Slot {k: i, kind: 'x'})");
    run(&g, "MATCH (n:Slot) WHERE n.k <= 2 SET n.v = 'v' + toString(n.k)");
    run(&g, "MATCH (n:Slot {v: 'v1'}) RETURN n.k");
    g.set_precision_locking(true);
    g
}

/// Whether a transaction that looks and then writes is refused, where `beside` is committed
/// between the two and its commit; and what its look counted.
fn refused(index: bool, look: &str, beside: &str) -> (bool, Counts) {
    let g = slots(index);
    let (txn, c) = g.with_txn(g.open_txn(), || {
        let (_, c) = engram_observe::with_counters(|| run(&g, look));
        run(&g, "CREATE (:Kept)");
        c
    });
    run(&g, beside);
    match g.commit_owned(txn) {
        Ok(()) => (false, c),
        Err(GraphError::TxnConflict) => (true, c),
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// Every look for every kind of value, beside one that makes it, one that gives it and one that
/// makes another. `held`: what each look's counters are held to.
fn every_look(index: bool, held: &dyn Fn(&str, &str, bool, &Counts)) {
    let mut wrong = Vec::new();
    for (kind, value, again, other) in KINDS {
        for (look, hooked, sought) in LOOKS {
            // A path to an end that is not there, sought by a number or a string, is not held:
            // `what_a_commit_does_not_notice_today` has it.
            if hooked && ["a string", "a number"].contains(&kind) {
                continue;
            }
            let look = look.replace("VALUE", value);
            let made = |v: &str| match hooked {
                true => format!("CREATE (:Hook {{k: 0}})-[:HOLDS]->(:Slot {{k: 0, kind: 'x', v: {v}}})"),
                false => format!("CREATE (:Slot {{k: 0, kind: 'x', v: {v}}})"),
            };
            let (caught, c) = refused(index, &look, &made(again));
            held(kind, &look, sought, &c);
            let (given, _) = refused(index, &look, &format!("MATCH (n:Slot {{k: 77}}) SET n.v = {again}"));
            let (apart, _) = refused(index, &look, &made(other));
            println!("VERDICT made {caught} given {given} another {apart}: {kind}: `{look}`");
            if (caught, given, apart) != (true, true, false) {
                wrong.push(format!("{kind}: `{look}`: made {caught}, given {given}, another {apart}"));
            }
        }
    }
    assert!(wrong.is_empty(), "a value another committed first got through, or one that is not it was refused: {wrong:#?}");
}

#[test]
fn what_a_walk_looked_for_is_held() {
    every_look(false, &|_, _, _, _| {});
}

/// THE SAME BY A DECLARED INDEX, which each look asks: one that reads only the nodes that hold
/// the value has read nothing where there are none, and the value it registered is all there is
/// to hold.
#[test]
fn what_an_index_was_asked_for_is_held() {
    every_look(true, &|kind, look, sought, c| {
        let a_time = kind.contains("time") || kind == "a date";
        let took = if a_time { "graph.index equality probe took a time" } else { "graph.index equality probe took a value with no order" };
        // A row's EXISTS asks an index for a time and for no boolean, point, duration or list; a
        // boolean is not put before a string beside it on a key none is declared on.
        let asks = (sought || (a_time && look.contains("EXISTS"))) && !(kind == "a boolean" && look.contains("kind:"));
        if asks && !["a string", "a number"].contains(&kind) {
            assert!(c.get(took).copied().unwrap_or(0) > 0, "the premise: no index was asked for {kind}: `{look}`: {c:?}");
        }
    });
}

/// A BOOLEAN'S DECLARED KEY DOES NOT PUT OUT A NUMBER'S beside it, on which none is declared: the
/// node is sought by its number.
#[test]
fn a_boolean_is_not_put_before_a_number() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX slot_done FOR (n:Slot) ON (n.done)");
    run(&g, "UNWIND range(1, 4000) AS i CREATE (:Slot {k: i, done: i % 2 = 0})-[:IN]->(:Row {k: i})");
    let look = "MATCH (n:Slot {k: 700, done: true})-[:IN]->(r) RETURN r.k AS k";
    // The first builds what the others are answered from.
    for _ in 0..3 {
        let (rows, c) = engram_observe::with_counters(|| run(&g, look));
        assert_eq!(rows, [vec![Value::Int(700)]]);
        let by_its_number = c.get("interp.seed answered by an undeclared key's index").copied().unwrap_or(0);
        assert!(by_its_number > 0, "a flag's index put out the seek of a number: {c:?}");
    }
}
