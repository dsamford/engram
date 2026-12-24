//! The middle join builds an end's far half once the walks it replaces have
//! paid for it, and never for a path of two hops (ledger L-2296).
//!
//! `join_at_middle` answers a both-bound path as a join at its first
//! interior node once an end repeats across rows. It built the end's far
//! half at the end's second sight whatever the half cost. In process, a hub
//! of 40,000 against fifty rows of twenty: the hub's whole far half built at
//! the second row, 41,000 hop ends bound and 172 ms where the plain walk is
//! 1,000 hop ends and 14 ms.
//!
//! A row answered from the far half still expands the start's first hop, so
//! the join saves a row the cheaper walk of the whole path less that hop,
//! and the far half costs the end's first hop times the hops between it and
//! the middle. Held here: a path of two hops is never joined, whatever its
//! end holds, and binds no more than its walk does; a path of three hops is
//! joined at the sight where the walks so far have paid for the far half,
//! not before; an end that repeats too few times is walked every time; and
//! every answer is what the same question answers written with no
//! both-bound path at all.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "interp.middle join built its far half once for a repeated end";
const ANSWERED: &str = "interp.middle join answered a row from its far half";
const NOT_WORTH: &str = "interp.middle join declined: a row's walk costs no more than the join's near half";
const BOUND_BARE: &str = "interp.matcher bound a hop end bare";

fn run(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (rows, t) = engram_observe::with_trace(|| {
        run_query(g, &s, BTreeMap::new())
            .unwrap_or_else(|e| panic!("run `{q}`: {e}"))
            .rows
    });
    (rows, t.counters().iter().map(|(k, v)| (k.clone(), *v)).collect())
}

fn get(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 2,000 `Mid`s, each with one `C` to one of a hundred `End`s (twenty
/// each); every `End` has one `D` to one of ten `Far`s (ten each). One hub
/// with an `A` to two hundred of the `Mid`s, two of each `End`'s twenty: a
/// walk from a `Far` reaches two hundred `Mid`s to keep twenty. Every table
/// the join's sizes are read from is resident before a test's statement
/// runs.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, id: i64| {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Int(id));
        g.create_node(&[label.into()], &m).expect("node")
    };
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &BTreeMap::new()).expect("rel");
    };
    let hub = node("Hub", 0);
    let fars: Vec<u64> = (0..10).map(|z| node("Far", z)).collect();
    let ends: Vec<u64> = (0..100).map(|e| node("End", e)).collect();
    for i in 0..2_000i64 {
        let mid = node("Mid", i);
        if (i / 100) % 10 == 0 {
            rel(hub, "A", mid);
        }
        rel(mid, "C", ends[(i % 100) as usize]);
    }
    for (e, end) in ends.iter().enumerate() {
        rel(*end, "D", fars[e % 10]);
    }
    g.set_degree_table_after(0);
    let _ = g.warm();
    for q in [
        "MATCH (h:Hub)-[:A]->(m) RETURN count(m)",
        "MATCH (m:Mid)<-[:A]-(h) RETURN count(h)",
        "MATCH (m)-[:C]->(e:End) RETURN count(m)",
        "MATCH (e:End)<-[:C]-(m) RETURN count(m)",
        "MATCH (e:End)-[:D]->(z) RETURN count(z)",
        "MATCH (z:Far)<-[:D]-(e) RETURN count(e)",
    ] {
        let _ = run(&g, q);
        let _ = run(&g, q);
    }
    g
}

/// TWO HOPS ARE NEVER JOINED. Twenty-five ends of twenty, each to the hub of
/// two hundred: the hub repeats on every row, and its far half is not built.
/// The walk binds its own five hundred hop ends and no more.
#[test]
fn a_path_of_two_hops_is_walked_whatever_its_end_holds() {
    let g = corpus();
    let q = "MATCH (h:Hub {id: 0}), (e:End) WHERE e.id < 25 MATCH (e)<-[:C]-(m)<-[:A]-(h) RETURN count(m) AS n";
    let _ = run(&g, q);
    let (rows, c) = run(&g, q);
    assert_eq!(rows, vec![vec![Value::Int(50)]]);
    assert_eq!((get(&c, BUILT), get(&c, ANSWERED)), (0, 0), "{c:#?}");
    assert!(get(&c, NOT_WORTH) >= 24, "every row after the first was priced and walked: {c:#?}");
    assert!(get(&c, BOUND_BARE) <= 1_000, "{} hop ends bound", get(&c, BOUND_BARE));
    let (oracle, _) = run(&g, "MATCH (e:End) WHERE e.id < 25 MATCH (e)<-[:C]-(m) WHERE (m)<-[:A]-(:Hub {id: 0}) RETURN count(m) AS n");
    assert_eq!(rows, oracle);
}

/// THREE HOPS ARE JOINED ONCE THEIR WALKS HAVE PAID. Ten `Far`s, each
/// reached from the hub through its ten `End`s: a row's walk from its `Far`
/// is ten first hops times the twenty `C` an `End` holds, 200, against the
/// join's ten; the hub's far half is its two hundred `A`. One sight pays
/// 190 of it and two pay 380, so the third builds it and the eight rows
/// after the second are answered from it.
#[test]
fn a_path_of_three_hops_is_joined_once_its_walks_have_paid_for_the_far_half() {
    let g = corpus();
    let q = "MATCH (z:Far), (h:Hub {id: 0}) MATCH (z)<-[:D]-(e:End)<-[:C]-(m:Mid)<-[:A]-(h) RETURN count(m) AS n";
    let _ = run(&g, q);
    let (rows, c) = run(&g, q);
    assert_eq!(rows, vec![vec![Value::Int(200)]]);
    assert_eq!(get(&c, BUILT), 1, "{c:#?}");
    assert_eq!(get(&c, ANSWERED), 8, "the third row to the tenth: {c:#?}");
    let (oracle, _) =
        run(&g, "MATCH (z:Far) MATCH (z)<-[:D]-(e:End)<-[:C]-(m:Mid) WHERE (m)<-[:A]-(:Hub {id: 0}) RETURN count(m) AS n");
    assert_eq!(rows, oracle);
}

/// AN END THAT REPEATS TOO FEW TIMES IS WALKED EVERY TIME: at the second of
/// two `Far`s the first has paid 190 of the two hundred the far half costs.
#[test]
fn an_end_that_repeats_too_few_times_is_walked_every_time() {
    let g = corpus();
    let q = "MATCH (z:Far), (h:Hub {id: 0}) WHERE z.id < 2 MATCH (z)<-[:D]-(e:End)<-[:C]-(m:Mid)<-[:A]-(h) \
             RETURN count(m) AS n";
    let _ = run(&g, q);
    let (rows, c) = run(&g, q);
    assert_eq!(rows, vec![vec![Value::Int(40)]]);
    assert_eq!((get(&c, BUILT), get(&c, ANSWERED)), (0, 0), "{c:#?}");
}
