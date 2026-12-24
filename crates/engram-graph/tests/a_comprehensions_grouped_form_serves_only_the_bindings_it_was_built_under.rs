//! A pattern comprehension's grouped form serves only rows that bind what it
//! was built under (ledgers L-2432 and L-2428).
//!
//! A comprehension asked for row after row, with one outer binding moving,
//! is answered once for every value of that binding and each row is served
//! by a lookup (`decorrelated_answer`). The grouped answer was built with the
//! row's other bindings as they stood, and served every later row by the one
//! binding alone:
//!
//! - a binding that first moved after the grouping got the first value's
//!   groups: a depot's crates asked for depot 2 were depot 1's (L-2432);
//! - since memos are keyed by site (L-2428), one text at two places of a
//!   statement is one site, and the places can bind different variables: an
//!   arm binding the crate the comprehension names was served the answers of
//!   an arm that left it free, every crate of the pilot's where the answer
//!   was that crate or none. In a predicate over a visibility comprehension
//!   a superset is a leak, not a hide.
//!
//! The groups now keep the other bindings they were built under, names and
//! values, and serve a row only if its others are those; a row that binds
//! others declines the site, which walks per row from then on. Each answer is
//! held to an oracle computed apart from the engine.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("not an integer: {other:?}"),
    }
}

/// Rows as the tests compare them: each row's integers, and its list sorted.
type Rows = Vec<(Vec<i64>, Vec<i64>)>;

/// The rows `src` answers on `g`, each a row of integers and its list sorted,
/// the rows sorted, and the counters it fired.
fn run(g: &Graph, src: &str) -> (Rows, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    let mut rows: Rows = r
        .unwrap_or_else(|e| panic!("{src}: {e}"))
        .rows
        .into_iter()
        .map(|row| {
            let (last, rest) = row.split_last().expect("a row");
            let Value::List(items) = last else { panic!("not a list: {last:?}") };
            let mut items: Vec<i64> = items.iter().map(int).collect();
            items.sort_unstable();
            (rest.iter().map(int).collect(), items)
        })
        .collect();
    rows.sort();
    (rows, c.into_iter().collect())
}

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Three pilots and six crates, in two depots: pilot `p` ties crates `2p`
/// and `2p + 1`, and crate `c` is stowed in depot `1 + c % 2`, so each pilot
/// has one crate in each depot. Twelve stamps, linked to nothing, repeat rows
/// without an UNWIND.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let pilots: Vec<u64> = (0..3).map(|p| node(&g, "Pilot", p)).collect();
    let depots: Vec<u64> = (1..=2).map(|d| node(&g, "Depot", d)).collect();
    for c in 0..6i64 {
        let crate_ = node(&g, "Crate", c);
        g.create_rel(pilots[(c / 2) as usize], "TIES", crate_, &none).expect("ties");
        g.create_rel(crate_, "STOWED_IN", depots[(c % 2) as usize], &none).expect("stowed");
    }
    for s in 0..12 {
        node(&g, "Stamp", s);
    }
    g
}

/// The crates pilot `p` ties.
fn ties(p: i64) -> Vec<i64> {
    vec![2 * p, 2 * p + 1]
}

const COMP: &str = "[(p)-[:TIES]->(c:Crate) | c.n]";

/// AN ARM THAT BINDS WHAT ANOTHER LEFT FREE: one comprehension text in two
/// arms, the first repeating each pilot with the crate free (grouped by the
/// pilot), the second binding pilot and crate, where the answer is that
/// crate or none. In both orders of the arms.
#[test]
fn an_arm_that_binds_the_crate_is_not_served_the_groups_of_one_that_left_it_free() {
    let free = format!("MATCH (p:Pilot) UNWIND range(1, 12) AS rep RETURN p.n AS pn, -1 AS cn, {COMP} AS crates");
    let bound = format!("MATCH (p:Pilot), (c:Crate) RETURN p.n AS pn, c.n AS cn, {COMP} AS crates");
    let mut want: Rows = Vec::new();
    for p in 0..3i64 {
        for _ in 0..12 {
            want.push((vec![p, -1], ties(p)));
        }
        for c in 0..6i64 {
            want.push((vec![p, c], if c / 2 == p { vec![c] } else { vec![] }));
        }
    }
    want.sort();
    for (first, second) in [(&free, &bound), (&bound, &free)] {
        let g = estate();
        let (rows, _) = run(&g, &format!("{first} UNION ALL {second}"));
        assert_eq!(rows, want, "{first} UNION ALL {second}");
    }
}

/// A BINDING THAT MOVES AFTER THE GROUPING: the depot is fixed for the
/// first thirty-six rows, where only the pilot moves and the comprehension
/// is grouped by it, and then moves to depot 2.
#[test]
fn a_binding_that_moves_after_the_grouping_is_not_served_the_first_values_groups() {
    let src = "UNWIND [1, 2] AS dn MATCH (d:Depot {n: dn}) UNWIND range(1, 12) AS rep MATCH (p:Pilot) \
               RETURN dn, p.n AS pn, [(p)-[:TIES]->(c:Crate)-[:STOWED_IN]->(d) | c.n] AS crates";
    let mut want: Rows = Vec::new();
    for dn in 1..=2i64 {
        for p in 0..3i64 {
            for _ in 0..12 {
                want.push((vec![dn, p], vec![2 * p + (dn - 1)]));
            }
        }
    }
    want.sort();
    let g = estate();
    let (rows, c) = run(&g, src);
    assert_eq!(rows, want, "{src}");
    // The fixture: the comprehension was grouped, or the test asks nothing.
    assert!(
        c.get("interp.comprehension evaluated once for every correlated value").copied().unwrap_or(0) > 0,
        "the comprehension was never grouped: {c:?}"
    );
}

/// THE SAME WITH NO UNWIND: the rows come from three MATCHes, the depots
/// ordered so depot 1's thirty-six rows come first. An UNWIND carries only
/// what the clauses after it read (`live_carry`); this form holds the
/// grouping to its own account, apart from that.
#[test]
fn a_binding_that_moves_after_the_grouping_with_no_unwind_is_not_served_the_first_values_groups() {
    let src = "MATCH (d:Depot) WITH d ORDER BY d.n MATCH (r:Stamp) MATCH (p:Pilot) \
               RETURN d.n AS dn, p.n AS pn, [(p)-[:TIES]->(c:Crate)-[:STOWED_IN]->(d) | c.n] AS crates";
    let mut want: Rows = Vec::new();
    for dn in 1..=2i64 {
        for p in 0..3i64 {
            for _ in 0..12 {
                want.push((vec![dn, p], vec![2 * p + (dn - 1)]));
            }
        }
    }
    want.sort();
    let g = estate();
    let (rows, c) = run(&g, src);
    assert_eq!(rows, want, "{src}");
    // The fixture: the comprehension was grouped under depot 1, and depot
    // 2's rows found those groups, or the test asks nothing.
    assert!(
        c.get("interp.comprehension evaluated once for every correlated value").copied().unwrap_or(0) > 0,
        "the comprehension was never grouped: {c:?}"
    );
    assert!(
        c.get("interp.comprehension declined to group: a row binds other than its groups were built under")
            .copied()
            .unwrap_or(0)
            > 0,
        "no row met groups built under another depot: {c:?}"
    );
}
