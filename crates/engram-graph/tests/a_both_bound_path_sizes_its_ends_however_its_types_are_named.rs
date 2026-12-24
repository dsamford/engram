//! A path bound at both ends is walked from its smaller end however its hop
//! names its types (ledger L-2292).
//!
//! The end is chosen from the sizes the adjacency tables hold
//! (`Graph::adjacent_slim_len_hint`, which reads a resident table and
//! declines where there is none). A table is kept under its type tokens in
//! token order, each once, and the three sites that ask built their list in
//! the order the pattern names its types: `[:B|A]`, where `A` was minted
//! first, and `[:A|B|A]` named no table, so the hint declined and the path
//! kept its written end. Measured before the change on a hub of 40,000 and
//! fifty ends of twenty (a debug build): 15 ms with the types in token order,
//! 19,760 ms out of it, 2,000,000 hop ends bound where 1,000 were.
//!
//! Each test holds one of the three sites: the answer and the decision are the
//! same for every naming of the same two types.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const REVERSED: &str = "interp.pattern reversed to drive from the cheaper bound end";
const BOUND_BARE: &str = "interp.matcher bound a hop end bare";
const BUILT: &str = "interp.middle join built its far half once for a repeated end";
const ANSWERED: &str = "interp.middle join answered a row from its far half";
const PRICED: &str = "interp.pattern priced the whole path, not its first hop";
const KEPT: &str = "interp.pattern kept its bound end: the other is no cheaper";

/// `A|B` is the token order (`A` is minted first); the others name the same
/// two types out of it, or one of them twice.
const NAMINGS: [&str; 4] = ["A|B", "B|A", "A|B|A", "B|B|A"];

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

/// One hub with 2,000 relationships out, `A` and `B` by turns (`A` first, so
/// its token is the lower), each to its own `Mid`. Every `Mid` has one `C` to
/// one of a hundred `End`s (twenty each), and every `End` one `D` to one of
/// ten `Far`s. 240 `Src`s have six `Near`s each, three by `A` and three by
/// `B`, and every `Near` has a `C` to the one `Sink`. Forty `Fan`s have an
/// `E` to twenty-five `End`s each.
///
/// Every table the sites read is resident before a test's statement runs: the
/// admission gate is open from the first probe, and each hop is expanded once
/// from either side.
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
        rel(hub, if i % 2 == 0 { "A" } else { "B" }, mid);
        rel(mid, "C", ends[(i % 100) as usize]);
    }
    for (e, end) in ends.iter().enumerate() {
        rel(*end, "D", fars[e % 10]);
    }
    for f in 0..40usize {
        let fan = node("Fan", f as i64);
        for k in 0..25 {
            rel(fan, "E", ends[(f * 25 + k) % 100]);
        }
    }
    let sink = node("Sink", 0);
    for s in 0..240i64 {
        let src = node("Src", s);
        for k in 0..6i64 {
            let near = node("Near", s * 6 + k);
            rel(src, if k % 2 == 0 { "A" } else { "B" }, near);
            rel(near, "C", sink);
        }
    }
    g.set_degree_table_after(0);
    let _ = g.warm();
    for q in [
        "MATCH (h:Hub)-[:A|B]->(m) RETURN count(m)",
        "MATCH (s:Src)-[:A|B]->(m) RETURN count(m)",
        "MATCH (m:Mid)<-[:A|B]-(h) RETURN count(h)",
        "MATCH (m:Near)<-[:A|B]-(s) RETURN count(s)",
        "MATCH (m)-[:C]->(e:End) RETURN count(m)",
        "MATCH (e:End)<-[:C]-(m) RETURN count(m)",
        "MATCH (e:Sink)<-[:C]-(m) RETURN count(m)",
        "MATCH (e:End)-[:D]->(z) RETURN count(z)",
        "MATCH (z:Far)<-[:D]-(e) RETURN count(e)",
        "MATCH (f:Fan)-[:E]->(e) RETURN count(e)",
        "MATCH (e:End)<-[:E]-(f) RETURN count(f)",
    ] {
        let _ = run(&g, q);
    }
    g
}

/// `reverse_both_bound_path`'s first-hop rule: the hub's 2,000 against an
/// end's twenty.
#[test]
fn a_two_hop_path_is_turned_to_its_smaller_end_however_the_types_are_named() {
    let g = corpus();
    for types in NAMINGS {
        let forms = [
            format!(
                "MATCH (h:Hub {{id: 0}}), (e:End) WHERE e.id < 25 \
                 RETURN sum(size([(h)-[:{types}]->(m)-[:C]->(e) | 1])) AS n"
            ),
            format!(
                "MATCH (h:Hub {{id: 0}}), (e:End) WHERE e.id < 25 \
                 MATCH (h)-[:{types}]->(m)-[:C]->(e) RETURN count(m) AS n"
            ),
        ];
        for (form, q) in forms.iter().enumerate() {
            let _ = run(&g, q);
            let (rows, c) = run(&g, q);
            assert_eq!(rows, vec![vec![Value::Int(500)]], "`{q}`");
            assert_eq!(
                get(&c, REVERSED),
                25,
                "`{q}`: each of the 25 ends is the smaller end and the path is turned to it"
            );
            // The comprehension walks each row from its end: twenty hop ends a
            // row. (The MATCH, turned, meets the hub as a repeated end and
            // joins at its middle, the hub's 2,000 once for each worker that
            // sees it twice: its work is not a number to hold.)
            if form == 0 {
                assert!(
                    get(&c, BOUND_BARE) <= 1_000,
                    "`{q}`: {} hop ends bound, which is the hub's side walked",
                    get(&c, BOUND_BARE)
                );
            }
        }
    }
}

/// The same path written from its smaller end keeps it: the hub's side is the
/// last hop, and sizing it must not turn the path round.
#[test]
fn a_path_written_from_its_smaller_end_is_kept_however_the_types_are_named() {
    let g = corpus();
    for types in NAMINGS {
        let q = format!(
            "MATCH (h:Hub {{id: 0}}), (e:End) WHERE e.id < 25 \
             MATCH (e)<-[:C]-(m)<-[:{types}]-(h) RETURN count(m) AS n"
        );
        let _ = run(&g, &q);
        let (rows, c) = run(&g, &q);
        assert_eq!(rows, vec![vec![Value::Int(500)]], "`{q}`");
        assert_eq!(get(&c, REVERSED), 0, "`{q}`: the written end is the smaller one");
        assert!(
            get(&c, BOUND_BARE) <= 1_000,
            "`{q}`: {} hop ends bound",
            get(&c, BOUND_BARE)
        );
    }
}

/// `join_at_middle`'s degrees. A path of two hops is priced and never joined
/// (ledger L-2296), under every naming: 240 rows reach the one sink and each
/// is walked. A path of three hops whose end repeats, the named types in its
/// last hop, is priced alike under every naming: forty `Fan`s reach the hub
/// through twenty-five `End`s each, a row's walk is 500 against the join's
/// 25 and the hub's far half costs 2,000, so the first five pay for it and
/// the rows after are answered from it.
#[test]
fn a_repeated_end_is_priced_alike_however_the_types_are_named() {
    const NOT_WORTH: &str = "interp.middle join declined: a row's walk costs no more than the join's near half";
    let g = corpus();
    let mut joined = None;
    for types in NAMINGS {
        let two = format!(
            "MATCH (s:Src), (e:Sink {{id: 0}}) MATCH (s)-[:{types}]->(m)-[:C]->(e) \
             RETURN count(m) AS n"
        );
        let _ = run(&g, &two);
        let (rows, c) = run(&g, &two);
        assert_eq!(rows, vec![vec![Value::Int(1_440)]], "`{two}`");
        assert_eq!((get(&c, BUILT), get(&c, ANSWERED)), (0, 0), "`{two}`: two hops are not joined");
        assert!(get(&c, NOT_WORTH) >= 200, "`{two}`: its rows were priced: {}", get(&c, NOT_WORTH));

        let three = format!(
            "MATCH (f:Fan), (h:Hub {{id: 0}}) MATCH (f)-[:E]->(e:End)<-[:C]-(m:Mid)<-[:{types}]-(h) \
             RETURN count(m) AS n"
        );
        let _ = run(&g, &three);
        let (rows, c) = run(&g, &three);
        assert_eq!(rows, vec![vec![Value::Int(20_000)]], "`{three}`");
        let this = (get(&c, BUILT), get(&c, ANSWERED));
        assert!(this.0 >= 1 && this.1 >= 1, "`{three}`: the hub's far half was built once paid for: {this:?}");
        assert_eq!(*joined.get_or_insert(this), this, "`{three}`: priced apart from the token order's naming");
    }
}

/// `drive_estimate`, behind the whole-path estimate's lever: a three-hop path
/// is priced from either end, the first hop of each measured from its table.
#[test]
fn a_three_hop_path_is_priced_from_either_end_however_the_types_are_named() {
    let g = corpus();
    g.set_path_estimate(true);
    for types in NAMINGS {
        let q = format!(
            "MATCH (h:Hub {{id: 0}}), (z:Far) WHERE z.id < 5 \
             MATCH (h)-[:{types}]->(m)-[:C]->(e)-[:D]->(z) RETURN count(m) AS n"
        );
        let _ = run(&g, &q);
        let (rows, c) = run(&g, &q);
        assert_eq!(rows, vec![vec![Value::Int(1_000)]], "`{q}`");
        // KEPT counts a turned path's second look, which a row answered by
        // the middle join does not take: not a number to hold.
        let this = (get(&c, PRICED), get(&c, KEPT));
        assert_eq!(
            this.0, 5,
            "`{q}`: each of the five rows was priced from both ends and turned: {this:?}"
        );
    }
    g.set_path_estimate(false);
}

/// A relationship the row binds is that one, or none, in the far half of a join too, which holds
/// no row (ledger L-2742). Forty `Fan`s reach the hub, so the later rows are answered from it.
#[test]
fn a_bound_relationship_past_the_middle_is_that_one() {
    let g = corpus();
    let path = "MATCH (f)-[:E]->(e:End)<-[:C]-(m:Mid)<-[r:A]-(h) RETURN count(m) AS n";
    let mut wrong = Vec::new();
    for (case, q, want) in [
        ("free", format!("MATCH (f:Fan), (h:Hub {{id: 0}}) {path}"), 10_000),
        ("a null", format!("MATCH (f:Fan), (h:Hub {{id: 0}}) WITH f, h, null AS r {path}"), 0),
        // The first `Mid`'s `End` is reached by ten of the `Fan`s.
        ("one of them", format!("MATCH (:Hub)-[r:A]->(:Mid {{id: 0}}) MATCH (f:Fan), (h:Hub {{id: 0}}) {path}"), 10),
    ] {
        for _ in 0..2 {
            let (rows, c) = run(&g, &q);
            if rows != vec![vec![Value::Int(want)]] {
                wrong.push(format!("{case}: {rows:?} for {want}, answered from the far half {}", get(&c, ANSWERED)));
            }
        }
    }
    assert!(wrong.is_empty(), "a bound relationship was any:\n{}", wrong.join("\n"));
}
