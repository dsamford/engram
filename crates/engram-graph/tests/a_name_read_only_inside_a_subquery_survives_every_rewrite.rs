//! A name read only inside a subquery survives every rewrite and grouping
//! (ledger L-2433).
//!
//! L-2435 taught the lanes and rewrites it found to read what an `EXISTS`, a
//! `COUNT`, a pattern predicate or a pattern comprehension names. Other
//! sites still judged an expression by its free variables, which never look
//! inside one, and each answered wrongly or refused:
//!
//! - a grouping projection's sort key over a column read only inside a
//!   `COUNT` met the column unbound, so every group counted alike and the
//!   order was lost;
//! - a `WITH DISTINCT`'s filter was split off before the DISTINCT where its
//!   `EXISTS` read a name an earlier `WITH` bound by alias, which under the
//!   DISTINCT is out of scope and matched afresh;
//! - an `all()` over a variable-length hop was copied onto the hop's edges
//!   though its `NOT EXISTS` read the path's start, which the edge does not
//!   have, so edges the WHERE keeps were pruned;
//! - the columnar pipeline renamed an unwound variable everywhere but inside
//!   a `COUNT`, which then read it unbound, or captured a name the `COUNT`
//!   introduced; its scalar prelude folded a binding everywhere but inside a
//!   `COUNT`, which was then refused as reading a name out of scope; and it
//!   took a `COUNT` grouping key for a constant and dropped the grouping;
//! - a paged grouping top-k evaluated its keys over each group's first row,
//!   where an aggregate a key read only inside a subquery was out of scope,
//!   and a name the projection dropped was the group's first, not new;
//! - a node sought by a start map whose `COUNT` read the earlier row was
//!   judged once and its candidates replayed for every row;
//! - a `WITH`'s `WHERE` that read an input only inside an `EXISTS` did not
//!   carry it, so the `EXISTS` matched it afresh.
//!
//! Each is asked here with the columnar lanes and the count fold on and off,
//! against its answer worked out by hand on a small graph of its own.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Pilots 0 to 2, crates 0 to 3, depots 1, 2, 10 and 11, voyages 0, 1 and 5,
/// and one stamp of n 1.
/// - HAULS: pilot 0 crates 0 and 1, pilot 1 crate 2, pilot 2 crate 3.
/// - STAMPED: pilot 0 crates 0 and 2, pilot 1 crate 0.
/// - STOWED_IN: crate 0 in depot 10, crate 2 in depot 11, crate 1 in depot 1.
/// - SAILED: pilot 0 voyages 5 and 0, pilot 1 voyages 0, 5 and 1, pilot 2
///   voyage 1.
/// - ABOUT: the stamp is about crate 0. TAGGED: crates 1 and 3 carry it.
/// - LEG {n}: pilot 0 to voyage 0 (n 0), voyage 0 to voyage 5 (n 7), pilot
///   1 to voyage 5 (n 0), pilot 2 to voyage 0 (n 3).
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let pilots: Vec<u64> = (0..3).map(|p| node(&g, "Pilot", p)).collect();
    let crates: Vec<u64> = (0..4).map(|c| node(&g, "Crate", c)).collect();
    let depot = |n: i64| node(&g, "Depot", n);
    let depots: BTreeMap<i64, u64> = [1, 2, 10, 11].into_iter().map(|n| (n, depot(n))).collect();
    let voyages: BTreeMap<i64, u64> = [0, 1, 5].into_iter().map(|n| (n, node(&g, "Voyage", n))).collect();
    let stamp = node(&g, "Stamp", 1);
    for (p, c) in [(0, 0), (0, 1), (1, 2), (2, 3)] {
        g.create_rel(pilots[p], "HAULS", crates[c], &none).expect("hauls");
    }
    for (p, c) in [(0, 0), (0, 2), (1, 0)] {
        g.create_rel(pilots[p], "STAMPED", crates[c], &none).expect("stamped");
    }
    for (c, d) in [(0, 10), (2, 11), (1, 1)] {
        g.create_rel(crates[c], "STOWED_IN", depots[&d], &none).expect("stowed");
    }
    for (p, v) in [(0, 5), (0, 0), (1, 0), (1, 5), (1, 1), (2, 1)] {
        g.create_rel(pilots[p], "SAILED", voyages[&v], &none).expect("sailed");
    }
    g.create_rel(stamp, "ABOUT", crates[0], &none).expect("about");
    for c in [1, 3] {
        g.create_rel(crates[c], "TAGGED", stamp, &none).expect("tagged");
    }
    let leg = |n: i64| BTreeMap::from([("n".to_string(), Value::Int(n))]);
    g.create_rel(pilots[0], "LEG", voyages[&0], &leg(0)).expect("leg");
    g.create_rel(voyages[&0], "LEG", voyages[&5], &leg(7)).expect("leg");
    g.create_rel(pilots[1], "LEG", voyages[&5], &leg(0)).expect("leg");
    g.create_rel(pilots[2], "LEG", voyages[&0], &leg(3)).expect("leg");
    g
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("{src}: {e}")).rows
}

/// A schema statement, which the query parser does not take.
fn ddl(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{src}: {e}"));
}

/// A node as its `n`, so rows that return a node compare by it.
fn by_n(rows: Vec<Vec<Value>>) -> Vec<Vec<Value>> {
    rows.into_iter()
        .map(|r| {
            r.into_iter()
                .map(|v| match v {
                    Value::Node { props, .. } => props.get("n").cloned().unwrap_or(Value::Null),
                    other => other,
                })
                .collect()
        })
        .collect()
}

/// Asks `src` with the columnar lanes and the count fold each on and off,
/// each against `want`; nodes compare by their `n`, and with `sorted` the
/// rows are compared in order of their values.
fn asked_in_every_lane(what: &str, src: &str, want: &[Vec<Value>], sorted: bool) {
    for columnar in [true, false] {
        for fold in [true, false] {
            let g = estate();
            g.set_columnar_scans(columnar);
            g.set_chain_count_fold(fold);
            let mut got = by_n(run(&g, src));
            if sorted {
                got.sort_by_key(|r| format!("{r:?}"));
            }
            assert_eq!(got, want, "{what}, columnar {columnar}, count fold {fold}: {src}");
        }
    }
}

fn ints(rows: &[&[i64]]) -> Vec<Vec<Value>> {
    rows.iter().map(|r| r.iter().map(|&i| Value::Int(i)).collect()).collect()
}

/// A GROUPING PROJECTION'S SORT KEY READS A COLUMN INSIDE ITS COUNT: the
/// pilots sailed 2, 3 and 1 times, and their sums of `p.n + c.n` are 1, 3
/// and 5, so ordered by the count descending the sums read 3, 1, 5. The scope
/// row the key ran over did not hold `p`, so the COUNT matched every SAILED
/// edge, every group alike, and the groups kept their first-seen order. A
/// key beside an aggregate's alias reads the same: the pilots hauled 2, 1
/// and 1 crates, so twice that plus the count is 6, 5 and 3, and ascending
/// the sums read 5, 3, 1.
#[test]
fn a_grouping_sort_key_reads_a_column_inside_its_count() {
    let col = |rows: Vec<Vec<Value>>, i: usize| -> Vec<Vec<Value>> {
        rows.into_iter().map(|r| vec![r[i].clone()]).collect()
    };
    for (what, src, k, want) in [
        (
            "every group",
            "MATCH (p:Pilot)-[:HAULS]->(c:Crate) RETURN p, sum(p.n + c.n) AS k ORDER BY COUNT { (p)-[:SAILED]->() } DESC",
            1,
            ints(&[&[3], &[1], &[5]]),
        ),
        (
            "the first two",
            "MATCH (p:Pilot)-[:HAULS]->(c:Crate) RETURN p, sum(p.n + c.n) AS k \
             ORDER BY COUNT { (p)-[:SAILED]->() } DESC LIMIT 2",
            1,
            ints(&[&[3], &[1]]),
        ),
        (
            "beside an aggregate's alias",
            "MATCH (p:Pilot)-[:HAULS]->(c:Crate) RETURN p, count(c) AS n, sum(p.n + c.n) AS k \
             ORDER BY 2 * n + COUNT { (p)-[:SAILED]->() } ASC",
            2,
            ints(&[&[5], &[3], &[1]]),
        ),
    ] {
        for columnar in [true, false] {
            for fold in [true, false] {
                let g = estate();
                g.set_columnar_scans(columnar);
                g.set_chain_count_fold(fold);
                assert_eq!(col(run(&g, src), k), want, "{what}, columnar {columnar}, count fold {fold}: {src}");
            }
        }
    }
}

/// A WITH DISTINCT'S FILTER OVER A NAME AN EARLIER WITH BOUND BY ALIAS stays
/// after the DISTINCT: there `z` is out of scope, so inside the EXISTS it is
/// a new variable, a crate stowed anywhere, and the three distinct crates
/// hauled by a pilot who stamped a stowed crate, 0, 1 and 2, are each
/// stowed. Split off before the DISTINCT, the filter read the row's `z`, the
/// depot of the stamped crate, and kept crate 0 alone.
#[test]
fn a_with_distinct_filter_over_an_earlier_alias_stays_after_the_distinct() {
    asked_in_every_lane(
        "the DISTINCT's filter",
        "MATCH (p:Pilot)-[:STAMPED]->(x:Crate)-[:STOWED_IN]->(d:Depot) WITH p, d AS z \
         MATCH (p)-[:HAULS]->(c:Crate) WITH DISTINCT c WHERE EXISTS { (c)-[:STOWED_IN]->(z) } \
         RETURN c.n ORDER BY c.n",
        &ints(&[&[0], &[1], &[2]]),
        false,
    );
}

/// AN ALL() OVER A HOP WHOSE NOT EXISTS READS THE PATH'S START is not copied
/// onto the hop's edges: pilot 1's one leg carries n 0 and pilot 1 hauls no
/// crate of n 0, so its path to voyage 5 is kept; every path of pilots 0 and
/// 2 starts with a leg whose n is a crate its own pilot hauls. On the edge
/// `a` was unbound, some pilot hauls crate 0, and the edge was pruned.
#[test]
fn an_all_over_a_hop_whose_subquery_reads_the_start_is_not_copied_onto_the_edges() {
    for pushdown in [true, false] {
        for columnar in [true, false] {
            let g = estate();
            g.set_rel_predicate_pushdown(pushdown);
            g.set_columnar_scans(columnar);
            let src = "MATCH (a:Pilot)-[r:LEG*1..2]->(b:Voyage) \
                       WHERE all(e IN r WHERE NOT EXISTS { (a)-[:HAULS]->(:Crate {n: e.n}) }) \
                       RETURN a.n, b.n ORDER BY a.n, b.n";
            assert_eq!(run(&g, src), ints(&[&[1, 5]]), "pushdown {pushdown}, columnar {columnar}: {src}");
        }
    }
}

/// THE PIPELINE'S RENAME OF AN UNWOUND VARIABLE leaves a COUNT that reads it
/// as written. The crates hauled and stowed are 0, 1 and 2, one depot each;
/// the stamp is about crate 0 alone. Renamed everywhere but inside the
/// COUNT, `f` was unbound there and every crate counted the one stamp; and
/// where the COUNT introduced the name the rename took, `c`, it was captured
/// and no crate counted it.
#[test]
fn the_pipelines_rename_leaves_a_count_that_reads_the_unwound_name() {
    let m = |j: i64| Value::Map(BTreeMap::from([("j".to_string(), Value::Int(j)), ("k".to_string(), Value::Int(1))]));
    let want = vec![vec![Value::Int(0), m(1)], vec![Value::Int(1), m(0)], vec![Value::Int(2), m(0)]];
    asked_in_every_lane(
        "the unwound name read inside the COUNT",
        "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH collect(DISTINCT c) AS cs UNWIND cs AS f \
         MATCH (f)-[:STOWED_IN]->(d:Depot) RETURN f.n AS n, {k: count(d), j: COUNT { (:Stamp)-[:ABOUT]->(f) }} AS m \
         ORDER BY n",
        &want,
        false,
    );
    asked_in_every_lane(
        "the unwound node as the key",
        "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH collect(DISTINCT c) AS cs UNWIND cs AS f \
         MATCH (f)-[:STOWED_IN]->(d:Depot) RETURN f, {k: count(d), j: COUNT { (:Stamp)-[:ABOUT]->(f) }} AS m",
        &want,
        true,
    );
    asked_in_every_lane(
        "a name the COUNT introduces, the one the rename would take",
        "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH collect(DISTINCT c) AS cs UNWIND cs AS f \
         MATCH (f)-[:STOWED_IN]->(d:Depot) RETURN f, {k: count(d), j: COUNT { (c:Stamp)-[:ABOUT]->(f) }} AS m",
        &want,
        true,
    );
}

/// THE PIPELINE'S SCALAR PRELUDE leaves a binding a COUNT reads. `k` is 1;
/// the pilots sailed voyage 1 none, once and once, and hauled 2, 1 and 1
/// crates. Folded everywhere but inside the COUNT, the binding was gone from
/// the rest and the statement was refused as reading a name out of scope.
#[test]
fn the_pipelines_scalar_prelude_leaves_a_binding_a_count_reads() {
    let src = "MATCH (t:Stamp {n: 1}) WITH t.n AS k MATCH (p:Pilot)-[:HAULS]->(c:Crate) \
               WITH p, k, count(c) AS a RETURN p.n, a, COUNT { (p)-[:SAILED]->(:Voyage {n: k}) } AS m";
    asked_in_every_lane(
        "ordered",
        &format!("{src} ORDER BY p.n"),
        &ints(&[&[0, 2, 0], &[1, 1, 1], &[2, 1, 1]]),
        false,
    );
    asked_in_every_lane("in any order", src, &ints(&[&[0, 2, 0], &[1, 1, 1], &[2, 1, 1]]), true);
}

/// AN INLINE MAP'S COUNT OVER A VARIABLE ITS OWN PATH BINDS EARLIER reads it,
/// as the WHERE spelling does: crate 1 carries one stamp and is stowed in the
/// depot of n 1, and no other stowed crate's count is its depot's n. Driven
/// from the depot's end, as the end that offers a key or by its declared
/// index, the map was valued before the crate was bound: the COUNT counted
/// both stamps, no crate is stowed in the depot of n 2, and nothing answered.
#[test]
fn an_inline_maps_count_over_its_own_paths_variable_reads_it() {
    for index in [false, true] {
        for columnar in [true, false] {
            let g = estate();
            if index {
                ddl(&g, "CREATE INDEX depot_n IF NOT EXISTS FOR (d:Depot) ON (d.n)");
            }
            g.set_columnar_scans(columnar);
            for (what, src, want) in [
                (
                    "inside an EXISTS",
                    "MATCH (p:Pilot) WHERE EXISTS { (c:Crate)-[:STOWED_IN]->(d:Depot {n: COUNT { (c)-[:TAGGED]->(:Stamp) }}) } \
                     RETURN p.n ORDER BY p.n",
                    ints(&[&[0], &[1], &[2]]),
                ),
                (
                    "a MATCH",
                    "MATCH (c:Crate)-[:STOWED_IN]->(d:Depot {n: COUNT { (c)-[:TAGGED]->(:Stamp) }}) RETURN c.n, d.n",
                    ints(&[&[1, 1]]),
                ),
                (
                    "a far end's map over the path's start, with no subquery",
                    "MATCH (c:Crate)-[:STOWED_IN]->(d:Depot {n: c.n}) RETURN c.n, d.n",
                    ints(&[&[1, 1]]),
                ),
                (
                    "the WHERE spelling",
                    "MATCH (c:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.n = COUNT { (c)-[:TAGGED]->(:Stamp) } RETURN c.n, d.n",
                    ints(&[&[1, 1]]),
                ),
            ] {
                assert_eq!(run(&g, src), want, "{what}, index {index}, columnar {columnar}: {src}");
            }
        }
    }
}

/// A COUNT AS A GROUPING KEY is not a constant: grouped by the pilots'
/// SAILED counts, 2, 3 and 1, there are three groups, of 2, 1 and 1 crates.
/// Taken for a constant and dropped, the grouping was lost: one row of 4.
#[test]
fn a_count_as_a_grouping_key_is_not_a_constant() {
    asked_in_every_lane(
        "the COUNT key",
        "MATCH (t:Stamp {n: 1}) WITH t.n AS k MATCH (p:Pilot)-[:HAULS]->(c:Crate) \
         WITH COUNT { (p)-[:SAILED]->(:Voyage) } AS s, count(c) AS a RETURN a",
        &ints(&[&[1], &[1], &[2]]),
        true,
    );
}

/// A PAGED GROUPING TOP-K READS AN AGGREGATE ITS KEY NAMES ONLY INSIDE A
/// SUBQUERY. A WITH of a bare key and aggregates, ordered and limited, whose
/// key's property `m` is read only after it, pages its groups by evaluating
/// the keys over each group's first row, and that row holds no aggregate.
/// The pilots hauled 2, 1 and 1 crates (`k`); the voyages each sailed of n
/// at least its `k` are 1, 2 and 1, so the key puts pilot 1 first, then 0
/// and 2 by `p.n`. Read inside the COUNT, the EXISTS or the comprehension,
/// `k` was not in scope there and the statement was refused. A key's COUNT
/// over `c`, which the WITH dropped, reads it as a new variable: the three
/// crates stowed anywhere, the same for every group, so pilot 2 leads by
/// `p.n`; over the group's first row it read the group's first crate, which
/// pilot 2's is not, and pilot 1 led. The controls: nothing deferred, `k` in
/// a list comprehension (which its free variables see), and a deferred
/// property read only inside the COUNT, which the projection's demand
/// already sees.
#[test]
fn a_paged_grouping_top_k_reads_an_aggregate_its_key_names_inside_a_subquery() {
    let head = "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH p, count(c) AS k ORDER BY ";
    let tail = "RETURN p.n AS n, p.m AS m, k";
    for (what, key, page, want) in [
        ("a COUNT", "p.n * 0 + COUNT { (p)-[:SAILED]->(v:Voyage) WHERE v.n >= k } DESC, p.n ASC", "LIMIT 1", &[1, 17, 1]),
        ("a COUNT, the second", "p.n * 0 + COUNT { (p)-[:SAILED]->(v:Voyage) WHERE v.n >= k } DESC, p.n ASC", "SKIP 1 LIMIT 1", &[0, 7, 2]),
        (
            "an EXISTS",
            "p.n * 0 + CASE WHEN EXISTS { (p)-[:SAILED]->(v:Voyage) WHERE v.n >= 5 * k } THEN 1 ELSE 0 END DESC, p.n ASC",
            "LIMIT 1",
            &[1, 17, 1],
        ),
        ("a pattern comprehension", "p.n * 0 + size([(p)-[:SAILED]->(v:Voyage) WHERE v.n >= k | v]) DESC, p.n ASC", "LIMIT 1", &[1, 17, 1]),
        ("a name the WITH dropped", "10 * COUNT { (c)-[:STOWED_IN]->() } + p.n DESC", "LIMIT 1", &[2, 27, 1]),
        ("control, a list comprehension", "p.n * 0 + size([x IN [0, 1, 5] WHERE x >= k]) DESC, p.n ASC", "LIMIT 1", &[1, 17, 1]),
        ("control, a deferred property inside the COUNT", "p.n * 0 + COUNT { (p)-[:SAILED]->(v:Voyage) WHERE v.n < p.m - 10 } DESC, p.n ASC", "LIMIT 1", &[1, 17, 1]),
    ] {
        let src = format!("{head}{key} {page} {tail}");
        for columnar in [true, false] {
            for fold in [true, false] {
                let g = estate();
                run(&g, "MATCH (p:Pilot) SET p.m = 10 * p.n + 7");
                g.set_columnar_scans(columnar);
                g.set_chain_count_fold(fold);
                assert_eq!(run(&g, &src), ints(&[&want[..]]), "{what}, columnar {columnar}, count fold {fold}: {src}");
            }
        }
    }
    // Control, nothing deferred: no property of `p` is read after the WITH.
    let src = format!("{head}p.n * 0 + COUNT {{ (p)-[:SAILED]->(v:Voyage) WHERE v.n >= k }} DESC, p.n ASC LIMIT 1 RETURN p.n AS n, k");
    let g = estate();
    run(&g, "MATCH (p:Pilot) SET p.m = 10 * p.n + 7");
    assert_eq!(run(&g, &src), ints(&[&[1, 1]]), "nothing deferred: {src}");
}

/// A NODE SOUGHT BY A START MAP THAT COUNTS OVER THE EARLIER ROW is sought
/// for each row: the pilots hauled 2, 1 and 1 crates, so each meets the
/// crate of that n. The map's COUNT reads `p`, which its free variables do
/// not show, so the clause scan took the map as reading nothing, judged it
/// once with no pilot bound, where it counted all four HAULS edges, and
/// replayed that for every later row: pilots 1 and 2 met no crate. The
/// controls: the same test as a WHERE, and the map reading `p` outside the
/// COUNT as well. Each with an index on the crate's `n` and without.
#[test]
fn a_start_map_counting_over_the_earlier_row_is_judged_for_each_row() {
    for (what, src) in [
        ("the map", "MATCH (p:Pilot) MATCH (c:Crate {n: COUNT { (p)-[:HAULS]->() }}) RETURN p.n, c.n"),
        ("control, a WHERE", "MATCH (p:Pilot) MATCH (c:Crate) WHERE c.n = COUNT { (p)-[:HAULS]->() } RETURN p.n, c.n"),
        (
            "control, a visible read",
            "MATCH (p:Pilot) MATCH (c:Crate {n: COUNT { (p)-[:HAULS]->() } + 0 * p.n}) RETURN p.n, c.n",
        ),
    ] {
        for index in [false, true] {
            for columnar in [true, false] {
                for fold in [true, false] {
                    let g = estate();
                    if index {
                        ddl(&g, "CREATE INDEX FOR (c:Crate) ON (c.n)");
                    }
                    g.set_columnar_scans(columnar);
                    g.set_chain_count_fold(fold);
                    let mut got = run(&g, src);
                    got.sort_by_key(|r| format!("{r:?}"));
                    assert_eq!(
                        got,
                        ints(&[&[0, 2], &[1, 1], &[2, 1]]),
                        "{what}, index {index}, columnar {columnar}, count fold {fold}: {src}"
                    );
                }
            }
        }
    }
}

/// A WITH'S WHERE THAT READS AN INPUT ONLY INSIDE AN EXISTS reads the row's:
/// the WHERE sees the WITH's inputs, and the EXISTS stands in its scope.
/// Pilots 0 and 1 sailed voyage 5, and their crates are 0, 1 and 2, as the
/// visible read of `p` beside it answers; `v` is the EXISTS's own. The input
/// was not carried past the projection, so the EXISTS matched any pilot and
/// kept crate 3 too. Under a DISTINCT the inputs are gone for the WHERE, and
/// the EXISTS's `p` is a new variable: every crate.
#[test]
fn a_with_where_reads_an_input_inside_an_exists_as_the_rows() {
    let head = "MATCH (p:Pilot) OPTIONAL MATCH (p)-[:HAULS]->(c:Crate) ";
    let sailed = "EXISTS { (p)-[:SAILED]->(v:Voyage) WHERE v.n = 5 }";
    for (what, with, want) in [
        ("the EXISTS alone", format!("WITH c WHERE {sailed}"), ints(&[&[0], &[1], &[2]])),
        ("control, a visible read beside it", format!("WITH c WHERE p.n >= 0 AND {sailed}"), ints(&[&[0], &[1], &[2]])),
        ("under a DISTINCT", format!("WITH DISTINCT c WHERE {sailed}"), ints(&[&[0], &[1], &[2], &[3]])),
    ] {
        asked_in_every_lane(what, &format!("{head}{with} RETURN c.n"), &want, true);
    }
}
