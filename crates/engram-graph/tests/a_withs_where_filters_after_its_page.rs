//! A `WITH`'s `WHERE` filters after the WITH's own ORDER BY, SKIP and LIMIT
//! (ledger L-2445).
//!
//! `WITH … ORDER BY … LIMIT 3 WHERE p` pages, then filters. A `WHERE` that
//! reads an input the WITH drops is hoisted into a WITH that carries the
//! input, and that WITH filtered with no page, which a cleanup WITH then
//! applied: the filter ran before the page. `WITH c.n AS n ORDER BY n DESC
//! LIMIT 3 WHERE c.n < 3` kept 0, 1 and 2, where `WITH c.n AS n, c AS k …
//! WHERE k.n < 3`, the same statement but for an alias, kept 1 and 2.
//!
//! Each statement is asked in every lane against its answer worked out by
//! hand, as an exact sequence: the hoisted WITH pages, and the cleanup after
//! it neither sorts nor pages, so the order the page gave must survive it,
//! the wide executor's split included. Beside each, the spelling that reads
//! the input through a projected name, which is not hoisted.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Crates 0 to 199 and depots 0 to 2; crate n is stowed in depot n % 4 when
/// n % 4 is not 3, so 3, 7, 11, … are not stowed.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let depots: Vec<u64> = (0..3).map(|d| node(&g, "Depot", d)).collect();
    for n in 0..200i64 {
        let c = node(&g, "Crate", n);
        if n % 4 != 3 {
            g.create_rel(c, "STOWED_IN", depots[(n % 4) as usize], &none).expect("stowed");
        }
    }
    g
}

/// One lane a statement may be claimed by before the matcher sees it.
#[derive(Clone, Copy, Debug)]
struct Lane {
    columnar: bool,
    count_fold: bool,
    /// A 4-wide executor, with every row set split across it.
    wide: bool,
    bind_at_the_breaker: bool,
    late_projection: bool,
}

/// Every lane: each switch on and off.
const LANES: [Lane; 32] = {
    let first = Lane {
        columnar: true,
        count_fold: true,
        wide: false,
        bind_at_the_breaker: true,
        late_projection: true,
    };
    let mut out = [first; 32];
    let mut m = 0;
    while m < 32 {
        out[m] = Lane {
            columnar: m & 1 == 0,
            count_fold: m & 2 == 0,
            wide: m & 4 != 0,
            bind_at_the_breaker: m & 8 == 0,
            late_projection: m & 16 == 0,
        };
        m += 1;
    }
    out
};

fn in_lane(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(1);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}

fn show(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Null => "null".into(),
        other => format!("{other:?}"),
    }
}

/// Asks `src` in every lane, each on a graph of its own, against `want`: the
/// rows' values joined by `|`, the rows by `; `, in the order they came.
fn asked_in_every_lane(what: &str, src: &str, want: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    for lane in LANES {
        let g = estate();
        in_lane(&g, lane);
        let rows = run_query(&g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("{what}, {lane:?}: {src}: {e}")).rows;
        let got: Vec<String> = rows
            .iter()
            .map(|row| row.iter().map(show).collect::<Vec<_>>().join("|"))
            .collect();
        assert_eq!(got.join("; "), want, "{what}, {lane:?}: {src}");
    }
}

#[test]
fn a_withs_where_reading_a_dropped_input_filters_after_the_page() {
    // DESC LIMIT 10 keeps 199 to 190; the even ones, in that order. Filtered
    // first, the page was the ten largest even crates, 198 to 180.
    let evens = "198; 196; 194; 192; 190";
    for (what, src) in [
        ("the input", "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC LIMIT 10 WHERE c.n % 2 = 0 RETURN n"),
        ("an alias of it", "MATCH (c:Crate) WITH c.n AS n, c AS k ORDER BY n DESC LIMIT 10 WHERE k.n % 2 = 0 RETURN n"),
        ("the projected name", "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC LIMIT 10 WHERE n % 2 = 0 RETURN n"),
        ("an unwound input", "UNWIND range(0, 199) AS i WITH i * 1 AS n ORDER BY n DESC LIMIT 10 WHERE i % 2 = 0 RETURN n"),
    ] {
        asked_in_every_lane(what, src, evens);
    }
    // SKIP 190 keeps 190 to 199; those divisible by 3. Filtered first, the
    // multiples of 3 skipped 190 of their 67 and kept none.
    asked_in_every_lane(
        "a SKIP",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n SKIP 190 WHERE c.n % 3 = 0 RETURN n",
        "192; 195; 198",
    );
    asked_in_every_lane(
        "a SKIP through the projected name",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n SKIP 190 WHERE n % 3 = 0 RETURN n",
        "192; 195; 198",
    );
    // DESC SKIP 5 LIMIT 10 keeps 194 to 185; those divisible by 5.
    asked_in_every_lane(
        "a SKIP and a LIMIT",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC SKIP 5 LIMIT 10 WHERE c.n % 5 = 0 RETURN n",
        "190; 185",
    );
    // A page wider than a morsel: DESC LIMIT 150 keeps 199 to 50; those
    // divisible by 50, in the page's order through the cleanup.
    asked_in_every_lane(
        "a wide page",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC LIMIT 150 WHERE c.n % 50 = 0 RETURN n",
        "150; 100; 50",
    );
}

#[test]
fn a_where_written_before_the_page_filters_first() {
    // The same items and predicate, the WHERE after the page and before it.
    // After: DESC LIMIT 5 keeps 199 to 195, of which 198 and 196 are even.
    // Before: the even crates, then the five largest of them.
    asked_in_every_lane(
        "the WHERE after the page",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC LIMIT 5 WHERE c.n % 2 = 0 RETURN n",
        "198; 196",
    );
    asked_in_every_lane(
        "the WHERE before the page",
        "MATCH (c:Crate) WITH c.n AS n WHERE c.n % 2 = 0 ORDER BY n DESC LIMIT 5 RETURN n",
        "198; 196; 194; 192; 190",
    );
}

#[test]
fn a_subquery_in_the_where_reads_the_paged_row() {
    // DESC LIMIT 8 keeps 199 to 192; 199 and 195 are not stowed. The WHERE
    // sees the WITH's input `c` inside the EXISTS (ledger L-2433).
    asked_in_every_lane(
        "an EXISTS over the input",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC LIMIT 8 WHERE EXISTS { (c)-[:STOWED_IN]->() } RETURN n",
        "198; 197; 196; 194; 193; 192",
    );
}

#[test]
fn the_page_keeps_a_sort_key_the_where_does_not_read() {
    // ORDER BY j reads an input the WHERE does not, so it is not carried past
    // the page; j ascending is i descending.
    asked_in_every_lane(
        "a sort key of its own",
        "UNWIND range(0, 199) AS i WITH i, 199 - i AS j WITH i * 1 AS n ORDER BY j LIMIT 10 WHERE i % 2 = 0 RETURN n",
        "198; 196; 194; 192; 190",
    );
}

#[test]
fn a_with_that_does_not_page_keeps_its_order() {
    asked_in_every_lane(
        "a sort and no page",
        "MATCH (c:Crate) WITH c.n AS n ORDER BY n DESC WHERE c.n < 6 RETURN n",
        "5; 4; 3; 2; 1; 0",
    );
    // The sort key reads an input that neither the items nor the WHERE keep:
    // the sort is asked where that input is still in scope. j ascending is i
    // descending.
    asked_in_every_lane(
        "a sort key of its own and no page",
        "UNWIND range(0, 199) AS i WITH i, 199 - i AS j WITH i * 1 AS n ORDER BY j WHERE i < 6 RETURN n",
        "5; 4; 3; 2; 1; 0",
    );
}

#[test]
fn a_distinct_page_refuses_a_where_over_a_dropped_input() {
    // After a DISTINCT and its page the WITH's inputs are gone for its WHERE.
    let src = "MATCH (c:Crate) WITH DISTINCT c.n % 10 AS d ORDER BY d LIMIT 3 WHERE c.n > 5 RETURN d";
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    for lane in LANES {
        let g = estate();
        in_lane(&g, lane);
        let err = match run_query(&g, &q, BTreeMap::new()) {
            Ok(r) => panic!("{lane:?}: {src}: answered {} row(s) where it is refused", r.rows.len()),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("`c`"), "{lane:?}: {src}: refused as {err}");
    }
}
