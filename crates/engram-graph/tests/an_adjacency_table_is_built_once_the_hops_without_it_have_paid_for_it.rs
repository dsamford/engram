//! AN ADJACENCY TABLE OF A TYPE is one walk of every relationship of the graph. It is built, or asked of
//! the build thread, once the hops that went without it have read as much of the store, and not because
//! a thousand nodes were asked about; a write of the type does not begin the account again; and one that
//! can't be kept is not begun.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Dir, Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.adjacency tables built";
const SIDES: &str = "graph.adjacency side walked whole for a table";
const ASKED: &str = "graph.adjacency table asked of the build thread";
const TOWNS: usize = 3_000;
const ROADS: usize = 100_000;
/// About as many hops as pay for a table: a span opened costs 64 rows of the hundred thousand.
const HOPS: usize = 1_550;

struct Country {
    g: Graph,
    towns: Vec<u64>,
    r1: Option<Vec<u32>>,
}

/// Towns under a declared key, and roads of forty types between them: of each type one at most from a town.
fn country() -> Country {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run_stmt(&g, &parse_any("CREATE INDEX FOR (t:Town) ON (t.k)").expect("parse"), BTreeMap::new()).expect("declared");
    let town = |k: usize| g.create_node(&["Town".into()], &BTreeMap::from([("k".to_string(), Value::Int(k as i64))])).expect("a town");
    let towns: Vec<u64> = (0..TOWNS).map(town).collect();
    for i in 0..ROADS {
        let ty = format!("R{}", (i + i / TOWNS) % 40);
        g.create_rel(towns[i % TOWNS], &ty, towns[(i * 7 + 131) % TOWNS], &BTreeMap::new()).expect("a road");
    }
    // Its counts are held from here on.
    assert_eq!(g.count_all_rels(), ROADS as u64);
    let r1 = Some(vec![g.type_token_peek("R1").expect("a type made")]);
    Country { g, towns, r1 }
}

impl Country {
    /// `n` hops of the type, each from another town, from the `from`th on; what they counted.
    fn hops(&self, from: usize, n: usize) -> BTreeMap<String, u64> {
        let ((), c) = engram_observe::with_counters(|| {
            for i in from..from + n {
                self.g.adjacent_slim_for_each(self.towns[i % TOWNS], Dir::Out, &self.r1, |_| {});
            }
        });
        c
    }
}

fn of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

#[test]
fn three_hops_after_eleven_hundred_build_nothing_and_those_that_pay_build_once() {
    let c = country();
    assert_eq!(of(&c.hops(0, 1_100), SIDES), 0, "eleven hundred hops have not read what a build does");
    let q = parse_statement("MATCH (t:Town) WHERE t.k IN [7, 8, 9] MATCH (t)-[r:R1]->(m) RETURN count(r) AS n").expect("parse");
    let (_, counts) = engram_observe::with_counters(|| run_query(&c.g, &q, BTreeMap::new()).expect("run"));
    assert_eq!(of(&counts, SIDES), 0, "three nodes' hops built a table of every relationship");

    // The rest of what a build costs, one at a time, to see at which it comes.
    let at = (1_100..4_000).find(|&i| of(&c.hops(i, 1), BUILT) > 0);
    let at = at.expect("the hops paid for a table and it was never built");
    assert!((HOPS - 150..HOPS + 150).contains(&at), "built at the {at}th hop");
    let after = c.hops(0, TOWNS);
    assert_eq!((of(&after, SIDES), of(&after, "graph.adjacency visit walked the store")), (0, 0), "not kept, or not served from");
}

/// A WRITE OF THE TYPE leaves what was paid: a table outlives it too. (The least number of questions is
/// counted from the write, as it was.)
#[test]
fn a_write_of_the_type_leaves_what_was_paid() {
    let c = country();
    c.hops(0, 800);
    c.g.create_rel(c.towns[0], "R1", c.towns[1], &BTreeMap::new()).expect("a road");
    let at = (800..4_000).find(|&i| of(&c.hops(i, 1), BUILT) > 0).expect("never built");
    assert!(at < 800 + HOPS - 150, "the account began again at a write: built at the {at}th hop");
}

/// THE BUILD THREAD pays the same walk: it is asked once that is paid for.
#[test]
fn the_build_thread_is_asked_once_it_is_paid_for() {
    let c = country();
    c.g.set_adj_build_on_thread(true);
    assert_eq!(of(&c.hops(0, 1_100), ASKED), 0, "asked for eleven hundred hops");
    assert_eq!(of(&c.hops(1_100, 1_000), ASKED), 1, "never asked, or more than once");
    assert_eq!(c.g.bring_asked_adj_tables_current(&|| false), (0, 1));
}

/// A TABLE PAST THE ENTRY BUDGET is found so by the counts, and no walk ends at the budget to throw away
/// what it read, once for every hop.
#[test]
fn a_table_past_the_budget_is_not_begun() {
    let c = country();
    c.g.set_adj_table_max_entries(1_000);
    let counts = c.hops(0, 6_000);
    assert_eq!(of(&counts, SIDES), 0, "a table past the budget was begun");
    assert!(of(&counts, "graph.adjacency table not begun: its relationships are past the entry budget") > 0, "the premise: it was paid for");
}
