//! A table of every node's degree is built once the direct answers of its
//! direction and types have read as many rows as the build walks, and not
//! because many questions were asked of anything before.
//!
//! The build walks a whole side of the adjacency. The gate counted questions
//! alone, by anybody, over any direction and any types: a statement over four
//! nodes that came after a thousand others paid for every relationship of the
//! graph, once for each direction it asked.
//!
//! Four hundred towns with ten roads out each, of eight types, and four rare
//! nodes with three out and two in: 4,020 relationships, which is what one
//! side's build walks. A direct answer costs its rows and 64 for the span it
//! opens, so a town's costs 74 and the 56th question finds the table paid for.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, GraphError, run_query, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.degree tables built";
const AHEAD: &str = "graph.degree table built before a statement asked it of many nodes";
const ROWS_READ: &str = "graph.degree rows read from the nodes' own rows";

const TOWNS: usize = 400;
const ROADS: usize = 10;
/// The questions any table waits for, low enough for a small graph.
const FLOOR: u64 = 16;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The graph, its towns and its rare nodes. The first forty towns are quays.
fn country() -> (Graph, Vec<u64>, Vec<u64>) {
    country_in(Store::new())
}

fn country_in(store: Store) -> (Graph, Vec<u64>, Vec<u64>) {
    let g = Graph::new(store, Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let towns: Vec<u64> = (0..TOWNS)
        .map(|i| {
            let labels: Vec<String> = if i < 40 { vec!["Town".into(), "Quay".into()] } else { vec!["Town".into()] };
            g.create_node(&labels, &none).expect("a town")
        })
        .collect();
    for (i, &from) in towns.iter().enumerate() {
        for j in 0..ROADS {
            g.create_rel(from, &format!("R{}", j % 8), towns[(i * 7 + j * 13 + 1) % TOWNS], &none).expect("a road");
        }
    }
    let rare: Vec<u64> = (0..4).map(|_| g.create_node(&["Rare".into()], &none).expect("a rare node")).collect();
    for (i, &r) in rare.iter().enumerate() {
        for j in 0..3 {
            g.create_rel(r, "R1", towns[200 + i * 3 + j], &none).expect("a road out");
        }
        for j in 0..2 {
            g.create_rel(towns[100 + i * 2 + j], "R2", r, &none).expect("a road in");
        }
    }
    g.set_degree_table_after(FLOOR);
    (g, towns, rare)
}

/// Ask `node`'s degree until a table is built for it, at most `most` times:
/// how many answers were read directly before that.
fn direct_answers_before_a_build(g: &Graph, node: u64, dir: Dir, types: &Option<Vec<u32>>, want: u64, most: u64) -> u64 {
    for asked in 0..most {
        let (n, c) = engram_observe::with_counters(|| g.count_adjacent_memo(node, dir, types));
        assert_eq!(n, want, "question {asked} was answered otherwise");
        if count(&c, BUILT) > 0 {
            assert_eq!(count(&c, BUILT), 1, "one question built more than one table: {c:#?}");
            return asked;
        }
    }
    panic!("many questions never came to a table: {most} were read directly");
}

const OF_THE_FOUR: &str = "MATCH (n:Rare) RETURN sum(COUNT { (n)-->() }) AS o, sum(COUNT { (n)<--() }) AS i";

/// FOUR NODES NEVER PAY FOR ALL: after more questions than the floor, of
/// other nodes, directions and types, the statement reads its nodes' twenty
/// rows, as it does asked first.
#[test]
fn four_nodes_read_their_own_rows_however_many_questions_came_before() {
    let (first, _, _) = country();
    let (want, c) = engram_observe::with_counters(|| run(&first, OF_THE_FOUR));
    assert_eq!(want, vec![vec![Value::Int(12), Value::Int(8)]], "the four's degrees");
    assert_eq!((count(&c, BUILT), count(&c, ROWS_READ)), (0, 20), "the premise, asked first: {c:#?}");

    let (g, towns, _) = country();
    let r3 = Some(vec![g.type_token_peek("R3").expect("minted")]);
    for &t in &towns[..40] {
        assert_eq!(g.count_adjacent_memo(t, Dir::Out, &None), ROADS as u64);
        g.count_adjacent_memo(t, Dir::In, &None);
        g.count_adjacent_memo(t, Dir::Out, &r3);
    }
    let (got, c) = engram_observe::with_counters(|| run(&g, OF_THE_FOUR));
    assert_eq!(got, want, "the answer depends on what was asked before");
    assert_eq!(count(&c, BUILT), 0, "four nodes paid for every relationship: {c:#?}");
    assert_eq!(count(&c, ROWS_READ), 20, "the four's own rows are what is read: {c:#?}");
}

/// RENT, THEN BUY: the table comes when the direct answers have read what it
/// costs, once, and answers alike; another direction has an account of its
/// own.
#[test]
fn the_table_is_built_when_the_direct_answers_have_paid_for_it() {
    let (g, towns, _) = country();
    let town = towns[5];
    assert_eq!(
        direct_answers_before_a_build(&g, town, Dir::Out, &None, ROADS as u64, 1_000),
        55,
        "the table was not built when the direct answers had read what its build walks"
    );
    let ((), c) = engram_observe::with_counters(|| {
        for &t in &towns {
            assert_eq!(g.count_adjacent_memo(t, Dir::Out, &None), g.count_adjacent(t, Dir::Out, &None), "town {t} by the table");
        }
    });
    assert_eq!((count(&c, BUILT), count(&c, ROWS_READ)), (0, 0), "the table held does not answer: {c:#?}");
    let (_, c) = engram_observe::with_counters(|| g.count_adjacent_memo(town, Dir::In, &None));
    assert_eq!(count(&c, BUILT), 0, "what one direction read was paid for another's table: {c:#?}");
}

/// AN ACCOUNT IS ITS TYPES': a relationship written of another type neither
/// takes from it nor empties it, and one of its own begins it again.
#[test]
fn a_relationship_of_another_type_leaves_what_was_paid() {
    let (g, towns, _) = country();
    // Two of the ten roads are of type R0: 66 a question, 61 for 4,021 rows.
    let r0 = Some(vec![g.type_token_peek("R0").expect("minted")]);
    let ask = |times: usize| {
        for _ in 0..times {
            assert_eq!(g.count_adjacent_memo(towns[5], Dir::Out, &r0), 2);
        }
    };
    ask(40);
    g.create_rel(towns[1], "ELSEWHERE", towns[2], &BTreeMap::new()).expect("a road of another type");
    let more = direct_answers_before_a_build(&g, towns[5], Dir::Out, &r0, 2, 1_000);
    assert_eq!(more, 21, "a relationship of another type emptied the account");

    let (g, towns, _) = country();
    let r0 = Some(vec![g.type_token_peek("R0").expect("minted")]);
    for _ in 0..40 {
        assert_eq!(g.count_adjacent_memo(towns[5], Dir::Out, &r0), 2);
    }
    g.create_rel(towns[1], "R0", towns[2], &BTreeMap::new()).expect("a road of the type");
    let more = direct_answers_before_a_build(&g, towns[5], Dir::Out, &r0, 2, 1_000);
    assert!(more >= 61, "rows read before the type changed were counted after: {more}");
}

/// A STATEMENT OVER THE WHOLE GRAPH DOES NOT RENT FIRST: it builds before its
/// first question and reads no node's rows. One over forty nodes of four
/// hundred reads theirs.
#[test]
fn a_statement_that_asks_of_every_node_builds_at_once_and_one_of_few_does_not() {
    let all = (TOWNS * ROADS + 8) as i64;
    for (src, want) in [
        ("MATCH (t:Town) RETURN sum(COUNT { (t)-->() }) AS n", all),
        ("MATCH (t:Town) WITH t, COUNT { (t)-->() } AS d WITH d ORDER BY d WITH collect(d) AS ds RETURN size(ds) AS n", TOWNS as i64),
    ] {
        let (g, _, _) = country();
        let (got, c) = engram_observe::with_counters(|| run(&g, src));
        assert_eq!(got, vec![vec![Value::Int(want)]], "{src}");
        assert_eq!((count(&c, AHEAD), count(&c, BUILT)), (1, 1), "{src}: a statement over every node paid twice: {c:#?}");
        assert_eq!(count(&c, ROWS_READ), 0, "{src}: rows were read beside the table: {c:#?}");
    }
    let (g, _, _) = country();
    let (got, c) = engram_observe::with_counters(|| run(&g, "MATCH (t:Town) RETURN COUNT { (t)-->() } AS d"));
    assert_eq!(got.len(), TOWNS);
    assert_eq!((count(&c, AHEAD), count(&c, ROWS_READ)), (1, 0), "a row for every node: {c:#?}");

    let (g, _, _) = country();
    let (n, c) = engram_observe::with_counters(|| g.count_hop(&["Town".into()], Dir::Out, &[], &[]).expect("a count"));
    assert_eq!((n as i64, count(&c, AHEAD), count(&c, ROWS_READ)), (all, 1, 0), "a hop's count: {c:#?}");

    let (g, _, _) = country();
    let (got, c) = engram_observe::with_counters(|| run(&g, "MATCH (q:Quay) RETURN sum(COUNT { (q)-->() }) AS n"));
    assert_eq!(got, vec![vec![Value::Int(400)]]);
    assert_eq!((count(&c, BUILT), count(&c, ROWS_READ)), (0, 400), "a statement over few nodes built for all: {c:#?}");
}

/// THE PRICE IS THE GRAPH'S AS IT IS NOW: an account its few relationships
/// filled is not full once those of another type have made the walk long.
#[test]
fn a_type_asked_while_the_graph_was_small_does_not_buy_when_it_is_large() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let nodes: Vec<u64> = (0..400).map(|_| g.create_node(&["Pier".into()], &none).expect("a pier")).collect();
    for i in 0..10 {
        g.create_rel(nodes[0], "FEW", nodes[i + 1], &none).expect("one of the few");
    }
    g.set_degree_table_after(FLOOR);
    let few = Some(vec![g.type_token_peek("FEW").expect("minted")]);
    let ask = |times: usize| {
        for _ in 0..times {
            assert_eq!(g.count_adjacent_memo(nodes[0], Dir::Out, &few), 10);
        }
    };
    ask(5);
    for i in 0..4_000 {
        g.create_rel(nodes[i % 400], "MANY", nodes[(i * 7 + 1) % 400], &none).expect("one of the many");
    }
    let ((), c) = engram_observe::with_counters(|| ask(30));
    assert_eq!(count(&c, BUILT), 0, "a table was bought at the price of a smaller graph: {c:#?}");
}

/// A GRAPH OPENED OVER DATA IT DID NOT WRITE holds no counts until something
/// asks them: its direct answers come to a table all the same, priced by the
/// relationship ids minted.
#[test]
fn a_graph_that_holds_no_counts_comes_to_a_table_too() {
    let store = Store::new();
    let (first, towns, _) = country_in(store.clone());
    drop(first);
    let g = Graph::new(store, Realm(1), Namespace(1));
    g.set_degree_table_after(FLOOR);
    let asked = direct_answers_before_a_build(&g, towns[5], Dir::Out, &None, ROADS as u64, 1_000);
    assert!(asked >= 54, "built before the direct answers had paid: {asked}");
}

/// A STOP ENDS A LONG RUN OF DIRECT ANSWERS: the count of a hop asks many
/// nodes' own rows before there is a table, and hears the statement's stop.
#[test]
fn a_hops_count_by_direct_answers_hears_a_stop() {
    let (g, _, _) = country();
    g.set_degree_table_after(u64::MAX);
    // The label's members are held after this, so that no build of theirs is
    // what hears the stop.
    g.count_hop(&["Town".into()], Dir::In, &[], &[]).expect("a count");
    let stop = Some(Arc::new(AtomicBool::new(true)));
    let n = with_cancel(stop, || g.count_hop(&["Town".into()], Dir::Out, &[], &[]));
    assert!(matches!(n, Err(GraphError::Cancelled)), "a stopped count asked every node: {n:?}");
}

/// THE SETTING'S ENDS HOLD: `u64::MAX` builds nothing and takes nothing held,
/// `0` builds at the first question.
#[test]
fn a_shut_gate_stays_shut_and_an_open_one_builds_at_the_first_question() {
    let (g, towns, _) = country();
    let ask = |n: usize| {
        engram_observe::with_counters(|| {
            for &t in towns.iter().cycle().take(n) {
                g.count_adjacent_memo(t, Dir::Both, &None);
            }
        })
        .1
    };
    g.set_degree_table_after(u64::MAX);
    let c = ask(1_000);
    assert_eq!(count(&c, BUILT), 0, "a shut gate built a table: {c:#?}");
    g.set_degree_table_after(0);
    let c = ask(1);
    assert_eq!(count(&c, BUILT), 1, "an open gate did not build at the first question: {c:#?}");
    g.set_degree_table_after(u64::MAX);
    let c = ask(1);
    assert!(count(&c, "store.bodies gathered whole from a span") > 0, "a shut gate answered from a table: {c:#?}");
}
