//! A hop to a few ends, its start left alone: over a store just opened, whose counts nobody has made yet;
//! where two relationships of one type stand between the same two nodes; and inside a statement that writes,
//! where it stands aside, its subqueries among them. And a degree read directly is paid for by who reads it,
//! also by the one who asks the build thread for the table.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, GraphError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

const BEGUN: &str = "interp.seed begun at a hop's few far ends";
const REBUILT: &str = "graph.stats rebuilt";
const SCANNED: &str = "graph.rel-driven seed scanned the whole partition";

const ELSEWHERE: u64 = 200_000;
const HALLS: u64 = 2;

fn ask(g: &Graph, src: &str) -> Rows {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn counted(g: &Graph, src: &str) -> (Rows, Counts) {
    engram_observe::with_counters(|| ask(g, src))
}

fn of(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Two hundred thousand relationships between doors, and two halls to each of which five porters lead, each by
/// three relationships of one type and one of another; `w` falls as they are made.
fn world() -> Store {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let node = |label: &str, k: u64| {
        g.create_node(&[label.to_string()], &BTreeMap::from([("k".to_string(), Value::Int(k as i64))])).expect("a node")
    };
    let rel = |a: u64, t: &str, b: u64, w: u64| {
        g.create_rel(a, t, b, &BTreeMap::from([("w".to_string(), Value::Int(w as i64))])).expect("a relationship");
    };
    let halls: Vec<u64> = (0..HALLS).map(|k| node("Hall", k)).collect();
    let porters: Vec<u64> = (0..5).map(|k| node("Porter", k)).collect();
    let doors: Vec<u64> = (0..1_000).map(|k| node("Door", k)).collect();
    for i in 0..ELSEWHERE {
        rel(doors[(i % 1_000) as usize], "LEADS_TO", doors[((i * 7 + 1) % 1_000) as usize], 0);
    }
    let mut w = 1_000;
    for t in ["LEADS_TO", "OPENS_ON", "LEADS_TO", "LEADS_TO"] {
        for porter in porters.iter().rev() {
            for hall in &halls {
                rel(*porter, t, *hall, w);
                w -= 1;
            }
        }
    }
    store
}

fn opened(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

const TO_THE_FEW: [(&str, u64); 4] = [
    ("MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.k AS e, c.k AS c", 30),
    ("MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.k AS e, r.w AS w, c.k AS c", 40),
    ("MATCH (e)-[r]->(c:Hall) RETURN e.k AS e, r.w AS w, c.k AS c", 40),
    ("MATCH (e)-[:LEADS_TO|OPENS_ON]->(c:Hall) WHERE c.k = 1 RETURN e.k AS e", 20),
];

/// A STORE JUST OPENED: what the walk would read is bounded by the ids given out, and nothing is counted.
#[test]
fn nothing_is_counted_to_begin_at_a_few_ends() {
    let store = world();
    for (src, rows) in TO_THE_FEW {
        let g = opened(&store);
        let (is, c) = counted(&g, src);
        assert_eq!(is.len() as u64, rows, "`{src}`");
        assert_eq!(of(&c, REBUILT), 0, "every key of the graph was read for its counts: `{src}`: {c:?}");
        assert_eq!((of(&c, BEGUN), of(&c, SCANNED)), (1, 0), "`{src}`: {c:?}");
        // The walk's rows, and in its order.
        let g = opened(&store);
        g.set_few_far_ends(false);
        assert_eq!(is, ask(&g, src), "`{src}`");
    }
}

/// THREE OF ONE TYPE BETWEEN THE SAME TWO, told apart by a property of theirs: as the relationships are
/// walked; from the types' table; and from the start's label the WHERE says, out and in.
#[test]
fn two_of_one_type_between_the_same_two_keep_their_order() {
    let g = opened(&world());
    ask(&g, "MATCH (n) RETURN count(n) AS n");
    let same = |src: &str, when: &str| {
        let (is, c) = counted(&g, src);
        assert_eq!(of(&c, BEGUN), 1, "the premise: {when}: `{src}`: {c:?}");
        g.set_few_far_ends(false);
        let walked = ask(&g, src);
        g.set_few_far_ends(true);
        assert_eq!(is, walked, "{when}: in another order than the walk's: `{src}`");
    };
    let all = "MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) RETURN e.k AS e, r.w AS w, c.k AS c";
    let of_porters = "MATCH (e)-[r:LEADS_TO|OPENS_ON]->(c:Hall) WHERE e:Porter OR e:Door RETURN e.k AS e, r.w AS w, c.k AS c";
    same(all, "no table held");
    same(of_porters, "no table held");
    // A population of the types is read from their table, which it builds.
    ask(&g, "MATCH (a)-[r:LEADS_TO|OPENS_ON]->(b) RETURN count(r) AS n, sum(a.k) AS s");
    g.set_few_far_ends(false);
    let (_, c) = counted(&g, all);
    g.set_few_far_ends(true);
    assert_eq!(of(&c, SCANNED), 0, "the premise: the types' table is held: {c:?}");
    same(all, "the table held");
    same(of_porters, "the table held");
}

/// A START WITH MORE RELATIONSHIPS THAN A HOP TAKES AT ONCE is walked in parts, in an order that is not told
/// here: where the labels of the starts would have been walked, the walk answers. Of a type it has few of, its
/// ends are begun at as any other's.
#[test]
fn a_start_walked_in_parts_keeps_its_walk() {
    let g = opened(&world());
    ask(&g, "MATCH (n) RETURN count(n) AS n");
    ask(&g, "MATCH (p:Porter {k: 0}) MATCH (d:Door) UNWIND range(1, 5) AS i CREATE (p)-[:OPENS_ON {w: 0}]->(d)");
    for (types, begun) in [("LEADS_TO|OPENS_ON", 0), ("LEADS_TO", 1)] {
        let src = format!("MATCH (e)-[r:{types}]->(c:Hall) WHERE e:Porter OR e:Door RETURN e.k AS e, r.w AS w, c.k AS c");
        let (is, c) = counted(&g, &src);
        assert_eq!(of(&c, BEGUN), begun, "begun at the ends of a start walked in parts, or not at another's: `{src}`: {c:?}");
        g.set_few_far_ends(false);
        assert_eq!(is, ask(&g, &src), "`{src}`");
        g.set_few_far_ends(true);
    }
}

/// THE TABLE'S ORDER IS THAT OF THE NODES THE RELATIONSHIPS GO OUT FROM, also in a hop written against them.
#[test]
fn a_hop_against_its_relationships_keeps_the_tables_order() {
    let g = opened(&world());
    for src in [
        "MATCH (p:Porter), (c:Hall) CREATE (c)-[:LEADS_TO {w: 5000 + p.k * 10 + c.k}]->(p)",
        // Which builds the type's table.
        "MATCH (a)-[r:LEADS_TO]->(b) RETURN count(r) AS n, sum(a.k) AS s",
    ] {
        ask(&g, src);
    }
    let src = "MATCH (e)<-[r:LEADS_TO]-(c:Hall) RETURN e.k AS e, r.w AS w, c.k AS c";
    let (is, c) = counted(&g, src);
    assert_eq!((is.len(), of(&c, BEGUN)), (10, 1), "{c:?}");
    g.set_few_far_ends(false);
    let (walked, c) = counted(&g, src);
    assert_eq!(of(&c, SCANNED), 0, "the premise: the type's table is held: {c:?}");
    assert_eq!(is, walked, "in another order than the walk's");
}

/// INSIDE A TRANSACTION THAT CAN WRITE it stands aside, for a statement that only reads and for the reading
/// body of a CALL in one that writes: what was read is recorded as the walk records it, and a relationship
/// made to one of the ends meanwhile refuses the commit. In one that can only read it does not stand aside.
#[test]
fn it_stands_aside_in_a_transaction_that_can_write() {
    const READS: &str = "MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN count(e.k) AS n";
    const IN_A_CALL: &str = "MATCH (p:Porter {k: 3}) \
                             CALL { MATCH (e)-[:LEADS_TO]->(c:Hall) WITH e.k AS k RETURN count(k) AS n } \
                             SET p.n = n RETURN n";
    let store = world();
    let g = opened(&store);
    g.set_precision_locking(true);
    ask(&g, "MATCH (n) RETURN count(n) AS n");
    let stmt = |src: &str| parse_statement(src).expect("parse");
    for src in [READS, IN_A_CALL] {
        let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(g.open_txn(), || run_query(&g, &stmt(src), BTreeMap::new())));
        assert_eq!(r.expect("answers").rows, [vec![Value::Int(30)]], "`{src}`");
        assert_eq!(of(&c, BEGUN), 0, "begun at the ends in a transaction that can write: `{src}`: {c:?}");
        g.rollback_owned(txn);
    }
    // Held to its commit.
    let (txn, r) = g.with_txn(g.open_txn(), || run_query(&g, &stmt(IN_A_CALL), BTreeMap::new()));
    r.expect("answers");
    ask(&g, "MATCH (d:Door {k: 5}), (c:Hall {k: 1}) CREATE (d)-[:LEADS_TO {w: 0}]->(c)");
    assert!(matches!(g.commit_owned(txn), Err(GraphError::TxnConflict)), "one made beside it was not in its count, and it committed");
    let ((txn, r), c) = engram_observe::with_counters(|| {
        g.with_txn(g.open_txn().reading_only(), || run_query(&g, &stmt("MATCH (e)-[:LEADS_TO]->(c:Hall) RETURN e.k AS e"), BTreeMap::new()))
    });
    assert_eq!((r.expect("answers").rows.len(), of(&c, BEGUN)), (31, 1), "{c:?}");
    g.rollback_owned(txn);
}

/// EVERY DIRECT ANSWER IS PAID INTO ITS ACCOUNT, the one of who asks the build thread among them.
#[test]
fn who_asks_for_a_degree_table_pays_for_its_own_answer() {
    const ASKED: &str = "graph.degree table asked of the build thread";
    const PAID: &str = "graph.degree rows read from the nodes' own rows";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let towns: Vec<u64> = (0..200).map(|_| g.create_node(&["Town".into()], &BTreeMap::new()).expect("a town")).collect();
    for i in 0..towns.len() * 10 {
        g.create_rel(towns[i % 200], "ROAD", towns[(i * 7 + 1) % 200], &BTreeMap::new()).expect("a road");
    }
    let types = Some(vec![g.type_token_peek("ROAD").expect("a type")]);
    g.set_degree_table_after(16);
    g.set_adj_build_on_thread(true);
    let mut asked = 0;
    for &t in &towns {
        let (n, c) = engram_observe::with_counters(|| g.count_adjacent_memo(t, Dir::Out, &types));
        assert_eq!((n, of(&c, PAID)), (10, 10), "a direct answer was in no account: {c:?}");
        asked += of(&c, ASKED);
    }
    assert_eq!(asked, 1, "the premise: one of them asked for the table");
}
