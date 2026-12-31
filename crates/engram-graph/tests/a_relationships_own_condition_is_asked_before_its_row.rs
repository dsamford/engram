//! What a WHERE says of a hop's relationship alone is asked of the
//! relationships before a row is made of any (ledger L-2777).
//!
//! `MATCH (a:Article)-[m:ABOUT]->(i) WHERE m.last > $t OR m.first > $t` made,
//! for every relationship of `i`, a frame, a value with its properties, its end
//! node and a copy of the row, and asked the WHERE of the finished row: a topic
//! few of whose relationships pass made a row of every one.
//!
//! The condition is COPIED to the hop and the WHERE runs as it did, so nothing
//! an answer rests on may change. Each test holds one thing that must not: the
//! rows, an OPTIONAL MATCH's null row, an error, a condition that draws, what
//! a transaction's commit is tested against. The oracle is the lever off, which
//! asks the WHERE alone, and where it can be the answer reckoned here.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, GraphTxn, run_query, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const ASKED: &str = "interp.expansion asked a hop's relationships their own condition before their rows";
const REFUSED: &str = "interp.expansion skipped a relationship its own condition refuses before its row";
const LEAN: &str = "interp.matcher bound a lean relationship";
const DEFERRED: &str = "interp.matcher deferred a lean relationship's properties until its end passed";
const MEMO: &str = "interp.hop end served from the statement's memo of its WHERE survivors";

type Answer = Result<Vec<Vec<Value>>, String>;

fn answer(g: &Graph, src: &str) -> Answer {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    answer(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn traced(g: &Graph, src: &str) -> (Answer, BTreeMap<String, u64>) {
    engram_observe::with_counters(|| answer(g, src))
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

fn props(of: &[(&str, i64)]) -> BTreeMap<String, Value> {
    of.iter().map(|&(k, v)| (k.to_string(), Value::Int(v))).collect()
}

/// `last` of the relationship of article `e` to topic 0, which one in ten does
/// not carry, and its `first`.
fn last(e: i64) -> Option<i64> {
    (e % 10 != 3).then_some(e)
}
fn first(e: i64) -> i64 {
    200 - e
}

/// Four topics one person likes. Tonic 0: 200 articles ([`last`], [`first`]),
/// and 70 notes, which are no articles. Tonic 1: 100 articles, no condition
/// here true of one. Tonic 2: none. Tonic 3: 30, fewer than a batch, all late.
/// Each article is in one of three sections, and `odd` or not.
fn corpus_in(g: &Graph) {
    let person = g.create_node(&["Person".into()], &props(&[("id", 1)])).expect("person");
    let topics: Vec<u64> = (0..4)
        .map(|i| {
            let t = g.create_node(&["Tonic".into()], &props(&[("id", i)])).expect("topic");
            g.create_rel(person, "LIKES", t, &BTreeMap::new()).expect("likes");
            t
        })
        .collect();
    let sections: Vec<u64> =
        (0..3).map(|i| g.create_node(&["Section".into()], &props(&[("id", i)])).expect("section")).collect();
    for e in 0..200i64 {
        let a = g.create_node(&["Article".into()], &props(&[("id", e), ("odd", e % 2)])).expect("article");
        g.create_rel(a, "IN", sections[(e % 3) as usize], &BTreeMap::new()).expect("in");
        let mut of = vec![("first", first(e)), ("zero", 0)];
        of.extend(last(e).map(|l| ("last", l)));
        g.create_rel(a, "ABOUT", topics[0], &props(&of)).expect("about");
        if e < 100 {
            g.create_rel(a, "ABOUT", topics[1], &props(&[("last", -1), ("first", -1), ("zero", 0)])).expect("about");
        }
        if e < 30 {
            g.create_rel(a, "ABOUT", topics[3], &props(&[("last", 1000), ("first", 1), ("zero", 0)])).expect("about");
        }
    }
    for e in 0..70i64 {
        let n = g.create_node(&["Note".into()], &props(&[("id", 1000 + e)])).expect("note");
        g.create_rel(n, "ABOUT", topics[0], &props(&[("last", 500), ("first", 500), ("zero", 0)])).expect("about");
    }
}

fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    corpus_in(&g);
    g
}

const EITHER: &str = "m.last > 150 OR m.first > 195";

fn passes(e: i64) -> bool {
    last(e).is_some_and(|l| l > 150) || first(e) > 195
}

/// `src` with the lever off and on, on the lanes a statement takes and on the
/// general road alone: the lever-off answer, once all four are the same.
fn alike(g: &Graph, src: &str) -> Answer {
    let sorted = |a: Answer| {
        a.map(|mut rows| {
            rows.sort_by_key(|r| format!("{r:?}"));
            rows
        })
    };
    let mut first_answer: Option<Answer> = None;
    for columnar in [true, false] {
        for ask in [false, true] {
            g.set_columnar_scans(columnar);
            g.set_rel_predicate_pushdown(ask);
            let got = sorted(answer(g, src));
            let want = first_answer.get_or_insert_with(|| got.clone());
            assert_eq!(&got, want, "columns {columnar}, asked at the hop {ask}: `{src}`");
        }
    }
    g.set_columnar_scans(true);
    g.set_rel_predicate_pushdown(true);
    first_answer.expect("four answers")
}

/// The body of a CALL asked for each topic: no recogniser takes it.
fn per_topic(body: &str) -> String {
    format!(
        "MATCH (p:Person {{id: 1}})-[:LIKES]->(i:Tonic) CALL {{ WITH i {body} \
         RETURN count(DISTINCT a) AS n, max(m.last) AS last }} RETURN i.id AS id, n, last ORDER BY id"
    )
}

/// EVERY FORM of the general road answers what it answered: a chain, a second
/// MATCH written from either end, an OPTIONAL one, a CALL's body, the other
/// direction and no direction, a condition that is NULL of some.
#[test]
fn every_form_answers_what_the_where_alone_answers() {
    let g = corpus();
    let chain = "MATCH (p:Person {id: 1})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article)";
    let back = " RETURN i.id AS i, a.id AS a, m.last AS last, type(m) AS t";
    for (what, src) in [
        ("a chain", format!("{chain} WHERE {EITHER}{back}")),
        ("a second MATCH from its far end", format!("MATCH (:Person {{id: 1}})-[:LIKES]->(i:Tonic) MATCH (a:Article)-[m:ABOUT]->(i) WHERE {EITHER}{back}")),
        ("a second MATCH from the bound end", format!("MATCH (:Person {{id: 1}})-[:LIKES]->(i:Tonic) MATCH (i)<-[m:ABOUT]-(a:Article) WHERE {EITHER}{back}")),
        ("an end of any label", format!("MATCH (i:Tonic {{id: 0}}) MATCH (i)<-[m:ABOUT]-(a) WHERE {EITHER}{back}")),
        ("no direction", format!("MATCH (i:Tonic {{id: 0}}) MATCH (i)-[m:ABOUT]-(a:Article) WHERE {EITHER}{back}")),
        ("a hop after it", format!("{chain}-[:IN]->(s:Section {{id: 1}}) WHERE {EITHER}{back}")),
        ("beside a condition on the end", format!("{chain} WHERE ({EITHER}) AND a.odd = 1{back}")),
        ("a property it does not carry", format!("{chain} WHERE m.last IS NULL{back}")),
        ("a condition always NULL", format!("{chain} WHERE m.nothing > 1{back}")),
        ("a condition always true", format!("{chain} WHERE m.first IS NOT NULL{back}")),
        ("two conditions", format!("{chain} WHERE m.last > 50 AND m.first > 50{back}")),
        ("a CASE", format!("{chain} WHERE CASE WHEN m.last IS NULL THEN m.first > 100 ELSE m.last > 150 END{back}")),
    ] {
        let got = alike(&g, &src).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(got.is_empty(), what == "a condition always NULL", "{what}: {} rows", got.len());
    }
    let got = alike(&g, &format!("{chain} WHERE ({EITHER}) AND i.id = 0 RETURN a.id AS a")).expect("runs");
    let mut ids: Vec<i64> = got.iter().map(|r| if let Value::Int(n) = r[0] { n } else { panic!("{r:?}") }).collect();
    ids.sort_unstable();
    assert_eq!(ids, (0..200).filter(|&e| passes(e)).collect::<Vec<_>>());
}

/// NO ROW IS MADE of a relationship its condition refuses, and an OPTIONAL
/// MATCH none of whose relationships pass keeps ITS NULL ROW: topic 1, all of
/// whose hundred are refused at the hop, answers as topic 2, which has none.
#[test]
fn a_refused_relationship_makes_no_row_and_an_optional_keeps_its_null_row() {
    let g = corpus();
    let kept = (0..200).filter(|&e| passes(e)).count() as i64;
    let null = |id: i64| vec![Value::Int(id), Value::Int(0), Value::Null];
    let want = vec![
        vec![Value::Int(0), Value::Int(kept), Value::Int(199)],
        null(1),
        null(2),
        vec![Value::Int(3), Value::Int(30), Value::Int(1000)],
    ];
    for kind in ["OPTIONAL MATCH", "MATCH"] {
        let src = per_topic(&format!("{kind} (a:Article)-[m:ABOUT]->(i) WHERE {EITHER}"));
        assert_eq!(alike(&g, &src).expect("runs"), want, "{kind}");
        let (_, c) = traced(&g, &src);
        assert_eq!(count(&c, ASKED), 300, "topics 0 and 1, asked; topic 3's thirty are too few: {c:?}");
        assert_eq!(count(&c, REFUSED), 300 - kept as u64, "{c:?}");
        assert_eq!(count(&c, LEAN), kept as u64 + 30, "a row was made of one refused: {c:?}");
        assert_eq!(count(&c, DEFERRED), 30, "topic 3's are read once their ends pass, as before: {c:?}");
    }
    // The null row itself, of a topic all of whose relationships are refused.
    let src = format!("MATCH (i:Tonic) OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE {EITHER} RETURN i.id AS i, a.id AS a, m.last AS l");
    let got = alike(&g, &src).expect("runs");
    let nulls: Vec<_> = got.iter().filter(|r| r[1] == Value::Null).collect();
    assert_eq!(nulls, [&vec![Value::Int(1), Value::Null, Value::Null], &vec![Value::Int(2), Value::Null, Value::Null]]);
    assert_eq!(got.len() as i64, kept + 30 + 2);
}

/// A window of a large adjacency none of which passes makes no frame, and the
/// windows after it are walked.
#[test]
fn a_window_none_of_which_passes_is_not_the_end_of_the_hop() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let hub = g.create_node(&["Tonic".into()], &props(&[("id", 0)])).expect("topic");
    for e in 0..6_000i64 {
        let a = g.create_node(&["Article".into()], &props(&[("id", e)])).expect("article");
        g.create_rel(a, "ABOUT", hub, &props(&[("last", e)])).expect("about");
    }
    for (cond, want) in [("m.last >= 5990", 10), ("m.last < 10", 10), ("m.last = 3000", 1), ("m.last > 9000", 0)] {
        let src = format!(
            "MATCH (i:Tonic {{id: 0}}) CALL {{ WITH i OPTIONAL MATCH (i)<-[m:ABOUT]-(a:Article) WHERE {cond} \
             RETURN count(m) AS n, sum(m.last) AS s }} RETURN n, s"
        );
        let got = alike(&g, &src).expect("runs");
        assert_eq!(got[0][0], Value::Int(want), "{cond}");
        let (_, c) = traced(&g, &src);
        assert_eq!(count(&c, REFUSED), 6_000 - want as u64, "{cond}: {c:?}");
    }
}

/// AN ERROR IS THE WHERE'S TO RAISE. A condition that raises for a relationship
/// refuses nothing: the statement fails as it did, and an OPTIONAL MATCH does
/// not answer its null row in the error's place.
#[test]
fn a_condition_that_raises_is_raised_by_the_where() {
    let g = corpus();
    for body in ["100 / m.zero > 0", "m.last > 0 AND 100 / m.zero > 0", "m.zero / m.zero = 1 OR m.last > 9000"] {
        for kind in ["MATCH", "OPTIONAL MATCH"] {
            // Of topic 0 alone, all of whose relationships are asked at the hop. Tonic
            // 3's thirty are too few for that and are left to the WHERE, which raised
            // for them whatever the hop had done with the others.
            let src = format!(
                "MATCH (i:Tonic {{id: 0}}) CALL {{ WITH i {kind} (a:Article)-[m:ABOUT]->(i) WHERE {body} \
                 RETURN count(DISTINCT a) AS n }} RETURN n"
            );
            let (_, c) = traced(&g, &src);
            assert!(count(&c, ASKED) >= 200, "the premise: they are asked at the hop: {c:?}");
            let got = alike(&g, &src);
            assert!(got.is_err(), "{kind} WHERE {body}, asked at the hop: answered {got:?}");
        }
    }
    // One FALSE of every relationship beside the operand that raises.
    let src = per_topic("OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE m.first > 9000 AND 100 / m.zero > 0");
    let _ = alike(&g, &src);
}

/// A condition that DRAWS is drawn where it is written, once a row, and so is
/// not asked at the hop; nor is one that holds a subquery or reads another name.
#[test]
fn a_condition_that_draws_or_reads_more_is_left_to_the_where() {
    let g = corpus();
    for cond in ["m.first + rand() >= -100", "EXISTS { MATCH (s:Section) WHERE s.id = m.zero }", "m.first > i.id - 1000"] {
        let src = per_topic(&format!("OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE {cond}"));
        let (got, c) = traced(&g, &src);
        assert_eq!(got.expect("runs")[0][1], Value::Int(200), "{cond}");
        assert_eq!(count(&c, ASKED), 0, "{cond} was asked at the hop: {c:?}");
    }
    let half = per_topic("OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE m.first * 0 + rand() < 0.5");
    let Value::Int(n) = rows(&g, &half)[0][1] else { panic!("a count") };
    assert!((40..=160).contains(&n), "{n} of 200 at one half");
}

/// A relationship the row ALREADY BINDS is that one and no other, whatever is
/// said of it.
#[test]
fn a_relationship_already_bound_is_walked_as_it_was() {
    let g = corpus();
    for (cond, n) in [("m.last < 10", 1), ("m.last > 10", 0)] {
        let src = format!(
            "MATCH (:Article {{id: 5}})-[m:ABOUT]->(i:Tonic {{id: 0}}) WITH m, i \
             MATCH (a:Article)-[m]->(i) WHERE {cond} RETURN a.id AS a"
        );
        assert_eq!(alike(&g, &src).expect("runs").len(), n, "{cond}");
    }
}

/// THE FIRST HOP'S SURVIVORS a statement remembers are those of a clause that
/// asks the same of the hop's relationships. Two clauses of one pattern and one
/// condition on the end, apart in what they say of the relationship alone: the
/// second was handed the ends of the first's relationships.
#[test]
fn a_first_hops_survivors_are_not_another_conditions() {
    let g = corpus();
    g.set_columnar_scans(false);
    let leg = |cond: &str| format!("MATCH (i)<-[m:ABOUT]-(a:Article)-[:IN]->(s:Section) WHERE a.odd = 1 AND {cond}");
    let two = |x: &str, y: &str| {
        format!(
            "MATCH (i:Tonic {{id: 0}}) {} WITH i, count(DISTINCT a.id) AS n1 {} WITH i, n1, count(DISTINCT a.id) AS n2 RETURN n1, n2",
            leg(x),
            leg(y)
        )
    };
    let odd = |f: &dyn Fn(i64) -> bool| Value::Int((0..200).filter(|e| e % 2 == 1).filter(|&e| last(e).is_some_and(f)).count() as i64);
    let (late, early) = (odd(&|l| l > 150), odd(&|l| l < 50));
    let (got, c) = traced(&g, &two("m.last > 150", "m.last < 50"));
    assert!(count(&c, ASKED) >= 200, "the premise: both hops ask: {c:?}");
    assert_eq!(got.expect("runs"), vec![vec![late.clone(), early]], "the second clause took the first's survivors");
    // The premise: the memo is asked here, and serves a clause that says the same.
    let (got, c) = traced(&g, &two("m.last > 150", "m.last > 150"));
    assert_eq!(got.expect("runs"), vec![vec![late.clone(), late]]);
    assert_eq!(count(&c, MEMO), 1, "{c:?}");
}

fn in_txn(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_query(g, &q, BTreeMap::new())));
    (txn, r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c)
}

/// Tonic 0's articles past a bound, counted and written to it.
const COUNTED: &str = "MATCH (i:Tonic {id: 0}) OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE m.last > 5000 \
                       WITH i, count(m) AS n SET i.n = n RETURN n";

/// A TRANSACTION'S COMMIT IS TESTED AGAINST WHAT IT WAS. A relationship the
/// condition refuses, changed by another before this transaction commits so
/// that it would pass, refuses the commit; so does one made meanwhile. One of
/// another topic refuses nothing.
#[test]
fn a_relationship_refused_at_the_hop_is_in_the_read_set() {
    for (what, rival, refused) in [
        ("changed", "MATCH (:Article {id: 7})-[m:ABOUT]->(:Tonic {id: 0}) SET m.last = 9000", true),
        ("given the property", "MATCH (:Article {id: 3})-[m:ABOUT]->(:Tonic {id: 0}) SET m.last = 9000", true),
        ("deleted and made again", "MATCH (a:Article {id: 7})-[m:ABOUT]->(i:Tonic {id: 0}) DELETE m CREATE (a)-[:ABOUT {last: 9000}]->(i)", true),
        ("made", "MATCH (a:Article {id: 7}), (i:Tonic {id: 0}) CREATE (a)-[:ABOUT {last: 9000}]->(i)", true),
        ("another topic's", "MATCH (:Article {id: 7})-[m:ABOUT]->(:Tonic {id: 1}) SET m.last = 9000", false),
    ] {
        for ask in [true, false] {
            let g = corpus();
            g.set_precision_locking(true);
            g.set_rel_predicate_pushdown(ask);
            let (txn, n, c) = in_txn(&g, g.open_txn(), COUNTED);
            assert_eq!(n, vec![vec![Value::Int(0)]]);
            assert_eq!(count(&c, REFUSED) > 0, ask, "a writer's hop from its bound end doesn't ask its relationships their condition as it is told to: {c:?}");
            let (other, _, _) = in_txn(&g, g.open_txn(), rival);
            g.commit_owned(other).expect("the rival commits first");
            let done = g.commit_owned(txn);
            if refused {
                assert!(matches!(done, Err(GraphError::TxnConflict)), "{what}, asked {ask}: committed beside a change that lets one pass: {done:?}");
            } else {
                done.unwrap_or_else(|e| panic!("{what}, asked {ask}: refused: {e:?}"));
            }
        }
    }
}

/// And it is the SAME set, entry for entry in number: the relationships
/// refused, and the nodes at their ends, which the row that is not made any
/// more would have read.
#[test]
fn the_read_set_is_as_large_as_it_was() {
    for src in [
        COUNTED,
        "MATCH (i:Tonic {id: 0}) MATCH (i)<-[m:ABOUT]-(a:Article) WHERE m.last > 190 SET a.seen = 1",
        "MATCH (i:Tonic {id: 1}) OPTIONAL MATCH (i)<-[m:ABOUT]-(a) WHERE m.last > 190 WITH i, count(a) AS n SET i.n = n",
    ] {
        let size = |ask: bool| {
            let g = corpus();
            g.set_rel_predicate_pushdown(ask);
            g.begin_txn().expect("begin");
            let (_, c) = traced(&g, src);
            let n = g.read_set_len_for_test();
            g.commit_txn().expect("alone, it commits");
            assert_eq!(count(&c, REFUSED) > 0, ask, "`{src}`: {c:?}");
            n
        };
        assert_eq!(size(true), size(false), "`{src}`");
    }
}

/// A transaction's OWN WRITES are what its hop asks: a relationship it moved
/// past the bound passes, and one it deleted or made is not there or is.
#[test]
fn a_transaction_asks_its_own_writes() {
    for ask in [true, false] {
        let g = corpus();
        g.set_rel_predicate_pushdown(ask);
        let mut txn = g.open_txn();
        for (write, want) in [
            ("MATCH (:Article {id: 7})-[m:ABOUT]->(:Tonic {id: 0}) SET m.last = 9000", 1),
            ("MATCH (a:Article {id: 8}), (i:Tonic {id: 0}) CREATE (a)-[:ABOUT {last: 9000}]->(i)", 2),
            ("MATCH (:Article {id: 7})-[m:ABOUT]->(:Tonic {id: 0}) DELETE m", 1),
        ] {
            let (t, _, _) = in_txn(&g, txn, write);
            let (t, n, _) = in_txn(&g, t, COUNTED);
            assert_eq!(n, vec![vec![Value::Int(want)]], "asked {ask}, after `{write}`");
            txn = t;
        }
        g.commit_owned(txn).expect("alone, it commits");
    }
}

/// A PROPERTY HELD ENCRYPTED is not in the batch: each relationship is read by
/// itself, under the session's keys, and then asked.
#[test]
fn an_encrypted_property_is_asked_as_the_session_reads_it() {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "last".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    let grants = ColumnGrants { decrypt: ["last".to_string()].into_iter().collect(), search: Default::default() };
    g.with_columns(&grants, || corpus_in(&g)).expect("keys");
    let src = "MATCH (i:Tonic {id: 0}) CALL { WITH i OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE m.last IS NOT NULL \
               RETURN count(a) AS n, size(collect(m.last)) AS read } RETURN n, read";
    let (got, _) = g.with_columns(&grants, || alike(&g, src)).expect("keys");
    assert_eq!(got.expect("runs"), vec![vec![Value::Int(180), Value::Int(180)]]);
    let ((_, c), _) = g.with_columns(&grants, || traced(&g, src)).expect("keys");
    assert_eq!(count(&c, REFUSED), 20, "{c:?}");
}

/// A property THE SESSION MAY NOT READ is absent to the condition at the hop as
/// it is to the WHERE: the answer tells nothing of it.
#[test]
fn a_property_a_session_may_not_read_is_not_asked_of() {
    let g = corpus();
    let denied: BTreeSet<String> = ["last".to_string()].into_iter().collect();
    let scope = Arc::new(AccessScope { denied_props: denied, ..AccessScope::default() });
    for cond in ["m.last > 150", "m.last > 9000", "m.last IS NULL", EITHER] {
        let src = per_topic(&format!("OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) WHERE {cond}"));
        let _ = with_access(Some(Arc::clone(&scope)), || alike(&g, &src));
    }
}
