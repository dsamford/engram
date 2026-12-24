#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A relationship another transaction commits under one of this one's hops
//! refuses this one's commit, where the hop would have walked it (ledger
//! L-2285).
//!
//! `MATCH (a:A {k: 1}) WHERE NOT (a)-[:T]->(:B) SET a.alone = true` read no
//! relationship and wrote `a`; another transaction made `(a)-[:T]->(:B)` and
//! committed first, writing no record the first had read (a relationship's
//! creation reads its ends' records and writes its own rows), so both
//! committed: `a` stood `alone` beside its `B`. Each node a transaction's hop
//! expands from records its relationships of the hop's type, in the hop's
//! direction, as a range read as it stood, narrowed at the hop's last step to
//! the end the row bound or to the end's labels and map; at a longer walk's
//! inner steps held whole. The reader is refused, and run again it sees the
//! relationship. A relationship to an end the hop's pattern does not match,
//! of another type, the other way, or from another node refuses nothing.
//! With precision locking off nothing is recorded, and both commit as before.
//! Held on each way a commit's validation is reached.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RECORDED: &str = "graph.a transaction recorded a hop's range from a node it expanded";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    Window,
    Tail,
    Sealed,
}

struct Estate {
    g: Graph,
    store: Store,
    arm: Arm,
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `A`, `H`, `M`, two `B`s and a `D`; `(:A)-[:T]->(:M)` and `(:D)-[:T]->(:M)`.
fn estate(precision: bool, arm: Arm) -> Estate {
    let store = Store::new();
    store.set_commit_window_validation(arm == Arm::Window);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    let e = Estate { g, store, arm };
    e.auto(
        "CREATE (a:A {k: 1}), (:H {k: 1}), (m:M {k: 1}), (:B {k: 1}), (:B {k: 2}), (d:D {k: 1}), \
         (a)-[:T]->(m), (d)-[:T]->(m)",
    );
    e
}

impl Estate {
    fn open(&self, src: &str) -> GraphTxn {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.g.open_txn();
        let (txn, r) = self.g.with_txn(txn, || run_query(&self.g, &q, BTreeMap::new()));
        r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
        txn
    }

    fn commit(&self, txn: GraphTxn) -> Result<(), GraphError> {
        let done = self.g.commit_owned(txn);
        if self.arm == Arm::Sealed {
            let _ = self.store.seal();
        }
        done
    }

    fn auto(&self, src: &str) -> Vec<Vec<Value>> {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.g.open_txn();
        let (txn, r) = self.g.with_txn(txn, || run_query(&self.g, &q, BTreeMap::new()));
        let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
        self.commit(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
        rows
    }

    fn ddl(&self, src: &str) {
        let q = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        engram_graph::run_stmt(&self.g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    }

    fn one(&self, src: &str) -> Value {
        self.auto(src).remove(0).remove(0)
    }
}

fn every_arm(mut f: impl FnMut(bool, Arm)) {
    for precision in [false, true] {
        for arm in [Arm::Window, Arm::Tail, Arm::Sealed] {
            f(precision, arm);
        }
    }
}

/// Each shape: the reader, which reads a hop and writes what it found; the
/// maker, which makes a relationship the reader's hop would have walked and
/// commits first; and what the reader left, with precision locking on (it
/// was refused and ran again, seeing the maker's) and off (it committed
/// what it found without it).
#[test]
fn a_relationship_made_under_a_hop_refuses_the_readers_commit() {
    let shapes: [(&str, &str, &str, Value, Value); 7] = [
        // A pattern predicate that found nothing (the write skew).
        (
            "MATCH (a:A {k: 1}) WHERE NOT (a)-[:T]->(:B) SET a.alone = true",
            "MATCH (a:A {k: 1}), (b:B {k: 1}) CREATE (a)-[:T]->(b)",
            "MATCH (a:A {k: 1}) RETURN a.alone",
            Value::Null,
            Value::Bool(true),
        ),
        // A MATCH's hop whose rows a SET followed.
        (
            "MATCH (h:H {k: 1}) OPTIONAL MATCH (h)-[:T]->(b:B) WITH h, count(b) AS n SET h.n = n",
            "MATCH (h:H {k: 1}), (b:B {k: 2}) CREATE (h)-[:T]->(b)",
            "MATCH (h:H {k: 1}) RETURN h.n",
            Value::Int(1),
            Value::Int(0),
        ),
        // A COUNT subquery, the end's map read at commit.
        (
            "MATCH (h:H {k: 1}) SET h.ones = COUNT { (h)-[:T]->(:B {k: 1}) }",
            "MATCH (h:H {k: 1}), (b:B {k: 1}) CREATE (h)-[:T]->(b)",
            "MATCH (h:H {k: 1}) RETURN h.ones",
            Value::Int(1),
            Value::Int(0),
        ),
        // Incoming.
        (
            "MATCH (h:H {k: 1}) SET h.fans = COUNT { (h)<-[:T]-(:B) }",
            "MATCH (h:H {k: 1}), (b:B {k: 1}) CREATE (b)-[:T]->(h)",
            "MATCH (h:H {k: 1}) RETURN h.fans",
            Value::Int(1),
            Value::Int(0),
        ),
        // The end bound by the row: that pair's relationships.
        (
            "MATCH (a:A {k: 1}), (b:B {k: 1}) SET b.linked = EXISTS { (a)-[:T]->(b) }",
            "MATCH (a:A {k: 1}), (b:B {k: 1}) CREATE (a)-[:T]->(b)",
            "MATCH (b:B {k: 1}) RETURN b.linked",
            Value::Bool(true),
            Value::Bool(false),
        ),
        // A longer walk: a relationship made at its inner node.
        (
            "MATCH (a:A {k: 1}) SET a.far = COUNT { (a)-[:T*1..2]->(:B) }",
            "MATCH (m:M {k: 1}), (b:B {k: 1}) CREATE (m)-[:T]->(b)",
            "MATCH (a:A {k: 1}) RETURN a.far",
            Value::Int(1),
            Value::Int(0),
        ),
        // Any type.
        (
            "MATCH (h:H {k: 1}) SET h.any = COUNT { (h)-->(:B) }",
            "MATCH (h:H {k: 1}), (b:B {k: 1}) CREATE (h)-[:U]->(b)",
            "MATCH (h:H {k: 1}) RETURN h.any",
            Value::Int(1),
            Value::Int(0),
        ),
    ];
    every_arm(|precision, arm| {
        for (reader, maker, asked, on, off) in &shapes {
            let said = format!("precision locking {precision}, {arm:?}, `{reader}` under `{maker}`");
            let e = estate(precision, arm);
            let (t1, recorded) = engram_observe::with_counters(|| e.open(reader));
            let t2 = e.open(maker);
            e.commit(t2).unwrap_or_else(|err| panic!("{said}: the maker: {err:?}"));
            let c1 = e.commit(t1);
            if precision {
                assert!(count(&recorded, RECORDED) >= 1, "{said}: {recorded:#?}");
                assert!(matches!(c1, Err(GraphError::TxnConflict)), "{said}: the reader committed: {c1:?}");
                e.auto(reader);
                assert_eq!(&e.one(asked), on, "{said}: run again");
            } else {
                assert_eq!(count(&recorded, RECORDED), 0, "{said}: {recorded:#?}");
                c1.unwrap_or_else(|err| panic!("{said}: the reader, recording nothing, was refused: {err:?}"));
                assert_eq!(&e.one(asked), off, "{said}: as it stood");
            }
        }
    });
}

/// The reader's commit stands where the maker's relationship is one its hop
/// would not have walked: to an end its pattern does not match, of another
/// type, the other way, or from another node.
#[test]
fn a_relationship_the_hop_would_not_walk_refuses_nothing() {
    let pairs: [(&str, &str); 6] = [
        (
            "MATCH (h:H {k: 1}) SET h.ones = COUNT { (h)-[:T]->(:B {k: 1}) }",
            "MATCH (h:H {k: 1}), (b:B {k: 2}) CREATE (h)-[:T]->(b)",
        ),
        (
            "MATCH (h:H {k: 1}) SET h.ones = COUNT { (h)-[:T]->(:B {k: 1}) }",
            "MATCH (h:H {k: 1}), (m:M {k: 1}) CREATE (h)-[:T]->(m)",
        ),
        (
            "MATCH (h:H {k: 1}) SET h.ones = COUNT { (h)-[:T]->(:B {k: 1}) }",
            "MATCH (h:H {k: 1}), (b:B {k: 1}) CREATE (h)-[:U]->(b)",
        ),
        (
            "MATCH (h:H {k: 1}) SET h.ones = COUNT { (h)-[:T]->(:B {k: 1}) }",
            "MATCH (h:H {k: 1}), (b:B {k: 1}) CREATE (b)-[:T]->(h)",
        ),
        (
            "MATCH (a:A {k: 1}), (b:B {k: 1}) SET b.linked = EXISTS { (a)-[:T]->(b) }",
            "MATCH (a:A {k: 1}), (b:B {k: 2}) CREATE (a)-[:T]->(b)",
        ),
        (
            "MATCH (a:A {k: 1}) WHERE NOT (a)-[:T]->(:B) SET a.alone = true",
            "MATCH (d:D {k: 1}), (b:B {k: 1}) CREATE (d)-[:T]->(b)",
        ),
    ];
    every_arm(|precision, arm| {
        for (reader, maker) in pairs {
            let said = format!("precision locking {precision}, {arm:?}, `{reader}` under `{maker}`");
            let e = estate(precision, arm);
            let t1 = e.open(reader);
            let t2 = e.open(maker);
            e.commit(t2).unwrap_or_else(|err| panic!("{said}: the maker: {err:?}"));
            e.commit(t1).unwrap_or_else(|err| panic!("{said}: the reader was refused: {err:?}"));
        }
    });
}

/// The lanes that do not expand every start record what they skip: a hop
/// whose peers a sparse type's carried set skipped (ledger L-2319) and a walk
/// driven from a type's relationships record the type; a hop whose peers a
/// few known ends' set skipped (ledger L-2316) records those ends' rows. The
/// lane is taken (its counter), and the reader is refused where the maker's
/// relationship would have put a skipped node on a path, and nowhere else.
#[test]
fn a_lane_that_skips_a_start_records_what_it_skipped() {
    // (the setup, the reader, a maker it is refused under, one it is not, the lane's counter)
    let shapes: [(&[&str], &str, &str, &str, &str); 3] = [
        (
            &["CREATE (i:Img {k: 1}), (c:Cve {k: 1}) WITH i, c UNWIND range(1, 20) AS n \
               CREATE (i)-[:BURROWS_IN]->(p:Pkg {k: n}) WITH c, p WHERE p.k = 1 CREATE (p)-[:RIPPLES_TO]->(c)"],
            "MATCH (i:Img {k: 1})-[:BURROWS_IN]->(p:Pkg)-[:RIPPLES_TO]->(c:Cve) WITH i, count(c) AS n SET i.n = n",
            "MATCH (p:Pkg {k: 5}), (c:Cve {k: 1}) CREATE (p)-[:RIPPLES_TO]->(c)",
            "MATCH (p:Pkg {k: 5}), (c:Cve {k: 1}) CREATE (p)-[:LISTS]->(c)",
            "interp.hop's ends carried back from the nodes a sparse type leaves from",
        ),
        (
            &[
                "CREATE INDEX topic_id FOR (t:Plover) ON (t.id)",
                "CREATE (s:Story {k: 1}), (:Plover {id: 't1'}), (:Plover {id: 't2'}) WITH s \
                 UNWIND range(1, 20) AS n CREATE (s)<-[:ANCHORS_WINTERS_IN]-(:Art {k: n})",
                "MATCH (a:Art {k: 1}), (t:Plover {id: 't1'}) CREATE (a)-[:DRIFTS_TO]->(t)",
                "MATCH (a:Art) WHERE a.k > 1 MATCH (t:Plover {id: 't2'}) CREATE (a)-[:DRIFTS_TO]->(t)",
            ],
            "MATCH (s:Story {k: 1})<-[:ANCHORS_WINTERS_IN]-(a:Art)-[:DRIFTS_TO]->(t:Plover {id: 't1'}) WITH s, count(a) AS n SET s.n = n",
            "MATCH (a:Art {k: 5}), (t:Plover {id: 't1'}) CREATE (a)-[:DRIFTS_TO]->(t)",
            "MATCH (a:Art {k: 5}), (t:Plover {id: 't2'}) CREATE (a)-[:DRIFTS_TO]->(t)",
            "interp.hop's ends carried back from the known ends of the hop after it",
        ),
        (
            &["MATCH (b:B {k: 1}) CREATE (:X {k: 1})-[:T]->(b)"],
            "MATCH ()-[r:T]->(b) SET r.seen = true",
            "MATCH (b:B {k: 1}) CREATE (:X {k: 2})-[:T]->(b)",
            "MATCH (b:B {k: 1}) CREATE (:X {k: 3})-[:U]->(b)",
            "interp.materialising hop from a start left alone was driven from its relationships",
        ),
    ];
    every_arm(|precision, arm| {
        for (setup, reader, refusing, harmless, lane) in &shapes {
            for (maker, refuses) in [(refusing, precision), (harmless, false)] {
                let said = format!("precision locking {precision}, {arm:?}, `{reader}` under `{maker}`");
                let e = estate(precision, arm);
                for s in setup.iter() {
                    if s.starts_with("CREATE INDEX") {
                        e.ddl(s);
                    } else {
                        e.auto(s);
                    }
                }
                let (t1, counters) = engram_observe::with_counters(|| e.open(reader));
                assert!(count(&counters, lane) >= 1, "{said}: the lane was not taken: {counters:#?}");
                let t2 = e.open(maker);
                e.commit(t2).unwrap_or_else(|err| panic!("{said}: the maker: {err:?}"));
                let c1 = e.commit(t1);
                if refuses {
                    assert!(matches!(c1, Err(GraphError::TxnConflict)), "{said}: the reader committed: {c1:?}");
                    e.auto(reader);
                } else {
                    c1.unwrap_or_else(|err| panic!("{said}: the reader was refused: {err:?}"));
                }
            }
        }
    });
}

/// Under one hub, twenty readers each ask whether the hub reaches their own
/// end and write the answer; one relationship made from the hub to the fifth
/// end refuses the fifth reader alone: each range is narrowed to the end its
/// hop asked for.
#[test]
fn readers_under_one_hub_are_refused_only_by_a_relationship_to_their_own_end() {
    for arm in [Arm::Window, Arm::Tail, Arm::Sealed] {
        let e = estate(true, arm);
        // Each reader seeks its own end: a walk of the label would read the
        // others' ends, and one's write would refuse the next by its read set.
        e.ddl("CREATE INDEX e_k FOR (x:E) ON (x.k)");
        e.auto("UNWIND range(1, 20) AS i CREATE (:E {k: i})");
        let readers: Vec<GraphTxn> = (1..=20)
            .map(|i| {
                e.open(&format!(
                    "MATCH (h:H {{k: 1}}), (x:E {{k: {i}}}) SET x.reached = EXISTS {{ (h)-[:T]->(:E {{k: {i}}}) }}"
                ))
            })
            .collect();
        e.auto("MATCH (h:H {k: 1}), (x:E {k: 5}) CREATE (h)-[:T]->(x)");
        for (i, t) in readers.into_iter().enumerate() {
            let k = i + 1;
            let c = e.commit(t);
            if k == 5 {
                assert!(matches!(c, Err(GraphError::TxnConflict)), "{arm:?}: reader 5 committed: {c:?}");
            } else {
                c.unwrap_or_else(|err| panic!("{arm:?}: reader {k} was refused: {err:?}"));
            }
        }
        assert_eq!(e.one("MATCH (x:E) WHERE x.reached = false RETURN count(x)"), Value::Int(19), "{arm:?}");
    }
}

/// A STATEMENT THAT ONLY READS, in a transaction that then writes: answered
/// by the lanes that answer a whole read statement, it recorded nothing, and
/// the transaction committed what it found beside a relationship made
/// meanwhile. While a transaction records, those lanes stand aside and the
/// matcher records the read's hops; with precision locking off, nothing.
#[test]
fn a_read_before_a_write_in_one_transaction_records_its_hops() {
    for (read, wrote) in [
        ("MATCH (a:A {k: 1}) RETURN EXISTS { (a)-[:T]->(:B) } AS b", Value::Bool(false)),
        ("MATCH (a:A {k: 1}) RETURN COUNT { (a)-[:T]->(:B) } AS n", Value::Int(0)),
        ("MATCH (a:A {k: 1})-[:T]->(b:B) RETURN count(b) AS n", Value::Int(0)),
    ] {
        every_arm(|precision, arm| {
            let said = format!("precision locking {precision}, {arm:?}, `{read}`");
            let e = estate(precision, arm);
            let q = parse_statement(read).expect("parses");
            let txn = e.g.open_txn();
            let (txn, r) = e.g.with_txn(txn, || run_query(&e.g, &q, BTreeMap::new()));
            assert_eq!(r.expect("the read").rows, vec![vec![wrote.clone()]], "{said}");
            let w = parse_statement("MATCH (a:A {k: 1}) SET a.alone = true").expect("parses");
            let (txn, r) = e.g.with_txn(txn, || run_query(&e.g, &w, BTreeMap::new()));
            r.expect("the write");
            e.auto("MATCH (a:A {k: 1}), (b:B {k: 1}) CREATE (a)-[:T]->(b)");
            let c = e.commit(txn);
            if precision {
                assert!(matches!(c, Err(GraphError::TxnConflict)), "{said}: committed beside the relationship: {c:?}");
            } else {
                c.unwrap_or_else(|err| panic!("{said}: refused, recording nothing: {err:?}"));
            }
        });
    }
}
