//! A writing statement's start is sought by its WHERE's list on a declared
//! key (ledger L-2303).
//!
//! An application stamps the articles it has just queued for enrichment in one
//! write:
//!
//! ```text
//! MATCH (a:Basin) WHERE a.cedarWhorl IN $ids SET a.acornGlow = $now
//! ```
//!
//! On a loaded server (2026-11-12, build 1045) it took 2.6 to 18.4 s a run over
//! 216,874 articles; `cedarWhorl` is declared, and the same MATCH as a read
//! seeks it. The matcher every writing statement takes found its start from
//! the pattern's map alone: an equality of the WHERE is carried into the map
//! (ledger L-2210) and a list cannot be, so the start was every member of
//! the label, read or tested from its columns, to keep a hundred. In process
//! (60,000 articles, a hundred ids, a debug build): 60,000 members walked
//! for the write, where the read is 1.2 to 2.2 ms.
//!
//! Held here: the write seeks its list and walks no member; what it writes
//! and answers is what it does with the label walked
//! (`Graph::set_property_seek(false)`); the rest of the WHERE is still run;
//! a list an index cannot order, or one too wide to beat the label, walks as
//! before; an equality is sought as it was; the statement records what it
//! sought, its candidates and its list as a predicate, not its label; and
//! the list is registered whole or not sought.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SOUGHT: &str = "interp.materialising start sought by its WHERE's list on a declared key";
const WALKED: &str = "graph.label member ids walked";
const DROPPED_BY_COLUMNS: &str = "interp.materialising start candidates dropped by their label's columns";

const ARTICLES: i64 = 3_000;

fn counted(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// Three thousand articles, each with its own `cedarWhorl` (declared), a
/// `kind` of x or y by turns (no index), and a body.
fn estate(seek: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Past the cap a label is held whole, as it is past the room for the
    // prints of values (ledger L-2770), which this does without filling.
    g.set_restrictions_cap_for_test(10_000);
    counted(&g, "CREATE INDEX article_id FOR (n:Article) ON (n.cedarWhorl)", BTreeMap::new());
    let body = "t".repeat(300);
    for i in 0..ARTICLES {
        let props: BTreeMap<String, Value> = [
            ("cedarWhorl", Value::Str(format!("a-{i:05}"))),
            ("kind", s(if i % 2 == 0 { "x" } else { "y" })),
            ("content", s(&body)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        g.create_node(&["Article".to_string()], &props).expect("an article");
    }
    g.set_property_seek(seek);
    g
}

/// `n` ids from `from`, every seventh article, and with them `missing` ids
/// that name no article.
fn ids(from: i64, n: i64, missing: i64) -> Vec<Value> {
    (0..n)
        .map(|k| Value::Str(format!("a-{:05}", from + k * 7)))
        .chain((0..missing).map(|k| Value::Str(format!("none-{k}"))))
        .collect()
}

fn params(list: Vec<Value>) -> BTreeMap<String, Value> {
    BTreeMap::from([("ids".to_string(), Value::List(list.into())), ("now".to_string(), s("2026-11-12T22:30:00Z"))])
}

const STAMP: &str = "MATCH (a:Article) WHERE a.cedarWhorl IN $ids SET a.stamp = $now RETURN count(a) AS n";
const STAMPED: &str = "MATCH (a:Article) WHERE a.stamp IS NOT NULL RETURN a.cedarWhorl AS id ORDER BY id";

/// THE STAMP SEEKS ITS ARTICLES: fifty of the three thousand and five ids
/// that name none. No member of the label is walked or tested; the answer
/// and what is written are the walk's.
#[test]
fn the_stamp_seeks_its_articles_and_walks_no_member() {
    let (subject, oracle) = (estate(true), estate(false));
    let (rows, c) = counted(&subject, STAMP, params(ids(3, 50, 5)));
    assert_eq!(rows, [vec![Value::Int(50)]]);
    assert_eq!(count(&c, SOUGHT), 1, "{c:#?}");
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
    assert_eq!(count(&c, DROPPED_BY_COLUMNS), 0, "{c:#?}");
    let (orows, oc) = counted(&oracle, STAMP, params(ids(3, 50, 5)));
    assert_eq!(orows, rows);
    assert_eq!(count(&oc, SOUGHT), 0, "{oc:#?}");
    assert!(count(&oc, WALKED) >= ARTICLES as u64, "the premise: the other arm walks the label: {oc:#?}");
    let stamped = counted(&subject, STAMPED, BTreeMap::new()).0;
    assert_eq!(stamped.len(), 50);
    assert_eq!(counted(&oracle, STAMPED, BTreeMap::new()).0, stamped);
}

/// THE REST OF THE WHERE IS STILL RUN over what the seek finds: of fifty
/// sought, the ones of kind x are written and no other.
#[test]
fn the_rest_of_the_where_is_run_over_what_is_sought() {
    let q = "MATCH (a:Article) WHERE a.cedarWhorl IN $ids AND a.kind = 'x' SET a.stamp = $now RETURN count(a) AS n";
    let (subject, oracle) = (estate(true), estate(false));
    let (rows, c) = counted(&subject, q, params(ids(3, 50, 5)));
    assert_eq!(count(&c, SOUGHT), 1, "{c:#?}");
    assert_eq!(counted(&oracle, q, params(ids(3, 50, 5))).0, rows);
    assert_eq!(rows, [vec![Value::Int(25)]]);
    let stamped = counted(&subject, STAMPED, BTreeMap::new()).0;
    assert_eq!(stamped.len(), 25);
    assert_eq!(counted(&oracle, STAMPED, BTreeMap::new()).0, stamped);
}

/// A DELETE BY A LIST is sought alike, and leaves what the walk leaves.
#[test]
fn a_delete_by_a_list_is_sought_alike() {
    let q = "MATCH (a:Article) WHERE a.cedarWhorl IN $ids DETACH DELETE a";
    let left = "MATCH (a:Article) RETURN count(a) AS n";
    let (subject, oracle) = (estate(true), estate(false));
    let (_, c) = counted(&subject, q, params(ids(0, 40, 2)));
    assert_eq!(count(&c, SOUGHT), 1, "{c:#?}");
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
    counted(&oracle, q, params(ids(0, 40, 2)));
    assert_eq!(counted(&subject, left, BTreeMap::new()).0, [vec![Value::Int(ARTICLES - 40)]]);
    assert_eq!(counted(&oracle, left, BTreeMap::new()).0, [vec![Value::Int(ARTICLES - 40)]]);
}

/// WHAT WALKS AS BEFORE: a list that holds a value no index orders (a null),
/// a list too wide to beat the label (a thousand of three thousand), and a
/// list on a key no index is declared on. Each answers what the walk
/// answers.
#[test]
fn a_list_no_seek_serves_walks_the_label_as_before() {
    let (subject, oracle) = (estate(true), estate(false));
    let mut with_a_null = ids(3, 4, 0);
    with_a_null.push(Value::Null);
    let wide = ids(0, 400, 0).into_iter().chain(ids(1, 400, 0)).chain(ids(2, 200, 0)).collect::<Vec<_>>();
    for (what, list, answer) in [("a null in the list", with_a_null, 4), ("a thousand ids", wide, 1_000)] {
        let (rows, c) = counted(&subject, STAMP, params(list.clone()));
        assert_eq!(rows, [vec![Value::Int(answer)]], "{what}");
        assert_eq!(count(&c, SOUGHT), 0, "{what}: {c:#?}");
        assert_eq!(counted(&oracle, STAMP, params(list)).0, rows, "{what}");
    }
    let by_kind = "MATCH (a:Article) WHERE a.kind IN $ids SET a.seen = true RETURN count(a) AS n";
    let (rows, c) = counted(&subject, by_kind, params(vec![s("x"), s("z")]));
    assert_eq!(rows, [vec![Value::Int(ARTICLES / 2)]]);
    assert_eq!(count(&c, SOUGHT), 0, "a key no index is declared on: {c:#?}");
    assert_eq!(counted(&oracle, by_kind, params(vec![s("x"), s("z")])).0, rows);
}

/// AN EQUALITY IS SOUGHT AS IT WAS: carried into the pattern's map (ledger
/// L-2210), which the map's own seek answers; this seek is not asked.
#[test]
fn an_equality_on_a_declared_key_is_sought_as_it_was() {
    let q = "MATCH (a:Article) WHERE a.cedarWhorl = $id SET a.stamp = $now RETURN count(a) AS n";
    let subject = estate(true);
    let mut p = params(Vec::new());
    p.insert("id".to_string(), s("a-00042"));
    let (rows, c) = counted(&subject, q, p);
    assert_eq!(rows, [vec![Value::Int(1)]]);
    assert_eq!(count(&c, SOUGHT), 0, "{c:#?}");
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
}

/// WHAT IT RECORDS, AND WHAT ABORTS IT. A writer's conflicts follow what it
/// read. Sought, the statement records the articles its list named, each by
/// its record, and the list's values as its start's predicate, one a value,
/// as a pattern's map is registered. A stamp of fifty is held open while
/// another transaction commits:
///
/// | The other transaction | Sought, precision locking | Sought, without | The walk, precision locking | The walk, without |
/// |---|---|---|---|---|
/// | writes an article it stamped | aborted | aborted | aborted | aborted |
/// | deletes an article it stamped | aborted | aborted | aborted | aborted |
/// | takes an article it stamped out of the list | aborted | aborted | aborted | aborted |
/// | takes the id from an article it stamped | aborted | aborted | aborted | aborted |
/// | writes an article apart | commits | commits | commits | commits |
/// | gives an article apart an id of the list | aborted | commits | aborted | aborted |
/// | makes an article with an id of the list | aborted | commits | aborted | commits |
/// | gives a node with an id of the list the label | aborted | commits | aborted | commits |
/// | makes an article apart | commits | commits | commits | commits |
///
/// Each read of an article records what the statement reads of it: its
/// label and its `cedarWhorl`. The walk reads every member, so another's
/// write to any article refuses it only where the write touches what the
/// statement read of that article or wrote: an id given to an article apart
/// refuses it, and a `kind` written there does not (the fifth row), which
/// is serializable, as the stamp neither read nor wrote it. An article MADE
/// with an id of the list, or a node with one given the label, is caught by
/// the list's predicate, which the sought write registers by its seek and
/// the walk registers too (ledger L-2304), under precision locking; without
/// it neither sees that article.
///
/// A stamp whose `SET` reads `n` reads it of each article it stamps, so a
/// write of `n` there refuses it, sought or walked:
///
/// | The other transaction | Sought, precision locking | Sought, without | The walk, precision locking | The walk, without |
/// |---|---|---|---|---|
/// | writes `n` on an article it stamped | aborted | aborted | aborted | aborted |
/// | writes `n` on an article apart | commits | commits | aborted | aborted |
///
/// A write of `n` on an article apart refuses the walk and not the seek:
/// what a read records of an article is what the statement reads of the
/// variable over the whole statement, its `SET` with its `WHERE`, whether
/// or not the article passed the `WHERE`; the sought write never read that
/// article.
#[test]
fn the_statement_records_what_it_sought() {
    use engram_graph::{GraphError, GraphTxn};

    /// A stamp from `n`, which `GIVE_N` gives the listed articles first,
    /// so `n` is a name a write has made before the stamp reads it.
    const STAMP_FROM_N: &str = "MATCH (a:Article) WHERE a.cedarWhorl IN $ids SET a.stamp = a.n + 1 RETURN count(a) AS n";
    const GIVE_N: &str = "MATCH (a:Article) WHERE a.cedarWhorl IN $ids SET a.n = 1";

    let buffered = |g: &Graph, writer: &str| -> GraphTxn {
        let stmt = parse_any(writer).expect("parse");
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || run_stmt(g, &stmt, params(ids(3, 50, 0))));
        r.expect("the stamp");
        txn
    };
    let aborted = |writer: &str, before: Option<&str>, other: &str, seek: bool, precise: bool| {
        let g = estate(seek);
        g.set_precision_locking(precise);
        if let Some(before) = before {
            counted(&g, before, params(ids(3, 50, 0)));
        }
        let held = buffered(&g, writer);
        counted(&g, other, BTreeMap::new());
        matches!(g.commit_owned(held), Err(GraphError::TxnConflict))
    };
    // Whether it aborts the sought write under precision locking, and
    // without it; whether it aborts the walk of the label under precision
    // locking, and without it.
    let columns = |writer: &str, before: Option<&str>, other: &str| -> [bool; 4] {
        [(true, true), (true, false), (false, true), (false, false)]
            .map(|(seek, precise)| aborted(writer, before, other, seek, precise))
    };
    // (the stamp; what is done before it; what another transaction does,
    // and what it does; whether it aborts the stamp, by `columns`)
    let cases = [
        (STAMP, None, "writes an article it stamped", "MATCH (a:Article {cedarWhorl: 'a-00003'}) SET a.kind = 'z'", [true; 4]),
        (STAMP, None, "deletes an article it stamped", "MATCH (a:Article {cedarWhorl: 'a-00003'}) DETACH DELETE a", [true; 4]),
        (
            STAMP,
            None,
            "takes an article it stamped out of the list",
            "MATCH (a:Article {cedarWhorl: 'a-00003'}) SET a.cedarWhorl = 'a-gone'",
            [true; 4],
        ),
        (
            STAMP,
            None,
            "takes the id from an article it stamped",
            "MATCH (a:Article {cedarWhorl: 'a-00003'}) REMOVE a.cedarWhorl",
            [true; 4],
        ),
        (STAMP, None, "writes an article apart", "MATCH (a:Article {cedarWhorl: 'a-00004'}) SET a.kind = 'z'", [false; 4]),
        (
            STAMP,
            None,
            "gives an article apart an id of the list",
            "MATCH (a:Article {cedarWhorl: 'a-00004'}) SET a.cedarWhorl = 'a-00010'",
            [true, false, true, true],
        ),
        (
            STAMP,
            None,
            "makes an article with an id of the list",
            "CREATE (:Article {cedarWhorl: 'a-00010', kind: 'x'})",
            [true, false, true, false],
        ),
        (
            STAMP,
            Some("CREATE ({cedarWhorl: 'a-00010'})"),
            "gives a node with an id of the list the label",
            "MATCH (a {cedarWhorl: 'a-00010'}) WHERE NOT a:Article SET a:Article",
            [true, false, true, false],
        ),
        (STAMP, None, "makes an article apart", "CREATE (:Article {cedarWhorl: 'a-99999', kind: 'x'})", [false; 4]),
        (
            STAMP_FROM_N,
            Some(GIVE_N),
            "writes `n` on an article it stamped",
            "MATCH (a:Article {cedarWhorl: 'a-00003'}) SET a.n = 5",
            [true; 4],
        ),
        (
            STAMP_FROM_N,
            Some(GIVE_N),
            "writes `n` on an article apart",
            "MATCH (a:Article {cedarWhorl: 'a-00004'}) SET a.n = 5",
            [false, false, true, true],
        ),
    ];
    // Every row's four columns as they ran, before any is held to what it
    // should be, so a failure prints the whole table.
    let ran: Vec<(&str, [bool; 4])> =
        cases.iter().map(|(writer, before, what, other, _)| (*what, columns(writer, *before, other))).collect();
    for (what, [precise, without, walked, walked_without]) in &ran {
        println!("{what}: sought {precise} {without}, walked {walked} {walked_without}");
    }
    let expected: Vec<(&str, [bool; 4])> = cases.iter().map(|(_, _, what, _, aborts)| (*what, *aborts)).collect();
    assert_eq!(
        ran, expected,
        "each row: aborted by the sought write under precision locking, without it, the walk under it, without it"
    );
}

/// WHAT IS REGISTERED: the list's values as the seek was given them, one
/// restriction a value (the ids that name no article with the rest); a list
/// that holds a null is not sought, and the walk registers what it names; and a list with
/// more values than the transaction may still register is not sought at
/// all, so a sought start never holds part of its predicate. That last one
/// walks the label and answers as the walk does.
#[test]
fn a_sought_list_is_registered_whole_or_not_sought() {
    use engram_graph::GraphTxn;
    const REGISTERED: &str = "graph.predicate restrictions recorded per row";
    const PAST_THE_CAP: &str =
        "interp.materialising start not sought by its WHERE's list: more values than the transaction may register";

    let in_a_transaction = |g: &Graph, list: Vec<Value>| -> (Vec<Vec<Value>>, BTreeMap<String, u64>, GraphTxn) {
        let stmt = parse_any(STAMP).expect("parse");
        let txn = g.open_txn();
        let (txn, (r, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run_stmt(g, &stmt, params(list))));
        (r.expect("the stamp").rows, c.into_iter().collect(), txn)
    };
    let g = estate(true);
    g.set_precision_locking(true);

    // Fifty articles and five ids that name none: fifty-five values.
    let (rows, c, txn) = in_a_transaction(&g, ids(3, 50, 5));
    assert_eq!(rows, [vec![Value::Int(50)]]);
    assert_eq!(count(&c, SOUGHT), 1, "{c:#?}");
    assert_eq!(count(&c, REGISTERED), 55, "{c:#?}");
    g.rollback_owned(txn);

    // A null in the list: no seek; the walk registers the four ids the
    // list names (ledger L-2304), and nothing for the null.
    let mut with_a_null = ids(3, 4, 0);
    with_a_null.push(Value::Null);
    let (rows, c, txn) = in_a_transaction(&g, with_a_null);
    assert_eq!(rows, [vec![Value::Int(4)]]);
    assert_eq!((count(&c, SOUGHT), count(&c, REGISTERED)), (0, 4), "{c:#?}");
    g.rollback_owned(txn);

    // More values than the cap: forty articles and 10,001 ids that name
    // none. Not sought; the label is walked and answers the forty.
    let (rows, c, txn) = in_a_transaction(&g, ids(3, 40, 10_001));
    assert_eq!(rows, [vec![Value::Int(40)]]);
    assert_eq!(count(&c, PAST_THE_CAP), 1, "{c:#?}");
    assert_eq!(count(&c, SOUGHT) + count(&c, REGISTERED), 0, "{c:#?}");
    assert!(count(&c, WALKED) >= ARTICLES as u64, "{c:#?}");
    g.rollback_owned(txn);

    // Without precision locking nothing is registered and nothing bounds
    // the list: it is sought.
    g.set_precision_locking(false);
    let (rows, c, txn) = in_a_transaction(&g, ids(3, 40, 10_001));
    assert_eq!(rows, [vec![Value::Int(40)]]);
    assert_eq!(count(&c, SOUGHT), 1, "{c:#?}");
    assert_eq!(count(&c, REGISTERED) + count(&c, PAST_THE_CAP), 0, "{c:#?}");
    g.rollback_owned(txn);
}

/// A LIST THAT FITS ONCE AND NOT TWICE IS SOUGHT. The seek asks whether the
/// transaction has room for the whole list, so nothing of the list may be held before
/// it asks: fifty-five values, and room for sixty.
#[test]
fn a_list_that_fits_once_and_not_twice_is_sought() {
    const REGISTERED: &str = "graph.predicate restrictions recorded per row";
    let g = estate(true);
    g.set_restrictions_cap_for_test(60);
    g.set_precision_locking(true);
    let stmt = parse_any(STAMP).expect("parse");
    let (txn, (r, c)) =
        g.with_txn(g.open_txn(), || engram_observe::with_counters(|| run_stmt(&g, &stmt, params(ids(3, 50, 5)))));
    assert_eq!(r.expect("the stamp").rows, [vec![Value::Int(50)]]);
    let c: BTreeMap<String, u64> = c.into_iter().collect();
    assert_eq!((count(&c, SOUGHT), count(&c, WALKED)), (1, 0), "the list was not sought: {c:#?}");
    assert_eq!(count(&c, REGISTERED), 55, "{c:#?}");
    g.rollback_owned(txn);
}
