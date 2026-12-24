//! A LONG WRITE COMMITS BESIDE WRITERS THAT CHANGE NOTHING IT READ (ledger
//! L-2522).
//!
//! A writing statement joined over a label reads every member of it. Its
//! commit validates each read from the version the read stands on, the
//! store's clock taken before the walk, and by what the statement reads of
//! the node: its labels and the properties its `WHERE`, its map and the
//! rest of the statement name. Each commit says, with every node it writes,
//! what it changed. So the joined write commits, with the pairs the walk
//! makes, beside a writer that commits nothing, a node of another label, a
//! `SET` of a property it never reads on a member it walked, or a member
//! its `WHERE` refuses, whether that writer commits between the
//! transaction's snapshot and the walk or between the walk and the commit.
//!
//! What it depends on still refuses it: a matching member made meanwhile
//! (the predicate), a property its `WHERE` reads changed on a member it
//! read, a member's label taken away, a relationship made on or deleted from
//! a node it expanded from, one made on a node whose degree it read, and a
//! member made under a label a writing transaction counted. A node read by
//! two statements of one transaction is validated from the first read, with
//! what both read. And each form that reads a node whole is refused by any
//! change of it, as a delete of a node read refuses every form.
//!
//! A member it matched, changed, refuses it only where the change meets what
//! the statement reads of the member: a property it returns, or one its
//! predicate reads though the predicate stays true; a property it never
//! reads does not, past the restrictions' cap too, where the clause holds
//! its label whole. A delete under a range it read refuses it where the row
//! was there when the range was read: a relationship under an anonymous hop,
//! a member of a label it counted, and a relationship made after the
//! snapshot that the hop read; one made and deleted wholly after the read
//! does not. A MERGE or a CREATE between bound ends reads that the ends are
//! there: a property of an end it never reads, changed, does not refuse it;
//! the end deleted, or its label taken away, does.
//!
//! A `SET` moving a member it read out of its predicate refuses it by what
//! it read; one moving a node it never read into the predicate refuses it as
//! a phantom. And its commit reads each row deleted under a range it read at
//! the range's read point, as many as a cap: a hub made and deleted after
//! the range was read, with more relationships under it than the cap,
//! refuses the commit, having read as many as the cap.
//!
//! One graph per case, as a server holds one for a namespace: the other
//! transaction commits between the statement and its commit, or before the
//! statement.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The long write: each `Src` paired with the `Far`s of its key.
const JOINED: &str = "MATCH (s:Src) MATCH (f:Far) WHERE f.key = s.key MERGE (s)-[:PAIR]->(f)";
/// What it paired.
const PAIRS: &str = "MATCH (s:Src)-[:PAIR]->(f:Far) RETURN s.id AS s, f.id AS f ORDER BY s, f";

const ADMITTED_BY_VERSION: &str = "store.a read admitted: nothing was committed to it after the version it read";
const ADMITTED_BY_DEMAND: &str = "store.a read admitted: the commit after it changed nothing it read";
const REFUSED_BY_DEMAND: &str = "store.a read refused by what it read";
const PHANTOM: &str = "store.txn phantom conflicts";
const RANGE_DELETE: &str = "store.a range read was refused by a delete of a row it read";
const PAST_THE_CAP: &str = "graph.a restriction of a label whole recorded past the cap";
const POINT_READS: &str = "store.a range read's deleted row was read at its read point";
const PAST_THE_POINT_READ_CAP: &str = "store.a range read was refused: its deletes passed the point reads one commit makes";

/// A node of another label.
const APART: &str = "CREATE (:Aside {id: 2, key: 'k1'})";
/// A property the long write never reads, set on a member it walks and does
/// not pair: `Far` 10, keyed `k10`, which no `Src` asks for.
const UNREAD: &str = "MATCH (f:Far {id: 10}) SET f.note = 'n1'";
/// A member its `WHERE` refuses: keyed `k77`, which no `Src` asks for.
const REFUSED: &str = "CREATE (:Far {id: 300, key: 'k77', note: 'n0', state: 'a'})";

/// How the clause finds its start's candidates.
#[derive(Debug, Clone, Copy)]
enum Lever {
    /// One scan for the clause's rows.
    Scan,
    /// Each row tested from the label's columns by itself.
    PerRow,
    /// Each row walks the label.
    Walk,
}

/// When the writer commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// After the transaction's snapshot and before its walk.
    BeforeTheWalk,
    /// After the statement and before its commit.
    BeforeTheCommit,
}

/// Two hundred `Far`s keyed `k0` to `k39`, five to a key; four `Src`s keyed
/// `k1` to `k4`; one `Aside`; a `Hub` linked to three of five `Mid`s.
/// Precision locking on, the clause's candidates found as `lever` says.
fn graph(lever: Lever) -> Graph {
    graph_on(Store::new(), lever)
}

/// `graph` on `store`, which the test holds a handle of.
fn graph_on(store: Store, lever: Lever) -> Graph {
    let g = Graph::new(store, Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 199) AS i CREATE (:Far {id: i, key: 'k' + toString(i % 40), note: 'n0', state: 'a'})",
        "UNWIND range(1, 4) AS i CREATE (:Src {id: i, key: 'k' + toString(i)})",
        "CREATE (:Aside {id: 1})",
        "CREATE (:Hub {id: 1})",
        "UNWIND range(0, 4) AS i CREATE (:Mid {id: i})",
        "MATCH (h:Hub {id: 1}), (m:Mid) WHERE m.id < 3 CREATE (h)-[:LINK]->(m)",
    ] {
        run(&g, q);
    }
    g.set_precision_locking(true);
    match lever {
        Lever::Scan => {}
        Lever::PerRow => g.set_writer_clause_scan(false),
        Lever::Walk => {
            g.set_writer_clause_scan(false);
            g.set_writer_column_filter(false);
        }
    }
    g
}

/// Run `src` outside any transaction: another's write, committed at once.
fn run(g: &Graph, src: &str) {
    let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

/// The rows `src` answers.
fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// Run `src` with `params` in `txn`, as an autocommit statement where
/// `autocommit`, and hand the transaction back open.
fn run_in(g: &Graph, txn: GraphTxn, src: &str, params: BTreeMap<String, Value>, autocommit: bool) -> GraphTxn {
    let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = if autocommit {
        g.with_autocommit_txn(txn, || run_query(g, &stmt, params))
    } else {
        g.with_txn(txn, || run_query(g, &stmt, params))
    };
    r.unwrap_or_else(|e| panic!("run {src} in the transaction: {e:?}"));
    txn
}

/// Commit `txn`: whether it was refused, and what the commit counted.
fn commit(g: &Graph, txn: GraphTxn) -> (bool, BTreeMap<String, u64>) {
    let (r, c) = engram_observe::with_counters(|| g.commit_owned(txn));
    let refused = match r {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    (refused, c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// `src` run as an autocommit statement on `g`, with `writer` committed
/// between the statement and its commit: whether the commit was refused,
/// and what it counted.
fn beside(g: &Graph, src: &str, writer: &str) -> (bool, BTreeMap<String, u64>) {
    let txn = run_in(g, g.open_txn(), src, BTreeMap::new(), true);
    run(g, writer);
    commit(g, txn)
}

#[test]
fn a_long_joined_write_commits_beside_writers_that_change_nothing_it_read() {
    let want = {
        let g = graph(Lever::Walk);
        run(&g, JOINED);
        rows(&g, PAIRS)
    };
    assert_eq!(want.len(), 20, "each Src pairs with the five Fars of its key");
    let writers: [(&str, Option<&str>); 4] =
        [("no writer", None), ("another label's node", Some(APART)), ("a property it never reads", Some(UNREAD)), ("a member its WHERE refuses", Some(REFUSED))];
    for lever in [Lever::Scan, Lever::PerRow, Lever::Walk] {
        for (name, writer) in writers {
            for when in [When::BeforeTheWalk, When::BeforeTheCommit] {
                let said = format!("{lever:?}, {name}, {when:?}");
                let g = graph(lever);
                let mut reruns = 0u32;
                let mut first = true;
                let counted = loop {
                    let txn = g.open_txn();
                    if first && when == When::BeforeTheWalk {
                        if let Some(w) = writer {
                            run(&g, w);
                        }
                    }
                    let txn = run_in(&g, txn, JOINED, BTreeMap::new(), true);
                    if first && when == When::BeforeTheCommit {
                        if let Some(w) = writer {
                            run(&g, w);
                        }
                    }
                    first = false;
                    let (refused, c) = commit(&g, txn);
                    if !refused {
                        break c;
                    }
                    reruns += 1;
                    assert!(reruns < 8, "{said}: refused {reruns} times");
                };
                println!("{said}: committed after {reruns} re-runs");
                assert_eq!(reruns, 0, "{said}: the long write was refused");
                assert_eq!(rows(&g, PAIRS), want, "{said}: the pairs are the walk's");
                match (writer, when) {
                    (Some(UNREAD), When::BeforeTheCommit) => assert!(
                        count(&counted, ADMITTED_BY_DEMAND) >= 1,
                        "{said}: the member read was admitted by what it read: {counted:?}"
                    ),
                    (Some(UNREAD) | Some(REFUSED), When::BeforeTheWalk) => assert!(
                        count(&counted, ADMITTED_BY_VERSION) >= 1,
                        "{said}: the member read was admitted by the version it read: {counted:?}"
                    ),
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn what_a_long_write_depends_on_still_refuses_it() {
    // A matching member made meanwhile: the predicate refuses it.
    let g = graph(Lever::Scan);
    let (refused, c) = beside(&g, JOINED, "CREATE (:Far {id: 301, key: 'k3', note: 'n0', state: 'a'})");
    assert!(refused, "a matching member made meanwhile");
    assert!(count(&c, PHANTOM) >= 1, "refused as a phantom: {c:?}");

    // A property its WHERE reads, changed on a member it read.
    let g = graph(Lever::Scan);
    let (refused, c) = beside(&g, JOINED, "MATCH (f:Far {id: 10}) SET f.key = 'k99'");
    assert!(refused, "a property the WHERE reads changed on a member read");
    assert!(count(&c, REFUSED_BY_DEMAND) >= 1, "refused by what it read: {c:?}");
    assert_eq!(count(&c, PHANTOM), 0, "not as a phantom: {c:?}");

    // A member's label taken away.
    let g = graph(Lever::Scan);
    let (refused, c) = beside(&g, JOINED, "MATCH (f:Far {id: 10}) REMOVE f:Far");
    assert!(refused, "a scanned member's label taken away");
    assert!(count(&c, REFUSED_BY_DEMAND) >= 1, "refused by what it read: {c:?}");

    // A relationship made on, and one deleted from, a node it expanded from.
    const EXPAND: &str = "MATCH (h:Hub {id: 1})-[r:LINK]->(m) SET m.via = type(r)";
    let g = graph(Lever::Scan);
    let (refused, _) = beside(&g, EXPAND, "MATCH (h:Hub {id: 1}), (m:Mid {id: 4}) CREATE (h)-[:LINK]->(m)");
    assert!(refused, "a relationship made on a node it expanded from");
    let g = graph(Lever::Scan);
    let (refused, _) = beside(&g, EXPAND, "MATCH (:Hub {id: 1})-[r:LINK]->(:Mid {id: 1}) DELETE r");
    assert!(refused, "a relationship it walked deleted from a node it expanded from");

    // A relationship made on a node whose degree it read.
    const DEGREE: &str = "MATCH (h:Hub {id: 1}) MATCH (a:Aside {id: 1}) SET a.deg = COUNT { (h)-[:LINK]->() }";
    let g = graph(Lever::Scan);
    let (refused, _) = beside(&g, DEGREE, "MATCH (h:Hub {id: 1}), (m:Mid {id: 4}) CREATE (h)-[:LINK]->(m)");
    assert!(refused, "a relationship made on a node whose degree it read");
    let g = graph(Lever::Scan);
    let (refused, c) = beside(&g, DEGREE, "MATCH (m:Mid {id: 4}) SET m.note = 'n1'");
    assert!(!refused, "a node the degree's relationships do not reach changed: {c:?}");

    // A member made, or deleted, under a label a writing transaction
    // counted.
    for (writer, refuses) in [
        ("CREATE (:Mid {id: 9})", true),
        ("CREATE (:Aside {id: 9})", false),
        ("MATCH (m:Mid {id: 4}) DETACH DELETE m", true),
    ] {
        let g = graph(Lever::Scan);
        let txn = run_in(&g, g.open_txn(), "MATCH (n:Mid) RETURN count(n) AS c", BTreeMap::new(), false);
        let txn = run_in(&g, txn, "MATCH (a:Aside {id: 1}) SET a.c = 5", BTreeMap::new(), false);
        run(&g, writer);
        let (refused, c) = commit(&g, txn);
        assert_eq!(refused, refuses, "{writer} beside a count of Mid: {c:?}");
        if writer.contains("DELETE") {
            assert!(count(&c, RANGE_DELETE) >= 1, "{writer}: refused as a delete of a row it read: {c:?}");
        }
    }

    // A relationship deleted under an anonymous hop's range: the hop binds
    // no relationship, and the end it reached is not changed.
    const EXPAND_ANON: &str = "MATCH (h:Hub {id: 1})-[:LINK]->(m) SET m.via = 1";
    const MADE: &str = "MATCH (h:Hub {id: 1}), (m:Mid {id: 4}) CREATE (h)-[:LINK]->(m)";
    const UNMADE: &str = "MATCH (:Hub {id: 1})-[r:LINK]->(:Mid {id: 4}) DELETE r";
    let g = graph(Lever::Scan);
    let (refused, c) = beside(&g, EXPAND_ANON, "MATCH (:Hub {id: 1})-[r:LINK]->(:Mid {id: 1}) DELETE r");
    assert!(refused, "a relationship deleted under an anonymous hop's range: {c:?}");
    assert!(count(&c, RANGE_DELETE) >= 1, "refused as a delete of a row it read: {c:?}");

    // One made after the snapshot and before the hop, which read it, and
    // deleted before the commit.
    let g = graph(Lever::Scan);
    let txn = g.open_txn();
    run(&g, MADE);
    let txn = run_in(&g, txn, EXPAND_ANON, BTreeMap::new(), true);
    run(&g, UNMADE);
    let (refused, c) = commit(&g, txn);
    assert!(refused, "a relationship the hop read, made after the snapshot, deleted before the commit: {c:?}");
    assert!(count(&c, RANGE_DELETE) >= 1, "refused as a delete of a row it read: {c:?}");

    // One made and deleted wholly after the hop: the hop never saw it.
    let g = graph(Lever::Scan);
    let txn = run_in(&g, g.open_txn(), EXPAND_ANON, BTreeMap::new(), true);
    run(&g, MADE);
    run(&g, UNMADE);
    let (refused, c) = commit(&g, txn);
    assert!(!refused, "a relationship made and deleted wholly after the hop read: {c:?}");
}

/// The long write, returning what it reads of each member it pairs.
const JOINED_RETURNING: &str = "MATCH (s:Src) MATCH (f:Far) WHERE f.key = s.key MERGE (s)-[:PAIR]->(f) RETURN f.note AS note";
/// The long write, pairing a member only where its rank is 5 or more.
const JOINED_RANKED: &str = "MATCH (s:Src) MATCH (f:Far) WHERE f.key = s.key AND f.rank >= 5 MERGE (s)-[:PAIR]->(f)";
/// A member it read moved out of its predicate: the read set refuses it.
const OUT_OF_IT: &str = "a member it read moved out of the predicate";
/// A node it never read moved into its predicate: the predicate refuses it.
const INTO_IT: &str = "a node it never read moved into the predicate";

#[test]
fn a_matched_members_change_refuses_only_where_it_meets_what_the_statement_reads_of_it() {
    // `Far` 1, keyed `k1` and ranked 6, is paired by both statements. `Mid`
    // 4, which neither reads, is given the label and the values that match.
    let cases: [(&str, &str, &str, bool); 6] = [
        ("a property read only in what it returns", JOINED_RETURNING, "MATCH (f:Far {id: 1}) SET f.note = 'n1'", true),
        ("a property it never reads", JOINED_RETURNING, "MATCH (f:Far {id: 1}) SET f.state = 'b'", false),
        ("the rank its predicate reads, the predicate kept true", JOINED_RANKED, "MATCH (f:Far {id: 1}) SET f.rank = 7", true),
        ("a property it never reads, beside the rank", JOINED_RANKED, "MATCH (f:Far {id: 1}) SET f.state = 'b'", false),
        (OUT_OF_IT, JOINED_RANKED, "MATCH (f:Far {id: 1}) SET f.rank = 4", true),
        (INTO_IT, JOINED_RANKED, "MATCH (m:Mid {id: 4}) SET m:Far, m.key = 'k1', m.rank = 6", true),
    ];
    for lever in [Lever::Scan, Lever::PerRow, Lever::Walk] {
        for past_the_cap in [false, true] {
            for (name, src, writer, refuses) in cases {
                // A writer before the walk is read as committed; what
                // refuses is shown against the commit.
                let whens: &[When] = if refuses { &[When::BeforeTheCommit] } else { &[When::BeforeTheWalk, When::BeforeTheCommit] };
                for &when in whens {
                    let said = format!("{lever:?}, past the cap {past_the_cap}, {name}, {when:?}");
                    let g = graph(lever);
                    run(&g, "MATCH (f:Far {id: 1}) SET f.rank = 6");
                    if past_the_cap {
                        g.set_restrictions_cap_for_test(0);
                    }
                    let txn = g.open_txn();
                    if when == When::BeforeTheWalk {
                        run(&g, writer);
                    }
                    let (txn, ran) = engram_observe::with_counters(|| run_in(&g, txn, src, BTreeMap::new(), true));
                    if past_the_cap {
                        assert!(count(&ran, PAST_THE_CAP) >= 1, "{said}: the clause held its label whole: {ran:?}");
                    }
                    if when == When::BeforeTheCommit {
                        run(&g, writer);
                    }
                    let (refused, c) = commit(&g, txn);
                    assert_eq!(refused, refuses, "{said}: {c:?}");
                    if !refuses || name == OUT_OF_IT {
                        assert_eq!(count(&c, PHANTOM), 0, "{said}: no phantom: {c:?}");
                    }
                    if name == INTO_IT {
                        assert!(count(&c, PHANTOM) >= 1, "{said}: refused as a phantom: {c:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_hub_deleted_past_the_point_read_cap_refuses_a_count_of_its_type_having_read_the_cap() {
    // A second hub, made after a writing transaction counted the
    // relationships of its type, with more of them than the lowered cap,
    // and deleted. The count never saw them, so each relationship's row
    // costs the commit one point read and refuses nothing; past the cap the
    // commit refuses rather than read further.
    const SPOKES: u64 = 24;
    const CAP: usize = 8;
    const COUNTED: &str = "MATCH ()-[:LINK]->() RETURN count(*) AS c";
    let linked = format!("MATCH (h:Hub {{id: 2}}) UNWIND range(1, {SPOKES}) AS i CREATE (h)-[:LINK]->(:Mid {{id: 100 + i}})");
    for cap in [None, Some(CAP)] {
        let said = format!("a cap of {cap:?}");
        // A store given no clock: the count's cap alone holds the point
        // reads, so no thread descheduled under the commit latch refuses the
        // commit before every row is read; the store's own test holds the
        // clock.
        let store = Store::new();
        let g = graph_on(store.clone(), Lever::Scan);
        if let Some(n) = cap {
            store.set_range_delete_point_reads_cap_for_test(n);
        }
        let txn = run_in(&g, g.open_txn(), COUNTED, BTreeMap::new(), false);
        let txn = run_in(&g, txn, "MATCH (a:Aside {id: 1}) SET a.c = 5", BTreeMap::new(), false);
        run(&g, "CREATE (:Hub {id: 2})");
        run(&g, &linked);
        run(&g, "MATCH (h:Hub {id: 2}) DETACH DELETE h");
        let (refused, c) = commit(&g, txn);
        assert_eq!(refused, cap.is_some(), "{said}: {c:?}");
        let reads = count(&c, POINT_READS);
        match cap {
            Some(n) => {
                assert_eq!(reads, n as u64, "{said}: as many point reads as the cap: {c:?}");
                assert_eq!(count(&c, PAST_THE_POINT_READ_CAP), 1, "{said}: refused past the cap: {c:?}");
            }
            None => {
                assert!(reads >= SPOKES, "{said}: a point read for each relationship's row: {c:?}");
                assert_eq!(count(&c, PAST_THE_POINT_READ_CAP), 0, "{said}: {c:?}");
            }
        }
    }
}

#[test]
fn a_merge_or_create_between_bound_ends_reads_that_the_ends_are_there() {
    const CREATED: &str = "MATCH (s:Src) MATCH (f:Far) WHERE f.key = s.key CREATE (s)-[:PAIR]->(f)";
    // `Far` 1, keyed `k1`, is an end of a pair each form makes.
    for lever in [Lever::Scan, Lever::PerRow, Lever::Walk] {
        for (form, src) in [("the MERGE", JOINED), ("the CREATE", CREATED)] {
            for (name, writer, refuses) in [
                ("a property of the end it never reads", "MATCH (f:Far {id: 1}) SET f.state = 'b'", false),
                ("the end deleted", "MATCH (f:Far {id: 1}) DETACH DELETE f", true),
                ("the end's label taken away", "MATCH (f:Far {id: 1}) REMOVE f:Far", true),
            ] {
                let said = format!("{lever:?}, {form}, {name}");
                let g = graph(lever);
                let (refused, c) = beside(&g, src, writer);
                assert_eq!(refused, refuses, "{said}: {c:?}");
                if !refuses {
                    assert_eq!(count(&c, PHANTOM), 0, "{said}: no phantom: {c:?}");
                }
            }
        }
    }
}

#[test]
fn a_node_read_by_two_statements_is_validated_from_the_first_read_with_what_both_read() {
    const FIRST: &str = "MATCH (f:Far) WHERE f.key = 'k1' MATCH (a:Aside {id: 1}) SET a.k = f.id";
    const SECOND: &str = "MATCH (f:Far) WHERE f.note = 'n5' MATCH (a:Aside {id: 1}) SET a.n = f.id";
    // `Far` 10 is read by both statements and matched by neither: the first
    // reads its key, the second its note. A writer between them changes the
    // note, which the second read sees as committed; the first read stands
    // on the version before it.
    for (writer, refuses) in [
        (None, false),
        (Some("MATCH (f:Far {id: 10}) SET f.note = 'n2'"), true),
        (Some("MATCH (f:Far {id: 10}) SET f.state = 'b'"), false),
    ] {
        let said = format!("{writer:?}");
        let g = graph(Lever::Scan);
        let txn = run_in(&g, g.open_txn(), FIRST, BTreeMap::new(), false);
        if let Some(w) = writer {
            run(&g, w);
        }
        let txn = run_in(&g, txn, SECOND, BTreeMap::new(), false);
        let (refused, c) = commit(&g, txn);
        assert_eq!(refused, refuses, "{said}: {c:?}");
        assert_eq!(count(&c, PHANTOM), 0, "{said}: no phantom: {c:?}");
        if refuses {
            assert!(count(&c, REFUSED_BY_DEMAND) >= 1, "{said}: refused by what it read: {c:?}");
        } else if writer.is_some() {
            assert!(count(&c, ADMITTED_BY_DEMAND) >= 1, "{said}: admitted by what it read: {c:?}");
        }
    }
}

#[test]
fn each_form_that_reads_a_node_whole_is_refused_by_any_change_of_it() {
    const BASE: &str = "MATCH (f:Far) WHERE f.key = 'k1' MATCH (a:Aside {id: 1}) ";
    let k: BTreeMap<String, Value> = [("k".to_string(), Value::Str("id".into()))].into_iter().collect();
    let forms: Vec<(&str, String, BTreeMap<String, Value>)> = vec![
        ("a bare variable returned", format!("{BASE}SET a.v = f.id RETURN f"), BTreeMap::new()),
        ("properties(f)", format!("{BASE}SET a.v = properties(f).id"), BTreeMap::new()),
        ("keys(f)", format!("{BASE}SET a.v = size(keys(f))"), BTreeMap::new()),
        ("f[$k]", format!("{BASE}SET a.v = f[$k]"), k),
        ("f{.*}", format!("{BASE}SET a.v = f{{.*}}.id"), BTreeMap::new()),
        ("a function's argument", format!("{BASE}SET a.v = coalesce(f, null).id"), BTreeMap::new()),
        ("a procedure called after it", format!("{BASE}CALL db.labels() YIELD label SET a.v = f.id"), BTreeMap::new()),
        ("labels(f)", format!("{BASE}SET a.v = size(labels(f))"), BTreeMap::new()),
        ("f:Far", format!("{BASE}SET a.v = f:Far"), BTreeMap::new()),
        ("SET f = map", "MATCH (f:Far) WHERE f.key = 'k1' SET f = {id: f.id, key: 'k1', note: 'n0'}".to_string(), BTreeMap::new()),
        ("SET f += map", "MATCH (f:Far) WHERE f.key = 'k1' SET f += {seen: 1}".to_string(), BTreeMap::new()),
    ];
    // `Far` 10 is walked and not matched: what each form reads of it is
    // what its commit is validated by.
    const SET_UNNAMED: &str = "MATCH (f:Far {id: 10}) SET f.state = 'b'";
    const DELETE: &str = "MATCH (f:Far {id: 10}) DETACH DELETE f";
    let precise = format!("{BASE}SET a.v = f.id");
    let none: BTreeMap<String, Value> = BTreeMap::new();
    let all = forms.iter().map(|(f, s, p)| (*f, s.as_str(), p)).chain([("the precise form", precise.as_str(), &none)]);
    for (form, src, params) in all {
        for writer in [SET_UNNAMED, DELETE] {
            let said = format!("{form}, beside {writer}");
            let g = graph(Lever::Scan);
            let txn = run_in(&g, g.open_txn(), src, params.clone(), true);
            run(&g, writer);
            let (refused, c) = commit(&g, txn);
            let refuses = writer == DELETE || form != "the precise form";
            assert_eq!(refused, refuses, "{said}: {c:?}");
            assert_eq!(count(&c, PHANTOM), 0, "{said}: no phantom: {c:?}");
        }
    }
}
