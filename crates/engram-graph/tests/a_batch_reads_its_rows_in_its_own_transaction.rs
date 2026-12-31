//! A batch of `CALL { .. } IN TRANSACTIONS` reads what its body reads of the row's nodes and
//! relationships in its own transaction: a row is matched before the first batch, and another
//! may commit to its node before the batch that writes it does.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, Visibility, run_query, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Answer = Result<Vec<Vec<Value>>, String>;

/// `src` as the server runs an autocommit statement: its rows, or what it is refused with.
fn answer(g: &Graph, src: &str) -> Answer {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    answer(g, src).unwrap_or_else(|e| panic!("{src}: {e}"))
}

/// Another session runs `src`, on a thread of its own: nothing of the running statement's
/// scope is over it.
fn another(g: &Graph, src: &str) {
    std::thread::scope(|s| {
        s.spawn(|| run(g, src));
    });
}

/// It does so in the window of the next commit that writes.
fn another_commits_next(g: &Graph, src: &'static str) {
    g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| another(g, src))));
}

/// It does so between the next MERGE's empty match and its create.
fn another_commits_in_the_next_merge(g: &Graph, src: &'static str) {
    g.set_merge_race_hook_for_test(Some(Arc::new(move |g: &Graph| another(g, src))));
}

fn accounts() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 3) AS k CREATE (:Acct {k: k, x: 0})");
    run(&g, "MATCH (a:Acct), (b:Acct) WHERE b.k = a.k + 1 CREATE (a)-[:OWES {x: 0}]->(b)");
    g.set_precision_locking(true);
    g
}

fn values(g: &Graph) -> Vec<Vec<Value>> {
    run(g, "MATCH (n:Acct) RETURN n.x AS x ORDER BY n.k")
}

fn column(xs: &[i64]) -> Vec<Vec<Value>> {
    xs.iter().map(|x| vec![Value::Int(*x)]).collect()
}

/// WHAT ANOTHER COMMITS BETWEEN TWO BATCHES is what the second one counts on from.
#[test]
fn a_batch_counts_on_from_what_another_committed_before_it() {
    for (what, body) in [
        ("one property", "WITH n SET n.x = n.x + 1"),
        ("a map", "WITH n SET n += {x: n.x + 1}"),
        ("through a WITH", "WITH n WITH n, n.x + 1 AS next SET n.x = next"),
        ("under another name", "WITH n AS m SET m.x = m.x + 1"),
    ] {
        let g = accounts();
        // In the window of the first batch's commit.
        another_commits_next(&g, "MATCH (n:Acct {k: 2}) SET n.x = 100");
        run(&g, &format!("MATCH (n:Acct) WITH n ORDER BY n.k CALL {{ {body} }} IN TRANSACTIONS OF 1 ROWS"));
        assert_eq!(values(&g), column(&[1, 101, 1]), "a batch wrote over what another had committed: {what}");
    }
}

#[test]
fn a_batch_counts_on_from_a_relationship_another_wrote() {
    let g = accounts();
    another_commits_next(&g, "MATCH (:Acct {k: 2})-[r:OWES]->() SET r.x = 100");
    run(
        &g,
        "MATCH (a:Acct)-[r:OWES]->() WITH r, a.k AS k ORDER BY k CALL { WITH r SET r.x = r.x + 1 } IN TRANSACTIONS OF 1 ROWS",
    );
    let left = run(&g, "MATCH (a:Acct)-[r:OWES]->() RETURN r.x AS x ORDER BY a.k");
    assert_eq!(left, column(&[1, 101]), "a batch wrote over a relationship another had committed");
}

/// RUN AGAIN AFTER A CONFLICT it counts on from what beat it: none of the counts of several at
/// once is lost.
#[test]
fn none_of_many_counts_is_lost() {
    const EACH: i64 = 40;
    const THREADS: i64 = 3;
    let g = accounts();
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                for _ in 0..EACH {
                    run(&g, "MATCH (n:Acct) CALL { WITH n SET n.x = n.x + 1 } IN TRANSACTIONS OF 1 ROWS");
                }
            });
        }
    });
    let all = THREADS * EACH;
    assert_eq!(values(&g), column(&[all, all, all]), "batches at once lost each other's counts");
}

/// A BODY THAT READS NOTHING OF ITS NODE has nothing read for it.
#[test]
fn a_body_that_reads_nothing_of_its_node_reads_none() {
    let g = accounts();
    let count = |src: &str| counted_reads(&g, src).1;
    assert_eq!(count("MATCH (n:Acct) CALL { WITH n SET n.x = 5 } IN TRANSACTIONS OF 1 ROWS"), 0);
    assert_eq!(count("MATCH (n:Acct) CALL { WITH n SET n.x = n.x + 1 } IN TRANSACTIONS OF 1 ROWS"), 3);
    assert_eq!(values(&g), column(&[6, 6, 6]));
}

/// `src`'s rows, and how many entities of its rows its batches read.
fn counted_reads(g: &Graph, src: &str) -> (Vec<Vec<Value>>, u64) {
    const READ: &str = "interp.a batch read an entity of its row in its own transaction";
    let (rows, c) = engram_observe::with_counters(|| run(g, src));
    (rows, c.get(READ).copied().unwrap_or(0))
}

/// WHAT LIES INSIDE A VALUE of the row is read by the batch too: in a list, a map, a path.
#[test]
fn a_batch_counts_on_inside_a_list_a_map_and_a_path() {
    const LISTED: &str = "MATCH (n:Acct) WITH n ORDER BY n.k WITH collect(n) AS ns UNWIND [1, 2] AS turn";
    for (what, src) in [
        ("a list unwound", format!("{LISTED} CALL {{ WITH ns, turn UNWIND ns AS n WITH n, turn WHERE n.k = turn SET n.x = n.x + 1 }}")),
        ("an item of a list", format!("{LISTED} CALL {{ WITH ns, turn WITH ns[turn - 1] AS n SET n.x = n.x + 1 }}")),
        ("a list in a list", format!("{LISTED} WITH [ns] AS all_of, turn CALL {{ WITH all_of, turn WITH all_of[0][turn - 1] AS n SET n.x = n.x + 1 }}")),
        ("a map", format!("{LISTED} WITH {{of: ns[turn - 1]}} AS m CALL {{ WITH m WITH m.of AS n SET n.x = n.x + 1 }}")),
        (
            "a path's nodes",
            "MATCH p = (:Acct {k: 1})-[:OWES]->(:Acct) UNWIND [1, 2] AS turn \
             CALL { WITH p, turn UNWIND nodes(p) AS n WITH n, turn WHERE n.k = turn SET n.x = n.x + 1 }"
                .to_string(),
        ),
    ] {
        let g = accounts();
        another_commits_next(&g, "MATCH (n:Acct {k: 2}) SET n.x = 100");
        run(&g, &format!("{src} IN TRANSACTIONS OF 1 ROWS"));
        assert_eq!(values(&g), column(&[1, 101, 0]), "a batch wrote over what another had committed: {what}");
    }
}

#[test]
fn a_batch_counts_on_in_a_foreach_and_over_a_paths_relationships() {
    let g = accounts();
    another_commits_next(&g, "MATCH (n:Acct {k: 2}) SET n.x = 100");
    run(
        &g,
        "MATCH (n:Acct) WITH collect(n) AS ns UNWIND [1, 2] AS turn \
         CALL { WITH ns, turn FOREACH (n IN ns | SET n.x = n.x + turn) } IN TRANSACTIONS OF 1 ROWS",
    );
    assert_eq!(values(&g), column(&[3, 102, 3]), "a batch wrote over what another had committed: a FOREACH");
    let g = accounts();
    another_commits_next(&g, "MATCH (:Acct {k: 1})-[r:OWES]->() SET r.x = 100");
    run(
        &g,
        "MATCH p = (:Acct {k: 1})-[:OWES]->(:Acct) UNWIND [1, 2] AS turn \
         CALL { WITH p, turn UNWIND relationships(p) AS r SET r.x = r.x + turn } IN TRANSACTIONS OF 1 ROWS",
    );
    let left = run(&g, "MATCH (:Acct {k: 1})-[r:OWES]->() RETURN r.x AS x");
    assert_eq!(left, column(&[102]), "a batch wrote over what another had committed: a path's relationships");
}

/// The rows of one batch count on from each other, each node read again only where it was
/// written; and the row goes on with the list it came with.
#[test]
fn the_rows_of_a_batch_share_what_was_read_inside_a_list() {
    let g = accounts();
    let (rows, reads) = counted_reads(
        &g,
        "MATCH (n:Acct) WITH n ORDER BY n.k WITH collect(n) AS ns UNWIND [0, 0, 1] AS at \
         CALL { WITH ns, at WITH ns[at] AS n SET n.x = n.x + 1 } IN TRANSACTIONS OF 3 ROWS RETURN size(ns) AS n",
    );
    assert_eq!(rows, column(&[3, 3, 3]));
    assert_eq!(values(&g), column(&[2, 1, 0]), "a row of a batch did not count on from the one before it");
    assert_eq!(reads, 5, "three nodes, and the first again after each of its two writes");
}

/// A LIST THAT IS ONLY CUT AND DELETED is not read, however long it is.
#[test]
fn a_list_whose_nodes_are_only_deleted_is_not_read() {
    for body in [
        "WITH ns, i UNWIND ns[i..i + 2] AS n DETACH DELETE n",
        "WITH ns, i FOREACH (n IN ns[i..i + 2] | DETACH DELETE n)",
    ] {
        let g = accounts();
        let (_, reads) = counted_reads(
            &g,
            &format!("MATCH (n:Acct) WITH collect(n) AS ns UNWIND [0, 2] AS i CALL {{ {body} }} IN TRANSACTIONS OF 1 ROWS"),
        );
        assert_eq!((values(&g), reads), (Vec::new(), 0), "{body}");
    }
}

/// A LABEL THE BODY SAYS AGAIN is asked of the node as it stands.
#[test]
fn a_label_said_again_is_read_by_the_batch() {
    for body in [
        "WITH n MATCH (n:Open) SET n.x = 5",
        "WITH n WITH n AS m MATCH (m:Open) SET m.x = 5",
        "WITH n WITH n WHERE n:Open SET n.x = 5",
    ] {
        let g = accounts();
        run(&g, "MATCH (n:Acct) SET n:Open");
        another_commits_next(&g, "MATCH (n:Acct {k: 2}) REMOVE n:Open");
        run(&g, &format!("MATCH (n:Acct) WITH n ORDER BY n.k CALL {{ {body} }} IN TRANSACTIONS OF 1 ROWS"));
        assert_eq!(values(&g), column(&[5, 0, 5]), "a batch took a label another had removed: {body}");
    }
}

/// A VALUE TAKEN OF THE NODE BEFORE THE CALL is the row's own, as it was taken: the batch
/// writes what is made of it, over what another committed since. Only a body that reads the
/// property itself counts on.
#[test]
fn a_value_taken_before_the_call_is_as_it_was_taken() {
    let g = accounts();
    another_commits_next(&g, "MATCH (n:Acct {k: 2}) SET n.x = 100");
    run(&g, "MATCH (n:Acct) WITH n, n.x AS x ORDER BY n.k CALL { WITH n, x SET n.x = x + 1 } IN TRANSACTIONS OF 1 ROWS");
    assert_eq!(values(&g), column(&[1, 1, 1]));
}

/// What stands: the accounts, the other nodes, the relationships. None of those joins a node
/// that is not there.
fn standing(g: &Graph) -> Vec<Value> {
    assert_eq!(g.verify_rel_endpoints().expect("the check"), Vec::<u64>::new(), "a relationship joins a node that is gone");
    [
        "MATCH (n:Acct) RETURN count(n) AS n",
        "MATCH (n) WHERE NOT n:Acct RETURN count(n) AS n",
        "MATCH ()-[r]->() RETURN count(r) AS n",
    ]
    .into_iter()
    .map(|src| run(g, src).remove(0).remove(0))
    .collect()
}

/// ONE THAT ANOTHER DELETED between the match and its batch is not brought back, joined to or
/// written in part, and nothing is made elsewhere of what it held: the statement ends as one
/// that lost its race, the batches before it standing.
#[test]
fn a_node_another_deleted_is_neither_brought_back_nor_joined_to() {
    // What the one batch before it left: other nodes, relationships.
    for (body, made, joined) in [
        ("WITH n SET n.x = 5", 0, 0),
        ("WITH n SET n.x = n.x + 1", 0, 0),
        ("WITH n SET n += {y: 1}", 0, 0),
        ("WITH n SET n:Seen", 0, 0),
        ("WITH n REMOVE n:Acct SET n:Acct", 0, 0),
        ("WITH n CREATE (n)-[:MADE]->(:Mark)", 1, 1),
        ("WITH n CREATE (:Mark)-[:MADE]->(n)", 1, 1),
        ("WITH n MERGE (n)-[:MADE]->(:Mark)", 1, 1),
        ("WITH n CREATE (:Mark {x: n.x})", 1, 0),
        ("WITH [n] AS ns UNWIND ns AS m CREATE (:Mark {x: m.x})", 1, 0),
    ] {
        let g = accounts();
        another_commits_next(&g, "MATCH (n:Acct {k: 2}) DETACH DELETE n");
        let r = answer(&g, &format!("MATCH (n:Acct) WITH n ORDER BY n.k CALL {{ {body} }} IN TRANSACTIONS OF 1 ROWS"));
        assert!(r.is_err(), "a batch over a node that is gone was answered: {body}: {r:?}");
        assert_eq!(standing(&g), [2, made, joined].map(Value::Int), "{body}: {r:?}");
    }
    // A delete of it is a delete already made.
    let g = accounts();
    another_commits_next(&g, "MATCH (n:Acct {k: 2}) DETACH DELETE n");
    run(&g, "MATCH (n:Acct) WITH n ORDER BY n.k CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 1 ROWS");
    assert_eq!(standing(&g), [0, 0, 0].map(Value::Int));
}

/// DELETED WHILE THE BATCH RUNS, after the batch read it, it is noticed as the batch commits.
#[test]
fn a_node_deleted_while_its_batch_runs_refuses_the_commit() {
    let g = accounts();
    another_commits_in_the_next_merge(&g, "MATCH (n:Acct {k: 1}) DETACH DELETE n");
    let r = answer(&g, "MATCH (n:Acct {k: 1}) CALL { WITH n MERGE (l:Mark {k: 9}) CREATE (n)-[:MADE]->(l) } IN TRANSACTIONS");
    g.set_merge_race_hook_for_test(None);
    assert!(r.is_err(), "a batch joined a node to one deleted while it ran: {r:?}");
    assert_eq!(standing(&g), [2, 0, 1].map(Value::Int));
}

/// AN ATTEMPT THAT WAS ROLLED BACK DELETED NOTHING: the next one reads what it had deleted.
#[test]
fn a_batch_run_again_reads_what_its_first_attempt_deleted() {
    let g = accounts();
    another_commits_in_the_next_merge(&g, "CREATE (:Mark {k: 9})");
    let r = answer(
        &g,
        "MATCH (n:Acct {k: 3}) CALL { WITH n WITH n, n.k AS k DETACH DELETE n MERGE (l:Mark {k: 9}) SET l.of = k } IN TRANSACTIONS",
    );
    g.set_merge_race_hook_for_test(None);
    assert!(r.is_ok(), "a batch run again was refused what its first attempt had deleted: {r:?}");
    assert_eq!(run(&g, "MATCH (l:Mark) RETURN l.of AS x"), column(&[3]));
    assert_eq!(standing(&g), [2, 1, 1].map(Value::Int));
}

/// WHAT A BATCH READS ANEW SHOWS NO MORE THAN THE ROW DID. A node that another has put under a
/// label the session may not see is answered as one that is gone, word for word, and nothing
/// of what it holds now is written, returned or said.
#[test]
fn a_restricted_session_reads_nothing_new_in_a_batch() {
    let labels = Visibility { only: None, hidden: ["Secret".to_string()].into() };
    let scope = Arc::new(AccessScope { labels, ..AccessScope::default() });
    let ends = |change: &'static str, src: &str| {
        let g = accounts();
        another_commits_next(&g, change);
        let r = with_access(Some(Arc::clone(&scope)), || answer(&g, src));
        let marks = run(&g, "MATCH (m:Mark) RETURN m.x AS x");
        assert!(!marks.contains(&vec![Value::Int(100)]), "a hidden node's value was written where the session reads it: {src}");
        assert!(!format!("{r:?}").contains("100"), "a hidden node's value was told: {src}: {r:?}");
        (r, marks)
    };
    for src in [
        "MATCH (n:Acct) WITH n ORDER BY n.k CALL { WITH n CREATE (:Mark {x: n.x}) } IN TRANSACTIONS OF 1 ROWS",
        "MATCH (n:Acct) WITH n ORDER BY n.k CALL { WITH n CREATE (:Mark {x: 1}) RETURN n.x AS x } IN TRANSACTIONS OF 1 ROWS RETURN x",
        "MATCH (n:Acct) WITH n ORDER BY n.k WITH collect(n) AS ns UNWIND [0, 1] AS i \
         CALL { WITH ns, i WITH ns[i] AS n CREATE (:Mark {x: n.x}) } IN TRANSACTIONS OF 1 ROWS",
    ] {
        let hidden = ends("MATCH (n:Acct {k: 2}) SET n:Secret, n.x = 100", src);
        let gone = ends("MATCH (n:Acct {k: 2}) DETACH DELETE n", src);
        assert!(gone.0.is_err(), "the premise: {src}: {gone:?}");
        assert_eq!(hidden, gone, "a node hidden since is told from one that is gone: {src}");
    }
    // And what the clauses after the CALL read of a node that a batch wrote.
    let g = accounts();
    another_commits_next(&g, "MATCH (n:Acct {k: 1}) SET n:Secret, n.x = 100");
    let r = with_access(Some(Arc::clone(&scope)), || {
        answer(&g, "MATCH (n:Acct {k: 1}) CALL { WITH n SET n.y = 1 } IN TRANSACTIONS RETURN n.x AS x, properties(n) AS ps")
    });
    assert!(!format!("{r:?}").contains("100"), "a hidden node's value was told after the CALL: {r:?}");
    assert_eq!(run(&g, "MATCH (n:Secret) RETURN n.x AS x"), column(&[100]), "the premise: it was put there");
}

/// A PROPERTY THE SESSION MAY NOT READ, or an encrypted one it holds no key to, is in nothing
/// a batch reads.
#[test]
fn a_property_kept_from_the_session_is_in_nothing_a_batch_reads() {
    const BODIES: [&str; 2] = [
        "MATCH (n:Acct {k: 1}) CALL { WITH n SET n.y = 2 RETURN properties(n) AS ps } IN TRANSACTIONS RETURN ps",
        "MATCH (n:Acct {k: 1}) WITH collect(n) AS ns \
         CALL { WITH ns UNWIND ns AS n SET n.y = 2 RETURN properties(n) AS ps } IN TRANSACTIONS RETURN ps",
    ];
    let shown = |ps: &[Vec<Value>]| -> Vec<String> {
        match ps {
            [row] => match row.as_slice() {
                [Value::Map(m)] => m.keys().cloned().collect(),
                other => panic!("one map: {other:?}"),
            },
            other => panic!("one row: {other:?}"),
        }
    };
    let scope = Arc::new(AccessScope { denied_props: ["x".to_string()].into(), ..AccessScope::default() });
    for src in BODIES {
        let g = accounts();
        assert_eq!(shown(&with_access(Some(Arc::clone(&scope)), || run(&g, src))), ["k", "y"], "{src}");
    }

    let rng = Arc::new(SystemKeyRng::new());
    let custodian = Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone()));
    let ring = Arc::new(KeyRing::new(custodian, Arc::new(MemoryKeyTable::new()), rng, KeyRingConfig::default()));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("the realm's key");
    let key = ring.create_column_key(Realm(7), 1).expect("a column key");
    let def = ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    let mut catalogue = ColumnCatalog::default();
    catalogue.columns.insert("ssn".to_string(), def);
    g.set_columns(catalogue).expect("the catalogue");
    let none = ColumnGrants::default();
    let session = |src: &str| g.with_columns(&none, || run(&g, src)).expect("the session's keys").0;
    session("CREATE (:Acct {k: 1, ssn: 'one'})");
    for src in BODIES {
        assert_eq!(shown(&session(src)), ["k", "y"], "{src}");
    }
}

/// WHAT THE STATEMENT ITSELF LEFT is read as it left it, though the session sees such a node
/// no more: here it takes the one label that showed the node.
#[test]
fn a_restricted_session_reads_what_it_wrote_itself() {
    let labels = Visibility { only: Some(["Acct".to_string()].into()), hidden: Default::default() };
    let scope = Arc::new(AccessScope { labels, ..AccessScope::default() });
    let g = accounts();
    let rows = with_access(Some(scope), || run(&g, "MATCH (n:Acct {k: 1}) SET n.x = 7 REMOVE n:Acct RETURN n.x AS x, size(labels(n)) AS l"));
    assert_eq!(rows, vec![vec![Value::Int(7), Value::Int(0)]], "a session was not shown what it had written itself");
}
