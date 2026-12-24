//! In a writing statement, a start that has no label is reached from the end
//! its row binds, not from the labels its WHERE implies (ledger L-2295).
//!
//! An application prunes legacy conversation edges once a maintenance run:
//!
//! ```text
//! MATCH (o:Opal) WHERE coalesce(o.kind, '') <> 'session'
//! MATCH (n)-[r]->(o)
//! WHERE (type(r) IN $legacyEdges OR type(r) = 'TRELLISES')
//!   AND (n:Oriole OR n:Petal OR n:Bracken)
//!   AND <a member that can be pruned>
//! WITH r LIMIT toInteger($limit) DELETE r RETURN count(*) AS n
//! ```
//!
//! On a loaded server (2026-11-12) it took 107 to 144 s a run and deleted nothing:
//! the 330 conversations that are not sessions have no incoming relationship
//! at all, there and on Neo4j. The writing matcher found a start with no
//! label from the labels its WHERE implies (ledger L-2216, written for a
//! path of no hop) whatever else its row bound: for EACH of the 330 rows it
//! read every member of the three labels in full and tested each one's
//! relationships to the bound `o`. In process, 330 rooms and 17,000 members
//! (a debug build): 114.6 s and 5,610,000 nodes materialised in full, to
//! answer 0; the same statement as a read, which the streaming matcher
//! drives from the bound end, 17 ms.
//!
//! Held here: where the row binds the path's far end, the path is driven
//! from it and no member of the labels is read for it; the statement
//! deletes, binds and answers what it does with the labels walked
//! (`Graph::set_hop_reversal(false)`, the arm that walks them); and a start
//! whose row binds no end of its path is found from the labels as it was.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FROM_THE_BOUND_END: &str =
    "interp.a start with no label was reached from the end its row binds: the labels its WHERE implies were not walked";
const WALKED_THE_LABELS: &str = "interp.seed walked the labels its WHERE implies";
const SOUGHT_THE_LABELS: &str = "interp.seed sought the labels its WHERE implies by their declared indexes";
const TURNED: &str = "interp.path driven from its bound end";
const IN_FULL: &str = "graph.nodes materialised in full";

const SESSIONS: i64 = 200;
const ROOMS: i64 = 30;
const MEMBERS: i64 = 600;
const EPISODES: i64 = 60;
const PERSONAS: i64 = 10;

fn counted(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Session conversations and thirty rooms that are not sessions (half of
/// them with a `kind`, half with none); memories and messages by turns, each
/// held by a account or targeting one, and nine in ten filed to a session;
/// episodes. With `legacy`, every member but the last sixty, and every
/// episode, also has an edge to a room, of the three types the statement
/// names by turns, and one member in three an edge of a type it does not
/// name. Without it nothing points at a room, as on a loaded server.
fn estate(legacy: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let s = |v: &str| Value::Str(v.to_string());
    let node = |labels: &[&str], props: Vec<(&str, Value)>| {
        let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
        let props: BTreeMap<String, Value> = props.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        g.create_node(&labels, &props).expect("a node")
    };
    let none = BTreeMap::new();
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &none).expect("a relationship");
    };
    let sessions: Vec<u64> =
        (0..SESSIONS).map(|i| node(&["Opal"], vec![("id", Value::Int(i)), ("kind", s("session"))])).collect();
    let rooms: Vec<u64> = (0..ROOMS)
        .map(|i| {
            let mut props = vec![("id", Value::Int(SESSIONS + i))];
            if i % 2 == 0 {
                props.push(("kind", s("room")));
            }
            node(&["Opal"], props)
        })
        .collect();
    let personas: Vec<u64> =
        (0..PERSONAS).map(|i| node(&["Cedar"], vec![("chestnut_gust", Value::Str(format!("p-{i}")))])).collect();
    const LEGACY: [&str; 3] = ["BLOOMS_IN_SWIMS_TO", "RAMBLES_TO", "TRELLISES"];
    for i in 0..MEMBERS {
        let m = if i % 2 == 0 {
            let m = node(&["Oriole"], vec![("id", Value::Int(i))]);
            // One memory in five is held by no account: it can never be filed.
            if i % 10 != 0 {
                rel(personas[(i % PERSONAS) as usize], "SHELTERS", m);
            }
            m
        } else {
            node(
                &["Petal"],
                vec![
                    ("id", Value::Int(i)),
                    ("role", s(if i % 4 == 1 { "user" } else { "assistant" })),
                    // One message in seven targets a account that is gone.
                    ("acornRipple", Value::Str(format!("p-{}", if i % 7 == 0 { 99 } else { i % PERSONAS }))),
                ],
            )
        };
        if i % 10 != 9 {
            rel(m, "TRELLISES", sessions[(i % SESSIONS) as usize]);
        }
        if legacy && i < MEMBERS - 60 {
            rel(m, LEGACY[(i % 3) as usize], rooms[(i % ROOMS) as usize]);
            if i % 3 == 0 {
                rel(m, "REFERS_TO", rooms[(i % ROOMS) as usize]);
            }
        }
    }
    for i in 0..EPISODES {
        let e = node(&["Bracken"], vec![("id", Value::Int(MEMBERS + i))]);
        if legacy {
            rel(e, "RAMBLES_TO", rooms[(i % ROOMS) as usize]);
        }
    }
    // A node of none of the three labels with an edge of a named type to a
    // room: the label test must reject it on either arm.
    if legacy {
        let other = node(&["Note"], vec![("id", Value::Int(-1))]);
        rel(other, "RAMBLES_TO", rooms[0]);
    }
    g
}

fn params(limit: i64) -> BTreeMap<String, Value> {
    BTreeMap::from([
        (
            "legacyEdges".to_string(),
            Value::List(
                vec![
                    Value::Str("BLOOMS_IN_SWIMS_TO".to_string()),
                    Value::Str("RAMBLES_TO".to_string()),
                ]
                .into(),
            ),
        ),
        ("limit".to_string(), Value::Int(limit)),
    ])
}

/// An application's statement, as it is sent.
const PRUNE: &str = "\
    MATCH (o:Opal) WHERE coalesce(o.kind, '') <> 'session' \
    MATCH (n)-[r]->(o) \
    WHERE (type(r) IN $legacyEdges OR type(r) = 'TRELLISES') \
      AND (n:Oriole OR n:Petal OR n:Bracken) \
      AND ( EXISTS { MATCH (n)-[:TRELLISES]->(sc:Opal) WHERE sc.kind = 'session' } \
            OR n:Bracken \
            OR (n:Petal AND (n.cinderSheen IS NOT NULL OR n.acornRipple IS NULL \
                  OR NOT coalesce(n.role, '') IN ['user', 'assistant'] \
                  OR NOT EXISTS { MATCH (gone:Cedar) WHERE gone.chestnut_gust = n.acornRipple })) \
            OR (n:Oriole AND NOT EXISTS { MATCH (:Cedar)-[:SHELTERS]->(n) }) ) \
    WITH r LIMIT toInteger($limit) DELETE r RETURN count(*) AS n";

/// What points at a room, by type: what a prune left.
const LEFT: &str = "\
    MATCH (n)-[r]->(o:Opal) WHERE coalesce(o.kind, '') <> 'session' \
    RETURN type(r) AS t, count(r) AS n ORDER BY t";

/// AS ON A LOADED SERVER: nothing points at a room. The statement answers 0 and
/// reads no member of the three labels for it; with the turn off it reads
/// every one of them once for each room.
#[test]
fn a_prune_that_finds_nothing_reads_no_member_of_the_labels() {
    let g = estate(false);
    let (rows, c) = counted(&g, PRUNE, params(500));
    assert_eq!(rows, [vec![Value::Int(0)]]);
    assert_eq!(count(&c, FROM_THE_BOUND_END), ROOMS as u64, "{c:#?}");
    assert_eq!(count(&c, TURNED), ROOMS as u64, "{c:#?}");
    assert_eq!(count(&c, WALKED_THE_LABELS), 0, "{c:#?}");
    assert_eq!(count(&c, IN_FULL), 0, "a member was read for a room nothing points at: {c:#?}");

    // The premise: with the turn off the labels are walked for each room.
    let walked = estate(false);
    walked.set_hop_reversal(false);
    let (rows, c) = counted(&walked, PRUNE, params(500));
    assert_eq!(rows, [vec![Value::Int(0)]]);
    assert_eq!(count(&c, WALKED_THE_LABELS), ROOMS as u64, "{c:#?}");
    assert_eq!(count(&c, FROM_THE_BOUND_END), 0, "{c:#?}");
    assert!(
        count(&c, IN_FULL) >= (ROOMS * (MEMBERS + EPISODES)) as u64,
        "the premise: every member is read in full for every room: {c:#?}"
    );
}

/// WHERE THE ROOMS HAVE LEGACY EDGES the statement deletes what it deleted
/// with the labels walked: the same count under a limit it does not reach,
/// the same edges left, by type; and under a limit it does reach, the limit
/// (which edges go follows the order the rows are found in, which is the
/// path's). The edge of a type the statement does not name, the member that
/// awaits its filing and the node of another label keep theirs on both arms.
#[test]
fn a_prune_deletes_what_it_deleted_with_the_labels_walked() {
    let (subject, oracle) = (estate(true), estate(true));
    oracle.set_hop_reversal(false);
    let before = counted(&subject, LEFT, BTreeMap::new()).0;
    assert_eq!(counted(&oracle, LEFT, BTreeMap::new()).0, before);

    // Under a limit that is reached.
    let (rows, c) = counted(&subject, PRUNE, params(50));
    assert_eq!(rows, [vec![Value::Int(50)]]);
    assert!(count(&c, FROM_THE_BOUND_END) >= 1, "{c:#?}");
    assert_eq!(count(&c, WALKED_THE_LABELS), 0, "{c:#?}");
    let (orows, oc) = counted(&oracle, PRUNE, params(50));
    assert_eq!(orows, rows);
    assert!(count(&oc, WALKED_THE_LABELS) >= 1, "the premise: the other arm walks the labels: {oc:#?}");

    // And to the end: together the two runs delete every edge that can go.
    let (rows, _) = counted(&subject, PRUNE, params(10_000));
    let (orows, _) = counted(&oracle, PRUNE, params(10_000));
    assert_eq!(orows, rows);
    assert!(matches!(rows[0][0], Value::Int(n) if n > 400), "the estate has edges to prune: {rows:?}");
    let left = counted(&subject, LEFT, BTreeMap::new()).0;
    assert_eq!(counted(&oracle, LEFT, BTreeMap::new()).0, left);
    assert_ne!(left, before, "something was pruned");
    assert!(
        left.iter().any(|row| row[0] == Value::Str("REFERS_TO".into())),
        "an edge of a type the statement does not name was pruned: {left:?}"
    );
    // A third run finds nothing more, on both arms.
    assert_eq!(counted(&subject, PRUNE, params(10_000)).0, [vec![Value::Int(0)]]);
    assert_eq!(counted(&oracle, PRUNE, params(10_000)).0, [vec![Value::Int(0)]]);
}

/// WHAT THE PATH BINDS IS WHAT IT BOUND: a named path and its relationship
/// come out in the written order on both arms, and a write through the
/// start's variable lands on the same nodes.
#[test]
fn a_named_path_and_a_write_through_the_start_are_as_they_were() {
    let q = "\
        MATCH (o:Opal {id: 203}) \
        MATCH p = (n)-[r]->(o) WHERE (n:Oriole OR n:Bracken) AND type(r) <> 'REFERS_TO' \
        SET n.seen = true \
        RETURN [x IN nodes(p) | x.id] AS ids, type(r) AS t, startNode(r) = n AS from_n ORDER BY ids";
    let seen = "MATCH (n) WHERE n.seen RETURN labels(n)[0] AS l, count(n) AS n ORDER BY l";
    let (subject, oracle) = (estate(true), estate(true));
    oracle.set_hop_reversal(false);
    let (rows, c) = counted(&subject, q, BTreeMap::new());
    assert_eq!(count(&c, FROM_THE_BOUND_END), 1, "{c:#?}");
    assert!(!rows.is_empty(), "the room has members");
    assert!(rows.iter().all(|row| row[2] == Value::Bool(true)), "a relationship was bound the wrong way round: {rows:?}");
    let (orows, oc) = counted(&oracle, q, BTreeMap::new());
    assert_eq!(count(&oc, WALKED_THE_LABELS), 1, "{oc:#?}");
    assert_eq!(orows, rows);
    let marked = counted(&subject, seen, BTreeMap::new()).0;
    assert!(!marked.is_empty());
    assert_eq!(counted(&oracle, seen, BTreeMap::new()).0, marked);
}

/// A START WHOSE ROW BINDS NO END OF ITS PATH is found from the labels its
/// WHERE implies, as it was (ledger L-2216): the path of no hop the rule was
/// written for, and a hop whose far end the row does not bind.
#[test]
fn a_start_whose_row_binds_no_end_is_found_from_the_labels_as_it_was() {
    let g = estate(true);
    let (rows, c) = counted(
        &g,
        "MATCH (s) WHERE s.id = 4 AND (s:Oriole OR s:Petal) SET s.touched = true RETURN count(s) AS n",
        BTreeMap::new(),
    );
    assert_eq!(rows, [vec![Value::Int(1)]]);
    assert_eq!(count(&c, WALKED_THE_LABELS) + count(&c, SOUGHT_THE_LABELS), 1, "{c:#?}");
    assert_eq!(count(&c, FROM_THE_BOUND_END), 0, "{c:#?}");

    let (rows, c) = counted(
        &g,
        "MATCH (n)-[r:REFERS_TO]->(o) WHERE (n:Oriole OR n:Petal) AND o.id = 203 \
         SET r.checked = true RETURN count(r) AS n",
        BTreeMap::new(),
    );
    assert!(matches!(rows[0][0], Value::Int(n) if n > 0), "{rows:?}");
    assert_eq!(count(&c, WALKED_THE_LABELS) + count(&c, SOUGHT_THE_LABELS), 1, "{c:#?}");
    assert_eq!(count(&c, FROM_THE_BOUND_END), 0, "{c:#?}");
}

/// WHAT IT RECORDS, AND WHAT ABORTS IT. A writer's conflicts follow what it
/// read. Turned to the room, the statement reads the room, the relationships
/// into it and the members they come from; it no longer reads the members of
/// the three labels that have no edge to a room. So a member it bound,
/// written by another transaction before it commits, aborts it as it did; a
/// member apart, written, does not, where the walk of the labels had read
/// every member and was aborted by a write to any of them.
///
/// A relationship made into a room meanwhile aborts neither arm with
/// precision locking off, as this estate runs, and both with it on, the
/// server's default: each records the relationships of the nodes it
/// expanded (ledger L-2285), so the turn changes nothing of it. And an
/// edge of a type the statement does not name, deleted meanwhile, aborts
/// the two arms alike.
#[test]
fn the_statement_records_what_the_turned_path_reads() {
    use engram_graph::{GraphError, GraphTxn};

    let buffered = |g: &Graph| -> GraphTxn {
        let stmt = parse_any(PRUNE).expect("parse");
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || run_stmt(g, &stmt, params(10_000)));
        r.expect("the prune");
        txn
    };
    let outcome = |g: Graph, other: &str| {
        let held = buffered(&g);
        counted(&g, other, BTreeMap::new());
        g.commit_owned(held)
    };
    let subject = || estate(true);
    let oracle = || {
        let g = estate(true);
        g.set_hop_reversal(false);
        g
    };
    // Member 1 is a message filed to a session, with a legacy edge: pruned.
    let bound = "MATCH (m:Petal {id: 1}) SET m.note = 'written'";
    // Member 599 has no edge to a room.
    let apart = "MATCH (m:Petal {id: 599}) SET m.note = 'written'";
    let its_edge = "MATCH (:Petal {id: 1})-[x]->(o:Opal) WHERE coalesce(o.kind, '') <> 'session' DELETE x";
    let made = "MATCH (m:Petal {id: 599}), (o:Opal {id: 203}) CREATE (m)-[:RAMBLES_TO]->(o)";
    let unnamed = "MATCH (:Oriole {id: 0})-[x:REFERS_TO]->() DELETE x";
    for (what, other) in [("a member it bound, written", bound), ("an edge it deleted, deleted", its_edge)] {
        assert!(
            matches!(outcome(subject(), other), Err(GraphError::TxnConflict)),
            "{what}, did not abort it"
        );
        assert!(
            matches!(outcome(oracle(), other), Err(GraphError::TxnConflict)),
            "the premise: {what}, aborts the walk of the labels too"
        );
    }
    let got = outcome(subject(), apart);
    assert!(got.is_ok(), "a member apart, written, aborted it: {got:?}");
    assert!(
        matches!(outcome(oracle(), apart), Err(GraphError::TxnConflict)),
        "the premise: the walk of the labels read every member"
    );
    let got = outcome(subject(), made);
    assert!(got.is_ok(), "a relationship made into a room aborted it: {got:?}");
    let got = outcome(oracle(), made);
    assert!(got.is_ok(), "the premise: a relationship made into a room aborted the walk: {got:?}");
    let precise = |g: Graph| {
        g.set_precision_locking(true);
        g
    };
    let got = outcome(precise(subject()), made);
    assert!(matches!(got, Err(GraphError::TxnConflict)), "precision locking: a relationship made into a room: {got:?}");
    let got = outcome(precise(oracle()), made);
    assert!(
        matches!(got, Err(GraphError::TxnConflict)),
        "precision locking: the walk of the labels, a relationship made into a room: {got:?}"
    );
    // An edge into a room of a type the statement does not name, deleted:
    // the two arms are offered the same edges of a member that has one to
    // the room, so they are aborted alike. (Both, while the hop names no
    // type and the WHERE rejects the edge; neither, once the WHERE's type
    // test is folded into the hop and the edge is not offered: ledger
    // L-2297. The turn changes nothing of it either way.)
    let aborted = |got: Result<(), GraphError>| matches!(got, Err(GraphError::TxnConflict));
    assert_eq!(
        aborted(outcome(subject(), unnamed)),
        aborted(outcome(oracle(), unnamed)),
        "an edge of a type the statement does not name, deleted, aborts one arm and not the other"
    );
}
