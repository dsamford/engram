//! A PHANTOM INTO A NAME NEVER USED IS REFUSED AS ONE INTO A NAME IN USE
//! (ledger L-2373).
//!
//! Under precision locking a transaction's reads are recorded as predicates:
//! a node pattern's labels and property equalities, a hop's relationships by
//! their type, a hop's end by its pattern. A row another transaction commits
//! meanwhile that one of them matches refuses the commit. Each was recorded
//! by token, and a name that had none, a label, property or relationship type
//! no row had carried, recorded nothing: the phantom its first use made was
//! admitted, where the same race over a name in use was refused. Two MERGEs
//! of a new kind of node both made it.
//!
//! Held here, as a differential: for each shape of read, the race is run on a
//! name in use (carried by a row the read does not match), on a property never
//! used under a label in use, and on the names never used, and every one ends
//! as the name in use does, on every lane: the columnar scans on and off, an
//! executor installed or not. Then: a first use that does not match refuses
//! nothing; a required hop over a type with no live relationship answers at
//! once and records the type, so any relationship of it made meanwhile
//! refuses; two MERGEs leave one node; past the transaction's cap both forms
//! are refused alike; a name minted between the commit's build of its
//! predicates and their test under the latch is seen; and on a store sealed
//! at rest, a namespace whose dictionary had not chosen its form refuses a
//! reader its first mint raced, once, and the re-run commits.
//!
//! One graph, as a server holds one for a namespace: the other transaction
//! commits between the reader's statements, or from another thread inside
//! the reader's commit.

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_any;
use engram_graph::{Graph, GraphError, GraphTxn, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};
use morsel_exec::TestExec;

const MATCHED: &str = "graph.a restriction matched a concurrently committed node";
const PHANTOM: &str = "graph.a predicate over a name with no token when read matched a concurrently committed row";
const UNKEYED: &str = "graph.a commit was refused: a first mint keyed the dictionary after it read a name with no token";

/// What the names the read uses had before the race.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Before {
    /// Each carried by a row the read does not match.
    InUse,
    /// The label in use, the property never: a node pattern's case.
    PropertyNever,
    /// None used.
    Never,
}

/// A lane: the columnar scans on or off, and an executor installed or not.
#[derive(Debug, Clone, Copy)]
struct Lane {
    columnar: bool,
    exec: bool,
}

const LANES: [Lane; 4] = [
    Lane { columnar: true, exec: false },
    Lane { columnar: false, exec: false },
    Lane { columnar: true, exec: true },
    Lane { columnar: false, exec: true },
];

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn count(g: &Graph, src: &str) -> i64 {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    match run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows[0][0] {
        engram_cypher::Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

/// Run `src` in `txn`, leaving it open.
fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_stmt(g, &stmt, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run `{src}` in the transaction: {e}"));
    txn
}

/// A graph of one namespace on `store`, precision locking on, on `lane`.
fn graph(store: Store, lane: Lane) -> Arc<Graph> {
    let g = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    g.set_precision_locking(true);
    g.set_columnar_scans(lane.columnar);
    if lane.exec {
        g.set_exec(Some(Arc::new(TestExec(4)) as Arc<dyn ScopedExec>));
    }
    g
}

/// Commit `txn` on `g`: whether it was refused, and what it counted.
fn commit(g: &Graph, txn: GraphTxn) -> (bool, BTreeMap<String, u64>) {
    let (r, c) = engram_observe::with_counters(|| g.commit_owned(txn));
    let refused = match r {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    (refused, c.into_iter().collect())
}

fn counted(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A shape of read, the rows the race stands on, and the phantom: a row a
/// transaction commits after the read that the read would have returned.
struct Shape {
    what: &'static str,
    /// Run before the race, whatever the names had.
    base: &'static [&'static str],
    /// What puts the names in use, matching nothing the read asks for.
    in_use: &'static [&'static str],
    /// What puts the label in use and not the property, for a node
    /// pattern's shapes; `None` for a shape that names no property.
    property_never: Option<&'static [&'static str]>,
    read: &'static str,
    phantom: &'static str,
}

const LABEL_AND_PROPERTY: &[&str] = &["CREATE (:L {k: 2})"];
const LABEL_ONLY: &[&str] = &["CREATE (:L {j: 2})"];
const HUB: &[&str] = &["CREATE (:Hub {id: 0})-[:R]->(:Far {id: 1})"];
const TYPE_IN_USE: &[&str] = &["CREATE (:Other)-[:T]->(:Other)"];
/// The type minted, and no relationship of it left.
const TYPE_MINTED_NONE_LIVE: &[&str] = &["CREATE (:Other)-[:T]->(:Other)", "MATCH ()-[r:T]->() DELETE r"];

/// Every one a read precision locking covers over names in use.
const SHAPES: &[Shape] = &[
    Shape {
        what: "a pattern's labels and map",
        base: &[],
        in_use: LABEL_AND_PROPERTY,
        property_never: Some(LABEL_ONLY),
        read: "MATCH (n:L {k: 1}) RETURN count(n) AS c",
        phantom: "CREATE (:L {k: 1})",
    },
    Shape {
        what: "a pattern's label alone",
        base: &[],
        in_use: LABEL_AND_PROPERTY,
        property_never: None,
        read: "MATCH (n:L) RETURN count(n) AS c",
        phantom: "CREATE (:L {k: 1})",
    },
    Shape {
        what: "a writing MATCH whose map the row gives",
        base: &[],
        in_use: LABEL_AND_PROPERTY,
        property_never: Some(LABEL_ONLY),
        read: "UNWIND [1, 3] AS x MATCH (n:L {k: x}) SET n.seen = 1 RETURN count(n) AS c",
        phantom: "CREATE (:L {k: 1})",
    },
    Shape {
        what: "an OPTIONAL MATCH whose map the row gives",
        base: &[],
        in_use: LABEL_AND_PROPERTY,
        property_never: Some(LABEL_ONLY),
        read: "UNWIND [1] AS x OPTIONAL MATCH (n:L {k: x}) WITH x, count(n) AS seen CREATE (:Seen {x: x, seen: seen})",
        phantom: "CREATE (:L {k: 1})",
    },
    Shape {
        what: "a writing MATCH's WHERE list on a walked start",
        base: &[],
        in_use: LABEL_AND_PROPERTY,
        property_never: Some(LABEL_ONLY),
        read: "MATCH (n:L) WHERE n.k IN [1, 3] SET n.seen = 1 RETURN count(n) AS c",
        phantom: "CREATE (:L {k: 1})",
    },
    Shape {
        what: "a MERGE",
        base: &[],
        in_use: LABEL_AND_PROPERTY,
        property_never: Some(LABEL_ONLY),
        read: "MERGE (n:L {k: 1}) RETURN n.k",
        phantom: "CREATE (:L {k: 1})",
    },
    Shape {
        what: "a hop's end",
        base: HUB,
        in_use: LABEL_AND_PROPERTY,
        property_never: Some(LABEL_ONLY),
        read: "MATCH (h:Hub {id: 0})-[:R]->(e:L {k: 1}) RETURN count(e) AS c",
        phantom: "MATCH (h:Hub {id: 0}) CREATE (h)-[:R]->(:L {k: 1})",
    },
    Shape {
        what: "a hop's type",
        base: HUB,
        in_use: TYPE_IN_USE,
        property_never: None,
        read: "MATCH (h:Hub {id: 0})-[:T]->(e) RETURN count(e) AS c",
        phantom: "MATCH (h:Hub {id: 0}) CREATE (h)-[:T]->(:Far {id: 2})",
    },
    Shape {
        what: "a hop's type minted with no relationship left",
        base: HUB,
        in_use: TYPE_MINTED_NONE_LIVE,
        property_never: None,
        read: "MATCH (h:Hub {id: 0})-[:T]->(e) RETURN count(e) AS c",
        phantom: "MATCH (h:Hub {id: 0}) CREATE (h)-[:T]->(:Far {id: 2})",
    },
    Shape {
        what: "a hop's type to a bound end",
        base: HUB,
        in_use: TYPE_IN_USE,
        property_never: None,
        read: "MATCH (h:Hub {id: 0}), (f:Far {id: 1}) RETURN EXISTS { (h)-[:T]->(f) } AS linked",
        phantom: "MATCH (h:Hub {id: 0}), (f:Far {id: 1}) CREATE (h)-[:T]->(f)",
    },
    Shape {
        what: "a variable-length hop's type",
        base: HUB,
        in_use: TYPE_IN_USE,
        property_never: None,
        read: "MATCH (h:Hub {id: 0}) RETURN COUNT { (h)-[:T*1..2]->(:Far) } AS n",
        phantom: "MATCH (h:Hub {id: 0}) CREATE (h)-[:T]->(:Far {id: 2})",
    },
];

/// One race on one graph: `base` and `before`, then `read` in a
/// transaction, `phantom` committed by another, the reader's own write, and
/// its commit. Whether the commit was refused, and what it counted.
fn race(base: &[&str], before: &[&str], read: &str, phantom: &str, lane: Lane) -> (bool, BTreeMap<String, u64>) {
    let g = graph(Store::new(), lane);
    for s in base.iter().chain(before) {
        run(&g, s);
    }
    let txn = run_in(&g, g.open_txn(), read);
    run(&g, phantom);
    let txn = run_in(&g, txn, "CREATE (:Audit {at: 1})");
    commit(&g, txn)
}

/// THE DIFFERENTIAL: every shape, on every lane, ends over names never used
/// as it ends over names in use, refused; the refusals over a name never used
/// are counted as such.
#[test]
fn every_shape_of_read_refuses_a_phantom_into_a_name_never_used_as_into_one_in_use() {
    let mut differ = Vec::new();
    for lane in LANES {
        for shape in SHAPES {
            let mut befores = vec![(Before::InUse, shape.in_use), (Before::Never, &[][..])];
            if let Some(p) = shape.property_never {
                befores.push((Before::PropertyNever, p));
            }
            for (before, rows) in befores {
                let (refused, c) = race(shape.base, rows, shape.read, shape.phantom, lane);
                if !refused {
                    differ.push(format!("{} on {lane:?}, {before:?}: committed beside the phantom", shape.what));
                } else if before != Before::InUse && counted(&c, PHANTOM) == 0 {
                    differ.push(format!(
                        "{} on {lane:?}, {before:?}: refused, but not by a predicate over a name with no token: {c:?}",
                        shape.what
                    ));
                }
            }
        }
    }
    assert!(differ.is_empty(), "the races that ended otherwise:\n{}", differ.join("\n"));
}

/// A FIRST USE THAT DOES NOT MATCH REFUSES NOTHING: the name's first row is
/// one the read would not have returned, a node with another value or of
/// another label, a relationship to another end. The mint alone is no
/// phantom.
#[test]
fn a_first_use_the_read_would_not_have_returned_refuses_nothing() {
    for lane in LANES {
        for (what, base, read, first) in [
            ("a node with another value", &[][..], "MATCH (n:L {k: 1}) RETURN count(n) AS c", "CREATE (:L {k: 2})"),
            ("a node of another label", &[][..], "MATCH (n:L {k: 1}) RETURN count(n) AS c", "CREATE (:M {k: 1})"),
            (
                "a relationship to an end the hop does not ask for",
                HUB,
                "MATCH (h:Hub {id: 0})-[:R]->(e:L {k: 1}) RETURN count(e) AS c",
                "MATCH (h:Hub {id: 0}) CREATE (h)-[:R]->(:L {k: 2})",
            ),
        ] {
            let (refused, c) = race(base, &[], read, first, lane);
            assert!(!refused, "{what} on {lane:?}: refused: {c:#?}");
        }
    }
}

/// A REQUIRED HOP OVER A TYPE WITH NO LIVE RELATIONSHIP, never minted or
/// minted with none left, answers no rows at once, as Fix 101 has it, and
/// records the type rather than each start's range: any relationship of it
/// made meanwhile refuses the commit, from any node, since every
/// relationship has a row among its source's outgoing ones. That is wider
/// than the starts' ranges and costs no expansion; the re-run commits.
#[test]
fn a_hop_over_a_type_with_no_live_relationship_records_the_type() {
    const RECORDED: &str = "interp.a hop over types with no live relationship recorded its types";
    const READ: &str = "MATCH (h:Hub {id: 0})-[:T]->(e) RETURN count(e) AS c";
    for lane in LANES {
        for (before, rows) in [(Before::InUse, TYPE_MINTED_NONE_LIVE), (Before::Never, &[][..])] {
            let g = graph(Store::new(), lane);
            for s in HUB.iter().chain(rows) {
                run(&g, s);
            }
            let (txn, recorded) = engram_observe::with_counters(|| run_in(&g, g.open_txn(), READ));
            let recorded: BTreeMap<String, u64> = recorded.into_iter().collect();
            assert!(counted(&recorded, RECORDED) >= 1, "{before:?} on {lane:?}: {recorded:#?}");
            run(&g, "CREATE (:Other)-[:T]->(:Other)");
            let txn = run_in(&g, txn, "CREATE (:Audit {at: 1})");
            let (refused, c) = commit(&g, txn);
            assert!(refused, "{before:?} on {lane:?}: a relationship of the type from another node: {c:#?}");
            let again = run_in(&g, g.open_txn(), READ);
            let again = run_in(&g, again, "CREATE (:Audit {at: 2})");
            assert!(!commit(&g, again).0, "{before:?} on {lane:?}: the re-run was refused");
        }
    }
}

/// A RELATIONSHIP FROM ANOTHER NODE, OF A TYPE IN USE, REFUSES NOTHING where
/// the read expanded its own start: only a hop over a type that holds no
/// relationship records the whole type. A change that coarsened every hop to
/// its type would refuse here.
#[test]
fn a_relationship_from_another_node_refuses_nothing_where_the_type_is_in_use() {
    const READ: &str = "MATCH (h:Hub {id: 0}) RETURN COUNT { (h)-[:T]->() } AS c";
    for lane in LANES {
        let (refused, c) = race(HUB, TYPE_IN_USE, READ, "CREATE (:Other)-[:T]->(:Other)", lane);
        assert!(!refused, "on {lane:?}: refused: {c:#?}");
    }
}

/// TWO MERGES OF A LABEL NEVER USED LEAVE ONE NODE, as two of a label in use
/// do: the second to commit is refused, and its re-run finds the first's.
#[test]
fn two_merges_of_a_label_never_used_leave_one_node() {
    for before in [Before::InUse, Before::Never] {
        let g = graph(Store::new(), LANES[0]);
        if before == Before::InUse {
            run(&g, "CREATE (:L {k: 2})");
        }
        let first = run_in(&g, g.open_txn(), "MERGE (n:L {k: 1}) RETURN n.k");
        let second = run_in(&g, g.open_txn(), "MERGE (n:L {k: 1}) RETURN n.k");
        assert!(!commit(&g, first).0, "{before:?}: the first MERGE to commit was refused");
        assert!(commit(&g, second).0, "{before:?}: the second MERGE to commit was not refused");
        let again = run_in(&g, g.open_txn(), "MERGE (n:L {k: 1}) RETURN n.k");
        assert!(!commit(&g, again).0, "{before:?}: the re-run was refused");
        assert_eq!(count(&g, "MATCH (n:L {k: 1}) RETURN count(n)"), 1, "{before:?}: one node");
    }
}

/// PAST THE TRANSACTION'S CAP both forms are refused alike: the restriction
/// past 10,000 is held by the print of its value (ledger L-2770), over a name
/// in use or one never used, and a phantom of its value refuses the reader, as
/// one of a value under the cap does. One of no value it read is admitted.
#[test]
fn past_the_cap_a_name_never_used_is_refused_as_one_in_use_is() {
    const READ: &str = "UNWIND range(1, 10001) AS x MATCH (n:L {k: x}) SET n.seen = 1 RETURN count(n) AS c";
    for (phantom, refused) in [
        ("CREATE (:L {k: 10001})", true),
        ("CREATE (:L {k: 1})", true),
        ("CREATE (:L {k: 10002})", false),
    ] {
        for (before, rows) in [(Before::InUse, LABEL_AND_PROPERTY), (Before::Never, &[][..])] {
            let (got, c) = race(&[], rows, READ, phantom, LANES[0]);
            assert_eq!(got, refused, "{phantom} over {before:?}: {c:#?}");
        }
    }
}

/// A NAME MINTED BETWEEN THE COMMIT'S BUILD OF ITS PREDICATES AND THEIR TEST
/// UNDER THE LATCH IS SEEN: the guard found no token for it when it was
/// built, and finds the name's row when it is consulted.
#[test]
fn a_name_minted_after_the_predicates_are_built_is_seen_under_the_latch() {
    for (what, base, read, phantom) in [
        ("a label and a property", &[][..], "MATCH (n:L {k: 1}) RETURN count(n) AS c", "CREATE (:L {k: 1})"),
        (
            "a relationship type",
            HUB,
            "MATCH (h:Hub {id: 0})-[:T]->(e) RETURN count(e) AS c",
            "MATCH (h:Hub {id: 0}) CREATE (h)-[:T]->(:Far {id: 2})",
        ),
    ] {
        let g = graph(Store::new(), LANES[0]);
        for s in base {
            run(&g, s);
        }
        let txn = run_in(&g, g.open_txn(), read);
        let txn = run_in(&g, txn, "CREATE (:Audit {at: 1})");
        let other = Arc::clone(&g);
        g.set_predicates_built_hook_for_test(Some(Arc::new(move |_: &Graph| {
            let other = Arc::clone(&other);
            std::thread::scope(|s| {
                s.spawn(move || run(&other, phantom));
            });
        })));
        let (refused, c) = commit(&g, txn);
        assert!(refused, "{what}: minted after the build, the phantom was not seen: {c:#?}");
        assert!(counted(&c, PHANTOM) >= 1, "{what}: {c:#?}");
    }
}

fn sealed() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ))
}

/// ON A STORE SEALED AT REST, A NAMESPACE WHOSE DICTIONARY HAD NOT CHOSEN ITS
/// FORM: a reader of a name with no token, which writes nothing that mints,
/// has no dictionary row to look for. The namespace's first mint, committed
/// between the build and the latch, keys the dictionary, and the reader is
/// refused, whatever that first row was; its re-run commits. With no mint
/// meanwhile it commits the first time.
#[test]
fn a_first_mint_in_a_namespace_refuses_a_reader_it_raced_once() {
    // No mint meanwhile: the dictionary still has no form, and nothing
    // committed can carry the name.
    let g = graph(sealed(), LANES[0]);
    let txn = run_in(&g, g.open_txn(), "MATCH (n:L {k: 1}) RETURN count(n) AS c");
    let txn = run_in(&g, txn, "CREATE ()");
    let (refused, c) = commit(&g, txn);
    assert!(!refused, "no mint meanwhile, and refused: {c:#?}");

    // The namespace's first mint, between the build and the latch.
    let g = graph(sealed(), LANES[0]);
    let txn = run_in(&g, g.open_txn(), "MATCH (n:L {k: 1}) RETURN count(n) AS c");
    let txn = run_in(&g, txn, "CREATE ()");
    let other = Arc::clone(&g);
    g.set_predicates_built_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        std::thread::scope(|s| {
            s.spawn(move || run(&other, "CREATE (:Elsewhere {at: 1})"));
        });
    })));
    let (refused, c) = commit(&g, txn);
    assert!(refused, "the first mint raced the reader, and it committed: {c:#?}");
    assert_eq!(counted(&c, UNKEYED), 1, "{c:#?}");
    assert_eq!(counted(&c, MATCHED), 0, "{c:#?}");

    let txn = run_in(&g, g.open_txn(), "MATCH (n:L {k: 1}) RETURN count(n) AS c");
    let txn = run_in(&g, txn, "CREATE ()");
    let (refused, c) = commit(&g, txn);
    assert!(!refused, "the re-run was refused: {c:#?}");
}
