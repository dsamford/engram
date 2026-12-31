//! A LARGE MERGE DOES NOT DOUBLE A KEY ANOTHER TRANSACTION MADE MEANWHILE
//! (ledger L-2770), with no uniqueness constraint and precision locking on.
//!
//! A MERGE that finds no node registers its key, and a node made with it by
//! another commit meanwhile refuses this one's; run again, it finds the node.
//! Two bounds ended that without a word, and end nothing now:
//!
//! - a transaction holds 10,000 registrations one by one, over all its
//!   clauses. One MERGE of more rows passes it, and so does a MATCH and two
//!   MERGEs of a third as many. The rest were let go of; each is held by the
//!   print of its values, under the labels its row asked for;
//! - a commit tests what it registered against the nodes committed since its
//!   snapshot, 4,096 at most under the commit latch. Beside a load of more it
//!   tested nothing; it tests them before the latch.
//!
//! One graph a race, as a server holds one for a namespace. Each race is an
//! order of calls, not of threads: a transaction runs its statement, another
//! commits, and the first commits.

use std::collections::BTreeMap;

use engram_cypher::parse_any;
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The registrations a transaction holds one by one here, in place of 10,000.
const CAP: i64 = 300;

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// `src` run in a transaction of its own, as an autocommit statement is, and
/// left open.
fn open(g: &Graph, src: &str) -> GraphTxn {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

/// Whether committing `txn` was refused for a conflict.
fn refused(g: &Graph, txn: GraphTxn) -> bool {
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// `src` run in a transaction of its own and committed beside nobody.
fn commits(g: &Graph, src: &str) {
    assert!(!refused(g, open(g, src)), "refused beside nobody: {src}");
}

/// How many keys of `label` more than one node holds.
fn doubled(g: &Graph, label: &str) -> usize {
    run(g, &format!("MATCH (n:{label}) WITH n.key AS k, count(*) AS c WHERE c > 1 RETURN k")).rows.len()
}

/// What holds a key to one node.
#[derive(Debug, Clone, Copy)]
enum Held {
    /// Nothing but what the transactions register. An index seeks the keys.
    ByTheRead,
    /// A uniqueness constraint.
    ByAConstraint,
}

/// `Source`s keyed 0 to `n - 1`, and the labels the shapes make.
fn graph(held: Held, n: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for label in ["Source", "Left", "Right"] {
        let name = label.to_lowercase();
        let schema = match held {
            Held::ByTheRead => format!("CREATE INDEX {name}_key FOR (n:{label}) ON (n.key)"),
            Held::ByAConstraint => format!("CREATE CONSTRAINT {name}_key FOR (n:{label}) REQUIRE n.key IS UNIQUE"),
        };
        run(&g, &schema);
    }
    run(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Source {{key: i}})", n - 1));
    g.set_precision_locking(true);
    g
}

/// A MERGE of the keys `from` to `to`.
fn merge(from: i64, to: i64) -> String {
    format!("UNWIND range({from}, {to}) AS i MERGE (:Left {{key: i}})")
}

/// The two shapes past [`CAP`] registrations: what each is, its rows, and
/// its statement. The second registers three a row.
fn shapes() -> [(&'static str, i64, String); 2] {
    let (alone, joined) = (CAP + 20, CAP / 3 + 20);
    let both = format!(
        "UNWIND range(0, {}) AS i MATCH (s:Source {{key: i}}) MERGE (:Left {{key: i}}) MERGE (:Right {{key: i}})",
        joined - 1
    );
    [
        ("one MERGE", alone, merge(0, alone - 1)),
        ("a MATCH and two MERGEs", joined, both),
    ]
}

/// Another transaction makes the last ten keys of a load that is past the
/// cap, and commits first: the load is refused, and run again it finds them.
#[test]
fn a_load_past_the_cap_is_refused_for_a_key_another_made_meanwhile() {
    let mut wrong = Vec::new();
    for (what, n, load) in shapes() {
        let g = graph(Held::ByTheRead, n);
        g.set_restrictions_held_one_by_one_for_test(CAP as usize);
        let txn = open(&g, &load);
        commits(&g, &merge(n - 10, n - 1));
        if refused(&g, txn) {
            commits(&g, &load);
        }
        let twice = doubled(&g, "Left");
        if twice > 0 {
            wrong.push(format!("{what}, {n} rows: {twice} of 10 keys doubled"));
        }
    }
    assert!(wrong.is_empty(), "a load past its cap committed beside keys it had not found: {wrong:?}");
}

/// The controls: the same loads under the cap, and past it with a constraint.
#[test]
fn a_load_under_the_cap_or_under_a_constraint_doubles_nothing() {
    for (held, cap) in [(Held::ByTheRead, 10_000), (Held::ByAConstraint, CAP as usize)] {
        for (what, n, load) in shapes() {
            let g = graph(held, n);
            g.set_restrictions_held_one_by_one_for_test(cap);
            let txn = open(&g, &load);
            commits(&g, &merge(n - 10, n - 1));
            assert!(refused(&g, txn), "{what}, {held:?}: committed beside keys it had not found");
            commits(&g, &load);
            assert_eq!(doubled(&g, "Left"), 0, "{what}, {held:?}");
        }
    }
}

/// WHAT THE GUARD MAY NOT COST. Keys of the same label the load did not ask
/// for, made meanwhile, refuse nothing: a load beside steady writers of its
/// label gets through.
#[test]
fn a_load_past_the_cap_is_not_refused_for_a_key_it_did_not_ask_for() {
    for (what, n, load) in shapes() {
        let g = graph(Held::ByTheRead, n);
        g.set_restrictions_held_one_by_one_for_test(CAP as usize);
        let txn = open(&g, &load);
        commits(&g, &merge(n, n + 9));
        assert!(!refused(&g, txn), "{what}: refused for keys it did not ask for");
    }
}

/// THE OTHER BOUND. A MERGE of ten keys, each registered, is refused where a
/// load made them and committed first, however many nodes the load made.
#[test]
fn a_small_merge_is_refused_for_a_key_a_large_load_made_meanwhile() {
    let mut wrong = Vec::new();
    for n in [1_000, 5_000] {
        let g = graph(Held::ByTheRead, 1);
        let small = merge(0, 9);
        let txn = open(&g, &small);
        commits(&g, &merge(0, n - 1));
        if refused(&g, txn) {
            commits(&g, &small);
        }
        let twice = doubled(&g, "Left");
        if twice > 0 {
            wrong.push(format!("beside a load of {n} nodes: {twice} of 10 keys doubled"));
        }
    }
    assert!(wrong.is_empty(), "a MERGE committed beside a load that had made its keys: {wrong:?}");
}

/// KEYS ASKED FOR UNDER MANY LABELS, a hundred keys under each of a hundred
/// and ten, are more than are held one by one: each is held under the label
/// its own row asked for. A key made meanwhile is refused under the label it
/// was asked for under, the first and the last alike, and nothing else is:
/// not the same key under another of the labels, nor another key under it.
#[test]
fn a_key_past_the_cap_is_held_under_the_label_its_row_asked_for() {
    const LABELS: i64 = 110;
    for (made, asked) in [
        ("CREATE (:L0 {key: 7})", true),
        ("CREATE (:L108 {key: 108007})", true),
        ("CREATE (:L108 {key: 107007})", false),
        ("CREATE (:L108 {key: 108500})", false),
        ("CREATE (:Unasked {key: 108007})", false),
    ] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_precision_locking(true);
        let mut txn = g.open_txn();
        for l in 0..LABELS {
            let ask = format!("UNWIND range({0}, {0} + 99) AS i MERGE (:L{l} {{key: i}})", l * 1_000);
            (txn, _) = g.with_txn(txn, || run(&g, &ask));
        }
        commits(&g, made);
        assert_eq!(refused(&g, txn), asked, "`{made}` beside {LABELS} labels' keys");
    }
}

/// A list of more values than are held one by one is held by each of its values
/// all the same, and refuses for one of them alone.
#[test]
fn a_list_past_the_cap_is_held_by_its_values() {
    let keys: Vec<String> = (0..12_000).map(|k| k.to_string()).collect();
    let write = format!("MATCH (s:Source) WHERE s.key IN [{}] SET s.seen = 1", keys.join(", "));
    for (made, asked) in [("CREATE (:Source {key: 11998})", true), ("CREATE (:Source {key: 12500})", false)] {
        let g = graph(Held::ByTheRead, 40);
        let txn = open(&g, &write);
        commits(&g, made);
        assert_eq!(refused(&g, txn), asked, "`{made}` beside a list of 12,000 values");
    }
}

/// A DATE IS A KEY AS ANOTHER IS, past the cap too: two loads, each past it,
/// of different values of one label both commit, and the second of two that
/// share their values is refused and run again finds them. Of each kind of
/// temporal, and of a list.
#[test]
fn a_load_past_the_cap_is_held_by_its_dates_and_not_its_label() {
    for key in [
        "date({year: 2000 + i})",
        "localdatetime({year: 2000 + i})",
        "datetime({year: 2000 + i, timezone: '+01:00'})",
        "datetime({epochSeconds: i})",
        "duration({days: i})",
        "[i, i + 1]",
    ] {
        let load = |from: i64| {
            let to = from + CAP + 19;
            format!("UNWIND range({from}, {to}) AS i MERGE (:Left {{key: {key}}})")
        };
        let g = graph(Held::ByTheRead, 1);
        g.set_restrictions_held_one_by_one_for_test(CAP as usize);
        let (first, apart, same) = (open(&g, &load(0)), open(&g, &load(1_000)), open(&g, &load(0)));
        assert!(!refused(&g, first), "{key}: refused beside nobody");
        assert!(!refused(&g, apart), "{key}: refused for values it did not ask for");
        assert!(refused(&g, same), "{key}: committed beside its own values");
        commits(&g, &load(0));
        assert_eq!(doubled(&g, "Left"), 0, "{key}");
    }
}
