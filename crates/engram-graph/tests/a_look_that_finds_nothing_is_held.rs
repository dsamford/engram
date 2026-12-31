#![allow(clippy::disallowed_methods)]
//! WHO LOOKS WHETHER THERE IS ONE, is told there is none and writes on the word of
//! it, is refused where another made one meanwhile (ledger L-2483): `MATCH (n:Item)
//! WHERE n.owner = $x RETURN n`, no row, then a write of the same transaction. Two
//! who look and then make it make one between them.
//!
//! WHO LOOKS AND FINDS SOME is refused by a change of what they found, and by
//! nothing added: the oldest of a queue, looked for and then taken, is not in the
//! way of who adds to it. So a count that found some may be old by the time it is
//! written from.
//!
//! NOT HELD, though it finds nothing: a start fixed by a range alone or by another
//! row's value, what a pattern in an `EXISTS` or a `COUNT` looks for, and a clause
//! past the sixty-fourth of its query part.

use std::sync::Arc;

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, GraphError, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let params = [("a", "a"), ("new", "new")].map(|(k, v)| (k.to_string(), Value::Str(v.to_string())));
    run_stmt(g, &stmt, BTreeMap::from(params)).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// Six hundred `Item`s with an index on their owner, as many `Loose` ones with
/// none, and as many `Pane`s with a unique code: past the size under which a label
/// is walked whatever its indexes. The first five of each are `a`'s, the others
/// `b`'s; `at` is ten times `k`.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX item_owner FOR (n:Item) ON (n.owner)");
    run(&g, "CREATE CONSTRAINT part_code FOR (n:Pane) REQUIRE n.code IS UNIQUE");
    for label in ["Item", "Loose", "Pane"] {
        run(
            &g,
            &format!(
                "UNWIND range(0, 599) AS k CREATE (:{label} {{k: k, at: k * 10, kind: 'x', code: 'c' + toString(k), \
                 owner: CASE WHEN k < 5 THEN 'a' ELSE 'b' END}})"
            ),
        );
    }
    for _ in 0..2 {
        run(&g, "MATCH (n:Item {owner: 'nobody'}) RETURN n.k");
    }
    // Names the forms ask by, on a node none of them is about.
    run(&g, "CREATE (:Hot {done: true})");
    g.set_precision_locking(true);
    g
}

/// Whether a transaction that runs `own` and then writes is refused, where
/// `beside` is committed between the two and its commit.
fn refused(own: &str, beside: &str) -> bool {
    refused_to(None, own, beside)
}

/// As [`refused`], the transaction's session held to `scope`.
fn refused_to(scope: Option<Arc<AccessScope>>, own: &str, beside: &str) -> bool {
    let g = graph();
    let (txn, ()) = g.with_txn(g.open_txn(), || {
        with_access(scope, || {
            run(&g, own);
            run(&g, "CREATE (:Kept)");
        });
    });
    run(&g, beside);
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// A form, what is committed beside it, and whether that refuses it.
type Case = (String, String, bool);

/// Every case's verdict in one table, before any is held to what it should be.
fn check(cases: &[Case]) {
    let mut wrong = 0;
    let mut table = Vec::new();
    for (own, beside, refuses) in cases {
        let got = refused(own, beside);
        wrong += usize::from(got != *refuses);
        let said = |r: bool| if r { "refused" } else { "commits" };
        table.push(format!("{} {:<8} `{own}`  beside  `{beside}`", if got == *refuses { "  " } else { "NO" }, said(got)));
    }
    let table = table.join("\n");
    println!("{table}");
    assert_eq!(wrong, 0, "the verdicts that are wrong are marked NO:\n{table}");
}

/// Every way a statement that only reads looks for an owner, or a code, `VALUE`.
const LOOKS: &[&str] = &[
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN n.k",
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN n.k LIMIT 1",
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN count(n) AS c",
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN max(n.at) AS m",
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN n.k ORDER BY n.at DESC LIMIT 3",
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN *",
    "MATCH (n:Item) WHERE n.owner = VALUE WITH n ORDER BY n.at LIMIT 1 RETURN n.k",
    "MATCH (n:Item) WHERE n.owner = VALUE WITH count(n) AS c RETURN c + 1 AS d",
    "MATCH (n:Item) WHERE n.owner IN [VALUE, 'none'] RETURN n.k",
    "MATCH (n:Loose) WHERE n.owner = VALUE RETURN n.k",
    "MATCH (n:Loose) WHERE n.owner = VALUE RETURN count(n) AS c",
    "MATCH (n:Item {owner: VALUE}) WHERE n.k >= 0 RETURN n.k",
    "MATCH (n:Loose {owner: VALUE}) WHERE n.k >= 0 RETURN n.k",
    "OPTIONAL MATCH (n:Item) WHERE n.owner = VALUE RETURN n.k",
    "OPTIONAL MATCH (n:Item) WHERE n.owner = VALUE RETURN *",
    "OPTIONAL MATCH (n:Item) WHERE n.owner = VALUE RETURN count(n) AS c",
    // Beside another MATCH, before it and after it, in one clause and in two.
    "MATCH (m:Loose) WHERE m.k = 1 MATCH (n:Item) WHERE n.owner = VALUE RETURN n.k, m.k AS mk",
    "MATCH (n:Item) WHERE n.owner = VALUE MATCH (m:Loose) WHERE m.k = 1 RETURN n.k, m.k AS mk",
    "MATCH (m:Hot), (n:Item) WHERE n.owner = VALUE AND m.done RETURN n.k",
    "MATCH (n:Item), (m:Hot) WHERE n.owner = VALUE AND m.done RETURN n.k",
    "MATCH (m:Loose {k: 1}) OPTIONAL MATCH (n:Item) WHERE n.owner = VALUE OPTIONAL MATCH (o:Pane) WHERE o.k = 3 \
     RETURN count(DISTINCT n) AS a, count(DISTINCT o) AS b",
    "MATCH (n:Item) WHERE n.owner = VALUE RETURN n.k AS k UNION ALL MATCH (o:Pane) WHERE o.k = 3 RETURN o.k AS k",
    // A body that only reads, in a statement that does and in one that writes.
    "CALL { MATCH (n:Item) WHERE n.owner = VALUE RETURN count(n) AS c } RETURN c",
    "CALL { MATCH (n:Item) WHERE n.owner = VALUE RETURN count(n) AS c } CREATE (:Of {c: c})",
];

/// The forms with a literal and with a parameter, and the label each looks in.
fn looks(value: &str) -> Vec<(String, &'static str)> {
    let mut all = Vec::new();
    for form in LOOKS {
        let label = if form.contains("n:Loose") { "Loose" } else { "Item" };
        for v in [format!("'{value}'"), format!("${value}")] {
            all.push((form.replace("VALUE", &v), label));
        }
    }
    all
}

/// NOBODY HOLDS THE VALUE: one made with it, and one given it, refuses; another's
/// does not.
#[test]
fn a_look_that_found_nothing_is_refused_what_it_looked_for() {
    let mut cases = Vec::new();
    for (own, label) in looks("new") {
        cases.push((own.clone(), format!("CREATE (:{label} {{k: 9000, owner: 'new'}})"), true));
        cases.push((own.clone(), format!("MATCH (n:{label} {{k: 77}}) SET n.owner = 'new'"), true));
        cases.push((own, format!("CREATE (:{label} {{k: 9001, owner: 'other'}})"), false));
    }
    // A constraint's key is held by the read of the key itself, there or not.
    let part = "MATCH (n:Pane) WHERE n.code = 'new' RETURN n.k";
    cases.push((part.to_string(), "CREATE (:Pane {k: 9000, code: 'new'})".to_string(), true));
    cases.push((part.to_string(), "CREATE (:Pane {k: 9001, code: 'other'})".to_string(), false));
    // The rest of the WHERE is asked of who comes to hold it.
    let rest = "MATCH (n:Item) WHERE n.owner = 'new' AND n.at < 100 RETURN n.k";
    cases.push((rest.to_string(), "CREATE (:Item {k: 9000, owner: 'new', at: 100})".to_string(), false));
    cases.push((rest.to_string(), "CREATE (:Item {k: 9000, owner: 'new', at: 99})".to_string(), true));
    check(&cases);
}

/// FIVE HOLD THE VALUE: a sixth refuses nothing, however few of them were kept.
#[test]
fn a_look_that_found_some_is_refused_nothing_made() {
    let mut cases: Vec<Case> = looks("a")
        .into_iter()
        .map(|(own, label)| (own, format!("CREATE (:{label} {{k: 9000, owner: 'a'}})"), false))
        .collect();
    for own in [
        // The page passes over all it found.
        "MATCH (n:Item) WHERE n.owner = 'a' RETURN n.k SKIP 100",
        "MATCH (n:Item) WHERE n.owner = 'a' RETURN n.k ORDER BY n.at SKIP 100 LIMIT 5",
        // What it found is left out further on.
        "MATCH (n:Item) WHERE n.owner = 'a' WITH n.k AS k, n.at + 1 AS t WHERE t > 100000 RETURN k",
        "MATCH (n:Item) WHERE n.owner = 'a' WITH count(n) AS c WHERE c > 100 RETURN c",
    ] {
        cases.push((own.to_string(), "CREATE (:Item {k: 9000, owner: 'a'})".to_string(), false));
    }
    check(&cases);
}

/// LOOK, THERE IS NONE, MAKE IT, by two at once: one is made, and who commits
/// second is refused; run again they find it.
#[test]
fn of_two_who_look_and_then_make_it_one_does() {
    let g = graph();
    let look = "MATCH (n:Item) WHERE n.owner = $new RETURN n.k";
    let begin = |k: i64| {
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            assert_eq!(run(&g, look), Vec::<Vec<Value>>::new(), "the premise: there is none");
            run(&g, &format!("CREATE (:Item {{k: {k}, owner: $new}})"));
        });
        txn
    };
    let (one, two) = (begin(9_000), begin(9_001));
    g.commit_owned(one).expect("the first commits");
    let second = g.commit_owned(two);
    assert!(matches!(second, Err(GraphError::TxnConflict)), "both made it: {second:?}");
    assert_eq!(run(&g, look), vec![vec![Value::Int(9_000)]], "who runs again finds it");
}

/// A SESSION IS TOLD NOTHING of a node it may not see by a look that finds none.
#[test]
fn a_hidden_node_refuses_no_look() {
    let hides = || {
        Some(Arc::new(AccessScope {
            labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect() },
            ..AccessScope::default()
        }))
    };
    let own = "MATCH (n:Item) WHERE n.owner = 'new' RETURN n.k";
    assert!(refused_to(hides(), own, "CREATE (:Item {k: 9000, owner: 'new'})"), "one it may see refuses it");
    assert!(!refused_to(hides(), own, "CREATE (:Item:Secret {k: 9000, owner: 'new'})"), "a hidden node was told");
}
