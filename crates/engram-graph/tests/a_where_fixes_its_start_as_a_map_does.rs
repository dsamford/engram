#![allow(clippy::disallowed_methods)]
//! A START ITS WHERE FIXES by an equality is registered as one its map fixes is
//! (ledger L-2483): a node made or changed meanwhile that the statement would have
//! matched refuses the commit. One that the rest of the WHERE leaves out does not,
//! nor one that comes after the end of the page the start was read for.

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

/// Every form with a literal and with a parameter.
fn forms(all: &[(&str, bool, bool)]) -> Vec<Case> {
    let mut cases = Vec::new();
    for (own, made, given) in all {
        let label = ["Item", "Loose", "Pane"].into_iter().find(|l| own.contains(&format!(":{l}"))).expect("a label");
        let (key, value) = if own.contains("n.code") || own.contains("code:") { ("code", "new") } else { ("owner", "a") };
        for v in [format!("'{value}'"), format!("${value}")] {
            let own = own.replace("VALUE", &v);
            cases.push((own.clone(), format!("CREATE (:{label} {{k: 9000, {key}: '{value}'}})"), *made));
            cases.push((own.clone(), format!("MATCH (n:{label} {{k: 77}}) SET n.{key} = '{value}'"), *given));
            // Another's is no match of it.
            cases.push((own, format!("CREATE (:{label} {{k: 9001, {key}: 'other'}})"), false));
        }
    }
    cases
}

/// Every form, made and given alike; and another's node, which is no match.
#[test]
fn a_node_that_comes_to_match_refuses_the_commit() {
    check(&forms(&[
        ("MATCH (n:Item) WHERE n.owner = VALUE SET n.seen = 1", true, true),
        ("MATCH (n:Item) WHERE n.owner = VALUE CREATE (:Of {k: n.k})", true, true),
        ("MATCH (n:Pane) WHERE n.code = VALUE SET n.seen = 1", true, true),
        ("MATCH (n:Item {owner: VALUE}) WHERE n.k >= 0 SET n.seen = 1", true, true),
        ("MATCH (n:Loose {owner: VALUE}) WHERE n.k >= 0 SET n.seen = 1", true, true),
        ("OPTIONAL MATCH (n:Item) WHERE n.owner = VALUE WITH count(n) AS c CREATE (:Of {c: c})", true, true),
        // Two OPTIONAL MATCHes, neither of which reads what the other binds, and
        // one projection that counts them apart.
        (
            "MATCH (m:Loose {k: 1}) OPTIONAL MATCH (n:Item) WHERE n.owner = VALUE OPTIONAL MATCH (o:Pane) WHERE o.k = 3 \
             WITH m, count(DISTINCT n) AS c, count(DISTINCT o) AS d SET m.seen = c + d",
            true,
            true,
        ),
        // As its map does.
        ("MATCH (n:Item {owner: VALUE}) SET n.seen = 1", true, true),
        ("MATCH (n:Item {owner: VALUE}) RETURN n.k", true, true),
    ]));
}

/// WHAT ONLY READS, AND FOUND SOME, is refused by nothing made meanwhile, whichever
/// way it runs, a `RETURN *` too: who looks and then takes what they saw is not in
/// the way of those who add more.
#[test]
fn a_statement_that_only_reads_and_finds_some_is_refused_by_nothing_made() {
    let made = "CREATE (:Item {k: 9000, owner: 'a'})";
    let cases = ["RETURN n.k", "RETURN *", "RETURN count(n) AS c", "RETURN n.k ORDER BY n.at LIMIT 1"]
        .map(|read| (format!("MATCH (n:Item) WHERE n.owner = 'a' {read}"), made.to_string(), false));
    check(&cases);
}

/// THE REST OF THE WHERE IS ASKED of a node that comes to hold the equality,
/// wherever it is of that node alone. What is not, a sum or another's property, is
/// not asked, and the node refuses.
#[test]
fn a_node_the_rest_of_the_where_leaves_out_refuses_nothing() {
    let own = |rest: &str| format!("MATCH (n:Item) WHERE n.owner = 'a' AND {rest} SET n.seen = 1");
    let made = |more: &str| format!("CREATE (:Item {{k: 9000, owner: 'a'{more}}})");
    let mut cases = Vec::new();
    for (rest, out, inside) in [
        ("n.kind = 'x'", ", kind: 'y'", ", kind: 'x'"),
        ("n.kind <> 'y'", "", ", kind: 'z'"),
        ("n.at < 100", ", at: 100", ", at: 99"),
        ("100 >= n.at", ", at: 101", ", at: 100"),
        ("n.kind IN ['x', 'z']", ", kind: 'y'", ", kind: 'z'"),
        ("n.done IS NULL", ", done: true", ""),
        ("n.done IS NOT NULL", "", ", done: false"),
        ("(n.kind = 'x' OR n.at > 100)", ", kind: 'y', at: 5", ", kind: 'y', at: 500"),
        ("NOT (n.kind = 'y' OR n.at > 100)", ", kind: 'x', at: 500", ", kind: 'x', at: 5"),
        ("n:Hot", "", ""),
    ] {
        cases.push((own(rest), made(out), false));
        if rest != "n:Hot" {
            cases.push((own(rest), made(inside), true));
        }
    }
    cases.push((own("n:Hot"), "CREATE (:Item:Hot {k: 9000, owner: 'a'})".to_string(), true));
    cases.push((own("NOT n:Hot"), "CREATE (:Item:Hot {k: 9000, owner: 'a'})".to_string(), false));
    // A node that held the equality and comes to meet the rest.
    cases.push((own("n.kind = 'y'"), "MATCH (n:Item {k: 3}) SET n.kind = 'y'".to_string(), true));
    // Not told from the record alone.
    cases.push((own("n.at + 1 > 100"), made(", at: 5"), true));
    // Equal to null: no node, now or after.
    cases.push((own("n.kind = null"), made(", kind: 'x'"), false));
    check(&cases);
}

/// THE END OF A PAGE: who takes the oldest is not refused for what is added after
/// it, nor for one level with it; and is for one that comes before. A page not
/// full, or in the other order, is changed by every node added.
#[test]
fn a_page_is_changed_only_by_what_comes_before_its_end() {
    let own = |page: &str| format!("MATCH (n:Item) WHERE n.owner = 'a' WITH n {page} SET n.taken = 1");
    let made = |at: i64| format!("CREATE (:Item {{k: 9000, owner: 'a', at: {at}}})");
    // `a`'s stand at 0, 10, 20, 30 and 40.
    check(&[
        (own("ORDER BY n.at LIMIT 2"), made(9_000), false),
        (own("ORDER BY n.at LIMIT 2"), made(11), false),
        (own("ORDER BY n.at LIMIT 2"), made(10), false),
        (own("ORDER BY n.at LIMIT 2"), made(9), true),
        (own("ORDER BY n.at SKIP 1 LIMIT 2"), made(21), false),
        (own("ORDER BY n.at SKIP 1 LIMIT 2"), made(-1), true),
        (own("ORDER BY n.kind DESC, n.at LIMIT 2"), "CREATE (:Item {k: 9000, owner: 'a', kind: 'x', at: 11})".to_string(), false),
        (own("ORDER BY n.kind DESC, n.at LIMIT 2"), "CREATE (:Item {k: 9000, owner: 'a', kind: 'z', at: 11})".to_string(), true),
        (own("ORDER BY n.at DESC LIMIT 2"), made(9_000), true),
        (own("ORDER BY n.at DESC LIMIT 2"), made(5), false),
        // Five there are, and room for one more.
        (own("ORDER BY n.at LIMIT 6"), made(9_000), true),
        (own("ORDER BY n.at"), made(9_000), true),
        // One without the key comes last, and greatest first it comes first.
        (own("ORDER BY n.at LIMIT 2"), "CREATE (:Item {k: 9000, owner: 'a'})".to_string(), false),
        (own("ORDER BY n.at DESC LIMIT 2"), "CREATE (:Item {k: 9000, owner: 'a'})".to_string(), true),
        // Any two: these two would do still.
        (own("LIMIT 2"), made(-1), false),
        // By what is computed: no end is told.
        (own("ORDER BY n.at + 1 LIMIT 2"), made(9_000), true),
        // And one it took, taken by another.
        (own("ORDER BY n.at LIMIT 2"), "MATCH (n:Item {k: 0}) SET n.owner = 'b'".to_string(), true),
    ]);
}

/// A SESSION IS TOLD NOTHING OF A NODE IT MAY NOT SEE: one that is hidden from it
/// refuses it nothing, though it holds the equality.
#[test]
fn a_hidden_node_refuses_a_session_nothing() {
    let hides = || {
        Some(Arc::new(AccessScope {
            labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect() },
            ..AccessScope::default()
        }))
    };
    let own = "MATCH (n:Item) WHERE n.owner = 'a' SET n.seen = 1";
    assert!(refused_to(hides(), own, "CREATE (:Item {k: 9000, owner: 'a'})"), "one it may see refuses it");
    assert!(!refused_to(hides(), own, "CREATE (:Item:Secret {k: 9000, owner: 'a'})"), "a hidden node was told");
}
